use std::ops::Range;

use gpui::component::{ActiveTheme as _, h_flex, v_flex};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use termirust_i18n::Msg;
use termirust_terminal::{
    Cursor, CursorStyle, Modifiers as TermModifiers, Palette, Rgb, Run, Scroll, SelectionKind,
    Session, SessionEvent, TermSize, local,
};

use crate::i18n::{i18n, t};
use crate::theme::terminal_palette;

actions!(
    terminal,
    [Copy, Paste, SendTab, SendBacktab, PageUp, PageDown]
);

const CONTEXT: &str = "Terminal";
const FONT_SIZE: Pixels = px(14.);
const LINE_HEIGHT: Pixels = px(19.);
const SCROLLBACK: usize = 10_000;

pub fn init(cx: &mut App) {
    #[cfg(target_os = "macos")]
    let (copy, paste) = ("cmd-c", "cmd-v");
    #[cfg(not(target_os = "macos"))]
    let (copy, paste) = ("ctrl-shift-c", "ctrl-shift-v");
    let context = Some(CONTEXT);
    cx.bind_keys([
        KeyBinding::new(copy, Copy, context),
        KeyBinding::new(paste, Paste, context),
        KeyBinding::new("shift-insert", Paste, context),
        KeyBinding::new("shift-pageup", PageUp, context),
        KeyBinding::new("shift-pagedown", PageDown, context),
        // The window uses Tab to move the focus, which a shell needs for completion.
        KeyBinding::new("tab", SendTab, context),
        KeyBinding::new("shift-tab", SendBacktab, context),
    ]);
}

pub enum TerminalEvent {
    TitleChanged,
    /// The program ended normally and the tab can go away.
    Closed,
}

/// Where the grid was last drawn, for turning mouse positions into cells.
#[derive(Clone, Copy, Default)]
struct Layout {
    origin: Point<Pixels>,
    cell_width: Pixels,
}

pub struct TerminalView {
    session: Session,
    palette: Palette,
    title: Option<SharedString>,
    /// Set when the program failed, so its last output stays readable.
    exited: Option<Option<u32>>,
    /// Text an input method is still composing.
    composing: String,
    layout: Layout,
    selecting: bool,
    /// Scroll distance smaller than a line, kept for the next event.
    scroll_rest: f32,
    focus: FocusHandle,
    _events: Task<()>,
}

impl EventEmitter<TerminalEvent> for TerminalView {}

impl Focusable for TerminalView {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl TerminalView {
    /// Opens a terminal with the user's shell.
    pub fn local(cx: &App) -> Task<anyhow::Result<Entity<Self>>> {
        let palette = terminal_palette(cx);
        cx.spawn(async move |cx| {
            let shell = palette.clone();
            // Starting a process can take a while, for example when a virus scanner looks at it.
            let started = cx.background_spawn(async move {
                local::spawn(
                    &local::Shell::default(),
                    TermSize::default(),
                    shell,
                    SCROLLBACK,
                )
            });
            let (session, events) = started.await?;
            Ok(cx.new(|cx| Self::new(session, events, palette, cx)))
        })
    }

    fn new(
        session: Session,
        events: async_channel::Receiver<SessionEvent>,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Self {
        Self {
            session,
            palette,
            title: None,
            exited: None,
            composing: String::new(),
            layout: Layout::default(),
            selecting: false,
            scroll_rest: 0.,
            focus: cx.focus_handle(),
            _events: cx.spawn(async move |this: WeakEntity<Self>, cx| {
                while let Ok(event) = events.recv().await {
                    if this
                        .update(cx, |this, cx| this.on_event(event, cx))
                        .is_err()
                    {
                        break;
                    }
                }
            }),
        }
    }

    pub fn title(&self, cx: &App) -> SharedString {
        self.title.clone().unwrap_or_else(|| t(Msg::Terminal, cx))
    }

    fn on_event(&mut self, event: SessionEvent, cx: &mut Context<Self>) {
        match event {
            SessionEvent::Wakeup => {}
            SessionEvent::TitleChanged => {
                let title = self.session.title();
                self.title = title.filter(|t| !t.trim().is_empty()).map(Into::into);
                cx.emit(TerminalEvent::TitleChanged);
            }
            SessionEvent::Bell => return,
            SessionEvent::Exited(Some(0)) => cx.emit(TerminalEvent::Closed),
            SessionEvent::Exited(code) => self.exited = Some(code),
        }
        cx.notify();
    }

    fn send_key(&mut self, key: &str, modifiers: TermModifiers, cx: &mut Context<Self>) -> bool {
        let handled = self.session.key(key, modifiers);
        if handled {
            cx.notify();
        }
        handled
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, _: &mut Window, cx: &mut Context<Self>) {
        let Keystroke {
            modifiers,
            key,
            key_char,
        } = &event.keystroke;
        // AltGr arrives as Ctrl+Alt. On a Turkish keyboard it types characters such as @ and \.
        let alt_gr = modifiers.control && modifiers.alt && key_char.is_some();
        // On macOS, Option types special characters too.
        let option_char = cfg!(target_os = "macos") && modifiers.alt && key_char.is_some();
        if event.prefer_character_input || alt_gr || option_char || modifiers.platform {
            return;
        }
        // Keys pressed while composing belong to the input method.
        if !self.composing.is_empty() {
            return;
        }
        let modifiers = TermModifiers {
            control: modifiers.control,
            alt: modifiers.alt,
            shift: modifiers.shift,
        };
        if self.send_key(key, modifiers, cx) {
            cx.stop_propagation();
        }
    }

    fn copy(&mut self, _: &Copy, _: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = self.session.selected_text() {
            cx.write_to_clipboard(ClipboardItem::new_string(text));
        }
    }

    fn paste(&mut self, _: &Paste, _: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            self.session.paste(&text);
            cx.notify();
        }
    }

    fn scroll(&mut self, scroll: Scroll, cx: &mut Context<Self>) {
        self.session.scroll(scroll);
        cx.notify();
    }

    fn on_scroll_wheel(&mut self, event: &ScrollEvent, _: &mut Window, cx: &mut Context<Self>) {
        let lines = self.scroll_rest + event.delta.pixel_delta(LINE_HEIGHT).y / LINE_HEIGHT;
        self.scroll_rest = lines.fract();
        if lines.trunc() != 0. {
            self.scroll(Scroll::Lines(lines as i32), cx);
        }
    }

    /// Line, column and whether the position is in the right half of the cell.
    fn cell_at(&self, position: Point<Pixels>) -> (usize, usize, bool) {
        if self.layout.cell_width <= px(0.) {
            return (0, 0, false);
        }
        let column = ((position.x - self.layout.origin.x) / self.layout.cell_width).max(0.);
        let line = ((position.y - self.layout.origin.y) / LINE_HEIGHT).max(0.);
        (line as usize, column as usize, column.fract() >= 0.5)
    }

    fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.focus.focus(window, cx);
        let kind = match event.click_count {
            1 => SelectionKind::Simple,
            2 => SelectionKind::Word,
            _ => SelectionKind::Line,
        };
        let (line, column, right) = self.cell_at(event.position);
        self.session.start_selection(kind, line, column, right);
        self.selecting = true;
        cx.notify();
    }

    fn on_mouse_move(&mut self, event: &MouseMoveEvent, _: &mut Window, cx: &mut Context<Self>) {
        if !self.selecting {
            return;
        }
        // The button may have been released outside the window.
        if event.pressed_button != Some(MouseButton::Left) {
            self.selecting = false;
            return;
        }
        let (line, column, right) = self.cell_at(event.position);
        self.session.update_selection(line, column, right);
        cx.notify();
    }

    /// Fits the session to the element and prepares everything for painting.
    fn prepaint(&mut self, bounds: Bounds<Pixels>, window: &mut Window, cx: &mut App) -> Prepared {
        let palette = terminal_palette(cx);
        if palette != self.palette {
            self.session.set_palette(palette.clone());
            self.palette = palette;
        }

        let base = font(cx.theme().mono_font_family.clone());
        let text_system = window.text_system().clone();
        let font_id = text_system.resolve_font(&base);
        let cell_width = text_system
            .ch_advance(font_id, FONT_SIZE)
            .unwrap_or(FONT_SIZE * 0.6);
        self.layout = Layout {
            origin: bounds.origin,
            cell_width,
        };
        self.session.resize(TermSize {
            columns: (bounds.size.width / cell_width) as u16,
            lines: (bounds.size.height / LINE_HEIGHT) as u16,
            cell_width: f32::from(cell_width).round() as u16,
            cell_height: f32::from(LINE_HEIGHT) as u16,
        });

        let frame = self.session.frame();
        let runs = frame
            .runs
            .into_iter()
            .map(|run| prepare_run(run, &base, cell_width, &text_system))
            .collect();
        let composing = (!self.composing.is_empty()).then(|| {
            let text = SharedString::from(self.composing.clone());
            let run = TextRun {
                len: text.len(),
                font: base,
                color: color(self.palette.foreground),
                background_color: None,
                underline: Some(UnderlineStyle {
                    thickness: px(1.),
                    ..Default::default()
                }),
                strikethrough: None,
            };
            text_system.shape_line(text, FONT_SIZE, &[run], None)
        });
        Prepared {
            cell_width,
            background: color(self.palette.background),
            cursor_color: color(self.palette.cursor),
            runs,
            cursor: frame.cursor,
            composing,
        }
    }
}

struct PreparedRun {
    line: usize,
    column: usize,
    cells: usize,
    background: Option<Hsla>,
    text: ShapedLine,
}

struct Prepared {
    cell_width: Pixels,
    background: Hsla,
    cursor_color: Hsla,
    runs: Vec<PreparedRun>,
    cursor: Option<Cursor>,
    composing: Option<ShapedLine>,
}

fn color(c: Rgb) -> Hsla {
    rgb(u32::from_be_bytes([0, c.r, c.g, c.b])).into()
}

fn prepare_run(
    run: Run,
    base: &Font,
    cell_width: Pixels,
    text_system: &WindowTextSystem,
) -> PreparedRun {
    let foreground = color(run.style.foreground);
    let mut font = base.clone();
    if run.style.bold {
        font.weight = FontWeight::BOLD;
    }
    if run.style.italic {
        font.style = FontStyle::Italic;
    }
    let text = SharedString::from(run.text);
    let style = TextRun {
        len: text.len(),
        font,
        color: foreground,
        background_color: None,
        underline: run.style.underline.then_some(UnderlineStyle {
            thickness: px(1.),
            color: Some(foreground),
            wavy: false,
        }),
        strikethrough: run.style.strikeout.then_some(StrikethroughStyle {
            thickness: px(1.),
            color: Some(foreground),
        }),
    };
    // Fallback fonts have other widths, so pin every character to the grid.
    let force_width = run.monospace.then_some(cell_width);
    PreparedRun {
        line: run.line,
        column: run.column,
        cells: run.cells,
        background: run.style.background.map(color),
        text: text_system.shape_line(text, FONT_SIZE, &[style], force_width),
    }
}

impl Prepared {
    fn paint(self, bounds: Bounds<Pixels>, focused: bool, window: &mut Window, cx: &mut App) {
        let cell = |line: usize, column: usize, cells: usize| Bounds {
            origin: bounds.origin
                + point(self.cell_width * column as f32, LINE_HEIGHT * line as f32),
            size: size(self.cell_width * cells as f32, LINE_HEIGHT),
        };

        window.paint_quad(fill(bounds, self.background));
        for run in &self.runs {
            if let Some(background) = run.background {
                window.paint_quad(fill(cell(run.line, run.column, run.cells), background));
            }
        }

        let cursor = self
            .cursor
            .map(|c| (cell(c.line, c.column, c.cells), c.style));
        if let Some((area, style)) = cursor {
            let quad = match style {
                _ if !focused => outline(area, self.cursor_color, BorderStyle::Solid),
                // Translucent, so the character below stays readable.
                CursorStyle::Block => fill(area, self.cursor_color.opacity(0.55)),
                CursorStyle::Beam => fill(
                    Bounds::new(area.origin, size(px(2.), LINE_HEIGHT)),
                    self.cursor_color,
                ),
                CursorStyle::Underline => fill(
                    Bounds::new(
                        area.origin + point(px(0.), LINE_HEIGHT - px(2.)),
                        size(area.size.width, px(2.)),
                    ),
                    self.cursor_color,
                ),
            };
            window.paint_quad(quad);
        }

        // Painting fails only for glyphs that cannot be drawn; the rest still appears.
        for run in &self.runs {
            let origin = cell(run.line, run.column, run.cells).origin;
            let _ = run
                .text
                .paint(origin, LINE_HEIGHT, TextAlign::Left, None, window, cx);
        }
        if let (Some(text), Some((area, _))) = (&self.composing, cursor) {
            let covered = Bounds::new(area.origin, size(text.width(), LINE_HEIGHT));
            window.paint_quad(fill(covered, self.background));
            let _ = text.paint(area.origin, LINE_HEIGHT, TextAlign::Left, None, window, cx);
        }
    }
}

/// Receives typed text from the platform, including dead keys and input methods.
impl EntityInputHandler for TerminalView {
    fn text_for_range(
        &mut self,
        _: Range<usize>,
        _: &mut Option<Range<usize>>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<String> {
        None
    }

    fn selected_text_range(
        &mut self,
        _: bool,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection {
            range: 0..0,
            reversed: false,
        })
    }

    fn marked_text_range(&self, _: &mut Window, _: &mut Context<Self>) -> Option<Range<usize>> {
        (!self.composing.is_empty()).then(|| 0..self.composing.encode_utf16().count())
    }

    fn unmark_text(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        self.composing.clear();
        cx.notify();
    }

    fn replace_text_in_range(
        &mut self,
        _: Option<Range<usize>>,
        text: &str,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.composing.clear();
        if !text.is_empty() {
            self.session.input(text);
        }
        cx.notify();
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        _: Option<Range<usize>>,
        text: &str,
        _: Option<Range<usize>>,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.composing = text.to_owned();
        cx.notify();
    }

    /// Tells the platform where to show the input method's candidates.
    fn bounds_for_range(
        &mut self,
        _: Range<usize>,
        element: Bounds<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let cursor = self.session.frame().cursor?;
        let offset = point(
            self.layout.cell_width * cursor.column as f32,
            LINE_HEIGHT * cursor.line as f32,
        );
        Some(Bounds::new(
            element.origin + offset,
            size(self.layout.cell_width, LINE_HEIGHT),
        ))
    }

    fn character_index_for_point(
        &mut self,
        _: Point<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<usize> {
        None
    }
}

impl Render for TerminalView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let view = cx.entity();
        let focus = self.focus.clone();
        let focused = focus.is_focused(window);
        let grid = canvas(
            {
                let view = view.clone();
                move |bounds, window, cx| {
                    view.update(cx, |this, cx| this.prepaint(bounds, window, cx))
                }
            },
            move |bounds, prepared, window, cx| {
                window.handle_input(&focus, ElementInputHandler::new(bounds, view), cx);
                prepared.paint(bounds, focused, window, cx);
            },
        )
        .size_full();

        let exit_message = self.exited.map(|code| match code {
            Some(code) => i18n(cx).text_with(Msg::TerminalExited, "code", code),
            None => i18n(cx).text(Msg::TerminalExitedUnknown),
        });
        let theme = cx.theme();
        v_flex()
            .size_full()
            .bg(color(terminal_palette(cx).background))
            .key_context(CONTEXT)
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::on_key_down))
            .on_action(cx.listener(Self::copy))
            .on_action(cx.listener(Self::paste))
            .on_action(cx.listener(|this, _: &SendTab, _, cx| {
                this.send_key("tab", TermModifiers::default(), cx);
            }))
            .on_action(cx.listener(|this, _: &SendBacktab, _, cx| {
                let shift = TermModifiers {
                    shift: true,
                    ..TermModifiers::default()
                };
                this.send_key("tab", shift, cx);
            }))
            .on_action(cx.listener(|this, _: &PageUp, _, cx| this.scroll(Scroll::PageUp, cx)))
            .on_action(cx.listener(|this, _: &PageDown, _, cx| this.scroll(Scroll::PageDown, cx)))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .p_2()
                    .cursor(gpui::CursorStyle::IBeam)
                    .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
                    .on_mouse_move(cx.listener(Self::on_mouse_move))
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(|this, _, _, _| this.selecting = false),
                    )
                    .on_scroll(cx.listener(Self::on_scroll_wheel))
                    .child(grid),
            )
            .when_some(exit_message, |this, message| {
                this.child(
                    h_flex()
                        .px_3()
                        .py_2()
                        .border_t_1()
                        .border_color(theme.border)
                        .bg(theme.sidebar)
                        .text_sm()
                        .child(message),
                )
            })
    }
}
