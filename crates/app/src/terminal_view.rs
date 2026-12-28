mod completion;
mod search;

use crate::i18n::t;
use crate::pane::Source;
use crate::settings::settings;
use crate::store::store;
use crate::workspace::{SplitDown, SplitRight};
use completion::Completion;
use std::ops::Range;
use std::time::Duration;

use gpui::assets::IconName;
use gpui::component::menu::{ContextMenuExt as _, PopupMenu, PopupMenuItem};
use gpui::component::{ActiveTheme as _, v_flex};
use gpui::*;
use termirust_i18n::Msg;
use termirust_terminal::{
    Cursor, CursorStyle, Modifiers as TermModifiers, Palette, Rgb, Run, Scroll, SelectionKind,
    Session, SessionEvent, TermSize,
};

use crate::theme::terminal_palette;

actions!(
    terminal,
    [
        Copy,
        FontLarger,
        FontSmaller,
        FontReset,
        FindTerminal,
        Paste,
        FocusSuggestions,
        SendTab,
        SendBacktab,
        PageUp,
        PageDown
    ]
);

pub(crate) const CONTEXT: &str = "Terminal";
/// Around the grid.
const PADDING: Pixels = px(8.);
/// Between two steps while the pointer selects beyond the edge.
const EDGE_STEP: Duration = Duration::from_millis(50);
pub const SCROLLBACK: usize = 10_000;

pub enum TerminalEvent {
    TitleChanged,
    /// The program has shown something for the first time.
    Output,
    /// The user entered something.
    Typed(Typed),
    /// The program ended, with its exit code if there is one.
    Ended(Option<u32>),
}

#[derive(Clone)]
pub enum Typed {
    Key(String, TermModifiers),
    Text(String),
    Paste(String),
}

/// Where the grid was last drawn, for turning mouse positions into cells.
#[derive(Clone, Copy, Default)]
struct Layout {
    line_height: Pixels,
    origin: Point<Pixels>,
    size: Size<Pixels>,
    cell_width: Pixels,
}

pub struct TerminalView {
    hover: Option<termirust_terminal::Link>,
    preview: Option<String>,
    #[cfg(test)]
    pub opened: Vec<String>,
    search: Option<search::Search>,
    session: Session,
    completion: Completion,
    has_output: bool,
    /// Recordings and programs that ended take no input.
    live: bool,
    recording: bool,
    /// Line and column where the cursor was last shown.
    cursor: (usize, usize),
    palette: Palette,
    title: Option<SharedString>,
    /// Text an input method is still composing.
    composing: String,
    layout: Layout,
    selecting: bool,
    /// Where the pointer was last while selecting.
    pointer: Point<Pixels>,
    /// Scrolls while the pointer is above or below the grid.
    edge: Option<Task<()>>,
    /// Scroll distance smaller than a line, kept for the next event.
    zoom_rest: f32,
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
    #[cfg(test)]
    pub fn palette(&self) -> &Palette {
        &self.palette
    }

    pub fn new(
        session: Session,
        events: async_channel::Receiver<SessionEvent>,
        palette: Palette,
        source: Option<Source>,
        cx: &mut Context<Self>,
    ) -> Self {
        cx.observe(&store(cx), |this, store, cx| {
            if !store.read(cx).is_open() {
                this.search = None;
                this.completion.reset();
            } else {
                this.completion.hide();
            }
            cx.notify();
        })
        .detach();
        Self {
            hover: None,
            preview: None,
            #[cfg(test)]
            opened: vec![],
            search: None,
            completion: Completion::new(source),
            has_output: false,
            live: source.is_some(),
            recording: source.is_none(),
            cursor: (0, 0),
            session,
            palette,
            title: None,
            composing: String::new(),
            layout: Layout::default(),
            selecting: false,
            pointer: Point::default(),
            edge: None,
            zoom_rest: 0.,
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

    pub fn title(&self) -> Option<SharedString> {
        self.title.clone()
    }

    fn on_event(&mut self, event: SessionEvent, cx: &mut Context<Self>) {
        match event {
            SessionEvent::Wakeup => {
                self.hover = None;
                self.preview = None;
                self.refresh_search(false, cx);
                if !std::mem::replace(&mut self.has_output, true) {
                    cx.emit(TerminalEvent::Output);
                }
            }
            SessionEvent::TitleChanged => {
                let title = self.session.title();
                self.title = title.filter(|t| !t.trim().is_empty()).map(Into::into);
                cx.emit(TerminalEvent::TitleChanged);
            }
            SessionEvent::Bell => return,
            SessionEvent::Exited(code) => {
                self.live = false;
                self.composing.clear();
                self.completion.reset();
                cx.emit(TerminalEvent::Ended(code));
            }
        }
        cx.notify();
    }

    fn send_key(&mut self, key: &str, modifiers: TermModifiers, cx: &mut Context<Self>) -> bool {
        self.enter(Typed::Key(key.to_owned(), modifiers), cx)
    }

    /// Returns `false` when a key produces plain text instead, which arrives separately.
    fn enter(&mut self, typed: Typed, cx: &mut Context<Self>) -> bool {
        if !self.live {
            return false;
        }
        match &typed {
            Typed::Key(key, mods) => {
                let Some(bytes) = self.session.key_bytes(key, *mods) else {
                    return false;
                };
                self.completion.input(&self.session, &bytes, cx);
            }
            Typed::Text(text) => self.completion.input(&self.session, text.as_bytes(), cx),
            Typed::Paste(_) => self.completion.reset(),
        }
        let handled = self.send(&typed, cx);
        if handled {
            cx.emit(TerminalEvent::Typed(typed));
        }
        handled
    }

    /// Takes input that was typed into another terminal.
    pub fn receive(&mut self, typed: &Typed, cx: &mut Context<Self>) -> bool {
        self.completion.reset();
        self.send(typed, cx)
    }

    fn send(&mut self, typed: &Typed, cx: &mut Context<Self>) -> bool {
        match typed {
            Typed::Key(key, modifiers) => {
                if !self.session.key(key, *modifiers) {
                    return false;
                }
            }
            Typed::Text(text) => self.session.input(text),
            Typed::Paste(text) => self.session.paste(text),
        }
        cx.notify();
        true
    }

    pub fn run(&mut self, script: &str, cx: &mut Context<Self>) {
        self.completion.reset();
        self.session.run(script);
        cx.notify();
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        if !self.focus.is_focused(window) {
            return;
        }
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
        // Without a selection, the program gets the key.
        let ctrl = TermModifiers {
            control: true,
            ..TermModifiers::default()
        };
        if modifiers == ctrl && key == "c" && self.copy_selection(cx) {
            self.session.clear_selection();
            cx.notify();
            cx.stop_propagation();
            return;
        }
        if (modifiers == TermModifiers::default() && self.menu_key(key, cx))
            || self.send_key(key, modifiers, cx)
        {
            cx.stop_propagation();
        }
    }

    /// Returns `false` when nothing is selected.
    fn copy_selection(&self, cx: &mut Context<Self>) -> bool {
        let text = self.session.selected_text();
        let copied = text.is_some();
        if let Some(text) = text {
            cx.write_to_clipboard(ClipboardItem::new_string(text));
        }
        copied
    }

    fn paste(&mut self, _: &Paste, _: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            self.enter(Typed::Paste(text), cx);
        }
    }

    fn scroll(&mut self, scroll: Scroll, cx: &mut Context<Self>) {
        self.hover = None;
        self.preview = None;
        self.session.scroll(scroll);
        cx.notify();
    }

    fn on_scroll_wheel(&mut self, event: &ScrollEvent, _: &mut Window, cx: &mut Context<Self>) {
        let delta = event.delta.pixel_delta(self.layout.line_height).y;
        let zoom = if cfg!(target_os = "macos") {
            event.modifiers.platform
        } else {
            event.modifiers.control
        };
        if zoom && !self.session.reports_mouse() {
            let lines = self.zoom_rest + delta / self.layout.line_height;
            self.zoom_rest = lines.fract();
            if lines.trunc() != 0. {
                crate::settings::zoom(lines as i8, cx);
            }
            return;
        }
        self.zoom_rest = 0.;
        let lines = self.scroll_rest
            + event.delta.pixel_delta(self.layout.line_height).y / self.layout.line_height;
        self.scroll_rest = lines.fract();
        if lines.trunc() != 0. {
            self.scroll(Scroll::Lines(lines as i32), cx);
            if self.selecting {
                self.select_to(event.position);
            }
        }
    }

    /// Copies the selection or pastes. With Shift, or if the user prefers it, the event goes
    /// on to the menu instead.
    fn on_right_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.focus.focus(window, cx);
        self.stop_selecting();
        if settings(cx).right_click_menu || event.modifiers.shift {
            return;
        }
        cx.stop_propagation();
        if self.copy_selection(cx) {
            // The next click pastes.
            self.session.clear_selection();
            cx.notify();
        } else {
            self.paste(&Paste, window, cx);
        }
    }

    fn context_menu(menu: PopupMenu, this: &WeakEntity<Self>, cx: &App) -> PopupMenu {
        let Some(view) = this.upgrade() else {
            return menu;
        };
        let view = view.read(cx);
        let copy = PopupMenuItem::new(t(Msg::ShortcutCopy, cx))
            .icon(IconName::Copy)
            .disabled(view.session.selected_text().is_none())
            .action(Box::new(Copy));
        let select_all = {
            let this = this.clone();
            PopupMenuItem::new(t(Msg::SelectAll, cx)).on_click(move |_, _, cx| {
                let _ = this.update(cx, |this, cx| {
                    this.stop_selecting();
                    this.session.select_all();
                    cx.notify();
                });
            })
        };
        let paste = PopupMenuItem::new(t(Msg::ShortcutPaste, cx))
            .icon(IconName::ClipboardPaste)
            .disabled(!view.live)
            .action(Box::new(Paste));
        let menu = menu
            .action_context(view.focus.clone())
            .item(copy)
            .item(paste)
            .separator()
            .item(select_all);
        if view.recording {
            return menu;
        }
        menu.separator()
            .menu_with_icon(
                t(Msg::SplitRight, cx),
                IconName::Columns2,
                Box::new(SplitRight),
            )
            .menu_with_icon(t(Msg::SplitDown, cx), IconName::Rows2, Box::new(SplitDown))
    }

    /// Line, column and whether the position is in the right half of the cell.
    fn cell_at(&self, position: Point<Pixels>) -> (usize, usize, bool) {
        if self.layout.cell_width <= px(0.) {
            return (0, 0, false);
        }
        let column = ((position.x - self.layout.origin.x) / self.layout.cell_width).max(0.);
        let line = ((position.y - self.layout.origin.y) / self.layout.line_height).max(0.);
        (line as usize, column as usize, column.fract() >= 0.5)
    }

    fn link(&self, p: Point<Pixels>, mods: Modifiers) -> Option<termirust_terminal::Link> {
        let active = if cfg!(target_os = "macos") {
            mods.platform
        } else {
            mods.control
        };
        if !active || !Bounds::new(self.layout.origin, self.layout.size).contains(&p) {
            return None;
        }
        let (y, x, _) = self.cell_at(p);
        self.session.link_at(y, x)
    }
    fn hover_link(&mut self, p: Point<Pixels>, mods: Modifiers, cx: &mut Context<Self>) {
        let next = self.link(p, mods);
        if next != self.hover {
            self.hover = next;
            self.preview = None;
            cx.notify();
        }
    }
    #[cfg(test)]
    pub fn click_cell(&mut self, x: usize, w: &mut Window, cx: &mut Context<Self>) {
        let position =
            self.layout.origin + point(self.layout.cell_width * (x as f32 + 0.5), px(3.));
        let modifiers = Modifiers {
            control: true,
            platform: true,
            ..Default::default()
        };
        self.hover_link(position, modifiers, cx);
        self.on_mouse_down(
            &MouseDownEvent {
                position,
                modifiers,
                click_count: 1,
                ..Default::default()
            },
            w,
            cx,
        );
    }
    fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.focus.focus(window, cx);
        if let Some(link) = self.link(event.position, event.modifiers) {
            if !link.osc || self.preview.as_ref() == Some(&link.url) {
                #[cfg(not(test))]
                cx.open_url(&link.url);
                #[cfg(test)]
                self.opened.push(link.url);
            }
            return;
        }
        let kind = match event.click_count {
            1 => SelectionKind::Simple,
            2 => SelectionKind::Word,
            _ => SelectionKind::Line,
        };
        let (line, column, right) = self.cell_at(event.position);
        self.stop_selecting();
        self.session.start_selection(kind, line, column, right);
        self.selecting = true;
        cx.notify();
    }

    fn stop_selecting(&mut self) {
        self.selecting = false;
        self.edge = None;
    }

    fn select_to(&mut self, position: Point<Pixels>) {
        self.pointer = position;
        let (line, column, right) = self.cell_at(position);
        self.session.update_selection(line, column, right);
    }

    /// How many lines to scroll at once: more, the further the pointer is outside the grid.
    fn beyond_edge(&self) -> i32 {
        let top = self.layout.origin.y;
        let bottom = top + self.layout.size.height;
        let distance = if self.pointer.y < top {
            top - self.pointer.y
        } else if self.pointer.y > bottom {
            bottom - self.pointer.y
        } else {
            return 0;
        };
        let lines = (distance / self.layout.line_height / 2.).clamp(-8., 8.);
        lines as i32 + if lines > 0. { 1 } else { -1 }
    }

    /// Also gets the movements outside the terminal.
    fn on_mouse_move(&mut self, event: &MouseMoveEvent, cx: &mut Context<Self>) {
        if !self.selecting {
            self.hover_link(event.position, event.modifiers, cx);
            return;
        }
        // The button may have been released outside the window.
        if event.pressed_button != Some(MouseButton::Left) {
            self.stop_selecting();
            return;
        }
        self.select_to(event.position);
        cx.notify();
        // Full-screen programs have nothing above or below.
        if self.beyond_edge() == 0 || self.session.is_alternate() {
            self.edge = None;
        } else if self.edge.is_none() {
            self.edge = Some(cx.spawn(async move |this, cx| {
                loop {
                    let goes_on = this.update(cx, |this, cx| {
                        if this.selecting {
                            this.scroll(Scroll::Lines(this.beyond_edge()), cx);
                            this.select_to(this.pointer);
                        }
                        this.selecting
                    });
                    if !goes_on.unwrap_or(false) {
                        return;
                    }
                    cx.background_executor().timer(EDGE_STEP).await;
                }
            }));
        }
    }

    /// Fits the session to the element and prepares everything for painting.
    fn prepaint(
        &mut self,
        bounds: Bounds<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Prepared {
        let palette = terminal_palette(cx);
        if palette != self.palette {
            self.session.set_palette(palette.clone());
            self.palette = palette;
        }

        let prefs = settings(cx);
        let font_size = px(prefs.terminal_size.unwrap_or(14) as f32);
        let line_height = font_size + px(5.);
        let base = font(
            prefs
                .terminal_font
                .clone()
                .map(SharedString::from)
                .unwrap_or_else(|| cx.theme().mono_font_family.clone()),
        );
        let text_system = window.text_system().clone();
        let font_id = text_system.resolve_font(&base);
        let cell_width = text_system
            .ch_advance(font_id, font_size)
            .unwrap_or(font_size * 0.6);
        let resized = self.layout.size != bounds.size
            || self.layout.cell_width != cell_width
            || self.layout.line_height != line_height;
        self.layout = Layout {
            line_height,
            origin: bounds.origin,
            size: bounds.size,
            cell_width,
        };
        self.session.resize(TermSize {
            columns: (bounds.size.width / cell_width) as u16,
            lines: (bounds.size.height / line_height) as u16,
            cell_width: f32::from(cell_width).round() as u16,
            cell_height: f32::from(line_height) as u16,
        });

        if resized {
            self.refresh_search(false, cx);
        }
        let frame = self.session.frame();
        if let Some(cursor) = &frame.cursor {
            self.cursor = (cursor.line, cursor.column);
        }
        let runs = frame
            .runs
            .into_iter()
            .map(|run| prepare_run(font_size, run, &base, cell_width, &text_system))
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
            text_system.shape_line(text, font_size, &[run], None)
        });
        Prepared {
            underline: self.hover.clone().map(|l| {
                (
                    l,
                    self.session.offset(),
                    (bounds.size.width / cell_width) as usize,
                    (bounds.size.height / line_height) as usize,
                )
            }),
            highlights: self.highlights(frame.columns, frame.lines, frame.first_line),
            line_height,
            cell_width,
            background: color(frame.background),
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
    underline: Option<(termirust_terminal::Link, i32, usize, usize)>,
    highlights: Vec<(usize, usize, usize, bool)>,
    line_height: Pixels,
    cell_width: Pixels,
    background: Hsla,
    runs: Vec<PreparedRun>,
    cursor: Option<Cursor>,
    composing: Option<ShapedLine>,
}

fn color(c: Rgb) -> Hsla {
    rgb(u32::from_be_bytes([0, c.r, c.g, c.b])).into()
}

fn prepare_run(
    font_size: Pixels,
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
        text: text_system.shape_line(text, font_size, &[style], force_width),
    }
}

impl Prepared {
    fn paint(self, bounds: Bounds<Pixels>, focused: bool, window: &mut Window, cx: &mut App) {
        let cell = |line: usize, column: usize, cells: usize| Bounds {
            origin: bounds.origin
                + point(
                    self.cell_width * column as f32,
                    self.line_height * line as f32,
                ),
            size: size(self.cell_width * cells as f32, self.line_height),
        };

        window.paint_quad(fill(bounds, self.background));
        for run in &self.runs {
            if let Some(background) = run.background {
                window.paint_quad(fill(cell(run.line, run.column, run.cells), background));
            }
        }

        for (y, x, len, current) in self.highlights {
            window.paint_quad(fill(
                cell(y, x, len),
                if current {
                    rgba(0xff9224bb)
                } else {
                    rgba(0xffef5055)
                },
            ));
        }
        if let Some((link, off, cols, rows)) = self.underline {
            for y in link.start.0.max(-off)..=link.end.0.min(rows as i32 - 1 - off) {
                let x = if y == link.start.0 { link.start.1 } else { 0 };
                let end = if y == link.end.0 {
                    link.end.1 + 1
                } else {
                    cols
                };
                let mut area = cell((y + off) as usize, x, end.saturating_sub(x));
                area.origin.y += self.line_height - px(1.);
                area.size.height = px(1.);
                window.paint_quad(fill(area, rgb(0x51aaff)));
            }
        }
        let cursor = self
            .cursor
            .map(|c| (cell(c.line, c.column, c.cells), c.style, color(c.color)));
        if let Some((area, style, color)) = cursor {
            let quad = match style {
                _ if !focused => outline(area, color, BorderStyle::Solid),
                // Translucent, so the character below stays readable.
                CursorStyle::Block => fill(area, color.opacity(0.55)),
                CursorStyle::Beam => fill(
                    Bounds::new(area.origin, size(px(2.), self.line_height)),
                    color,
                ),
                CursorStyle::Underline => fill(
                    Bounds::new(
                        area.origin + point(px(0.), self.line_height - px(2.)),
                        size(area.size.width, px(2.)),
                    ),
                    color,
                ),
            };
            window.paint_quad(quad);
        }

        // Painting fails only for glyphs that cannot be drawn; the rest still appears.
        for run in &self.runs {
            let origin = cell(run.line, run.column, run.cells).origin;
            let _ = run
                .text
                .paint(origin, self.line_height, TextAlign::Left, None, window, cx);
        }
        if let (Some(text), Some((area, ..))) = (&self.composing, cursor) {
            let covered = Bounds::new(area.origin, size(text.width(), self.line_height));
            window.paint_quad(fill(covered, self.background));
            let _ = text.paint(
                area.origin,
                self.line_height,
                TextAlign::Left,
                None,
                window,
                cx,
            );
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
            self.enter(Typed::Text(text.to_owned()), cx);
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
            self.layout.line_height * cursor.line as f32,
        );
        Some(Bounds::new(
            element.origin + offset,
            size(self.layout.cell_width, self.layout.line_height),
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
        // The release of the button can have gone to another window.
        if self.selecting && !window.is_window_active() {
            self.stop_selecting();
        }
        let tip = self.hover.as_ref().filter(|l| l.osc).map(|l| l.url.clone());
        let shown = tip.clone();
        let live = self.live;
        let this = cx.weak_entity();
        let grid = canvas(
            {
                let view = view.clone();
                move |bounds, window, cx| {
                    view.update(cx, |this, cx| this.prepaint(bounds, window, cx))
                }
            },
            move |bounds, prepared, window, cx| {
                if live {
                    window.handle_input(&focus, ElementInputHandler::new(bounds, view), cx);
                }
                prepared.paint(bounds, focused, window, cx);
                let target = this.clone();
                let _ = this.update(cx, |v, _| {
                    v.preview = shown
                        .filter(|url| v.hover.as_ref().is_some_and(|l| l.osc && &l.url == url));
                });
                window.on_modifiers_changed(move |e, w, cx| {
                    let _ = target.update(cx, |v, cx| {
                        v.hover_link(w.mouse_position(), e.modifiers, cx)
                    });
                });
                // The element itself would not hear of the pointer beyond its edges.
                window.on_mouse_event({
                    let this = this.clone();
                    move |event: &MouseMoveEvent, phase, _, cx| {
                        if phase == DispatchPhase::Capture {
                            // Does nothing unless this terminal is selecting.
                            let _ = this.update(cx, |this, cx| this.on_mouse_move(event, cx));
                        }
                    }
                });
                window.on_mouse_event(move |event: &MouseUpEvent, phase, _, cx| {
                    if phase == DispatchPhase::Capture && event.button == MouseButton::Left {
                        let _ = this.update(cx, |this, _| this.stop_selecting());
                    }
                });
            },
        )
        .size_full();

        let menu = self.suggestions(focused, cx);
        let this = cx.weak_entity();
        v_flex()
            .relative()
            .size_full()
            .bg(color(terminal_palette(cx).background))
            .key_context(CONTEXT)
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::on_key_down))
            .on_action(cx.listener(|this, _: &FocusSuggestions, _, cx| this.focus_menu(cx)))
            .on_action(cx.listener(|this, _: &Copy, _, cx| {
                this.copy_selection(cx);
            }))
            .on_action(cx.listener(|_, _: &FontLarger, _, cx| crate::settings::zoom(1, cx)))
            .on_action(cx.listener(|_, _: &FontSmaller, _, cx| crate::settings::zoom(-1, cx)))
            .on_action(cx.listener(|_, _: &FontReset, _, cx| crate::settings::zoom(0, cx)))
            .on_action(cx.listener(|this, _: &FindTerminal, w, cx| this.find(w, cx)))
            .on_action(cx.listener(Self::paste))
            .on_action(cx.listener(|this, _: &SendTab, _, cx| {
                if !this.menu_key("tab", cx) {
                    this.send_key("tab", TermModifiers::default(), cx);
                }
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
                    .id("terminal")
                    .test_support()
                    .flex_1()
                    .min_h_0()
                    .p(PADDING)
                    .cursor(if self.hover.is_some() {
                        gpui::CursorStyle::PointingHand
                    } else {
                        gpui::CursorStyle::IBeam
                    })
                    .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
                    .on_mouse_down(MouseButton::Right, cx.listener(Self::on_right_mouse_down))
                    .on_scroll(cx.listener(Self::on_scroll_wheel))
                    .child(grid)
                    .context_menu(move |menu, _, cx| Self::context_menu(menu, &this, cx))
                    // Closing the menu with a right click must not paste.
                    .occlude(!settings(cx).right_click_menu),
            )
            .children(menu)
            .children(self.search_bar(cx))
            .children(tip.map(|url| {
                div()
                    .absolute()
                    .bottom_1()
                    .left_1()
                    .max_w_full()
                    .bg(cx.theme().background)
                    .text_color(cx.theme().foreground)
                    .p_1()
                    .child(url)
            }))
    }
}
