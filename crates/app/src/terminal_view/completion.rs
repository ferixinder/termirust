//! Suggestions are valid only for the exact command still echoed on screen.

use gpui::component::{ActiveTheme as _, h_flex, v_flex};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use termirust_complete::{self as complete, Kind, Language, Line, Suggestion};
use termirust_i18n::{Locale, Msg};
use termirust_terminal::Session;
use zeroize::Zeroizing;

use super::{PADDING, TerminalView, Typed};
use crate::i18n::{i18n, t};
use crate::pane::Source;
use crate::settings::settings;
use crate::shortcuts::{self, ShortcutAction};
use crate::store::{data, store};

const WIDTH: Pixels = px(480.);

#[derive(Default)]
pub(super) struct Completion {
    host: Option<complete::HostId>,
    tracking: bool,
    line: Line,
    query: Option<Zeroizing<String>>,
    matches: Vec<Suggestion>,
    selected: Option<usize>,
    search: Option<Task<()>>,
}

fn enabled(cx: &App) -> bool {
    !settings(cx).disable_completion && store(cx).read(cx).is_open()
}

impl Completion {
    pub(super) fn new(source: Option<Source>) -> Self {
        let host = source.map(|source| match source {
            Source::Local => [0; 16],
            Source::Host(id) => *id.uuid().as_bytes(),
        });
        Self {
            host,
            ..Self::default()
        }
    }

    pub(super) fn hide(&mut self) {
        self.search = None;
        self.query = None;
        self.matches.clear();
        self.selected = None;
    }

    pub(super) fn reset(&mut self) {
        self.hide();
        self.tracking = false;
        self.line.invalidate();
    }

    pub(super) fn input(&mut self, session: &Session, bytes: &[u8], cx: &mut App) {
        self.hide();
        let Some(host) = self.host else { return };
        if !enabled(cx) {
            self.reset();
            return;
        }
        // Shells hide the cursor for a moment while they draw the line, so a missing prefix is
        // normal while typing fast. An empty one confirms nothing.
        let left = session.prompt_prefix().unwrap_or_default();
        self.tracking = !matches!(bytes, b"\r" | b"\n" | b"\r\n");
        if let Some(submitted) = self.line.input(bytes, &left, session.is_alternate()) {
            store(cx)
                .update(cx, |s, cx| s.history(Some((submitted, host)), cx))
                .detach();
        }
    }

    fn confirmed(&mut self, session: &Session, cx: &App) -> Option<&str> {
        if !enabled(cx) {
            self.reset();
            return None;
        }
        if !self.line.is_typed() {
            return None;
        }
        if session.is_alternate() {
            self.reset();
            return None;
        }
        // The next redraw asks again.
        let left = session.prompt_prefix()?;
        let (text, cursor) = self.line.confirmed(&left, false)?;
        (cursor == text.len()).then_some(text)
    }

    fn refresh(&mut self, session: &Session, cx: &mut Context<TerminalView>) {
        let Some(host) = self.host.filter(|_| self.tracking) else {
            return;
        };
        let Some(text) = self.confirmed(session, cx) else {
            self.hide();
            return;
        };
        let text = Zeroizing::new(text.to_owned());
        if self.query.as_ref() == Some(&text) {
            return;
        }
        self.hide();
        self.query = Some(text.clone());
        let history = data(cx).history.clone();
        let snippets = data(cx).snippets.clone();
        let language = match i18n(cx).locale() {
            Locale::English => Language::English,
            Locale::Turkish => Language::Turkish,
        };
        let work = cx.background_spawn(async move {
            let snippets: Vec<_> = snippets
                .iter()
                .cloned()
                .filter_map(|mut s| {
                    s.script = crate::variables::Script::parse(&s.script).defaults()?;
                    Some(s)
                })
                .collect();
            let snippets: Vec<_> = snippets
                .iter()
                .map(|s| complete::Snippet {
                    label: &s.label,
                    script: s.script.trim_end_matches(['\r', '\n']),
                })
                .collect();
            let context = complete::Context {
                history: &history,
                host,
                snippets: &snippets,
                language,
                limit: 8,
            };
            complete::suggest(&text, text.len(), &context)
                .into_iter()
                .filter(|s| s.delete == 0 && !s.insert.chars().any(char::is_control))
                .take(5)
                .collect()
        });
        self.search = Some(cx.spawn(async move |this, cx| {
            let matches = work.await;
            let _ = this.update(cx, |this, cx| {
                this.completion.matches = matches;
                cx.notify();
            });
        }));
    }
}

impl TerminalView {
    /// Returns `false` when the line has changed and nothing was inserted.
    fn accept(&mut self, index: usize, cx: &mut Context<Self>) -> bool {
        let menu = &mut self.completion;
        let Some(item) = menu.matches.get(index) else {
            return false;
        };
        let insert = item.insert.clone();
        let query = menu.query.take();
        if query.is_some()
            && menu.confirmed(&self.session, cx) == query.as_ref().map(|s| s.as_str())
        {
            self.enter(Typed::Text(insert), cx)
        } else {
            menu.hide();
            cx.notify();
            false
        }
    }

    pub(super) fn menu_key(&mut self, key: &str, cx: &mut Context<Self>) -> bool {
        if self.completion.matches.is_empty() {
            return false;
        }
        if key == "escape" {
            // Stays away until the line changes, so that Tab reaches the shell.
            self.completion.matches.clear();
            self.completion.selected = None;
            cx.notify();
            return true;
        }
        let Some(index) = self.completion.selected else {
            // The other keys still belong to the shell, such as the arrows for its history.
            return key == "tab" && self.accept(0, cx);
        };
        let count = self.completion.matches.len();
        match key {
            "up" => self.completion.selected = Some((index + count - 1) % count),
            "down" => self.completion.selected = Some((index + 1) % count),
            "tab" => return self.accept(index, cx),
            // Must not run a command that was only meant to be completed.
            "enter" => {
                self.accept(index, cx);
            }
            _ => return false,
        }
        cx.notify();
        true
    }

    pub(super) fn focus_menu(&mut self, cx: &mut Context<Self>) {
        if !self.completion.matches.is_empty() {
            self.completion.selected = Some(0);
            cx.notify();
        }
    }

    pub(super) fn suggestions(
        &mut self,
        focused: bool,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let menu = &mut self.completion;
        if !focused || !self.composing.is_empty() {
            menu.hide();
            return None;
        }
        menu.refresh(&self.session, cx);
        if menu.matches.is_empty() {
            return None;
        }
        let text = menu.query.as_ref()?;
        // Below the cursor, or above it in the lower half. The commands start where the typed
        // one does, as far as there is room.
        let (line, column) = self.cursor;
        let area = self.layout.size + size(PADDING * 2., PADDING * 2.);
        let start = column.saturating_sub(text.chars().count()) as f32;
        let left = (self.layout.cell_width * start).min((area.width - WIDTH).max(px(0.)));
        let above = PADDING + self.layout.line_height * line as f32;
        let is_low = above > area.height / 2.;
        let gap = px(4.);
        let room = if is_low {
            above - gap
        } else {
            area.height - above - self.layout.line_height - gap
        };
        let first = menu.selected.is_none().then_some(0);
        let theme = cx.theme();
        let rows = menu.matches.iter().enumerate().map(|(i, item)| {
            let about = match item.kind {
                Kind::History => t(Msg::FromHistory, cx),
                Kind::Snippet => {
                    format!("{} · {}", t(Msg::FromSnippet, cx), item.description).into()
                }
                _ => SharedString::from(item.description.clone()),
            };
            h_flex()
                .id(("suggestion", i))
                .gap_2()
                .px_2()
                .py_1()
                .cursor_pointer()
                .when(menu.selected.or(first) == Some(i), |row| {
                    row.bg(theme.accent)
                })
                .hover(|row| row.bg(theme.accent))
                .child(div().flex_1().min_w_0().truncate().child(format!(
                    "{}{}",
                    text.as_str(),
                    item.insert
                )))
                .child(
                    div()
                        .max_w(relative(0.5))
                        .truncate()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(about),
                )
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.accept(i, cx);
                    }),
                )
        });
        Some(
            v_flex()
                .id("completion-menu")
                .absolute()
                .left(left)
                .w(WIDTH)
                .max_w_full()
                .when(is_low, |menu| menu.bottom(area.height - above + gap))
                .when(!is_low, |menu| {
                    menu.top(above + self.layout.line_height + gap)
                })
                .text_sm()
                .rounded_md()
                .shadow_md()
                .max_h(room.max(px(0.)))
                .overflow_x_hidden()
                .overflow_y_scroll()
                .bg(theme.popover)
                .text_color(theme.popover_foreground)
                .border_1()
                .border_color(theme.border)
                .children(rows)
                .child(
                    div()
                        .text_xs()
                        .px_2()
                        .py_1()
                        .text_color(theme.muted_foreground)
                        .child(i18n(cx).text_with(
                            Msg::CompletionFocus,
                            "shortcut",
                            shortcuts::display(ShortcutAction::FocusSuggestions, cx),
                        )),
                )
                .test_support()
                .into_any_element(),
        )
    }
}
