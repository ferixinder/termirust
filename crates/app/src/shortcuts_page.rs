//! Page for viewing, changing and resetting keyboard shortcuts.

use gpui::assets::IconName;
use gpui::component::button::{Button, ButtonVariants as _};
use gpui::component::{ActiveTheme as _, Disableable as _, Icon, Sizable as _, h_flex, v_flex};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use termirust_i18n::Msg;

use crate::dial::has_focus;
use crate::form::{page, section};
use crate::i18n::{i18n, t};
use crate::shortcuts::{self, RejectReason, ShortcutAction, ShortcutGroup};

pub struct ShortcutsPage {
    recording: Option<ShortcutAction>,
    error: Option<SharedString>,
    focus: FocusHandle,
    _subscriptions: [Subscription; 2],
}

impl Focusable for ShortcutsPage {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl ShortcutsPage {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus = cx.focus_handle();
        let weak = cx.weak_entity();
        let intercept = cx.intercept_keystrokes(move |event, window, cx| {
            let _ = weak.update(cx, |this, cx| this.on_keystroke(event, window, cx));
        });
        let focus_out = cx.on_focus_out(&focus, window, |this, _, _, cx| {
            this.cancel_recording(cx);
        });
        Self {
            recording: None,
            error: None,
            focus,
            _subscriptions: [intercept, focus_out],
        }
    }

    fn toggle_recording(
        &mut self,
        action: ShortcutAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.error = None;
        if self.recording == Some(action) {
            self.recording = None;
        } else {
            self.recording = Some(action);
            self.focus.focus(window, cx);
        }
        cx.notify();
    }

    fn cancel_recording(&mut self, cx: &mut Context<Self>) {
        if self.recording.take().is_some() {
            self.error = None;
            cx.notify();
        }
    }

    fn on_keystroke(
        &mut self,
        event: &KeystrokeEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(action) = self.recording else {
            return;
        };
        if !has_focus(&self.focus, window, cx) {
            self.recording = None;
            return;
        }
        cx.stop_propagation();
        if event.keystroke.is_modifier_key() {
            return;
        }
        if event.keystroke.key.eq_ignore_ascii_case("escape")
            && !event.keystroke.modifiers.modified()
        {
            self.cancel_recording(cx);
            return;
        }
        let prefer_char = matches!(event.input_preference, InputPreference::CharacterInput);
        match shortcuts::set(action, &event.keystroke, prefer_char, cx) {
            Ok(()) => {
                self.recording = None;
                self.error = None;
            }
            Err(RejectReason::ModifierOnly) => return,
            Err(RejectReason::Unusable) => {
                self.error = Some(t(Msg::ShortcutUnusable, cx));
            }
        }
        cx.notify();
    }

    fn render_row(&self, action: ShortcutAction, cx: &mut Context<Self>) -> AnyElement {
        let map = shortcuts::current(cx);
        let recording = self.recording == Some(action);
        let custom = map.is_custom(action);
        let conflicts = map.conflicts_for(action);
        let conflicted = !conflicts.is_empty();
        let theme = cx.theme();

        let key_label = if recording {
            t(Msg::ShortcutPress, cx)
        } else {
            map.display(action).into()
        };
        let bind_button = Button::new(SharedString::from(format!("shortcut-{}", action.id())))
            .small()
            .label(key_label)
            .when(recording, Button::primary)
            .when(!recording && conflicted, Button::warning)
            .when(!recording && !conflicted, Button::outline)
            .on_click(cx.listener(move |this, _, window, cx| {
                this.toggle_recording(action, window, cx);
            }));

        let reset_button = Button::new(SharedString::from(format!("reset-{}", action.id())))
            .ghost()
            .small()
            .icon(IconName::RotateCcw)
            .tooltip(t(Msg::ShortcutReset, cx))
            .disabled(!custom)
            .on_click(cx.listener(move |this, _, _, cx| {
                this.recording = None;
                this.error = None;
                shortcuts::reset(action, cx);
                cx.notify();
            }));

        let conflict_text = conflicted.then(|| {
            let names: Vec<_> = conflicts
                .iter()
                .map(|other| i18n(cx).text(other.title()))
                .collect();
            i18n(cx).text_with(Msg::ShortcutConflictsWith, "other", names.join(", "))
        });

        h_flex()
            .w_full()
            .py_1()
            .gap_3()
            .items_center()
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .child(div().text_sm().child(t(action.title(), cx)))
                    .when_some(conflict_text, |this, text| {
                        this.child(
                            div()
                                .id(SharedString::from(format!("conflict-{}", action.id())))
                                .text_xs()
                                .text_color(theme.warning)
                                .child(text)
                                .test_support(),
                        )
                    }),
            )
            .child(h_flex().gap_1().child(bind_button).child(reset_button))
            .into_any_element()
    }

    fn render_group(&self, group: ShortcutGroup, title: Msg, cx: &mut Context<Self>) -> Div {
        let rows: Vec<_> = ShortcutAction::ALL
            .into_iter()
            .filter(|action| action.group() == group)
            .map(|action| self.render_row(action, cx))
            .collect();
        section(title, None, cx).children(rows)
    }
}

impl Render for ShortcutsPage {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let map = shortcuts::current(cx);
        let has_custom = map.has_custom();
        let has_conflicts = map.has_conflicts();
        let theme = cx.theme();

        let reset_all = Button::new("reset-all-shortcuts")
            .outline()
            .label(t(Msg::ShortcutResetAll, cx))
            .disabled(!has_custom)
            .on_click(cx.listener(|this, _, _, cx| {
                this.recording = None;
                this.error = None;
                shortcuts::reset_all(cx);
                cx.notify();
            }))
            .into_any_element();

        let mut content = Vec::new();
        if has_conflicts {
            content.push(
                h_flex()
                    .id("shortcut-conflicts")
                    .gap_2()
                    .px_3()
                    .py_2()
                    .rounded(theme.radius)
                    .bg(theme.warning.opacity(0.14))
                    .text_sm()
                    .text_color(theme.warning)
                    .child(Icon::new(IconName::TriangleAlert).small())
                    .child(t(Msg::ShortcutConflicts, cx))
                    .test_support()
                    .into_any_element(),
            );
        }
        content.push(
            self.render_group(ShortcutGroup::Workspace, Msg::ShortcutsWorkspace, cx)
                .when(!has_conflicts, |s| s.border_t_0().pt_0())
                .into_any_element(),
        );
        content.push(
            self.render_group(ShortcutGroup::Terminal, Msg::ShortcutsTerminal, cx)
                .into_any_element(),
        );

        div().size_full().track_focus(&self.focus).child(page(
            "shortcuts-page",
            t(Msg::Shortcuts, cx),
            Some(t(Msg::ShortcutsHint, cx)),
            [reset_all],
            self.error.clone(),
            content,
            cx,
        ))
    }
}
