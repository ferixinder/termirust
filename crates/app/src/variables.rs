use crate::{form::text, i18n::t};
use gpui::component::{
    ActiveTheme as _, WindowExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputEvent, InputState},
    v_flex,
};
use gpui::*;
use termirust_i18n::Msg;

pub(crate) fn terminal_family(cx: &App) -> SharedString {
    crate::settings::settings(cx)
        .terminal_font
        .clone()
        .map(SharedString::from)
        .unwrap_or_else(|| cx.theme().mono_font_family.clone())
}

#[derive(Default)]
pub struct Script {
    parts: Vec<(String, usize)>,
    tail: String,
    fields: Vec<(String, Option<String>)>,
}

impl Script {
    /// A command that is final, whatever braces it has.
    pub fn literal(command: String) -> Self {
        Self {
            tail: command,
            ..Self::default()
        }
    }
    pub fn parse(mut source: &str) -> Self {
        let mut script = Self::default();
        let mut template_depth = 0usize;
        while let Some((before, after)) = source.split_once("{{") {
            if let Some(prefix) = before.strip_suffix('\\') {
                script.tail.push_str(prefix);
                script.tail.push_str("{{");
                source = after;
                continue;
            }
            script.tail.push_str(before);
            let Some((body, rest)) = after.split_once("}}") else {
                script.tail.push_str("{{");
                source = after;
                break;
            };
            source = rest;
            let (name, default) = body
                .split_once('=')
                .map_or((body, None), |(k, v)| (k, Some(v.to_owned())));
            let name = name.trim();
            // Go template block delimiters can look like ordinary field names.
            let directive = body.split_whitespace().next();
            let in_block = template_depth > 0;
            if matches!(
                directive,
                Some("range" | "if" | "with" | "define" | "block")
            ) && body.split_whitespace().nth(1).is_some()
            {
                template_depth += 1;
            } else if name == "end" && default.is_none() {
                template_depth = template_depth.saturating_sub(1);
            }
            if (in_block
                && default.is_none()
                && matches!(name, "end" | "else" | "break" | "continue"))
                || name.is_empty()
                || !name
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-'))
            {
                script.tail.push_str("{{");
                script.tail.push_str(&after[..body.len() + 2]);
                continue;
            }
            let index = script
                .fields
                .iter()
                .position(|(key, _)| key == name)
                .unwrap_or_else(|| {
                    script.fields.push((name.to_owned(), None));
                    script.fields.len() - 1
                });
            if script.fields[index].1.is_none() {
                script.fields[index].1 = default;
            }
            script.parts.push((std::mem::take(&mut script.tail), index));
        }
        script.tail.push_str(source);
        script
    }
    fn expand(&self, values: &[String]) -> Option<String> {
        if values.iter().any(|s| {
            s.chars()
                .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
        }) {
            return None;
        }
        let mut command = String::new();
        for (literal, i) in &self.parts {
            command.push_str(literal);
            command.push_str(&values[*i]);
        }
        command.push_str(&self.tail);
        Some(command)
    }
    pub fn defaults(&self) -> Option<String> {
        self.expand(
            &self
                .fields
                .iter()
                .map(|(_, v)| v.clone())
                .collect::<Option<Vec<_>>>()?,
        )
    }
    pub fn prompt(
        self,
        confirm: Option<(SharedString, SharedString)>,
        window: &mut Window,
        cx: &mut App,
        run: impl FnOnce(String, &mut Window, &mut App) + 'static,
    ) {
        if self.fields.is_empty() && confirm.is_none() {
            run(self.tail, window, cx);
            return;
        }
        let view = cx.new(|cx: &mut Context<Prompt>| {
            let fields = self
                .fields
                .iter()
                .map(|(_, default)| {
                    let field = text(default.as_deref().unwrap_or_default(), window, cx);
                    cx.subscribe_in(&field, window, |this, _, event, window, cx| {
                        if matches!(event, InputEvent::PressEnter { .. }) {
                            this.submit(window, cx)
                        }
                        cx.notify();
                    })
                    .detach();
                    field
                })
                .collect();
            Prompt {
                script: self,
                fields,
                confirm,
                run: Some(Box::new(run)),
            }
        });
        let first = view.read(cx).fields.first().cloned();
        window.open_dialog(cx, move |dialog, _, _| {
            dialog.w(px(520.)).child(view.clone())
        });
        if let Some(first) = first {
            first.update(cx, |input, cx| input.focus(window, cx));
        }
    }
}
type Run = Box<dyn FnOnce(String, &mut Window, &mut App)>;
struct Prompt {
    script: Script,
    fields: Vec<Entity<InputState>>,
    confirm: Option<(SharedString, SharedString)>,
    run: Option<Run>,
}
impl Prompt {
    fn command(&self, cx: &App) -> Option<String> {
        self.script.expand(
            &self
                .fields
                .iter()
                .map(|f| f.read(cx).value().to_string())
                .collect::<Vec<_>>(),
        )
    }
    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(command) = self.command(cx)
            && let Some(run) = self.run.take()
        {
            window.close_dialog(cx);
            run(command, window, cx)
        }
    }
}
impl Render for Prompt {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        v_flex()
            .gap_3()
            .child(
                div().text_lg().child(
                    self.confirm
                        .as_ref()
                        .map(|c| c.0.clone())
                        .unwrap_or_else(|| t(Msg::SnippetPreview, cx)),
                ),
            )
            .child(
                v_flex()
                    .id("variables")
                    .gap_2()
                    .max_h(px(300.))
                    .overflow_y_scroll()
                    .children(self.fields.iter().zip(&self.script.fields).map(
                        |(field, (name, _))| {
                            v_flex()
                                .gap_1()
                                .child(div().text_sm().child(name.clone()))
                                .child(Input::new(field).aria_label(name.clone()))
                        },
                    )),
            )
            .children((!self.fields.is_empty()).then(|| {
                div()
                    .text_sm()
                    .text_color(cx.theme().muted_foreground)
                    .child(t(Msg::RawValues, cx))
            }))
            .child(
                div()
                    .font_family(terminal_family(cx))
                    .border_1()
                    .border_color(cx.theme().border)
                    .rounded_md()
                    .p_2()
                    .id("preview")
                    .max_h(px(150.))
                    .overflow_scroll()
                    .child(
                        self.command(cx)
                            .map(SharedString::from)
                            .unwrap_or_else(|| t(Msg::InvalidValue, cx)),
                    ),
            )
            .child(
                h_flex()
                    .gap_2()
                    .justify_end()
                    .child(
                        Button::new("cancel-script")
                            .label(t(Msg::Cancel, cx))
                            .on_click(|_, window, cx| window.close_dialog(cx)),
                    )
                    .child(
                        Button::new("run-script")
                            .primary()
                            .label(
                                self.confirm
                                    .as_ref()
                                    .map(|c| c.1.clone())
                                    .unwrap_or_else(|| t(Msg::Run, cx)),
                            )
                            .on_click(cx.listener(|this, _, window, cx| this.submit(window, cx))),
                    ),
            )
    }
}
#[core::prelude::v1::test]
fn snippet_variables() {
    let s = Script::parse(
        r"{{ a }} {{a=x}} {{b-2_=y=z}} \{{skip}} {{.Names}} {{ range . }} {{bad!}} {{}}",
    );
    let docker = "docker ps --format '{{ range .Ports }}{{.IP}}{{end}}'";
    assert_eq!(Script::parse(docker).defaults().as_deref(), Some(docker));
    assert_eq!(s.fields.len(), 2);
    assert_eq!(
        s.defaults().as_deref(),
        Some("x x y=z {{skip}} {{.Names}} {{ range . }} {{bad!}} {{}}")
    );
    assert!(Script::parse("{{x}}").defaults().is_none());
    assert!(Script::parse("{{x=\n}}").defaults().is_none());
}
