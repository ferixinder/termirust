//! Workspace templates: capturing open tabs and splits, pruning deleted hosts on reopen,
//! and editing saved templates (open, rename, delete).

use gpui::assets::IconName;
use gpui::component::button::Button;
use gpui::component::input::{InputEvent, InputState};
use gpui::component::{ActiveTheme as _, Icon, Sizable as _, h_flex, v_flex};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use termirust_i18n::Msg;
use termirust_vault::{
    HostId, SplitAxis, TemplateId, TemplateNode, TemplateSource, TemplateTab, WorkspaceTemplate,
};

use crate::editor::{Editor, EditorEvent, Item, buttons, commit, editor, heading, reject};
use crate::form::{input, page, section, text, value};
use crate::i18n::{i18n, t};
use crate::layout::Node;
use crate::pane::Source;
use crate::store::{Data, data};

/// What can be opened from a template after filtering out deleted hosts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolvedTab {
    Terminals(Node<Source>),
    Files(Option<HostId>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedTemplate {
    pub tabs: Vec<ResolvedTab>,
    pub skipped_hosts: usize,
}

/// Captures a live split tree without keeping terminal contents or credentials.
pub fn capture_node<T>(node: &Node<T>, source: &impl Fn(&T) -> Source) -> TemplateNode {
    match node {
        Node::Leaf(leaf) => TemplateNode::Pane(match source(leaf) {
            Source::Local => TemplateSource::Local,
            Source::Host(id) => TemplateSource::Host(id),
        }),
        Node::Split { axis, children, .. } => TemplateNode::Split {
            axis: match axis {
                Axis::Horizontal => SplitAxis::Horizontal,
                Axis::Vertical => SplitAxis::Vertical,
            },
            children: children
                .iter()
                .map(|child| capture_node(child, source))
                .collect(),
        },
    }
}

/// Rebuilds a split tree for the hosts that still exist, collapsing one-child splits.
pub fn resolve_node(
    node: &TemplateNode,
    host_exists: &impl Fn(HostId) -> bool,
    next_id: &mut impl FnMut() -> usize,
) -> (Option<Node<Source>>, usize) {
    match node {
        TemplateNode::Pane(TemplateSource::Local) => (Some(Node::Leaf(Source::Local)), 0),
        TemplateNode::Pane(TemplateSource::Host(id)) => {
            if host_exists(*id) {
                (Some(Node::Leaf(Source::Host(*id))), 0)
            } else {
                (None, 1)
            }
        }
        TemplateNode::Split { axis, children } => {
            let mut kept = Vec::new();
            let mut skipped = 0;
            for child in children {
                let (resolved, child_skipped) = resolve_node(child, host_exists, next_id);
                skipped += child_skipped;
                if let Some(resolved) = resolved {
                    kept.push(resolved);
                }
            }
            let node = match kept.len() {
                0 => None,
                1 => kept.pop(),
                _ => Some(Node::Split {
                    id: next_id(),
                    axis: match axis {
                        SplitAxis::Horizontal => Axis::Horizontal,
                        SplitAxis::Vertical => Axis::Vertical,
                    },
                    children: kept,
                }),
            };
            (node, skipped)
        }
    }
}

/// Resolves every tab in a template, counting deleted hosts that had to be skipped.
pub fn resolve_template(
    template: &WorkspaceTemplate,
    host_exists: impl Fn(HostId) -> bool,
    next_id: &mut impl FnMut() -> usize,
) -> ResolvedTemplate {
    let mut tabs = Vec::new();
    let mut skipped_hosts = 0;
    for tab in &template.tabs {
        match tab {
            TemplateTab::Terminals(root) => {
                let (node, skipped) = resolve_node(root, &host_exists, next_id);
                skipped_hosts += skipped;
                if let Some(node) = node {
                    tabs.push(ResolvedTab::Terminals(node));
                }
            }
            TemplateTab::Files { host: Some(id) } => {
                if host_exists(*id) {
                    tabs.push(ResolvedTab::Files(Some(*id)));
                } else {
                    skipped_hosts += 1;
                }
            }
            TemplateTab::Files { host: None } => tabs.push(ResolvedTab::Files(None)),
        }
    }
    ResolvedTemplate {
        tabs,
        skipped_hosts,
    }
}

const MAX_PANES: usize = 64;
const MAX_DEPTH: usize = 16;
/// Counts splits as well, which can be empty in a file from elsewhere.
const MAX_NODES: usize = 4 * MAX_PANES;

/// Whether the layout is too big to save, show or open at once. Stops at the first limit.
pub fn is_too_large(tabs: &[TemplateTab]) -> bool {
    fn fits(node: &TemplateNode, depth: usize, nodes: &mut usize) -> bool {
        *nodes += 1;
        *nodes <= MAX_NODES
            && match node {
                TemplateNode::Pane(_) => true,
                TemplateNode::Split { children, .. } => {
                    depth > 0 && children.iter().all(|child| fits(child, depth - 1, nodes))
                }
            }
    }
    let mut nodes = 0;
    tabs.len() > MAX_PANES
        || !tabs.iter().all(|tab| match tab {
            TemplateTab::Terminals(node) => fits(node, MAX_DEPTH, &mut nodes),
            TemplateTab::Files { .. } => true,
        })
        || pane_count(tabs) > MAX_PANES
}

/// Only for layouts that are not too large.
pub fn pane_count(tabs: &[TemplateTab]) -> usize {
    fn node_panes(node: &TemplateNode) -> usize {
        match node {
            TemplateNode::Pane(_) => 1,
            TemplateNode::Split { children, .. } => children.iter().map(node_panes).sum(),
        }
    }
    tabs.iter()
        .map(|tab| match tab {
            TemplateTab::Terminals(node) => node_panes(node),
            TemplateTab::Files { .. } => 1,
        })
        .sum()
}

pub fn summary(template: &WorkspaceTemplate, cx: &App) -> String {
    let tabs = i18n(cx).text_with(Msg::TemplateTabCount, "count", template.tabs.len());
    if is_too_large(&template.tabs) {
        return tabs;
    }
    let panes = pane_count(&template.tabs);
    if panes > template.tabs.len() {
        let panes = i18n(cx).text_with(Msg::TemplatePaneCount, "count", panes);
        format!("{tabs} · {panes}")
    } else {
        tabs
    }
}

pub struct TemplateEditor {
    template: WorkspaceTemplate,
    is_new: bool,
    seen: Option<u64>,
    error: Option<SharedString>,
    label: Entity<InputState>,
    _enter: Subscription,
}

editor!(TemplateEditor, seen);

impl TemplateEditor {
    pub fn new(
        template: Option<WorkspaceTemplate>,
        captured: Vec<TemplateTab>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let is_new = template.is_none();
        let template = template.unwrap_or_else(|| WorkspaceTemplate {
            id: TemplateId::new(),
            label: String::new(),
            tabs: captured,
        });
        let label = text(&template.label, window, cx);
        if is_new {
            label.update(cx, |input, cx| input.focus(window, cx));
        }
        let enter = cx.subscribe(&label, |this, _, event, cx| {
            if let InputEvent::PressEnter { .. } = event {
                this.save(cx);
            }
        });
        let seen = (!is_new).then(|| data(cx).print(Item::Template(template.id)));
        Self {
            seen,
            template,
            is_new,
            error: None,
            label,
            _enter: enter,
        }
    }

    fn save(&mut self, cx: &mut Context<Self>) {
        let label = value(&self.label, cx);
        if label.is_empty() {
            return reject(self, Msg::ErrorName, cx);
        }
        if self.template.tabs.is_empty() {
            return reject(self, Msg::TemplateEmpty, cx);
        }
        if is_too_large(&self.template.tabs) {
            return reject(self, Msg::TemplateTooLarge, cx);
        }
        self.template.label = label;
        self.is_new = false;
        let template = self.template.clone();
        let event = EditorEvent::Saved(Item::Template(template.id));
        commit(self, cx, event, move |w| w.put(&template));
    }

    fn delete(&mut self, cx: &mut Context<Self>) {
        let id = self.template.id.uuid();
        commit(self, cx, EditorEvent::Closed, move |w| {
            w.delete::<WorkspaceTemplate>(id)
        });
    }
}

fn render_node(node: &TemplateNode, data: &Data, depth: usize, cx: &App) -> AnyElement {
    let theme = cx.theme();
    let indent = px(14. * depth as f32);
    match node {
        TemplateNode::Pane(TemplateSource::Local) => h_flex()
            .pl(indent)
            .gap_2()
            .text_sm()
            .child(
                Icon::new(IconName::SquareTerminal)
                    .small()
                    .text_color(theme.muted_foreground),
            )
            .child(t(Msg::Terminal, cx))
            .into_any_element(),
        TemplateNode::Pane(TemplateSource::Host(id)) => {
            let (name, missing) = match data.host(*id) {
                Some(host) => (SharedString::from(host.name().to_owned()), false),
                None => (t(Msg::MissingEntry, cx), true),
            };
            h_flex()
                .pl(indent)
                .gap_2()
                .text_sm()
                .child(Icon::new(IconName::Server).small().text_color(if missing {
                    theme.warning
                } else {
                    theme.muted_foreground
                }))
                .child(
                    div()
                        .when(missing, |d| d.text_color(theme.warning))
                        .child(name),
                )
                .into_any_element()
        }
        TemplateNode::Split { axis, children } => {
            let (icon, label) = match axis {
                SplitAxis::Horizontal => (IconName::Columns2, Msg::TemplateSplitHorizontal),
                SplitAxis::Vertical => (IconName::Rows2, Msg::TemplateSplitVertical),
            };
            v_flex()
                .gap_1()
                .child(
                    h_flex()
                        .pl(indent)
                        .gap_2()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(Icon::new(icon).small())
                        .child(t(label, cx)),
                )
                .children(
                    children
                        .iter()
                        .map(|child| render_node(child, data, depth + 1, cx)),
                )
                .into_any_element()
        }
    }
}

fn render_tab(index: usize, tab: &TemplateTab, data: &Data, cx: &App) -> Div {
    let theme = cx.theme();
    let heading = i18n(cx).text_with(Msg::TemplateTabHeading, "index", index + 1);
    let body = match tab {
        TemplateTab::Terminals(node) => render_node(node, data, 0, cx),
        TemplateTab::Files { host: None } => h_flex()
            .gap_2()
            .text_sm()
            .child(
                Icon::new(IconName::FolderTree)
                    .small()
                    .text_color(theme.muted_foreground),
            )
            .child(t(Msg::Files, cx))
            .into_any_element(),
        TemplateTab::Files { host: Some(id) } => {
            let (name, missing) = match data.host(*id) {
                Some(host) => (
                    SharedString::from(format!("{} · {}", t(Msg::Files, cx), host.name())),
                    false,
                ),
                None => (
                    SharedString::from(format!(
                        "{} · {}",
                        t(Msg::Files, cx),
                        t(Msg::MissingEntry, cx)
                    )),
                    true,
                ),
            };
            h_flex()
                .gap_2()
                .text_sm()
                .child(
                    Icon::new(IconName::FolderTree)
                        .small()
                        .text_color(if missing {
                            theme.warning
                        } else {
                            theme.muted_foreground
                        }),
                )
                .child(
                    div()
                        .when(missing, |d| d.text_color(theme.warning))
                        .child(name),
                )
                .into_any_element()
        }
    };
    v_flex()
        .p_3()
        .gap_2()
        .rounded(theme.radius)
        .border_1()
        .border_color(theme.border)
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme.muted_foreground)
                .child(heading),
        )
        .child(body)
}

impl Render for TemplateEditor {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let current_data = data(cx);
        let too_large = is_too_large(&self.template.tabs);
        let shown: &[_] = if too_large { &[] } else { &self.template.tabs };
        let tabs: Vec<_> = shown
            .iter()
            .enumerate()
            .map(|(index, tab)| render_tab(index, tab, current_data, cx))
            .collect();
        let content = [
            input(Msg::Name, &self.label, cx).into_any_element(),
            section(
                Msg::TemplateTabs,
                too_large.then_some(Msg::TemplateTooLarge),
                cx,
            )
            .children(tabs)
            .into_any_element(),
        ];
        let mut action_buttons = buttons(self.is_new, Self::save, Self::delete, cx);
        if !self.is_new {
            let id = self.template.id;
            let open = Button::new("open-template")
                .outline()
                .label(t(Msg::Open, cx))
                .on_click(cx.listener(move |_, _, _, cx| cx.emit(EditorEvent::OpenTemplate(id))));
            action_buttons.insert(1, open.into_any_element());
        }
        page(
            "template-form",
            heading(&self.template.label, self.is_new, Msg::TemplateNew, cx),
            Some(summary(&self.template, cx).into()),
            action_buttons,
            self.error.clone(),
            content,
            cx,
        )
    }
}

#[cfg(test)]
mod tests {
    use crate::layout::Side;

    use super::{
        Axis, HostId, Node, ResolvedTab, Source, SplitAxis, TemplateId, TemplateNode,
        TemplateSource, TemplateTab, WorkspaceTemplate, capture_node, is_too_large, pane_count,
        resolve_template,
    };

    fn shape(node: &Node<Source>, a: HostId, b: HostId) -> String {
        match node {
            Node::Leaf(Source::Local) => "L".into(),
            Node::Leaf(Source::Host(id)) if *id == a => "A".into(),
            Node::Leaf(Source::Host(id)) if *id == b => "B".into(),
            Node::Leaf(Source::Host(_)) => "?".into(),
            Node::Split { axis, children, .. } => {
                let sep = match axis {
                    Axis::Horizontal => "|",
                    Axis::Vertical => "-",
                };
                let parts: Vec<_> = children.iter().map(|c| shape(c, a, b)).collect();
                format!("({})", parts.join(sep))
            }
        }
    }

    #[test]
    fn capture_and_restore_preserve_nested_splits() {
        let a = HostId::new();
        let b = HostId::new();
        let mut live = Node::Leaf(Source::Local);
        live.split(&Source::Local, Node::Leaf(Source::Host(a)), Side::Right, 1);
        live.split(
            &Source::Host(a),
            Node::Leaf(Source::Host(b)),
            Side::Bottom,
            2,
        );

        let captured = capture_node(&live, &|s| *s);
        let template = WorkspaceTemplate {
            id: TemplateId::new(),
            label: "ops".into(),
            tabs: vec![
                TemplateTab::Terminals(captured),
                TemplateTab::Files { host: Some(a) },
            ],
        };
        assert_eq!(pane_count(&template.tabs), 4);

        let mut next = 10;
        let resolved = resolve_template(&template, |id| id == a || id == b, &mut || {
            next += 1;
            next
        });
        assert_eq!(resolved.skipped_hosts, 0);
        assert_eq!(resolved.tabs.len(), 2);
        let ResolvedTab::Terminals(restored) = &resolved.tabs[0] else {
            panic!("expected terminals tab");
        };
        assert_eq!(shape(restored, a, b), "(L|(A-B))");
        assert_eq!(resolved.tabs[1], ResolvedTab::Files(Some(a)));
    }

    #[test]
    fn oversized_layouts_are_refused() {
        let nested = |depth: usize| {
            let pane = TemplateNode::Pane(TemplateSource::Local);
            let node = (0..depth).fold(pane.clone(), |inner, _| TemplateNode::Split {
                axis: SplitAxis::Horizontal,
                children: vec![inner],
            });
            [TemplateTab::Terminals(node)]
        };
        assert!(!is_too_large(&nested(16)));
        assert!(is_too_large(&nested(17)));
        assert!(!is_too_large(&vec![TemplateTab::Files { host: None }; 64]));
        assert!(is_too_large(&vec![TemplateTab::Files { host: None }; 65]));
        let wide = |child: TemplateNode, count: usize| {
            [TemplateTab::Terminals(TemplateNode::Split {
                axis: SplitAxis::Horizontal,
                children: vec![child; count],
            })]
        };
        let empty = TemplateNode::Split {
            axis: SplitAxis::Vertical,
            children: Vec::new(),
        };
        assert!(is_too_large(&wide(empty, 100_000)));
        let pane = TemplateNode::Pane(TemplateSource::Local);
        assert!(!is_too_large(&wide(pane.clone(), 64)));
        assert!(is_too_large(&wide(pane, 65)));
    }

    #[test]
    fn deleted_hosts_are_skipped_and_splits_collapse() {
        let kept = HostId::new();
        let gone_a = HostId::new();
        let gone_b = HostId::new();
        let template = WorkspaceTemplate {
            id: TemplateId::new(),
            label: "mixed".into(),
            tabs: vec![
                // One deleted host in a vertical split collapses that split to the survivor.
                TemplateTab::Terminals(TemplateNode::Split {
                    axis: SplitAxis::Horizontal,
                    children: vec![
                        TemplateNode::Pane(TemplateSource::Local),
                        TemplateNode::Split {
                            axis: SplitAxis::Vertical,
                            children: vec![
                                TemplateNode::Pane(TemplateSource::Host(gone_a)),
                                TemplateNode::Pane(TemplateSource::Host(kept)),
                            ],
                        },
                    ],
                }),
                // A tab with only deleted hosts is dropped completely.
                TemplateTab::Terminals(TemplateNode::Split {
                    axis: SplitAxis::Horizontal,
                    children: vec![
                        TemplateNode::Pane(TemplateSource::Host(gone_a)),
                        TemplateNode::Pane(TemplateSource::Host(gone_b)),
                    ],
                }),
                // A files tab for a deleted host is skipped too.
                TemplateTab::Files { host: Some(gone_b) },
                // A files tab without a host is kept.
                TemplateTab::Files { host: None },
            ],
        };

        let mut next = 0;
        let resolved = resolve_template(&template, |id| id == kept, &mut || {
            next += 1;
            next
        });
        assert_eq!(resolved.skipped_hosts, 4);
        assert_eq!(resolved.tabs.len(), 2);
        let ResolvedTab::Terminals(restored) = &resolved.tabs[0] else {
            panic!("expected terminals tab");
        };
        assert_eq!(shape(restored, kept, gone_a), "(L|A)");
        assert_eq!(resolved.tabs[1], ResolvedTab::Files(None));
    }

    #[test]
    fn template_with_all_hosts_deleted_opens_nothing() {
        let gone = HostId::new();
        let template = WorkspaceTemplate {
            id: TemplateId::new(),
            label: "gone".into(),
            tabs: vec![TemplateTab::Terminals(TemplateNode::Pane(
                TemplateSource::Host(gone),
            ))],
        };
        let mut next = 0;
        let resolved = resolve_template(&template, |_| false, &mut || {
            next += 1;
            next
        });
        assert!(resolved.tabs.is_empty());
        assert_eq!(resolved.skipped_hosts, 1);
    }
}
