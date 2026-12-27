//! How the terminals of a tab share its space.

use gpui::component::resizable::{h_resizable, resizable_panel, v_resizable};
use gpui::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node<T> {
    Leaf(T),
    Split {
        /// Changes together with the children, because their sizes start over then.
        id: usize,
        axis: Axis,
        children: Vec<Node<T>>,
    },
}

/// Smaller terminals would be of no use.
const MIN_SIZE: Pixels = px(120.);

impl<T: Clone + PartialEq> Node<T> {
    /// From left to right and top to bottom.
    pub fn leaves(&self) -> Vec<T> {
        match self {
            Self::Leaf(leaf) => vec![leaf.clone()],
            Self::Split { children, .. } => children.iter().flat_map(Self::leaves).collect(),
        }
    }

    /// Puts `new` right of or below `at`.
    pub fn split(&mut self, at: &T, new: T, new_axis: Axis, new_id: usize) {
        match self {
            Self::Leaf(leaf) if leaf == at => {
                *self = Self::Split {
                    id: new_id,
                    axis: new_axis,
                    children: vec![Self::Leaf(leaf.clone()), Self::Leaf(new)],
                };
            }
            Self::Leaf(_) => {}
            Self::Split { id, axis, children } => {
                let is_target = |child: &Self| matches!(child, Self::Leaf(leaf) if leaf == at);
                match children.iter().position(is_target) {
                    Some(index) if *axis == new_axis => {
                        children.insert(index + 1, Self::Leaf(new));
                        *id = new_id;
                    }
                    _ => {
                        for child in children {
                            child.split(at, new.clone(), new_axis, new_id);
                        }
                    }
                }
            }
        }
    }

    /// The rest without `gone`, or `None` when nothing is left.
    pub fn without(self, gone: &T, new_id: usize) -> Option<Self> {
        match self {
            Self::Leaf(leaf) => (leaf != *gone).then_some(Self::Leaf(leaf)),
            Self::Split { id, axis, children } => {
                let count = children.len();
                let mut children: Vec<_> = children
                    .into_iter()
                    .filter_map(|child| child.without(gone, new_id))
                    .collect();
                if children.len() < 2 {
                    return children.pop();
                }
                Some(Self::Split {
                    id: if children.len() == count { id } else { new_id },
                    axis,
                    children,
                })
            }
        }
    }

    pub fn render(&self, leaf: &impl Fn(&T) -> AnyElement) -> AnyElement {
        match self {
            Self::Leaf(content) => leaf(content),
            Self::Split { id, axis, children } => {
                let group = match axis {
                    Axis::Horizontal => h_resizable(("split", *id)),
                    Axis::Vertical => v_resizable(("split", *id)),
                };
                group
                    .children(children.iter().map(|child| {
                        resizable_panel()
                            .size_range(MIN_SIZE..Pixels::MAX)
                            .child(child.render(leaf))
                    }))
                    .into_any_element()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Axis, Node};

    fn shape(node: &Node<char>) -> String {
        match node {
            Node::Leaf(leaf) => leaf.to_string(),
            Node::Split { axis, children, .. } => {
                let sign = match axis {
                    Axis::Horizontal => "|",
                    Axis::Vertical => "-",
                };
                let children: Vec<_> = children.iter().map(shape).collect();
                format!("({})", children.join(sign))
            }
        }
    }

    #[test]
    fn splits_grow_and_shrink() {
        let mut root = Node::Leaf('a');
        root.split(&'a', 'b', Axis::Horizontal, 1);
        root.split(&'a', 'c', Axis::Horizontal, 2);
        root.split(&'b', 'd', Axis::Vertical, 3);
        assert_eq!(shape(&root), "(a|c|(b-d))");
        assert_eq!(root.leaves(), ['a', 'c', 'b', 'd']);

        let root = root.without(&'b', 4).expect("three left");
        assert_eq!(shape(&root), "(a|c|d)");
        let root = root.without(&'a', 5).and_then(|n| n.without(&'c', 6));
        let root = root.expect("one left");
        assert_eq!(shape(&root), "d");
        assert!(root.without(&'d', 7).is_none());
    }
}
