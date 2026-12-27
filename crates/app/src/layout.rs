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

/// Where something new goes, seen from what is there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Left,
    Right,
    Top,
    Bottom,
}

impl Side {
    /// The side of `bounds` that is closest to a point inside.
    pub fn nearest(bounds: Bounds<Pixels>, point: Point<Pixels>) -> Self {
        let x = (point.x - bounds.left()) / bounds.size.width;
        let y = (point.y - bounds.top()) / bounds.size.height;
        let (side_x, x) = if x < 0.5 {
            (Self::Left, x)
        } else {
            (Self::Right, 1. - x)
        };
        let (side_y, y) = if y < 0.5 {
            (Self::Top, y)
        } else {
            (Self::Bottom, 1. - y)
        };
        if x <= y { side_x } else { side_y }
    }

    fn axis(self) -> Axis {
        match self {
            Self::Left | Self::Right => Axis::Horizontal,
            Self::Top | Self::Bottom => Axis::Vertical,
        }
    }

    fn is_before(self) -> bool {
        matches!(self, Self::Left | Self::Top)
    }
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

    /// Puts `new` next to `at`.
    pub fn split(&mut self, at: &T, new: Self, side: Side, new_id: usize) {
        match self {
            Self::Leaf(leaf) if leaf == at => {
                let old = Self::Leaf(leaf.clone());
                *self = Self::Split {
                    id: new_id,
                    axis: side.axis(),
                    children: if side.is_before() {
                        vec![new, old]
                    } else {
                        vec![old, new]
                    },
                };
            }
            Self::Leaf(_) => {}
            Self::Split { id, axis, children } => {
                let is_target = |child: &Self| matches!(child, Self::Leaf(leaf) if leaf == at);
                match children.iter().position(is_target) {
                    Some(index) if *axis == side.axis() => {
                        let index = if side.is_before() { index } else { index + 1 };
                        children.insert(index, new);
                        *id = new_id;
                    }
                    _ => {
                        for child in children {
                            child.split(at, new.clone(), side, new_id);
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
    use gpui::{Bounds, point, px, size};

    use super::{Axis, Node, Side};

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
        root.split(&'a', Node::Leaf('b'), Side::Right, 1);
        root.split(&'a', Node::Leaf('c'), Side::Right, 2);
        root.split(&'b', Node::Leaf('d'), Side::Bottom, 3);
        assert_eq!(shape(&root), "(a|c|(b-d))");
        assert_eq!(root.leaves(), ['a', 'c', 'b', 'd']);

        let root = root.without(&'b', 4).expect("three left");
        assert_eq!(shape(&root), "(a|c|d)");
        let root = root.without(&'a', 5).and_then(|n| n.without(&'c', 6));
        let root = root.expect("one left");
        assert_eq!(shape(&root), "d");
        assert!(root.without(&'d', 7).is_none());
    }

    #[test]
    fn whole_layouts_fit_on_every_side() {
        let mut other = Node::Leaf('x');
        other.split(&'x', Node::Leaf('y'), Side::Bottom, 1);
        let mut root = Node::Leaf('a');
        root.split(&'a', other, Side::Left, 2);
        assert_eq!(shape(&root), "((x-y)|a)");
        root.split(&'a', Node::Leaf('b'), Side::Left, 3);
        root.split(&'x', Node::Leaf('c'), Side::Top, 4);
        assert_eq!(shape(&root), "((c-x-y)|b|a)");
    }

    #[test]
    fn the_nearest_side_depends_on_the_shape() {
        let bounds = Bounds::new(point(px(100.), px(50.)), size(px(400.), px(200.)));
        let side = |x, y| Side::nearest(bounds, point(px(x), px(y)));
        assert_eq!(side(110., 150.), Side::Left);
        assert_eq!(side(490., 150.), Side::Right);
        assert_eq!(side(300., 60.), Side::Top);
        assert_eq!(side(300., 240.), Side::Bottom);
        // 80 of 400 are closer than 60 of 200.
        assert_eq!(side(180., 110.), Side::Left);
    }
}
