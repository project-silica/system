use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub use silica_protocols::ui::a11y::{Action, Error as A11yError, Role};

use crate::gamma::Rect;

pub const STATE_FOCUSED: u32 = 1 << 0;
pub const STATE_SELECTED: u32 = 1 << 1;
pub const STATE_CHECKED: u32 = 1 << 2;
pub const STATE_DISABLED: u32 = 1 << 3;
pub const STATE_EXPANDED: u32 = 1 << 4;
pub const STATE_LIVE: u32 = 1 << 5;

pub const ACTION_ACTIVATE: u32 = 1 << 0;
pub const ACTION_FOCUS: u32 = 1 << 1;
pub const ACTION_SCROLL_UP: u32 = 1 << 2;
pub const ACTION_SCROLL_DOWN: u32 = 1 << 3;
pub const ACTION_INCREMENT: u32 = 1 << 4;
pub const ACTION_DECREMENT: u32 = 1 << 5;
pub const ACTION_DISMISS: u32 = 1 << 6;
pub const ACTION_SET_VALUE: u32 = 1 << 7;
pub const ACTION_EXPAND: u32 = 1 << 8;
pub const ACTION_COLLAPSE: u32 = 1 << 9;

#[inline]
pub const fn action_bit(action: Action) -> u32 {
    let raw = action.raw();
    if raw == 0 || raw > 32 { 0 } else { 1u32 << (raw - 1) }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct A11yNode {
    pub id: u32,
    pub parent: u32,
    pub role: Role,
    pub name: String,
    pub value: String,
    pub state_flags: u32,
    pub bounds: Rect,
    pub actions: u32,
}

impl A11yNode {
    pub fn new(parent: u32, role: Role, name: impl Into<String>, value: impl Into<String>, bounds: Rect) -> Self {
        Self { id: 0, parent, role, name: name.into(), value: value.into(), state_flags: 0, bounds, actions: 0 }
    }

    #[inline]
    pub fn with_state(mut self, state_flags: u32) -> Self {
        self.state_flags = state_flags;
        self
    }

    #[inline]
    pub fn with_actions(mut self, actions: u32) -> Self {
        self.actions = actions;
        self
    }

    #[inline]
    pub fn to_wire(&self) -> silica_protocols::ui::a11y::Node<'_> {
        silica_protocols::ui::a11y::Node {
            id: self.id,
            parent: self.parent,
            role: self.role,
            name: self.name.as_str(),
            value: self.value.as_str(),
            state_flags: self.state_flags,
            x: self.bounds.x,
            y: self.bounds.y,
            width: self.bounds.w,
            height: self.bounds.h,
            actions: self.actions,
        }
    }

    pub fn encoded_size_estimate(&self) -> usize {
        4 + 36 + 4 + self.name.len() + 4 + self.value.len()
    }
}

#[derive(Clone, Debug, Default)]
pub struct A11yTree {
    nodes: Vec<A11yNode>,
    next_id: u32,
    focused: Option<u32>,
    generation: u64,
}

impl A11yTree {
    pub const fn new() -> Self {
        Self { nodes: Vec::new(), next_id: 1, focused: None, generation: 1 }
    }

    pub fn clear(&mut self) {
        self.nodes.clear();
        self.next_id = 1;
        self.generation = self.generation.wrapping_add(1);
    }

    pub fn push(&mut self, mut node: A11yNode) -> u32 {
        if node.id == 0 {
            node.id = self.next_id;
            self.next_id = self.next_id.saturating_add(1);
        } else if node.id >= self.next_id {
            self.next_id = node.id.saturating_add(1);
        }
        if self.focused == Some(node.id) {
            node.state_flags |= STATE_FOCUSED;
        } else if (node.state_flags & STATE_FOCUSED) != 0 {
            self.focused = Some(node.id);
        }
        let id = node.id;
        self.nodes.push(node);
        id
    }

    #[inline]
    pub fn nodes(&self) -> &[A11yNode] {
        &self.nodes
    }

    #[inline]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn snapshot_page(&self, start_index: u32, max_bytes: usize) -> (&[A11yNode], u32, u64) {
        let total = self.nodes.len() as u32;
        let start = start_index as usize;
        if start >= self.nodes.len() {
            return (&[], total, self.generation);
        }
        let mut used = 0usize;
        let mut end = start;
        for node in &self.nodes[start..] {
            let sz = node.encoded_size_estimate();
            if end > start && used.saturating_add(sz) > max_bytes {
                break;
            }
            used = used.saturating_add(sz);
            end += 1;
        }
        (&self.nodes[start..end], total, self.generation)
    }

    #[inline]
    pub fn focused_id(&self) -> Option<u32> {
        self.focused
    }

    pub fn set_focus(&mut self, id: Option<u32>) {
        self.focused = id;
        for n in &mut self.nodes {
            if Some(n.id) == id {
                n.state_flags |= STATE_FOCUSED;
            } else {
                n.state_flags &= !STATE_FOCUSED;
            }
        }
        self.generation = self.generation.wrapping_add(1);
    }

    pub fn focus_next(&mut self) -> Option<u32> {
        let focusables: Vec<u32> =
            self.nodes.iter().filter(|n| (n.actions & ACTION_FOCUS) != 0 && (n.state_flags & STATE_DISABLED) == 0).map(|n| n.id).collect();
        if focusables.is_empty() {
            self.set_focus(None);
            return None;
        }
        let next = match self.focused.and_then(|f| focusables.iter().position(|&id| id == f)) {
            Some(pos) => focusables[(pos + 1) % focusables.len()],
            None => focusables[0],
        };
        self.set_focus(Some(next));
        Some(next)
    }

    pub fn focus_prev(&mut self) -> Option<u32> {
        let focusables: Vec<u32> =
            self.nodes.iter().filter(|n| (n.actions & ACTION_FOCUS) != 0 && (n.state_flags & STATE_DISABLED) == 0).map(|n| n.id).collect();
        if focusables.is_empty() {
            self.set_focus(None);
            return None;
        }
        let prev = match self.focused.and_then(|f| focusables.iter().position(|&id| id == f)) {
            Some(pos) => focusables[(pos + focusables.len() - 1) % focusables.len()],
            None => focusables[focusables.len() - 1],
        };
        self.set_focus(Some(prev));
        Some(prev)
    }

    pub fn find(&self, id: u32) -> Option<&A11yNode> {
        self.nodes.iter().find(|n| n.id == id)
    }
}

pub fn verify_within_bounds(tree: &A11yTree, viewport: Rect) -> Result<(), String> {
    for node in tree.nodes() {
        if node.bounds.is_empty() {
            return Err(format!("a11y node {} ({:?} {:?}) has empty bounds", node.id, node.role, node.name));
        }
        if node.bounds.x < viewport.x
            || node.bounds.y < viewport.y
            || node.bounds.right() > viewport.right()
            || node.bounds.bottom() > viewport.bottom()
        {
            return Err(format!(
                "a11y node {} ({:?} {:?}) bounds {:?} exceed viewport {:?}",
                node.id, node.role, node.name, node.bounds, viewport
            ));
        }
    }
    Ok(())
}

pub fn verify_no_sibling_overlap(tree: &A11yTree, parent_id: u32) -> Result<(), String> {
    let siblings: Vec<&A11yNode> = tree.nodes().iter().filter(|n| n.parent == parent_id).collect();
    for i in 0..siblings.len() {
        for j in (i + 1)..siblings.len() {
            let a = siblings[i];
            let b = siblings[j];
            let overlap = a.bounds.intersect(b.bounds);
            if !overlap.is_empty() {
                return Err(format!(
                    "sibling overlap under parent {}: node {} ({:?} {:?}) and node {} ({:?} {:?}) overlap by {:?}",
                    parent_id, a.id, a.name, a.bounds, b.id, b.name, b.bounds, overlap
                ));
            }
        }
    }
    Ok(())
}

pub const A11Y_FRAME_MAGIC: [u8; 4] = *b"A11Y";
pub const A11Y_FRAME_VERSION: u32 = 1;
pub const MAX_PUSHED_A11Y_NODES: usize = 65_536;
pub const MAX_PUSHED_A11Y_STR: usize = 1024;

#[inline]
fn floor_utf8_len(s: &str, max_bytes: usize) -> usize {
    let mut n = s.len().min(max_bytes);
    while n > 0 && !s.is_char_boundary(n) {
        n -= 1;
    }
    n
}

pub fn encode_a11y_frame(nodes: &[A11yNode], max_bytes: usize) -> Vec<u8> {
    if max_bytes < 12 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(max_bytes.min(16 * 1024));
    out.extend_from_slice(&A11Y_FRAME_MAGIC);
    out.extend_from_slice(&A11Y_FRAME_VERSION.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    let mut count = 0u32;
    for node in nodes.iter().take(MAX_PUSHED_A11Y_NODES) {
        let name_len = floor_utf8_len(&node.name, MAX_PUSHED_A11Y_STR);
        let name = &node.name.as_bytes()[..name_len];
        let val_len = floor_utf8_len(&node.value, MAX_PUSHED_A11Y_STR);
        let val = &node.value.as_bytes()[..val_len];
        let record_bytes = 40 + name_len + val_len;
        if out.len() + record_bytes > max_bytes {
            break;
        }
        out.extend_from_slice(&node.id.to_le_bytes());
        out.extend_from_slice(&node.parent.to_le_bytes());
        out.extend_from_slice(&node.role.raw().to_le_bytes());
        out.extend_from_slice(&node.state_flags.to_le_bytes());
        out.extend_from_slice(&node.bounds.x.to_le_bytes());
        out.extend_from_slice(&node.bounds.y.to_le_bytes());
        out.extend_from_slice(&node.bounds.w.to_le_bytes());
        out.extend_from_slice(&node.bounds.h.to_le_bytes());
        out.extend_from_slice(&node.actions.to_le_bytes());
        out.extend_from_slice(&(name_len as u16).to_le_bytes());
        out.extend_from_slice(&(val_len as u16).to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(val);
        count += 1;
    }
    out[8..12].copy_from_slice(&count.to_le_bytes());
    out
}

pub fn decode_a11y_frame(raw: &[u8]) -> Option<Vec<A11yNode>> {
    if raw.len() < 12 || raw[0..4] != A11Y_FRAME_MAGIC {
        return None;
    }
    let version = u32::from_le_bytes(raw[4..8].try_into().ok()?);
    if version != A11Y_FRAME_VERSION {
        return None;
    }
    let count = u32::from_le_bytes(raw[8..12].try_into().ok()?) as usize;
    if count > MAX_PUSHED_A11Y_NODES {
        return None;
    }
    let mut nodes = Vec::with_capacity(count);
    let mut pos = 12usize;
    for _ in 0..count {
        if pos + 40 > raw.len() {
            return None;
        }
        let id = u32::from_le_bytes(raw[pos..pos + 4].try_into().ok()?);
        let parent = u32::from_le_bytes(raw[pos + 4..pos + 8].try_into().ok()?);
        let role_raw = u32::from_le_bytes(raw[pos + 8..pos + 12].try_into().ok()?);
        let state_flags = u32::from_le_bytes(raw[pos + 12..pos + 16].try_into().ok()?);
        let x = i32::from_le_bytes(raw[pos + 16..pos + 20].try_into().ok()?);
        let y = i32::from_le_bytes(raw[pos + 20..pos + 24].try_into().ok()?);
        let w = u32::from_le_bytes(raw[pos + 24..pos + 28].try_into().ok()?);
        let h = u32::from_le_bytes(raw[pos + 28..pos + 32].try_into().ok()?);
        let actions = u32::from_le_bytes(raw[pos + 32..pos + 36].try_into().ok()?);
        let name_len = u16::from_le_bytes(raw[pos + 36..pos + 38].try_into().ok()?) as usize;
        let val_len = u16::from_le_bytes(raw[pos + 38..pos + 40].try_into().ok()?) as usize;
        pos += 40;
        if name_len > MAX_PUSHED_A11Y_STR || val_len > MAX_PUSHED_A11Y_STR || pos + name_len + val_len > raw.len() {
            return None;
        }
        let name = core::str::from_utf8(&raw[pos..pos + name_len]).ok()?;
        pos += name_len;
        let value = core::str::from_utf8(&raw[pos..pos + val_len]).ok()?;
        pos += val_len;
        let role = Role::from_raw(role_raw);
        nodes.push(A11yNode {
            id,
            parent,
            role,
            name: String::from(name),
            value: String::from(value),
            state_flags,
            bounds: Rect::new(x, y, w, h),
            actions,
        });
    }
    Some(nodes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn encode_decode_a11y_frame_utf8_boundary_and_large_tree() {
        let mut long_utf8 = String::new();
        for _ in 0..400 {
            long_utf8.push_str("日🚀");
        }
        let mut nodes = vec![A11yNode::new(0, Role::Document, long_utf8.clone(), long_utf8, Rect::new(0, 0, 800, 600))];
        nodes[0].id = 1;
        for i in 2..=500u32 {
            let mut n = A11yNode::new(1, Role::Link, format!("Link {i}"), "", Rect::new(0, (i as i32) * 10, 100, 10))
                .with_actions(ACTION_ACTIVATE | ACTION_SET_VALUE | ACTION_EXPAND);
            n.id = i;
            nodes.push(n);
        }
        let encoded = encode_a11y_frame(&nodes, 512 * 1024);
        let decoded = decode_a11y_frame(&encoded).expect("valid UTF-8 and >256 nodes must decode");
        assert_eq!(decoded.len(), 500);
        assert!(decoded[0].name.len() <= MAX_PUSHED_A11Y_STR);
        assert!(decoded[0].name.ends_with('日') || decoded[0].name.ends_with('🚀'));
        assert_eq!(decoded[499].role, Role::Link);
        assert_eq!(decoded[499].actions, ACTION_ACTIVATE | ACTION_SET_VALUE | ACTION_EXPAND);
    }
}
