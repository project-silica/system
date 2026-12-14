//! Declarative retained-mode Silica Glass UI toolkit (`silica_ui::kit`).
//!
//! Apps build a typed [`Node<M>`] tree in `view()`, and [`KitRuntime`] automatically
//! computes two-pass flex/stack/scroll/virtualized layout, RTL mirroring, shaped text
//! wrapping, per-node damaged-rectangle repainting, focus & keyboard navigation,
//! compositor `set_regions` (drag / controls / glass materials), and a complete
//! `silica.ui.A11y` tree with `UiEvent::A11yPerform` dispatch.

pub mod glass;
pub mod layout;
pub mod node;
pub mod paint;
pub mod runtime;

#[cfg(test)]
mod tests;

pub use layout::{LayoutBox, LayoutTree, SCROLLBAR_W, measure_node, wrap_text_lines};
pub use node::{
    Align, ButtonVariant, Direction, Edges, Justify, LayoutStyle, Length, MenuItem, Node, NodeId, SidebarItem, TableColumn, TableRow,
    TextColor, TextOverflow, Widget, WindowControl, alert_dialog, button, button_with_icon, card, checkbox, column, divider, empty_state,
    grouped_section, icon_button, label, label_styled, list, menu, progress_bar, radio, row, scroll, search_field, secure_field, segmented,
    sidebar, slider, spacer, spinner, stack, stepper, table, tabs, text_field, title_bar, toggle, tooltip,
};
pub use paint::{A11yTarget, CollectedMaterial, CollectedRegions, NodeFingerprint, PaintOutput, PaintState, collect_metadata, paint_tree};
pub use runtime::{KitOutcome, KitRuntime};
pub mod preferences;
