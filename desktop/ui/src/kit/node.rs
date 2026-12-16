//! Declarative retained-mode node tree, layout styles, stable [`NodeId`], and ergonomic
//! widget builders for [`crate::kit`].

use alloc::string::String;
use alloc::vec::Vec;

use crate::icons::SvgIcon;
use crate::tokens::{Color, Elevation, MaterialKind, Metrics, Radii, TypeRamp, TypeStyle};

/// Stable widget identity across declarative `view()` rebuilds.
///
/// Derived deterministically from a caller-provided string or numeric key via FNV-1a
/// so retained widget state (focus, hover, scroll offset, text cursor/selection,
/// slider drag, damage fingerprint) survives across frames without manual slot indices.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(pub u64);

impl NodeId {
    /// Hash a static or dynamic string key into a non-zero stable [`NodeId`].
    pub const fn from_str(key: &str) -> Self {
        let bytes = key.as_bytes();
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mut i = 0;
        while i < bytes.len() {
            h ^= bytes[i] as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
            i += 1;
        }
        Self(if h == 0 { 1 } else { h })
    }

    /// Derive a child [`NodeId`] by mixing `self` with an index (for lists/tabs/radios).
    pub const fn child(self, index: u64) -> Self {
        let mut h = self.0 ^ 0x9e37_79b9_7f4a_7c15;
        h ^= index;
        h = h.wrapping_mul(0x0100_0000_01b3);
        Self(if h == 0 { 1 } else { h })
    }

    /// Derive a child [`NodeId`] by mixing `self` with a string sub-key.
    pub const fn sub(self, key: &str) -> Self {
        let b = Self::from_str(key).0;
        let h = self.0.rotate_left(13) ^ b.wrapping_mul(0x0100_0000_01b3);
        Self(if h == 0 { 1 } else { h })
    }
}

/// Dimension sizing constraint along one axis (logical pixels).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Length {
    /// Fit intrinsic content size (shaped text, icon, or children bounds).
    #[default]
    Fit,
    /// Exact logical pixel extent.
    Fixed(u32),
    /// Grow to fill available parent space proportionally to flex weight (default weight = 1).
    Fill(u16),
}

impl Length {
    /// Convenience constant for `Length::Fill(1)`.
    pub const FILL: Self = Self::Fill(1);
}

/// Logical pixel padding around a container's interior.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Edges {
    pub top: u32,
    pub right: u32,
    pub bottom: u32,
    pub left: u32,
}

impl Edges {
    pub const ZERO: Self = Self { top: 0, right: 0, bottom: 0, left: 0 };

    pub const fn all(v: u32) -> Self {
        Self { top: v, right: v, bottom: v, left: v }
    }

    pub const fn symmetric(h: u32, v: u32) -> Self {
        Self { top: v, right: h, bottom: v, left: h }
    }

    pub const fn new(top: u32, right: u32, bottom: u32, left: u32) -> Self {
        Self { top, right, bottom, left }
    }

    #[inline]
    pub const fn horiz(self) -> u32 {
        self.left.saturating_add(self.right)
    }

    #[inline]
    pub const fn vert(self) -> u32 {
        self.top.saturating_add(self.bottom)
    }
}

/// Stack layout axis.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Direction {
    #[default]
    Column,
    Row,
    /// Overlapping children stacked in paint order (overlays, sheets, badges).
    Overlay,
}

/// Cross-axis alignment inside a `Row` or `Column`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Align {
    #[default]
    Start,
    Center,
    End,
    Stretch,
}

/// Main-axis distribution inside a `Row` or `Column`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Justify {
    #[default]
    Start,
    Center,
    End,
    SpaceBetween,
}

/// Explicit text overflow policy (kit never silently clips text without an explicit policy).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum TextOverflow {
    /// Wrap across multiple lines using UAX #14 line breaking.
    #[default]
    Wrap,
    /// Single-line truncation with Unicode ellipsis (`…`).
    Ellipsis,
    /// Single-line hard clip at bounds.
    Clip,
}

/// Semantic text foreground color resolved against the active [`crate::tokens::Theme`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum TextColor {
    #[default]
    Primary,
    Secondary,
    Muted,
    Accent,
    OnAccent,
    Ok,
    Warn,
    Danger,
    Custom(Color),
}

/// Visual emphasis style for [`Widget::Button`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ButtonVariant {
    Primary,
    #[default]
    Secondary,
    Plain,
    Destructive,
    /// Translucent secondary action on a material surface.
    Soft,
    /// Destructive action with a low-emphasis tint.
    Caution,
    /// Circular accent sample. The label remains available to assistive technology.
    Swatch,
    SelectedSwatch,
    /// Symbol-only launcher with a full accessible label.
    Emblem,
    /// A single full-width command with a leading emblem and overlaid labels.
    CommandRow,
}

/// Standard Silica window control buttons rendered inside [`Widget::TitleBar`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowControl {
    Minimize,
    Split,
    Expand,
    Close,
}

/// Built-in menu item for [`Widget::Menu`].
#[derive(Clone, Debug)]
pub struct MenuItem<M> {
    pub id: NodeId,
    pub label: String,
    pub shortcut: Option<String>,
    pub icon: Option<SvgIcon>,
    pub destructive: bool,
    pub disabled: bool,
    pub separator_after: bool,
    pub on_select: Option<M>,
}

impl<M> MenuItem<M> {
    pub fn new(id: NodeId, label: impl Into<String>, on_select: M) -> Self {
        Self {
            id,
            label: label.into(),
            shortcut: None,
            icon: None,
            destructive: false,
            disabled: false,
            separator_after: false,
            on_select: Some(on_select),
        }
    }

    pub fn shortcut(mut self, s: impl Into<String>) -> Self {
        self.shortcut = Some(s.into());
        self
    }

    pub fn icon(mut self, icon: SvgIcon) -> Self {
        self.icon = Some(icon);
        self
    }

    pub const fn destructive(mut self, d: bool) -> Self {
        self.destructive = d;
        self
    }

    pub const fn disabled(mut self, d: bool) -> Self {
        self.disabled = d;
        self
    }

    pub const fn separator_after(mut self) -> Self {
        self.separator_after = true;
        self
    }
}

/// Column definition for [`Widget::Table`].
#[derive(Clone, Debug)]
pub struct TableColumn {
    pub title: String,
    pub width: Length,
    pub align_end: bool,
}

impl TableColumn {
    pub fn new(title: impl Into<String>, width: Length) -> Self {
        Self { title: title.into(), width, align_end: false }
    }

    pub const fn align_end(mut self) -> Self {
        self.align_end = true;
        self
    }
}

/// Row data for [`Widget::Table`] or [`list`].
#[derive(Clone, Debug)]
pub struct TableRow<M> {
    pub id: NodeId,
    pub icon: Option<SvgIcon>,
    pub cells: Vec<String>,
    pub on_select: Option<M>,
    pub on_activate: Option<M>,
}

impl<M> TableRow<M> {
    pub fn new(id: NodeId, cells: Vec<String>) -> Self {
        Self { id, icon: None, cells, on_select: None, on_activate: None }
    }

    pub fn icon(mut self, icon: SvgIcon) -> Self {
        self.icon = Some(icon);
        self
    }

    pub fn on_select(mut self, msg: M) -> Self {
        self.on_select = Some(msg);
        self
    }

    pub fn on_activate(mut self, msg: M) -> Self {
        self.on_activate = Some(msg);
        self
    }
}

/// Navigation item inside [`Widget::Sidebar`].
#[derive(Clone, Debug)]
pub struct SidebarItem<M> {
    pub id: NodeId,
    pub label: String,
    pub icon: SvgIcon,
    pub badge: Option<String>,
    pub on_select: Option<M>,
}

impl<M> SidebarItem<M> {
    pub fn new(id: NodeId, icon: SvgIcon, label: impl Into<String>, on_select: M) -> Self {
        Self { id, label: label.into(), icon, badge: None, on_select: Some(on_select) }
    }

    pub fn badge(mut self, text: impl Into<String>) -> Self {
        self.badge = Some(text.into());
        self
    }
}

/// Layout and visual box properties shared by every [`Node`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayoutStyle {
    pub width: Length,
    pub height: Length,
    pub min_width: u32,
    pub min_height: u32,
    pub max_width: u32,
    pub max_height: u32,
    pub padding: Edges,
    pub gap: u32,
    pub align: Align,
    pub justify: Justify,
    pub background: Option<Color>,
    pub border: Option<Color>,
    pub radius: u32,
    pub elevation: Elevation,
    /// Optional compositor glass material region declared automatically for this node.
    pub material: Option<MaterialKind>,
}

impl Default for LayoutStyle {
    fn default() -> Self {
        Self {
            width: Length::Fit,
            height: Length::Fit,
            min_width: 0,
            min_height: 0,
            max_width: u32::MAX,
            max_height: u32::MAX,
            padding: Edges::ZERO,
            gap: 0,
            align: Align::Start,
            justify: Justify::Start,
            background: None,
            border: None,
            radius: 0,
            elevation: Elevation::Level0,
            material: None,
        }
    }
}

/// Semantic widget variant carried by a [`Node`].
#[derive(Clone, Debug)]
pub enum Widget<M> {
    /// Flex container (`Row`, `Column`, or `Overlay`).
    Container { direction: Direction, children: Vec<Node<M>> },
    /// Vertically scrollable viewport backed by retained [`crate::widgets::ScrollbarState`].
    Scroll { child: alloc::boxed::Box<Node<M>> },
    /// Shaped text label with explicit [`TypeStyle`] and [`TextOverflow`].
    Label { text: String, style: TypeStyle, color: TextColor, overflow: TextOverflow },
    /// Push button (`Primary`, `Secondary`, `Plain`, `Destructive`) with optional leading icon.
    Button { label: String, icon: Option<SvgIcon>, variant: ButtonVariant, disabled: bool, on_press: Option<M> },
    /// Compact icon-only button (toolbar actions, circular glass window controls).
    IconButton { icon: SvgIcon, a11y_label: String, circular: bool, destructive: bool, disabled: bool, on_press: Option<M> },
    /// Boolean pill switch toggle (`ToggleState` semantics).
    Toggle { label: String, checked: bool, disabled: bool, on_change: Option<fn(bool) -> M> },
    /// Boolean checkbox + label.
    Checkbox { label: String, checked: bool, disabled: bool, on_change: Option<fn(bool) -> M> },
    /// Radio option button + label.
    Radio { label: String, selected: bool, disabled: bool, on_select: Option<M> },
    /// Continuous numeric slider (`min..=max`, drag + wheel + arrow keys).
    Slider { a11y_label: String, min: u32, max: u32, value: u32, disabled: bool, on_change: Option<fn(u32) -> M> },
    /// Discrete `-` / value / `+` numeric stepper.
    Stepper { a11y_label: String, value: i32, min: i32, max: i32, step: i32, disabled: bool, on_change: Option<fn(i32) -> M> },
    /// Single-line grapheme-aware text field (`TextInputState`, selection, clipboard).
    TextField {
        placeholder: String,
        value: String,
        search: bool,
        secure: bool,
        disabled: bool,
        on_change: Option<fn(String) -> M>,
        on_submit: Option<fn(String) -> M>,
    },
    /// Pill-track segmented control.
    SegmentedControl { options: Vec<String>, selected: usize, disabled: bool, on_select: Option<fn(usize) -> M> },
    /// Horizontal tab bar with active indicator and Left/Right arrow navigation.
    Tabs { labels: Vec<String>, active: usize, on_select: Option<fn(usize) -> M> },
    /// Virtualized table / list (only lays out & paints visible rows in scroll viewport).
    Table { columns: Vec<TableColumn>, rows: Vec<TableRow<M>>, selected: Option<usize>, row_height: u32, show_header: bool },
    /// Translucent `MaterialKind::WindowSidebar` navigation rail.
    Sidebar { title: Option<String>, items: Vec<SidebarItem<M>>, selected: Option<NodeId> },
    /// Rounded grouped card (`Radii::CARD`, optional section title, 1 px dividers between child rows).
    Card { title: Option<String>, grouped_dividers: bool, children: Vec<Node<M>> },
    /// Unified Silica Glass window titlebar / toolbar (`MaterialKind::Toolbar`).
    /// Automatically declares compositor `drag` and `controls` regions and renders
    /// glass circular `[min] [split] [expand] [close]` controls.
    TitleBar {
        title: String,
        subtitle: Option<String>,
        leading: Vec<Node<M>>,
        trailing: Vec<Node<M>>,
        show_window_controls: bool,
        on_window_control: Option<fn(WindowControl) -> M>,
    },
    /// Anchored popup/context menu surface content.
    Menu { items: Vec<MenuItem<M>> },
    /// Modal sheet / alert dialog rendered over a translucent dim scrim.
    Sheet {
        title: String,
        body: String,
        content: Vec<Node<M>>,
        primary_label: String,
        primary_destructive: bool,
        on_primary: Option<M>,
        cancel_label: Option<String>,
        on_cancel: Option<M>,
    },
    /// Determinate linear progress bar (`0..=1000` permille).
    ProgressBar { permille: u32, a11y_label: String },
    /// Animated / phase-driven arc spinner (`phase_deg: 0..360`).
    Spinner { size: u32, phase_deg: u32, a11y_label: String },
    /// Floating glass capsule tooltip pill.
    Tooltip { text: String },
    /// Centered empty-state panel (icon + title + message + optional action).
    EmptyState { icon: SvgIcon, title: String, message: String, action_label: Option<String>, on_action: Option<M> },
    /// Flexible empty spacer.
    Spacer,
    /// Crisp 1 px hairline divider (horizontal in Column, vertical in Row).
    Divider,
}

/// One node in a declarative retained widget tree.
#[derive(Clone, Debug)]
pub struct Node<M> {
    pub id: NodeId,
    pub style: LayoutStyle,
    pub widget: Widget<M>,
    /// Optional explicit accessibility label override.
    pub a11y_name: Option<String>,
}

impl<M> Node<M> {
    pub fn new(id: NodeId, widget: Widget<M>) -> Self {
        Self { id, style: LayoutStyle::default(), widget, a11y_name: None }
    }

    pub const fn width(mut self, w: Length) -> Self {
        self.style.width = w;
        self
    }

    pub const fn height(mut self, h: Length) -> Self {
        self.style.height = h;
        self
    }

    pub const fn size(mut self, w: u32, h: u32) -> Self {
        self.style.width = Length::Fixed(w);
        self.style.height = Length::Fixed(h);
        self
    }

    pub const fn fill(mut self) -> Self {
        self.style.width = Length::FILL;
        self.style.height = Length::FILL;
        self
    }

    pub const fn fill_width(mut self) -> Self {
        self.style.width = Length::FILL;
        self
    }

    pub const fn min_size(mut self, min_w: u32, min_h: u32) -> Self {
        self.style.min_width = min_w;
        self.style.min_height = min_h;
        self
    }

    pub const fn max_width(mut self, max_w: u32) -> Self {
        self.style.max_width = max_w;
        self
    }

    pub const fn padding(mut self, p: Edges) -> Self {
        self.style.padding = p;
        self
    }

    pub const fn gap(mut self, gap: u32) -> Self {
        self.style.gap = gap;
        self
    }

    pub const fn align(mut self, align: Align) -> Self {
        self.style.align = align;
        self
    }

    pub const fn justify(mut self, justify: Justify) -> Self {
        self.style.justify = justify;
        self
    }

    pub const fn background(mut self, color: Color) -> Self {
        self.style.background = Some(color);
        self
    }

    pub const fn border(mut self, color: Color) -> Self {
        self.style.border = Some(color);
        self
    }

    pub const fn radius(mut self, r: u32) -> Self {
        self.style.radius = r;
        self
    }

    pub const fn elevation(mut self, e: Elevation) -> Self {
        self.style.elevation = e;
        self
    }

    pub const fn material(mut self, kind: MaterialKind) -> Self {
        self.style.material = Some(kind);
        self
    }

    pub fn a11y_name(mut self, name: impl Into<String>) -> Self {
        self.a11y_name = Some(name.into());
        self
    }
}

// ============================================================================
// Ergonomic widget constructor helpers
// ============================================================================

pub fn column<M>(id: impl Into<NodeId>, children: Vec<Node<M>>) -> Node<M> {
    Node::new(id.into(), Widget::Container { direction: Direction::Column, children })
}

pub fn row<M>(id: impl Into<NodeId>, children: Vec<Node<M>>) -> Node<M> {
    Node::new(id.into(), Widget::Container { direction: Direction::Row, children })
}

pub fn stack<M>(id: impl Into<NodeId>, children: Vec<Node<M>>) -> Node<M> {
    Node::new(id.into(), Widget::Container { direction: Direction::Overlay, children })
}

pub fn scroll<M>(id: impl Into<NodeId>, child: Node<M>) -> Node<M> {
    Node::new(id.into(), Widget::Scroll { child: alloc::boxed::Box::new(child) }).fill()
}

pub fn label<M>(id: impl Into<NodeId>, text: impl Into<String>) -> Node<M> {
    Node::new(
        id.into(),
        Widget::Label { text: text.into(), style: TypeRamp::BODY, color: TextColor::Primary, overflow: TextOverflow::Wrap },
    )
}

pub fn label_styled<M>(
    id: impl Into<NodeId>,
    text: impl Into<String>,
    style: TypeStyle,
    color: TextColor,
    overflow: TextOverflow,
) -> Node<M> {
    Node::new(id.into(), Widget::Label { text: text.into(), style, color, overflow })
}

pub fn button<M>(id: impl Into<NodeId>, label: impl Into<String>, variant: ButtonVariant, on_press: Option<M>) -> Node<M> {
    Node::new(id.into(), Widget::Button { label: label.into(), icon: None, variant, disabled: on_press.is_none(), on_press })
        .radius(Radii::CONTROL)
}

pub fn button_with_icon<M>(
    id: impl Into<NodeId>,
    icon: SvgIcon,
    label: impl Into<String>,
    variant: ButtonVariant,
    on_press: Option<M>,
) -> Node<M> {
    Node::new(id.into(), Widget::Button { label: label.into(), icon: Some(icon), variant, disabled: on_press.is_none(), on_press })
        .radius(Radii::CONTROL)
}

pub fn icon_button<M>(id: impl Into<NodeId>, icon: SvgIcon, a11y_label: impl Into<String>, on_press: Option<M>) -> Node<M> {
    Node::new(
        id.into(),
        Widget::IconButton {
            icon,
            a11y_label: a11y_label.into(),
            circular: false,
            destructive: false,
            disabled: on_press.is_none(),
            on_press,
        },
    )
    .radius(Radii::CONTROL)
}

pub fn toggle<M>(id: impl Into<NodeId>, label: impl Into<String>, checked: bool, on_change: Option<fn(bool) -> M>) -> Node<M> {
    Node::new(id.into(), Widget::Toggle { label: label.into(), checked, disabled: on_change.is_none(), on_change })
}

pub fn checkbox<M>(id: impl Into<NodeId>, label: impl Into<String>, checked: bool, on_change: Option<fn(bool) -> M>) -> Node<M> {
    Node::new(id.into(), Widget::Checkbox { label: label.into(), checked, disabled: on_change.is_none(), on_change })
}

pub fn radio<M>(id: impl Into<NodeId>, label: impl Into<String>, selected: bool, on_select: Option<M>) -> Node<M> {
    Node::new(id.into(), Widget::Radio { label: label.into(), selected, disabled: on_select.is_none(), on_select })
}

pub fn slider<M>(
    id: impl Into<NodeId>,
    a11y_label: impl Into<String>,
    min: u32,
    max: u32,
    value: u32,
    on_change: Option<fn(u32) -> M>,
) -> Node<M> {
    Node::new(id.into(), Widget::Slider { a11y_label: a11y_label.into(), min, max, value, disabled: on_change.is_none(), on_change })
        .width(Length::FILL)
}

pub fn stepper<M>(
    id: impl Into<NodeId>,
    a11y_label: impl Into<String>,
    value: i32,
    min: i32,
    max: i32,
    step: i32,
    on_change: Option<fn(i32) -> M>,
) -> Node<M> {
    Node::new(
        id.into(),
        Widget::Stepper { a11y_label: a11y_label.into(), value, min, max, step: step.max(1), disabled: on_change.is_none(), on_change },
    )
}

pub fn text_field<M>(
    id: impl Into<NodeId>,
    placeholder: impl Into<String>,
    value: impl Into<String>,
    on_change: Option<fn(String) -> M>,
    on_submit: Option<fn(String) -> M>,
) -> Node<M> {
    Node::new(
        id.into(),
        Widget::TextField {
            placeholder: placeholder.into(),
            value: value.into(),
            search: false,
            secure: false,
            disabled: on_change.is_none() && on_submit.is_none(),
            on_change,
            on_submit,
        },
    )
    .width(Length::FILL)
    .radius(Radii::CONTROL)
}

pub fn search_field<M>(
    id: impl Into<NodeId>,
    placeholder: impl Into<String>,
    value: impl Into<String>,
    on_change: Option<fn(String) -> M>,
    on_submit: Option<fn(String) -> M>,
) -> Node<M> {
    Node::new(
        id.into(),
        Widget::TextField {
            placeholder: placeholder.into(),
            value: value.into(),
            search: true,
            secure: false,
            disabled: on_change.is_none() && on_submit.is_none(),
            on_change,
            on_submit,
        },
    )
    .width(Length::FILL)
    .radius(Radii::CAPSULE)
}

pub fn secure_field<M>(
    id: impl Into<NodeId>,
    placeholder: impl Into<String>,
    value: impl Into<String>,
    on_change: Option<fn(String) -> M>,
    on_submit: Option<fn(String) -> M>,
) -> Node<M> {
    Node::new(
        id.into(),
        Widget::TextField {
            placeholder: placeholder.into(),
            value: value.into(),
            search: false,
            secure: true,
            disabled: on_change.is_none() && on_submit.is_none(),
            on_change,
            on_submit,
        },
    )
    .width(Length::FILL)
    .radius(Radii::CONTROL)
}

pub fn segmented<M>(id: impl Into<NodeId>, options: Vec<String>, selected: usize, on_select: Option<fn(usize) -> M>) -> Node<M> {
    Node::new(id.into(), Widget::SegmentedControl { options, selected, disabled: on_select.is_none(), on_select }).radius(Radii::CONTROL)
}

pub fn tabs<M>(id: impl Into<NodeId>, labels: Vec<String>, active: usize, on_select: Option<fn(usize) -> M>) -> Node<M> {
    Node::new(id.into(), Widget::Tabs { labels, active, on_select }).width(Length::FILL)
}

pub fn table<M>(id: impl Into<NodeId>, columns: Vec<TableColumn>, rows: Vec<TableRow<M>>, selected: Option<usize>) -> Node<M> {
    Node::new(id.into(), Widget::Table { columns, rows, selected, row_height: 36, show_header: true }).fill()
}

pub fn list<M>(id: impl Into<NodeId>, rows: Vec<TableRow<M>>, selected: Option<usize>) -> Node<M> {
    Node::new(
        id.into(),
        Widget::Table { columns: alloc::vec![TableColumn::new("", Length::FILL)], rows, selected, row_height: 36, show_header: false },
    )
    .fill()
}

pub fn sidebar<M>(id: impl Into<NodeId>, title: Option<String>, items: Vec<SidebarItem<M>>, selected: Option<NodeId>) -> Node<M> {
    Node::new(id.into(), Widget::Sidebar { title, items, selected })
        .width(Length::Fixed(Metrics::SIDEBAR_W))
        .height(Length::FILL)
        .material(MaterialKind::WindowSidebar)
}

pub fn card<M>(id: impl Into<NodeId>, title: Option<String>, children: Vec<Node<M>>) -> Node<M> {
    Node::new(id.into(), Widget::Card { title, grouped_dividers: false, children })
        .width(Length::FILL)
        .padding(Edges::all(Metrics::SPACE_4))
        .gap(Metrics::SPACE_3)
        .radius(Radii::CARD)
}

pub fn grouped_section<M>(id: impl Into<NodeId>, title: Option<String>, rows: Vec<Node<M>>) -> Node<M> {
    Node::new(id.into(), Widget::Card { title, grouped_dividers: true, children: rows })
        .width(Length::FILL)
        .padding(Edges::symmetric(Metrics::SPACE_4, Metrics::SPACE_2))
        .gap(0)
        .radius(Radii::CARD)
}

pub fn title_bar<M>(id: impl Into<NodeId>, title: impl Into<String>, on_window_control: Option<fn(WindowControl) -> M>) -> Node<M> {
    Node::new(
        id.into(),
        Widget::TitleBar {
            title: title.into(),
            subtitle: None,
            leading: Vec::new(),
            trailing: Vec::new(),
            show_window_controls: true,
            on_window_control,
        },
    )
    .width(Length::FILL)
    .height(Length::Fixed(44))
    .material(MaterialKind::Toolbar)
}

pub fn menu<M>(id: impl Into<NodeId>, items: Vec<MenuItem<M>>) -> Node<M> {
    Node::new(id.into(), Widget::Menu { items })
        .padding(Edges::all(Metrics::SPACE_1))
        .radius(Radii::CARD)
        .elevation(Elevation::Level2)
        .material(MaterialKind::Popover)
}

pub fn alert_dialog<M>(
    id: impl Into<NodeId>,
    title: impl Into<String>,
    body: impl Into<String>,
    primary_label: impl Into<String>,
    on_primary: Option<M>,
    cancel_label: Option<String>,
    on_cancel: Option<M>,
) -> Node<M> {
    Node::new(
        id.into(),
        Widget::Sheet {
            title: title.into(),
            body: body.into(),
            content: Vec::new(),
            primary_label: primary_label.into(),
            primary_destructive: false,
            on_primary,
            cancel_label,
            on_cancel,
        },
    )
    .fill()
}

pub fn progress_bar<M>(id: impl Into<NodeId>, a11y_label: impl Into<String>, permille: u32) -> Node<M> {
    Node::new(id.into(), Widget::ProgressBar { permille: permille.min(1000), a11y_label: a11y_label.into() })
        .width(Length::FILL)
        .height(Length::Fixed(8))
}

pub fn spinner<M>(id: impl Into<NodeId>, a11y_label: impl Into<String>, size: u32, phase_deg: u32) -> Node<M> {
    Node::new(id.into(), Widget::Spinner { size: size.max(12), phase_deg: phase_deg % 360, a11y_label: a11y_label.into() })
        .size(size.max(12), size.max(12))
}

pub fn tooltip<M>(id: impl Into<NodeId>, text: impl Into<String>) -> Node<M> {
    Node::new(id.into(), Widget::Tooltip { text: text.into() })
        .radius(Radii::CAPSULE)
        .elevation(Elevation::Level1)
        .material(MaterialKind::Hud)
}

pub fn empty_state<M>(
    id: impl Into<NodeId>,
    icon: SvgIcon,
    title: impl Into<String>,
    message: impl Into<String>,
    action: Option<(String, M)>,
) -> Node<M> {
    let (action_label, on_action) = match action {
        Some((lbl, msg)) => (Some(lbl), Some(msg)),
        None => (None, None),
    };
    Node::new(id.into(), Widget::EmptyState { icon, title: title.into(), message: message.into(), action_label, on_action }).fill()
}

pub fn spacer<M>(id: impl Into<NodeId>) -> Node<M> {
    Node::new(id.into(), Widget::Spacer).width(Length::FILL).height(Length::FILL)
}

pub fn divider<M>(id: impl Into<NodeId>) -> Node<M> {
    Node::new(id.into(), Widget::Divider).width(Length::FILL).height(Length::Fixed(1))
}

impl From<&str> for NodeId {
    fn from(s: &str) -> Self {
        Self::from_str(s)
    }
}

impl From<u64> for NodeId {
    fn from(v: u64) -> Self {
        Self(if v == 0 { 1 } else { v })
    }
}
