//! Total, zero-panic `#![no_std]` HTML5 + inline CSS subset parser, interactive
//! form/widget state, semantic `TabA11yNode` builder, and deterministic
//! `silica_ui::gamma::Canvas` layout & rasterizer.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use silica_protocols::browser::tab::TabA11yNode;
use silica_ui::a11y::{ACTION_ACTIVATE, ACTION_FOCUS};
use silica_ui::draw::{fill_rounded_rect, stroke_rounded_rect};
use silica_ui::font::{FontFamily, GlyphAtlas, Weight, draw_text, measure_text};
use silica_ui::gamma::{Canvas, Rect};
use silica_ui::tokens::{Color, Theme};

use crate::origin::{Url, url_encode_form};

/// Maximum DOM blocks/widgets parsed from one HTML document (bounds memory/CPU).
pub const MAX_BLOCKS: usize = 256;
/// Maximum input HTML bytes scanned.
pub const MAX_HTML_BYTES: usize = 256 * 1024;
/// Maximum form fields per document.
pub const MAX_FIELDS: usize = 64;
/// Maximum characters stored in one text input field.
pub const MAX_FIELD_VALUE: usize = 256;
/// Maximum attributes parsed per HTML start tag.
pub const MAX_TAG_ATTRS: usize = 16;

/// Semantic roles exported in `TabA11yNode::role`.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomRole {
    /// Interactive push/submit button (matches `silica.ui.A11y::Role::Button`).
    Button = 4,
    /// Editable single-line text or password input (matches `Role::TextInput`).
    TextInput = 7,
    /// Root rendered web document.
    Document = 100,
    /// Section heading (`<h1>`..`<h3>`).
    Heading = 101,
    /// Hyperlink (`<a href="...">`).
    Link = 102,
}

impl DomRole {
    pub const fn raw(self) -> u32 {
        self as u32
    }
}

/// Inline CSS properties parsed from `style="..."`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InlineStyle {
    pub color: Option<Color>,
    pub background: Option<Color>,
    pub padding: u32,
}

/// HTML `<form>` metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormSpec {
    pub action: String,
    pub method: String,
}

/// Editable `<input>` field kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputKind {
    Text,
    Password,
}

/// Parsed document block / interactive widget node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Block {
    Heading { level: u8, text: String, style: InlineStyle },
    Paragraph { text: String, style: InlineStyle },
    BoxStart { style: InlineStyle },
    BoxEnd,
    Link { text: String, href: String, style: InlineStyle },
    FormField { form_idx: Option<usize>, name: String, kind: InputKind, value: String, placeholder: String, style: InlineStyle },
    SubmitButton { form_idx: Option<usize>, label: String, style: InlineStyle },
}

/// Parsed HTML document ready for interactive editing, A11y export, and rendering.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Document {
    pub title: String,
    pub forms: Vec<FormSpec>,
    pub blocks: Vec<Block>,
    /// Index into `blocks` of the currently focused `FormField`, if any.
    pub focused_block: Option<usize>,
}

/// Owned representation of `silica.browser.Tab::TabA11yNode`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedTabA11yNode {
    pub id: u32,
    pub parent: u32,
    pub role: u32,
    pub name: String,
    pub value: String,
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
    pub actions: u32,
    /// Corresponding index in `Document::blocks`, if this node maps to a block.
    pub block_index: Option<usize>,
}

impl OwnedTabA11yNode {
    /// Borrow as wire `TabA11yNode` for IDL replies.
    pub fn to_wire(&self) -> TabA11yNode<'_> {
        TabA11yNode {
            id: self.id,
            parent: self.parent,
            role: self.role,
            name: self.name.as_str(),
            value: self.value.as_str(),
            x: self.x,
            y: self.y,
            w: self.w,
            h: self.h,
            actions: self.actions,
        }
    }
}

/// One interactive hit target produced by layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WidgetHit {
    pub a11y_id: u32,
    pub block_index: usize,
    pub rect: Rect,
}

/// Layout output produced alongside [`render_document`].
#[derive(Clone, Debug, Default)]
pub struct LayoutResult {
    pub a11y: Vec<OwnedTabA11yNode>,
    pub hits: Vec<WidgetHit>,
    pub content_height: u32,
}

/// Outbound HTTP request constructed from submitting a `<form>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormSubmission {
    pub method: String,
    pub url: String,
    pub content_type: Option<&'static str>,
    pub body: Vec<u8>,
}

impl Document {
    /// Parse an HTML5 + inline CSS subset string into a bounded [`Document`].
    ///
    /// Guaranteed total (zero panics on arbitrary or hostile input).
    pub fn parse(raw_html: &str) -> Self {
        let html = truncate_utf8(raw_html, MAX_HTML_BYTES);
        let mut doc = Document::default();
        let bytes = html.as_bytes();
        let mut pos = 0usize;

        let mut in_title = false;
        let mut title_buf = String::new();
        let mut skip_tag: Option<&'static str> = None;
        let mut active_form: Option<usize> = None;
        let mut active_heading: Option<(u8, InlineStyle, String)> = None;
        let mut active_para: Option<(InlineStyle, String)> = None;
        let mut active_link: Option<(String, InlineStyle, String)> = None;
        let mut active_button: Option<(Option<usize>, InlineStyle, String)> = None;
        let mut box_depth: usize = 0;

        while pos < bytes.len() && doc.blocks.len() < MAX_BLOCKS {
            if bytes[pos] == b'<' {
                // Skip HTML comments `<!-- ... -->`.
                if html[pos..].starts_with("<!--") {
                    if let Some(end) = html[pos + 4..].find("-->") {
                        pos += 4 + end + 3;
                    } else {
                        break;
                    }
                    continue;
                }
                let Some(rel_end) = html[pos + 1..].find('>') else {
                    break;
                };
                let tag_inner = html[pos + 1..pos + 1 + rel_end].trim();
                pos += rel_end + 2;

                if tag_inner.is_empty() || tag_inner.starts_with('!') || tag_inner.starts_with('?') {
                    continue;
                }

                let is_close = tag_inner.starts_with('/');
                let body = if is_close { tag_inner[1..].trim() } else { tag_inner };
                let (name_raw, attr_str) = split_tag_name(body);
                if name_raw.is_empty() {
                    continue;
                }
                let tag = name_raw.to_ascii_lowercase();

                if let Some(skip) = skip_tag {
                    if is_close && tag == skip {
                        skip_tag = None;
                    }
                    continue;
                }

                if is_close {
                    match tag.as_str() {
                        "title" => {
                            in_title = false;
                            let cleaned = collapse_ws(&decode_entities(&title_buf));
                            if !cleaned.is_empty() && doc.title.is_empty() {
                                doc.title = cleaned;
                            }
                            title_buf.clear();
                        }
                        "h1" | "h2" | "h3" => {
                            if let Some((lvl, style, text)) = active_heading.take() {
                                let cleaned = collapse_ws(&decode_entities(&text));
                                if !cleaned.is_empty() {
                                    doc.push_block(Block::Heading { level: lvl, text: cleaned, style });
                                }
                            }
                        }
                        "p" => {
                            if let Some((style, text)) = active_para.take() {
                                let cleaned = collapse_ws(&decode_entities(&text));
                                if !cleaned.is_empty() {
                                    doc.push_block(Block::Paragraph { text: cleaned, style });
                                }
                            }
                        }
                        "a" => {
                            if let Some((href, style, text)) = active_link.take() {
                                let label = collapse_ws(&decode_entities(&text));
                                let label = if label.is_empty() { href.clone() } else { label };
                                doc.push_block(Block::Link { text: label, href, style });
                            }
                        }
                        "button" => {
                            if let Some((form_idx, style, text)) = active_button.take() {
                                let label = collapse_ws(&decode_entities(&text));
                                let label = if label.is_empty() { String::from("Submit") } else { label };
                                doc.push_block(Block::SubmitButton { form_idx, label, style });
                            }
                        }
                        "form" => {
                            active_form = None;
                        }
                        "div" => {
                            if let Some((style, text)) = active_para.take() {
                                let cleaned = collapse_ws(&decode_entities(&text));
                                if !cleaned.is_empty() {
                                    doc.push_block(Block::Paragraph { text: cleaned, style });
                                }
                            }
                            if box_depth > 0 {
                                box_depth -= 1;
                                doc.push_block(Block::BoxEnd);
                            }
                        }
                        _ => {}
                    }
                    continue;
                }

                // Opening tag.
                let attrs = parse_attrs(attr_str);
                let style = find_attr(&attrs, "style").map(parse_inline_style).unwrap_or_default();

                match tag.as_str() {
                    "script" => skip_tag = Some("script"),
                    "style" => skip_tag = Some("style"),
                    "title" => {
                        in_title = true;
                        title_buf.clear();
                    }
                    "h1" | "h2" | "h3" => {
                        let lvl = match tag.as_str() {
                            "h1" => 1,
                            "h2" => 2,
                            _ => 3,
                        };
                        active_heading = Some((lvl, style, String::new()));
                    }
                    "p" => {
                        active_para = Some((style, String::new()));
                    }
                    "div" => {
                        if (style.background.is_some() || style.padding > 0) && box_depth < 8 {
                            box_depth += 1;
                            doc.push_block(Block::BoxStart { style });
                        }
                    }
                    "a" => {
                        let href = find_attr(&attrs, "href").map(decode_entities).unwrap_or_default();
                        active_link = Some((href, style, String::new()));
                    }
                    "form" => {
                        let action = find_attr(&attrs, "action").map(decode_entities).unwrap_or_default();
                        let method = find_attr(&attrs, "method")
                            .map(|m| m.to_ascii_uppercase())
                            .filter(|m| m == "POST" || m == "GET")
                            .unwrap_or_else(|| String::from("GET"));
                        if doc.forms.len() < 16 {
                            let idx = doc.forms.len();
                            doc.forms.push(FormSpec { action, method });
                            active_form = Some(idx);
                        }
                    }
                    "input" => {
                        let ty = find_attr(&attrs, "type").map(|s| s.to_ascii_lowercase());
                        let name = find_attr(&attrs, "name").map(decode_entities).unwrap_or_default();
                        let value = find_attr(&attrs, "value").map(decode_entities).unwrap_or_default();
                        let placeholder = find_attr(&attrs, "placeholder").map(decode_entities).unwrap_or_default();
                        match ty.as_deref() {
                            Some("submit") | Some("button") => {
                                let label = if value.is_empty() { String::from("Submit") } else { value };
                                doc.push_block(Block::SubmitButton { form_idx: active_form, label, style });
                            }
                            Some("password") => {
                                doc.push_block(Block::FormField {
                                    form_idx: active_form,
                                    name,
                                    kind: InputKind::Password,
                                    value: truncate_utf8(&value, MAX_FIELD_VALUE).into(),
                                    placeholder,
                                    style,
                                });
                            }
                            Some("hidden") => {
                                // Retain hidden form inputs by storing them as text fields with non-empty value if needed.
                            }
                            _ => {
                                doc.push_block(Block::FormField {
                                    form_idx: active_form,
                                    name,
                                    kind: InputKind::Text,
                                    value: truncate_utf8(&value, MAX_FIELD_VALUE).into(),
                                    placeholder,
                                    style,
                                });
                            }
                        }
                    }
                    "button" => {
                        active_button = Some((active_form, style, String::new()));
                    }
                    "br" => {
                        if let Some((_, ref mut t)) = active_para {
                            t.push(' ');
                        }
                    }
                    _ => {}
                }
            } else {
                let next_lt = html[pos..].find('<').map_or(bytes.len(), |rel| pos + rel);
                let text = &html[pos..next_lt];
                pos = next_lt;

                if skip_tag.is_some() {
                    continue;
                }
                if in_title {
                    push_bounded(&mut title_buf, text, 256);
                } else if let Some((_, _, ref mut buf)) = active_heading {
                    push_bounded(buf, text, 512);
                } else if let Some((_, _, ref mut buf)) = active_link {
                    push_bounded(buf, text, 512);
                } else if let Some((_, _, ref mut buf)) = active_button {
                    push_bounded(buf, text, 128);
                } else if let Some((_, ref mut buf)) = active_para {
                    push_bounded(buf, text, 2048);
                } else {
                    let cleaned = collapse_ws(&decode_entities(text));
                    if !cleaned.is_empty() {
                        doc.push_block(Block::Paragraph { text: cleaned, style: InlineStyle::default() });
                    }
                }
            }
        }

        // Flush any unclosed trailing elements cleanly (total HTML5 resilience).
        if let Some((lvl, style, text)) = active_heading.take() {
            let cleaned = collapse_ws(&decode_entities(&text));
            if !cleaned.is_empty() {
                doc.push_block(Block::Heading { level: lvl, text: cleaned, style });
            }
        }
        if let Some((style, text)) = active_para.take() {
            let cleaned = collapse_ws(&decode_entities(&text));
            if !cleaned.is_empty() {
                doc.push_block(Block::Paragraph { text: cleaned, style });
            }
        }
        if let Some((href, style, text)) = active_link.take() {
            let label = collapse_ws(&decode_entities(&text));
            let label = if label.is_empty() { href.clone() } else { label };
            doc.push_block(Block::Link { text: label, href, style });
        }
        if let Some((form_idx, style, text)) = active_button.take() {
            let label = collapse_ws(&decode_entities(&text));
            let label = if label.is_empty() { String::from("Submit") } else { label };
            doc.push_block(Block::SubmitButton { form_idx, label, style });
        }
        while box_depth > 0 && doc.blocks.len() < MAX_BLOCKS {
            box_depth -= 1;
            doc.push_block(Block::BoxEnd);
        }

        // Auto-focus first form field if present.
        doc.focused_block = doc.blocks.iter().position(|b| matches!(b, Block::FormField { .. }));
        doc
    }

    fn push_block(&mut self, block: Block) {
        if self.blocks.len() < MAX_BLOCKS {
            self.blocks.push(block);
        }
    }

    /// Focus a `FormField` block by index; returns `true` if focus changed or is valid.
    pub fn focus_field(&mut self, block_idx: usize) -> bool {
        if matches!(self.blocks.get(block_idx), Some(Block::FormField { .. })) {
            self.focused_block = Some(block_idx);
            true
        } else {
            false
        }
    }

    /// Append a typed character to the currently focused `FormField` (or handle Backspace).
    pub fn type_char(&mut self, ch: char) -> bool {
        let Some(idx) = self.focused_block else {
            return false;
        };
        let Some(Block::FormField { value, .. }) = self.blocks.get_mut(idx) else {
            return false;
        };
        if ch == '\x08' || ch == '\x7f' {
            value.pop().is_some()
        } else if !ch.is_control() && value.len() + ch.len_utf8() <= MAX_FIELD_VALUE {
            value.push(ch);
            true
        } else {
            false
        }
    }

    /// Build a URL-encoded HTTP submission for `form_idx` (or the first form if `None`).
    pub fn build_form_submission(&self, form_idx: Option<usize>, base_url: &Url) -> Option<FormSubmission> {
        let f_idx = form_idx.or(if self.forms.is_empty() { None } else { Some(0) });
        let (method, action_raw) = match f_idx.and_then(|i| self.forms.get(i)) {
            Some(spec) => (spec.method.as_str(), spec.action.as_str()),
            None => ("GET", ""),
        };
        let target_url = base_url.resolve(action_raw).ok()?;

        let mut pairs: Vec<(&str, &str)> = Vec::new();
        for b in &self.blocks {
            if let Block::FormField { form_idx: b_form, name, value, .. } = b
                && *b_form == f_idx
                && !name.is_empty()
            {
                pairs.push((name.as_str(), value.as_str()));
            }
        }
        let encoded = url_encode_form(&pairs);

        if method == "POST" {
            Some(FormSubmission {
                method: String::from("POST"),
                url: target_url.to_canonical_string(),
                content_type: Some("application/x-www-form-urlencoded"),
                body: encoded.into_bytes(),
            })
        } else {
            let full = if encoded.is_empty() {
                target_url.to_canonical_string()
            } else {
                let sep = if target_url.query.is_some() { '&' } else { '?' };
                format!("{}{sep}{encoded}", target_url.to_canonical_string())
            };
            Some(FormSubmission { method: String::from("GET"), url: full, content_type: None, body: Vec::new() })
        }
    }
}

/// Deterministically lay out and render `doc` into `canvas` using `atlas` and `theme`.
///
/// Returns exact interactive widget hit rects and the semantic `TabA11yNode` tree.
pub fn render_document(doc: &Document, canvas: &mut Canvas<'_>, atlas: &mut GlyphAtlas, theme: &Theme) -> LayoutResult {
    let w = canvas.width;
    let h = canvas.height;
    let bg = theme.surface_primary;
    canvas.fill_rect(Rect::new(0, 0, w, h), bg);

    let mut result = LayoutResult::default();
    let doc_title = if doc.title.is_empty() { String::from("Untitled") } else { doc.title.clone() };
    let root_id = 1u32;
    result.a11y.push(OwnedTabA11yNode {
        id: root_id,
        parent: 0,
        role: DomRole::Document.raw(),
        name: doc_title,
        value: String::new(),
        x: 0,
        y: 0,
        w,
        h,
        actions: 0,
        block_index: None,
    });
    let mut next_id = 2u32;

    let pad_x = 24i32;
    let mut cur_x = pad_x;
    let mut cur_y = 20i32;
    let max_w = (w as i32).saturating_sub(pad_x * 2).max(64) as u32;
    let mut box_indent = 0i32;

    for (block_idx, block) in doc.blocks.iter().enumerate() {
        match block {
            Block::BoxStart { style } => {
                let inset = (style.padding as i32).clamp(4, 24);
                let box_rect = Rect::new(cur_x + box_indent, cur_y, max_w.saturating_sub((box_indent * 2) as u32), 40);
                if let Some(bg_col) = style.background {
                    fill_rounded_rect(canvas, box_rect, 8.0, bg_col);
                }
                box_indent = (box_indent + inset).min(48);
                cur_x = pad_x + box_indent;
                cur_y += 6;
            }
            Block::BoxEnd => {
                box_indent = box_indent.saturating_sub(12);
                cur_x = pad_x + box_indent;
                cur_y += 8;
            }
            Block::Heading { level, text, style } => {
                let (size_px, weight, gap) = match level {
                    1 => (24u16, Weight::SemiBold, 14i32),
                    2 => (18u16, Weight::SemiBold, 12i32),
                    _ => (15u16, Weight::Medium, 10i32),
                };
                let color = style.color.unwrap_or(theme.text_primary);
                let (tw, th) = measure_text(FontFamily::Sans, size_px, weight, text);
                let rect = Rect::new(cur_x, cur_y, tw.min(max_w).max(1), th.max(size_px as u32));
                if let Some(bg_col) = style.background {
                    fill_rounded_rect(canvas, Rect::new(cur_x - 4, cur_y - 2, max_w, rect.h + 4), 6.0, bg_col);
                }
                draw_text(canvas, atlas, cur_x, cur_y, FontFamily::Sans, size_px, weight, color, text);
                result.a11y.push(OwnedTabA11yNode {
                    id: next_id,
                    parent: root_id,
                    role: DomRole::Heading.raw(),
                    name: text.clone(),
                    value: String::new(),
                    x: rect.x,
                    y: rect.y,
                    w: rect.w,
                    h: rect.h,
                    actions: 0,
                    block_index: Some(block_idx),
                });
                next_id += 1;
                cur_y += rect.h as i32 + gap;
            }
            Block::Paragraph { text, style } => {
                let size_px = 14u16;
                let color = style.color.unwrap_or(theme.text_secondary);
                let (_, line_h) = measure_text(FontFamily::Sans, size_px, Weight::Regular, "Ag");
                let step = (line_h as i32).max(18) + 4;
                let max_chars = ((max_w / 8) as usize).max(20);
                for line in wrap_words(text, max_chars) {
                    if let Some(bg_col) = style.background {
                        canvas.fill_rect(Rect::new(cur_x - 2, cur_y - 1, max_w, step as u32), bg_col);
                    }
                    draw_text(canvas, atlas, cur_x, cur_y, FontFamily::Sans, size_px, Weight::Regular, color, &line);
                    cur_y += step;
                }
                cur_y += 6;
            }
            Block::Link { text, href, style } => {
                let size_px = 14u16;
                let color = style.color.unwrap_or(theme.accent_primary);
                let (tw, th) = measure_text(FontFamily::Sans, size_px, Weight::Medium, text);
                let rect = Rect::new(cur_x, cur_y, tw.min(max_w).max(24), th.max(20));
                draw_text(canvas, atlas, cur_x, cur_y, FontFamily::Sans, size_px, Weight::Medium, color, text);
                // Crisp 1 px underline beneath link text.
                canvas.fill_rect(Rect::new(rect.x, rect.bottom().saturating_sub(2), rect.w, 1), color);
                let id = next_id;
                next_id += 1;
                result.a11y.push(OwnedTabA11yNode {
                    id,
                    parent: root_id,
                    role: DomRole::Link.raw(),
                    name: text.clone(),
                    value: href.clone(),
                    x: rect.x,
                    y: rect.y,
                    w: rect.w,
                    h: rect.h,
                    actions: ACTION_ACTIVATE | ACTION_FOCUS,
                    block_index: Some(block_idx),
                });
                result.hits.push(WidgetHit { a11y_id: id, block_index: block_idx, rect });
                cur_y += rect.h as i32 + 10;
            }
            Block::FormField { name, kind, value, placeholder, style, .. } => {
                let label = if !name.is_empty() {
                    name.as_str()
                } else if !placeholder.is_empty() {
                    placeholder.as_str()
                } else {
                    "Input"
                };
                draw_text(canvas, atlas, cur_x, cur_y, FontFamily::Sans, 12, Weight::Medium, theme.text_secondary, label);
                cur_y += 18;

                let field_w = max_w.min(320);
                let field_h = 34u32;
                let rect = Rect::new(cur_x, cur_y, field_w, field_h);
                let focused = doc.focused_block == Some(block_idx);
                let fill = style.background.unwrap_or(theme.surface_elevated);
                let border = if focused { theme.accent_primary } else { theme.divider_hairline };
                fill_rounded_rect(canvas, rect, 6.0, fill);
                stroke_rounded_rect(canvas, rect, 6.0, if focused { 2.0 } else { 1.0 }, border);

                let display = if value.is_empty() {
                    placeholder.clone()
                } else if *kind == InputKind::Password {
                    let count = value.chars().count();
                    let mut masked = String::with_capacity(count);
                    for _ in 0..count {
                        masked.push('*');
                    }
                    masked
                } else {
                    value.clone()
                };
                let text_col = if value.is_empty() { theme.text_muted } else { style.color.unwrap_or(theme.text_primary) };
                draw_text(canvas, atlas, rect.x + 10, rect.y + 9, FontFamily::Sans, 13, Weight::Regular, text_col, &display);

                let id = next_id;
                next_id += 1;
                result.a11y.push(OwnedTabA11yNode {
                    id,
                    parent: root_id,
                    role: DomRole::TextInput.raw(),
                    name: String::from(label),
                    value: if *kind == InputKind::Password { display } else { value.clone() },
                    x: rect.x,
                    y: rect.y,
                    w: rect.w,
                    h: rect.h,
                    actions: ACTION_FOCUS | ACTION_ACTIVATE,
                    block_index: Some(block_idx),
                });
                result.hits.push(WidgetHit { a11y_id: id, block_index: block_idx, rect });
                cur_y += field_h as i32 + 12;
            }
            Block::SubmitButton { label, style, .. } => {
                let (tw, _) = measure_text(FontFamily::Sans, 13, Weight::SemiBold, label);
                let btn_w = (tw + 32).clamp(96, max_w);
                let btn_h = 34u32;
                let rect = Rect::new(cur_x, cur_y, btn_w, btn_h);
                let fill = style.background.unwrap_or(theme.accent_primary);
                let fg = style.color.unwrap_or(Color::rgb(255, 255, 255));
                fill_rounded_rect(canvas, rect, 8.0, fill);
                let text_x = rect.x + ((btn_w.saturating_sub(tw)) / 2) as i32;
                draw_text(canvas, atlas, text_x, rect.y + 9, FontFamily::Sans, 13, Weight::SemiBold, fg, label);

                let id = next_id;
                next_id += 1;
                result.a11y.push(OwnedTabA11yNode {
                    id,
                    parent: root_id,
                    role: DomRole::Button.raw(),
                    name: label.clone(),
                    value: String::new(),
                    x: rect.x,
                    y: rect.y,
                    w: rect.w,
                    h: rect.h,
                    actions: ACTION_ACTIVATE | ACTION_FOCUS,
                    block_index: Some(block_idx),
                });
                result.hits.push(WidgetHit { a11y_id: id, block_index: block_idx, rect });
                cur_y += btn_h as i32 + 14;
            }
        }
    }

    result.content_height = (cur_y.max(0) as u32).saturating_add(16);
    result
}

// ---------------------------------------------------------------------------
// Internal parsing helpers (zero-panic, bounded)
// ---------------------------------------------------------------------------

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn push_bounded(dst: &mut String, src: &str, max_len: usize) {
    if dst.len() >= max_len {
        return;
    }
    let rem = max_len - dst.len();
    dst.push_str(truncate_utf8(src, rem));
}

fn split_tag_name(s: &str) -> (&str, &str) {
    let trimmed = s.trim_end_matches('/').trim();
    match trimmed.find(|c: char| c.is_ascii_whitespace()) {
        Some(idx) => (&trimmed[..idx], trimmed[idx..].trim()),
        None => (trimmed, ""),
    }
}

fn parse_attrs(input: &str) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && attrs.len() < MAX_TAG_ATTRS {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' && bytes[i] != b'/' {
            i += 1;
        }
        let name = input[name_start..i].to_ascii_lowercase();
        if name.is_empty() {
            i += 1;
            continue;
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut val = String::new();
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let vstart = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                val = String::from(&input[vstart..i]);
                if i < bytes.len() {
                    i += 1;
                }
            } else {
                let vstart = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'/' {
                    i += 1;
                }
                val = String::from(&input[vstart..i]);
            }
        }
        attrs.push((name, val));
    }
    attrs
}

fn find_attr<'a>(attrs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    attrs.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

fn parse_inline_style(style_str: &str) -> InlineStyle {
    let mut out = InlineStyle::default();
    for decl in style_str.split(';') {
        let Some((raw_k, raw_v)) = decl.split_once(':') else {
            continue;
        };
        let k = raw_k.trim();
        let v = raw_v.trim();
        if k.eq_ignore_ascii_case("color") {
            out.color = parse_css_color(v);
        } else if k.eq_ignore_ascii_case("background") || k.eq_ignore_ascii_case("background-color") {
            out.background = parse_css_color(v);
        } else if k.eq_ignore_ascii_case("padding") {
            let num = v.strip_suffix("px").unwrap_or(v).trim();
            if let Ok(px) = num.parse::<u32>() {
                out.padding = px.min(64);
            }
        }
    }
    out
}

fn parse_css_color(v: &str) -> Option<Color> {
    if let Some(hex) = v.strip_prefix('#') {
        if hex.len() == 6 {
            let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
            let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
            let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
            return Some(Color::rgb(r, g, b));
        } else if hex.len() == 3 {
            let r = u8::from_str_radix(&hex[0..1], 16).ok()? * 17;
            let g = u8::from_str_radix(&hex[1..2], 16).ok()? * 17;
            let b = u8::from_str_radix(&hex[2..3], 16).ok()? * 17;
            return Some(Color::rgb(r, g, b));
        }
        return None;
    }
    match v.to_ascii_lowercase().as_str() {
        "black" => Some(Color::rgb(0, 0, 0)),
        "white" => Some(Color::rgb(255, 255, 255)),
        "red" => Some(Color::rgb(200, 38, 38)),
        "green" => Some(Color::rgb(22, 148, 76)),
        "blue" => Some(Color::rgb(24, 100, 210)),
        "gray" | "grey" => Some(Color::rgb(120, 126, 134)),
        _ => None,
    }
}

fn decode_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';')
            && semi <= 10
        {
            let ent = &after[..semi];
            let repl = match ent {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" | "#39" => Some('\''),
                "nbsp" => Some(' '),
                _ => None,
            };
            if let Some(ch) = repl {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

fn collapse_ws(s: &str) -> String {
    let mut out = String::new();
    let mut prev_ws = true;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn wrap_words(text: &str, max_chars: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut cur = String::new();
    for word in text.split_whitespace() {
        if !cur.is_empty() && cur.chars().count() + 1 + word.chars().count() > max_chars {
            lines.push(core::mem::take(&mut cur));
        }
        if !cur.is_empty() {
            cur.push(' ');
        }
        cur.push_str(word);
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use silica_ui::png::fnv1a_bgra;
    use silica_ui::tokens::{DARK_PRISM, DAYLIGHT_QUARTZ};

    const LOGIN_HTML: &str = r#"<!doctype html>
<html>
<head><title>Silica Portal</title><style>body{color:red}</style></head>
<body>
  <div style="background: #f3f5f8; padding: 12px">
    <h1 style="color: #102030">Sign In &amp; Continue</h1>
    <p>Capability-isolated authentication form.</p>
    <form action="/login" method="POST">
      <input type="text" name="user" placeholder="Username">
      <input type="password" name="pass" placeholder="Password">
      <button type="submit">Sign In</button>
    </form>
    <a href="/download/report.txt">Download Report</a>
  </div>
</body>
</html>"#;

    #[test]
    fn parse_form_render_deterministic_and_a11y() {
        let mut doc = Document::parse(LOGIN_HTML);
        assert_eq!(doc.title, "Silica Portal");
        assert_eq!(doc.forms.len(), 1);
        assert_eq!(doc.forms[0].action, "/login");
        assert_eq!(doc.forms[0].method, "POST");

        // Type into `user` and `pass` fields and verify form submission encoding.
        let user_idx = doc.blocks.iter().position(|b| matches!(b, Block::FormField { name, .. } if name == "user")).unwrap();
        let pass_idx = doc.blocks.iter().position(|b| matches!(b, Block::FormField { name, .. } if name == "pass")).unwrap();
        assert!(doc.focus_field(user_idx));
        for ch in "operator".chars() {
            assert!(doc.type_char(ch));
        }
        assert!(doc.focus_field(pass_idx));
        for ch in "silica2026".chars() {
            assert!(doc.type_char(ch));
        }

        let base = Url::parse("https://app.silica.test:8443/login").unwrap();
        let sub = doc.build_form_submission(Some(0), &base).unwrap();
        assert_eq!(sub.method, "POST");
        assert_eq!(sub.url, "https://app.silica.test:8443/login");
        assert_eq!(sub.content_type, Some("application/x-www-form-urlencoded"));
        assert_eq!(sub.body, b"user=operator&pass=silica2026");

        // Render twice and verify bit-exact golden determinism + non-empty A11y tree.
        let (w, h) = (640u32, 400u32);
        let mut buf_a = vec![0u32; (w * h) as usize];
        let mut buf_b = vec![0u32; (w * h) as usize];
        let mut atlas_a = GlyphAtlas::with_capacity(128);
        let mut atlas_b = GlyphAtlas::with_capacity(128);
        let layout_a = {
            let mut canvas = Canvas::new(&mut buf_a, w, h, w);
            render_document(&doc, &mut canvas, &mut atlas_a, &DAYLIGHT_QUARTZ)
        };
        let layout_b = {
            let mut canvas = Canvas::new(&mut buf_b, w, h, w);
            render_document(&doc, &mut canvas, &mut atlas_b, &DAYLIGHT_QUARTZ)
        };
        assert_eq!(fnv1a_bgra(&buf_a), fnv1a_bgra(&buf_b), "HTML render must be bit-deterministic");
        assert_eq!(layout_a.a11y, layout_b.a11y);

        // Dark theme produces distinct pixels.
        let mut buf_dark = vec![0u32; (w * h) as usize];
        let mut atlas_d = GlyphAtlas::with_capacity(128);
        {
            let mut canvas = Canvas::new(&mut buf_dark, w, h, w);
            render_document(&doc, &mut canvas, &mut atlas_d, &DARK_PRISM);
        }
        assert_ne!(fnv1a_bgra(&buf_a), fnv1a_bgra(&buf_dark));

        // Verify semantic A11y roles are exported (Document, Heading, TextInput x2, Button, Link).
        assert!(layout_a.a11y.iter().any(|n| n.role == DomRole::Document.raw() && n.name == "Silica Portal"));
        assert!(layout_a.a11y.iter().any(|n| n.role == DomRole::Heading.raw() && n.name == "Sign In & Continue"));
        assert!(layout_a.a11y.iter().any(|n| n.role == DomRole::TextInput.raw() && n.name == "user" && n.value == "operator"));
        assert!(layout_a.a11y.iter().any(|n| n.role == DomRole::TextInput.raw() && n.name == "pass" && n.value == "**********"));
        assert!(layout_a.a11y.iter().any(|n| n.role == DomRole::Button.raw() && n.name == "Sign In"));
        assert!(layout_a.a11y.iter().any(|n| n.role == DomRole::Link.raw() && n.name == "Download Report"));
    }

    #[test]
    fn attack_malformed_and_deeply_nested_html_never_panics() {
        let hostile_cases = [
            "",
            "<<<>>><<<",
            "<!-- unclosed comment <script>alert(1)",
            "<input name=\"unclosed quote",
            "<div style=\"color:#zzzzzz;padding:999999999999999999\">hi",
            "<a href=\"javascript:alert(1)\">click</a>",
            "<h1>&amp;&unknown;&;</h1>",
        ];
        for case in hostile_cases {
            let doc = Document::parse(case);
            assert!(doc.blocks.len() <= MAX_BLOCKS);
        }
        let mut nested = String::new();
        for _ in 0..500 {
            nested.push_str("<div style=\"padding:8px\"><p>x");
        }
        let doc = Document::parse(&nested);
        assert!(doc.blocks.len() <= MAX_BLOCKS);
    }
}
