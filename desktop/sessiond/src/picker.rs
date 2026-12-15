//! Trusted powerbox file picker (`silica.session.Picker`) rendered on a
//! `SurfaceRole::Overlay` owned by `sessiond` (Six Moves #4: scope authority
//! to one component).
//!
//! An application calling `open_file`, `open_files`, or `save_file` never
//! receives the user's home directory capability; `sessiond` browses
//! `/home/<user>` inside this trusted surface and returns ONLY the specific
//! `silica.fs.File` capability(ies) the user selects.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use silica_protocols::fs::directory::{self as dir, EntryKind, Error as DirError};
use silica_protocols::session::picker::Error as PickerError;
use silica_protocols::ui::compositor::{self, SurfaceRole};
use silica_protocols::ui::events::{CONFIGURE_DARK, UiEvent};
use silica_rt::ipc::{Channel, Handle};
use silica_rt::slots;
use silica_rt::sys::{self, Cap, Wait};
use silica_sdk::Surface;
use silica_sdk::surface::SurfaceSpec;
use silica_ui::font::GlyphAtlas;
use silica_ui::icons::SvgIcon;
use silica_ui::kit::{
    Align, ButtonVariant, Edges, Justify, KitRuntime, Length, Node, TableColumn, TableRow, button, column, divider, empty_state, label,
    row, spacer, table, text_field,
};
use silica_ui::kit::{TextColor, TextOverflow, glass, label_styled};
use silica_ui::tokens::{AccentColor, Theme, ThemeKind, TypeRamp};

/// Notification bit on `slots::EVENTS` for Picker surface events.
pub const SIG_PICKER_EVENTS: u64 = 1 << 21;

const FILE_RO_RIGHTS: u32 = 1 << 0;
const FILE_RW_RIGHTS: u32 = (1 << 0) | (1 << 1);
const DIR_RO_RIGHTS: u32 = 1 << 0;
const DIR_RW_RIGHTS: u32 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3);

/// Picker dialog mode.
#[derive(Clone, Debug)]
pub enum PickerMode {
    OpenSingle { mime_types: Vec<String> },
    OpenMulti { mime_types: Vec<String> },
    Save { suggested_name: String },
}

#[derive(Clone, Debug)]
struct EntryRow {
    name: String,
    is_dir: bool,
    size: u64,
}

#[derive(Clone, Debug)]
enum PickerMsg {
    Cancel,
    Confirm,
    Up,
    SelectRow(usize),
    NameChanged(String),
}

/// Result of a completed trusted Picker session.
pub struct PickedFiles {
    pub files: Vec<(Handle, String)>,
}

fn matches_mime_filter(filename: &str, filters: &[String]) -> bool {
    if filters.is_empty() {
        return true;
    }
    let ext = filename.rsplit('.').next().unwrap_or("");
    for f in filters {
        if f == "*" || f == "*/*" {
            return true;
        }
        if f.starts_with("text/") && matches!(ext, "txt" | "md" | "rs" | "toml" | "json" | "log" | "csv" | "html" | "css" | "js") {
            return true;
        }
        if f.starts_with("image/") && matches!(ext, "png" | "jpg" | "jpeg" | "bmp" | "webp" | "svg") {
            return true;
        }
        if f == "application/json" && ext == "json" {
            return true;
        }
        if f == "application/pdf" && ext == "pdf" {
            return true;
        }
        if let Some(sub) = f.split('/').nth(1)
            && !sub.is_empty()
            && sub != "*"
            && ext.eq_ignore_ascii_case(sub)
        {
            return true;
        }
    }
    false
}

fn valid_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.chars().any(|c| c.is_control())
}

fn format_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{} KB", bytes / 1024)
    } else {
        format!("{bytes} B")
    }
}

fn open_subdir(home_cap: Cap, path_segments: &[String], write: bool, call_limit: u64) -> Option<Handle> {
    let rights = if write { DIR_RW_RIGHTS } else { DIR_RO_RIGHTS };
    let mut cur = dir::Client::<Channel, Handle>::from(Channel::within(home_cap, call_limit));
    if path_segments.is_empty() {
        return cur.restrict(rights).ok().map(|r| r.dir);
    }
    let mut handle = cur.open_dir(&path_segments[0], rights).ok()?.dir;
    for seg in &path_segments[1..] {
        let mut next = dir::Client::<Channel, Handle>::from(Channel::owned_within(handle, call_limit));
        handle = next.open_dir(seg, rights).ok()?.dir;
    }
    Some(handle)
}

fn list_entries(dir_handle: Handle, filters: &[String], call_limit: u64) -> Vec<EntryRow> {
    let mut client = dir::Client::<Channel, Handle>::from(Channel::owned_within(dir_handle, call_limit));
    let mut rows = Vec::new();
    let mut cursor = 0u64;
    for _ in 0..16 {
        let Ok(rep) = client.entries(cursor) else { break };
        for e in rep.entries.iter() {
            if e.name.starts_with('.') {
                continue;
            }
            let is_dir = e.kind == EntryKind::Directory;
            if !is_dir && !matches_mime_filter(e.name, filters) {
                continue;
            }
            rows.push(EntryRow { name: String::from(e.name), is_dir, size: e.size });
        }
        if rep.next == 0 || rep.next <= cursor {
            break;
        }
        cursor = rep.next;
    }
    rows.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
    rows
}

/// Run a modal trusted file picker dialog on `compositor` over `home_handle`
/// (`/home/<user>`, RW when saving, RO when opening), returning only the
/// user-chosen `silica.fs.File` capability(ies).
pub fn run_picker_modal(
    compositor_cap: Cap,
    home_handle: Handle,
    mode: PickerMode,
    dark_theme: bool,
    accent_idx: u8,
    call_limit: u64,
    sig_compositor_restart: u64,
) -> Result<PickedFiles, PickerError> {
    let title = match &mode {
        PickerMode::OpenSingle { .. } => "Open File",
        PickerMode::OpenMulti { .. } => "Open Files",
        PickerMode::Save { .. } => "Save File",
    };
    let filters: Vec<String> = match &mode {
        PickerMode::OpenSingle { mime_types } | PickerMode::OpenMulti { mime_types } => mime_types.clone(),
        PickerMode::Save { .. } => Vec::new(),
    };
    let is_save = matches!(mode, PickerMode::Save { .. });
    let is_multi = matches!(mode, PickerMode::OpenMulti { .. });
    let mut filename_input = match &mode {
        PickerMode::Save { suggested_name } => suggested_name.clone(),
        _ => String::new(),
    };

    fn picker_channel(handle: Handle) -> Channel {
        Channel::owned_within(handle, 1_500_000_000)
    }

    let spec = SurfaceSpec { title: String::from(title), role: SurfaceRole::Overlay, min_width: 480, min_height: 360, glass_height: 52 };
    let mut surface = Surface::with_channel_factory(
        compositor::Client::from(Channel::within(compositor_cap, call_limit)),
        picker_channel,
        spec,
        560,
        420,
    );
    surface.set_event_signal(SIG_PICKER_EVENTS);
    if !surface.connect() {
        return Err(PickerError::Unavailable);
    }

    // Close the trusted modal on every exit, including cancellation and
    // failed file opens. Releasing the endpoint alone can leave an unfocused
    // glass surface covering the caller until its next input.
    struct Modal(Surface);
    impl Drop for Modal {
        fn drop(&mut self) {
            let _ = self.0.activate(silica_sdk::HeaderControl::Close);
        }
    }
    let mut modal = Modal(surface);
    let surface = &mut modal.0;
    let mut dark = dark_theme;
    let accent = AccentColor::from_u8(accent_idx);
    let mut atlas = GlyphAtlas::new();
    let mut runtime = KitRuntime::new();

    let mut path: Vec<String> = Vec::new();
    let mut entries =
        open_subdir(home_handle.cap(), &path, false, call_limit).map(|h| list_entries(h, &filters, call_limit)).unwrap_or_default();
    let table_id = "picker_table".into();
    let name_id = "picker_name".into();
    runtime.set_focused(Some(if is_save { name_id } else { table_id }));
    let mut selected: Vec<usize> = Vec::new();
    let mut status_msg = String::new();

    let build_tree =
        |path: &[String], entries: &[EntryRow], selected: &[usize], filename_input: &str, status_msg: &str| -> Node<PickerMsg> {
            let mut path_str = String::from("Home");
            for seg in path {
                path_str.push_str("  /  ");
                path_str.push_str(seg);
            }

            let header = row(
                "picker_header",
                vec![
                    label_styled("picker_title", title, TypeRamp::TITLE_3, TextColor::Primary, TextOverflow::Clip),
                    spacer("picker_hsp"),
                    label_styled("picker_path", path_str, TypeRamp::BODY_MEDIUM, TextColor::Secondary, TextOverflow::Ellipsis)
                        .width(Length::Fixed(224)),
                    button("picker_up", "Up", ButtonVariant::Secondary, (!path.is_empty()).then_some(PickerMsg::Up)),
                ],
            )
            .gap(8)
            .align(Align::Center)
            .padding(Edges::symmetric(14, 16));

            let list_node = if entries.is_empty() {
                empty_state("picker_empty", SvgIcon::Files, "No matching files", "Navigate to another folder or create a new file.", None)
            } else {
                let cols = vec![TableColumn::new("Name", Length::FILL), TableColumn::new("Size", Length::Fixed(90))];
                let rows: Vec<TableRow<PickerMsg>> = entries
                    .iter()
                    .enumerate()
                    .map(|(idx, r)| {
                        let name_cell = r.name.clone();
                        let size_cell = if r.is_dir { String::from("Folder") } else { format_size(r.size) };
                        TableRow {
                            id: ((idx as u64) + 1).into(),
                            icon: Some(if r.is_dir { SvgIcon::Files } else { SvgIcon::Text }),
                            cells: vec![name_cell, size_cell],
                            on_select: Some(PickerMsg::SelectRow(idx)),
                            on_activate: Some(PickerMsg::Confirm),
                        }
                    })
                    .collect();
                table("picker_table", cols, rows, selected.first().copied()).padding(Edges::symmetric(12, 4))
            };

            let mut footer_children: Vec<Node<PickerMsg>> = Vec::new();
            if is_save {
                footer_children.push(
                    text_field("picker_name", "File name", filename_input, Some(PickerMsg::NameChanged), Some(|_| PickerMsg::Confirm))
                        .width(Length::FILL),
                );
            } else if !status_msg.is_empty() {
                footer_children.push(label("picker_status", status_msg).width(Length::FILL));
            } else {
                footer_children.push(spacer("picker_fsp"));
            }
            let folder = selected.first().and_then(|&i| entries.get(i)).is_some_and(|e| e.is_dir);
            let can_confirm = if folder {
                true
            } else if is_save {
                valid_filename(filename_input)
            } else {
                !selected.is_empty() && selected.iter().all(|&i| entries.get(i).is_some_and(|e| !e.is_dir))
            };
            footer_children.push(button("picker_cancel", "Cancel", ButtonVariant::Secondary, Some(PickerMsg::Cancel)));
            footer_children.push(button(
                "picker_confirm",
                if is_save && !folder { "Save" } else { "Open" },
                ButtonVariant::Primary,
                can_confirm.then_some(PickerMsg::Confirm),
            ));

            let footer =
                row("picker_footer", footer_children).gap(8).align(Align::Center).justify(Justify::End).padding(Edges::symmetric(12, 16));

            column("picker_root", vec![header, divider("picker_d1"), list_node, divider("picker_d2"), footer]).fill()
        };

    let mut dirty = true;
    let mut pending_events = Vec::new();
    let mut tick_ns = 0u64;

    loop {
        let th = glass::palette(&Theme::with_accent(if dark { ThemeKind::DARK } else { ThemeKind::LIGHT }, accent));
        let mut root = build_tree(&path, &entries, &selected, &filename_input, &status_msg);
        if dirty {
            if let Some(mut canvas) = surface.scaled_canvas() {
                let damage = runtime.render(&mut canvas, &mut atlas, &th, false, title, true, &root);
                if !damage.is_empty() {
                    let _ = surface.push_a11y_tree(runtime.a11y());
                    surface.present(&[]);
                }
            }
            dirty = false;
        }

        let msg = match sys::recv(slots::EVENTS, Wait::Forever) {
            Ok(m) => m,
            Err(_) => return Err(PickerError::Cancelled),
        };
        if msg.badge & (silica_rt::END | sig_compositor_restart) != 0 {
            return Err(PickerError::Cancelled);
        }
        if msg.badge & SIG_PICKER_EVENTS == 0 {
            continue;
        }

        pending_events.clear();
        surface.poll_events(&mut pending_events);
        if surface.lost().is_some() {
            return Err(PickerError::Cancelled);
        }

        let mut do_confirm = false;
        for ev in pending_events.drain(..) {
            if let UiEvent::Configure { flags, .. } = ev {
                // Configure can replace both buffers even when size and theme are unchanged.
                runtime.invalidate();
                dark = (flags & CONFIGURE_DARK) != 0;
                dirty = true;
            }
            if let UiEvent::Close | UiEvent::Key { usage: 0x29, pressed: true, .. } = ev {
                return Err(PickerError::Cancelled);
            }
            // Process a burst of keys against the latest selection.
            if dirty {
                root = build_tree(&path, &entries, &selected, &filename_input, &status_msg);
            }
            let navigating = matches!(ev, UiEvent::Key { usage: 0x51 | 0x52, pressed: true, .. });
            if navigating && !entries.is_empty() {
                runtime.set_focused(Some(table_id));
            }
            tick_ns = tick_ns.saturating_add(50_000_000);
            let out = runtime.handle_event(ev, &root, tick_ns, || None);
            if out.redraw {
                dirty = true;
            }
            for act in out.messages {
                match act {
                    PickerMsg::Cancel => return Err(PickerError::Cancelled),
                    PickerMsg::Confirm => do_confirm = true,
                    PickerMsg::Up => {
                        if path.pop().is_some() {
                            selected.clear();
                            runtime.set_scroll_offset(table_id, 0);
                            entries = open_subdir(home_handle.cap(), &path, false, call_limit)
                                .map(|h| list_entries(h, &filters, call_limit))
                                .unwrap_or_default();
                            dirty = true;
                        }
                    }
                    PickerMsg::NameChanged(text) => {
                        selected.clear();
                        filename_input = text;
                        dirty = true;
                    }
                    PickerMsg::SelectRow(idx) => {
                        if let Some(row) = entries.get(idx).cloned() {
                            if navigating && let Some(layout) = runtime.layout().find(table_id) {
                                // The table uses a 30 px header and 36 px rows.
                                let height = layout.content_rect.h.saturating_sub(30);
                                let top = idx as u32 * 36;
                                let offset = runtime.scroll_offset(table_id).min(top).max((top + 36).saturating_sub(height));
                                runtime.set_scroll_offset(table_id, offset);
                            }
                            if is_save && !row.is_dir {
                                filename_input = row.name;
                            }
                            if is_multi && !navigating && !row.is_dir {
                                selected.retain(|&i| !entries[i].is_dir);
                                if let Some(pos) = selected.iter().position(|&s| s == idx) {
                                    selected.remove(pos);
                                } else if selected.len() < 4 {
                                    selected.push(idx);
                                }
                                dirty = true;
                            } else {
                                selected.clear();
                                selected.push(idx);
                                dirty = true;
                            }
                        }
                    }
                }
            }
            if do_confirm {
                break;
            }
        }

        if do_confirm {
            if let Some(folder) = selected.first().and_then(|&i| entries.get(i)).filter(|e| e.is_dir) {
                path.push(folder.name.clone());
                selected.clear();
                runtime.set_scroll_offset(table_id, 0);
                entries = open_subdir(home_handle.cap(), &path, false, call_limit)
                    .map(|h| list_entries(h, &filters, call_limit))
                    .unwrap_or_default();
                runtime.set_focused(Some(if is_save { name_id } else { table_id }));
                dirty = true;
                continue;
            }
            if is_save {
                if !valid_filename(&filename_input) {
                    status_msg = String::from("Enter a valid file name");
                    dirty = true;
                    continue;
                }
                let Some(dir_h) = open_subdir(home_handle.cap(), &path, true, call_limit) else {
                    return Err(PickerError::Unavailable);
                };
                let mut cur = dir::Client::<Channel, Handle>::from(Channel::owned_within(dir_h, call_limit));
                let file_h = match cur.open_file(&filename_input, FILE_RW_RIGHTS) {
                    Ok(r) => r.file,
                    Err(silica_idl_rt::CallError::Error(DirError::NotFound)) => {
                        cur.create_file(&filename_input).map_err(|_| PickerError::Unavailable)?.file
                    }
                    Err(_) => return Err(PickerError::Unavailable),
                };
                return Ok(PickedFiles { files: vec![(file_h, filename_input)] });
            } else {
                let mut chosen = Vec::new();
                let Some(dir_h) = open_subdir(home_handle.cap(), &path, false, call_limit) else {
                    return Err(PickerError::Unavailable);
                };
                let mut cur = dir::Client::<Channel, Handle>::from(Channel::owned_within(dir_h, call_limit));
                for &idx in &selected {
                    if let Some(row) = entries.get(idx)
                        && !row.is_dir
                        && let Ok(r) = cur.open_file(&row.name, FILE_RO_RIGHTS)
                    {
                        chosen.push((r.file, row.name.clone()));
                    }
                }
                if !chosen.is_empty() {
                    return Ok(PickedFiles { files: chosen });
                }
            }
        }
    }
}
