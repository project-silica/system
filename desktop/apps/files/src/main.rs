//! Silica OS M6 desktop **Files** application (`files`).
//!
//! Capability-scoped file browser and lightweight durable CoW document editor:
//! - Horizontal scope tabs (`Home Vault`, `Documents`, `USB Drive`) in a 68 px
//!   frosted-glass window header strip (`set_glass_regions([0, 0, w, 68])`).
//! - Live `silica.fs.Volumes` -> `silica.fs.Directory` -> `silica.fs.File`
//!   browsing, folder creation/deletion, and atomic save with explicit
//!   `File::sync()` + `Directory::sync()`.
//! - Focus-gated system clipboard (`clipboard_set` / `clipboard_get`), cursor
//!   shape sync (`set_cursor`), graceful mid-run capability revocation,
//!   full `silica.ui.A11y` endpoint, compositor restart reconnection, and
//!   strictly zero idle wakeups (`Wait::Forever`).
//!
//! Grants received from `sessiond` (`silica_rt::slots::FIRST_GRANT + n`):
//! - `0`: `silica.ui.Compositor` (`surface`)
//! - `1`: `silica.fs.Volumes` (`list+read+write`, gated via revocable `"Home Vault (RW)"` & `"Volumes"`)
//! - `2`: `silica.session.Manager` (`observe`)
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use files::{DEFAULT_HEIGHT, DEFAULT_WIDTH, FileEntry, FilesCommand, FilesState, HEADER_HEIGHT, MAX_DOC_BYTES};
use silica_idl_rt::{Array, CallError, CapList, Header, Status, TransportError, encode_error_reply, refusal, status_reply};
use silica_protocols::fs::directory::{self as dir, EntryKind, Error as DirError};
use silica_protocols::fs::file::{self, Error as FileError};
use silica_protocols::fs::volumes::{self, Format, State as VolState};
use silica_protocols::session::manager as session_mgr;
use silica_protocols::ui::a11y;
use silica_protocols::ui::compositor::{self, SurfaceRole};
use silica_protocols::ui::events::{RECORD_SIZE, UiEvent};
use silica_protocols::ui::surface::{self, Cursor, Rect as WireRect, Tile};
use silica_rt::ipc::{Channel, Handle, Listener, free_slot, release_slot};
use silica_rt::mem::{self, OwnedObject, SharedMemory};
use silica_rt::ring;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{ProcessInfo, println, slots};
use silica_ui::a11y::A11yTree;
use silica_ui::font::GlyphAtlas;
use silica_ui::gamma::{Canvas, Rect};
use silica_ui::tokens::ThemeKind;

silica_rt::main!(main);

/// Exact capability grant slots provided by `sessiond`.
const COMPOSITOR: Cap = Cap(slots::FIRST_GRANT);
const VOLUMES: Cap = Cap(slots::FIRST_GRANT + 1);
const SESSION: Cap = Cap(slots::FIRST_GRANT + 2);

/// Notification bitmasks on `slots::EVENTS` (`silica_rt::END` is bit 31).
const SIG_COMPOSITOR_RESTART: u64 = 1 << 0;
const SIG_SURFACE_EVENTS: u64 = 1 << 16;

/// Power-of-two capacity of the 4 KiB UI event ring (`64 + 128 * 16 = 2112 <= 4096`).
const UI_EVENT_RING_CAP: u32 = 128;

/// IPC timeout for desktop & storage calls so a stalled peer never hangs the UI indefinitely.
const CALL_LIMIT_NS: u64 = 2_000_000_000;

/// Directory rights bitmasks (`silica.fs.Directory` scopes: read=0, write=1, create=2, delete=3).
const DIR_RO_RIGHTS: u32 = 1 << 0;
const DIR_RW_RIGHTS: u32 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3);

/// File rights bitmasks (`silica.fs.File` scopes: read=0, write=1).
const FILE_RO_RIGHTS: u32 = 1 << 0;
const FILE_RW_RIGHTS: u32 = (1 << 0) | (1 << 1);

/// Chunk size for inline `File::read` / `File::write` calls (`<= 4096` protocol limit).
const FILE_CHUNK_BYTES: usize = 3584;

/// Maximum UTF-8 bytes accepted by `silica.ui.Surface::clipboard_set`.
const MAX_CLIPBOARD_BYTES: usize = 4096;

/// Upper surface resize clamp matching `silica-sdk` (`3840x2160`).
const MAX_SURFACE_W: u32 = 3840;
const MAX_SURFACE_H: u32 = 2160;

type VolumesClient = volumes::Client<Channel, Handle>;
type DirClient = dir::Client<Channel, Handle>;
type FileClient = file::Client<Channel, Handle>;

const fn call_rights() -> Rights {
    Rights(Rights::WRITE.0 | Rights::GRANT.0)
}

fn derive_handle(src: Cap, rights: Rights, badge: u64) -> Option<Handle> {
    let slot = free_slot()?;
    if sys::cap_derive(slots::SPACE, slot, src, rights, badge).is_err() {
        release_slot(slot);
        return None;
    }
    Some(Handle::new(Cap(slot)))
}

const fn tile_from_raw(raw: u32) -> Tile {
    match raw {
        2 => Tile::Left,
        3 => Tile::Right,
        4 => Tile::Maximized,
        5 => Tile::Minimized,
        _ => Tile::Floating,
    }
}

const fn is_maximized_or_tiled(tile: Tile) -> bool {
    matches!(tile, Tile::Left | Tile::Right | Tile::Maximized)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    &s[..cut]
}

fn format_label(fmt: Format, read_only: bool) -> &'static str {
    match (fmt, read_only) {
        (Format::Fat, false) => "FAT · RW",
        (Format::Fat, true) => "FAT · RO",
        (Format::Exfat, false) => "exFAT · RW",
        (Format::Exfat, true) => "exFAT · RO",
        (Format::Ext, _) => "ext4 · RO",
        (Format::Iso9660, _) => "ISO 9660 · RO",
        (Format::None, false) => "Silica CoW · RW",
        (Format::None, true) => "Read-only",
        (Format::Unknown(_), false) => "Volume · RW",
        (Format::Unknown(_), true) => "Volume · RO",
    }
}

fn format_is_readonly(fmt: Format) -> bool {
    matches!(fmt, Format::Ext | Format::Iso9660)
}

/// Active compositor surface and its client-owned pixel + event shared memory.
struct ActiveSurface {
    surface: surface::Client<Channel, Handle>,
    width: u32,
    height: u32,
    last_cursor: Cursor,
    pixels_mem: SharedMemory,
    _event_ring_mem: SharedMemory,
    events_consumer: ring::Consumer<RECORD_SIZE>,
    /// Intermediate revocable gate for the compositor's `silica.ui.A11y` endpoint handle.
    a11y_gate: Option<Handle>,
    render_buf: Vec<u32>,
}

impl Drop for ActiveSurface {
    fn drop(&mut self) {
        if let Some(gate) = self.a11y_gate.take() {
            let _ = gate.revoke();
        }
    }
}

/// Live Files desktop application runtime.
struct FilesApp {
    compositor: compositor::Client<Channel, Handle>,
    volumes: VolumesClient,
    session: session_mgr::Client<Channel, Handle>,
    a11y_ep: OwnedObject,
    surface: Option<ActiveSurface>,
    dir_stack: Vec<DirClient>,
    dir_read_only: bool,
    dir_volume_label: String,
    state: FilesState,
    atlas: GlyphAtlas,
    a11y: A11yTree,
    theme: ThemeKind,
    focused: bool,
    tile: Tile,
}

impl FilesApp {
    fn new(a11y_ep: OwnedObject, initial_dark: bool) -> Self {
        let mut session = session_mgr::Client::<Channel, Handle>::from(Channel::within(SESSION, CALL_LIMIT_NS));
        let dark = if initial_dark { true } else { session.status().map(|rep| rep.status.dark_theme).unwrap_or(false) };
        Self {
            compositor: compositor::Client::from(Channel::within(COMPOSITOR, CALL_LIMIT_NS)),
            volumes: VolumesClient::from(Channel::within(VOLUMES, CALL_LIMIT_NS)),
            session,
            a11y_ep,
            surface: None,
            dir_stack: Vec::new(),
            dir_read_only: true,
            dir_volume_label: String::from("No mounted data volume"),
            state: FilesState::new(),
            atlas: GlyphAtlas::new(),
            a11y: A11yTree::new(),
            theme: if dark { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz },
            focused: true,
            tile: Tile::Floating,
        }
    }

    /// Handle mid-run capability revocation cleanly without panicking.
    fn on_revoked(&mut self) {
        self.dir_stack.clear();
        self.dir_read_only = true;
        self.dir_volume_label = String::from("Access Revoked");
        self.state.set_revoked(true);
    }

    /// Connect to `Compositor`, create the `640x480` `"Files"` surface, declare the `68 px`
    /// optical glass header region, attach pixel & event buffers + `A11y` endpoint, and paint.
    fn connect_surface(&mut self) {
        self.surface = None;
        let _ = mem::trim();

        let (mut w, mut h) = (DEFAULT_WIDTH, DEFAULT_HEIGHT);
        let Ok(created) = self.compositor.create_surface("Files", "files", SurfaceRole::Normal, w, h) else {
            return;
        };
        let mut surface = surface::Client::<Channel, Handle>::from(Channel::owned_within(created.surface, CALL_LIMIT_NS));

        let Ok(event_ring_mem) = SharedMemory::new(12) else {
            return;
        };
        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        let Some(ring_cap) = derive_handle(event_ring_mem.frame(), rw, 0) else {
            return;
        };
        let Some(ev_note) = derive_handle(slots::EVENTS, Rights::WRITE, SIG_SURFACE_EVENTS) else {
            return;
        };
        if let Ok(att) = surface.attach_events(ring_cap, ev_note) {
            let _ = surface.ack_configure(att.configure.serial);
            self.focused = att.configure.focused;
            self.theme = if att.configure.dark_theme { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz };
            self.tile = att.configure.tile;
            self.state.set_maximized_or_tiled(is_maximized_or_tiled(self.tile));
            if att.configure.width >= 240 && att.configure.height >= 200 {
                let (cw, ch) = clamp_surface_dims(att.configure.width, att.configure.height, 0);
                w = cw;
                h = ch;
            }
        }

        let Some((pixels_mem, render_buf)) = alloc_pixel_buffers(w, h) else {
            return;
        };
        let Some(ro_pixels) = derive_handle(pixels_mem.frame(), Rights::READ, 0) else {
            return;
        };
        if surface.attach(ro_pixels, w, h, w).is_err() {
            return;
        }

        let glass = [WireRect { x: 0, y: 0, width: w, height: HEADER_HEIGHT.min(h) }];
        let _ = surface.set_glass_regions(Array::new(&glass));

        let Some(mut events_consumer) = ring::Consumer::<RECORD_SIZE>::new(event_ring_mem.shared(), UI_EVENT_RING_CAP) else {
            return;
        };
        let _ = events_consumer.sleep();

        let a11y_gate = derive_handle(self.a11y_ep.cap(), call_rights(), 0);
        if let Some(ref gate) = a11y_gate
            && let Some(a11y_cap) = derive_handle(gate.cap(), call_rights(), 0)
        {
            let _ = surface.set_a11y(a11y_cap);
        }

        self.surface = Some(ActiveSurface {
            surface,
            width: w,
            height: h,
            last_cursor: Cursor::Default,
            pixels_mem,
            _event_ring_mem: event_ring_mem,
            events_consumer,
            a11y_gate,
            render_buf,
        });
        self.render_and_commit();
    }

    /// Resize the surface pixel buffers safely without shrinking `render_buf` before `attach`
    /// succeeds, eliminating buffer-size mismatch panics.
    fn resize_surface(&mut self, req_w: u32, req_h: u32) {
        let Some(active) = self.surface.as_mut() else {
            return;
        };
        let cur_shm_bytes = active.pixels_mem.shared().len() as u64;
        let current_bytes = cur_shm_bytes.saturating_add((active.render_buf.len() as u64).saturating_mul(4));
        let (w, h) = clamp_surface_dims(req_w, req_h, current_bytes);
        if w == active.width && h == active.height {
            return;
        }

        let Some(new_px_count) = (w as usize).checked_mul(h as usize) else {
            return;
        };
        let Some(byte_len) = new_px_count.checked_mul(4) else {
            return;
        };
        let need_bits = byte_len.next_power_of_two().trailing_zeros().max(12) as u8;
        let need_shm_bytes = 1u64 << need_bits;
        let old_px = (active.width as usize).saturating_mul(active.height as usize);

        if need_shm_bytes <= cur_shm_bytes {
            // Existing SHM already fits: attach FIRST before resizing render_buf!
            let Some(ro_pixels) = derive_handle(active.pixels_mem.frame(), Rights::READ, 0) else {
                return;
            };
            if active.surface.attach(ro_pixels, w, h, w).is_err() {
                return;
            }
            if new_px_count > active.render_buf.len() {
                #[allow(clippy::slow_vector_initialization)]
                let mut next_buf = Vec::new();
                if next_buf.try_reserve_exact(new_px_count).is_ok() {
                    next_buf.resize(new_px_count, 0u32);
                    active.render_buf = next_buf;
                } else {
                    active.render_buf = Vec::new();
                    let _ = mem::trim();
                    if active.render_buf.try_reserve_exact(new_px_count).is_err() {
                        if active.render_buf.try_reserve_exact(old_px).is_ok() {
                            active.render_buf.resize(old_px, 0u32);
                        }
                        if let Some(old_ro) = derive_handle(active.pixels_mem.frame(), Rights::READ, 0) {
                            let _ = active.surface.attach(old_ro, active.width, active.height, active.width);
                        }
                        return;
                    }
                    active.render_buf.resize(new_px_count, 0u32);
                }
            } else {
                active.render_buf.truncate(new_px_count);
            }
        } else {
            // Need larger SHM: keep old SHM intact until `attach` succeeds.
            let mut new_mem = match SharedMemory::new(need_bits) {
                Ok(m) => m,
                Err(_) => {
                    active.render_buf = Vec::new();
                    let _ = mem::trim();
                    match SharedMemory::new(need_bits) {
                        Ok(m) => m,
                        Err(_) => {
                            if active.render_buf.try_reserve_exact(old_px).is_ok() {
                                active.render_buf.resize(old_px, 0u32);
                            }
                            return;
                        }
                    }
                }
            };
            let Some(ro_pixels) = derive_handle(new_mem.frame(), Rights::READ, 0) else {
                drop(new_mem);
                if active.render_buf.len() < old_px && active.render_buf.try_reserve_exact(old_px).is_ok() {
                    active.render_buf.resize(old_px, 0u32);
                }
                return;
            };
            if active.surface.attach(ro_pixels, w, h, w).is_err() {
                drop(new_mem);
                if active.render_buf.len() < old_px && active.render_buf.try_reserve_exact(old_px).is_ok() {
                    active.render_buf.resize(old_px, 0u32);
                }
                return;
            }
            core::mem::swap(&mut active.pixels_mem, &mut new_mem);
            drop(new_mem);
            let _ = mem::trim();

            if active.render_buf.len() != new_px_count {
                active.render_buf = Vec::new();
                let _ = mem::trim();
                if active.render_buf.try_reserve_exact(new_px_count).is_err() {
                    if active.render_buf.try_reserve_exact(old_px).is_ok() {
                        active.render_buf.resize(old_px, 0u32);
                    }
                    if let Some(old_ro) = derive_handle(active.pixels_mem.frame(), Rights::READ, 0) {
                        let _ = active.surface.attach(old_ro, active.width, active.height, active.width);
                    }
                    return;
                }
                active.render_buf.resize(new_px_count, 0u32);
            }
        }

        let glass = [WireRect { x: 0, y: 0, width: w, height: HEADER_HEIGHT.min(h) }];
        let _ = active.surface.set_glass_regions(Array::new(&glass));
        active.width = w;
        active.height = h;
    }

    /// Push cursor shape update to compositor only when it changed.
    fn sync_cursor(&mut self) {
        let desired = self.state.desired_cursor();
        if let Some(active) = self.surface.as_mut()
            && active.last_cursor != desired
            && active.surface.set_cursor(desired).is_ok()
        {
            active.last_cursor = desired;
        }
    }

    /// Render the UI into the client pixel buffer and commit damage to the compositor.
    fn render_and_commit(&mut self) {
        let mut peer_gone = false;
        if let Some(active) = self.surface.as_mut() {
            let need_px = (active.width as usize).saturating_mul(active.height as usize);
            if active.render_buf.len() < need_px {
                return;
            }
            let mut canvas = Canvas::new(&mut active.render_buf, active.width, active.height, active.width);
            self.state.render(&mut canvas, &mut self.atlas, self.theme, self.focused, &mut self.a11y);
            let full = Rect::new(0, 0, active.width, active.height);
            canvas.copy_to_mmio(&active.pixels_mem.shared(), active.width, full);

            let damage = [WireRect { x: 0, y: 0, width: active.width, height: active.height }];
            if let Err(CallError::Transport(TransportError::PeerGone | TransportError::Revoked)) =
                active.surface.commit(Array::new(&damage), None, 0)
            {
                peer_gone = true;
            }
        }
        if peer_gone {
            self.surface = None;
        }
    }

    /// Discover mounted volumes via `silica.fs.Volumes::list()` and open the matching volume
    /// for `tab_idx` (`0` Home Vault, `1` Documents, `2` USB Drive).
    fn mount_tab_volume(&mut self, tab_idx: usize) {
        self.dir_stack.clear();
        self.state.clear_path();
        if self.state.is_revoked() {
            return;
        }

        let listed: Vec<(u32, bool, VolState, Format)> = match self.volumes.list() {
            Ok(rep) => rep.volumes.iter().map(|v| (v.device, v.whole, v.state, v.format)).collect(),
            Err(CallError::Transport(TransportError::Revoked)) => {
                self.on_revoked();
                return;
            }
            Err(_) => {
                self.dir_read_only = true;
                self.dir_volume_label =
                    if tab_idx == 2 { String::from("No USB drive connected") } else { String::from("No mounted data volume") };
                self.state.set_entries(Vec::new(), false, true, self.dir_volume_label.clone());
                return;
            }
        };

        let candidates: Vec<(u32, bool, VolState, Format)> =
            listed.into_iter().filter(|(_, _, st, _)| matches!(st, VolState::Mounted | VolState::Mounting)).collect();

        if candidates.is_empty() {
            self.dir_read_only = true;
            self.dir_volume_label =
                if tab_idx == 2 { String::from("No USB drive connected") } else { String::from("No mounted data volume") };
            self.state.set_entries(Vec::new(), false, true, self.dir_volume_label.clone());
            return;
        }

        let chosen = match tab_idx {
            // USB Drive tab: ONLY match removable FAT/exFAT or a secondary mounted volume.
            // NEVER silently fall back to candidates.first() (Home Vault)!
            2 => candidates.iter().find(|(_, _, _, fmt)| matches!(fmt, Format::Fat | Format::Exfat)).or_else(|| candidates.get(1)).copied(),
            // Home Vault & Documents tabs: prefer primary writable volume.
            _ => candidates.iter().find(|(_, _, _, fmt)| !format_is_readonly(*fmt)).or_else(|| candidates.first()).copied(),
        };

        let Some((device, whole, _, fmt)) = chosen else {
            self.dir_read_only = true;
            self.dir_volume_label =
                if tab_idx == 2 { String::from("No USB drive connected") } else { String::from("No mounted data volume") };
            self.state.set_entries(Vec::new(), false, true, self.dir_volume_label.clone());
            return;
        };

        let mut read_only = format_is_readonly(fmt);
        let req_rights = if read_only { DIR_RO_RIGHTS } else { DIR_RW_RIGHTS };
        let opened = match self.volumes.open(device, whole, req_rights) {
            Ok(rep) => Ok(rep.root),
            Err(CallError::Transport(TransportError::Revoked)) => {
                self.on_revoked();
                return;
            }
            Err(CallError::Transport(TransportError::PermissionDenied)) if !read_only => {
                read_only = true;
                match self.volumes.open(device, whole, DIR_RO_RIGHTS) {
                    Ok(rep) => Ok(rep.root),
                    Err(CallError::Transport(TransportError::Revoked)) => {
                        self.on_revoked();
                        return;
                    }
                    Err(_) => Err(()),
                }
            }
            Err(_) => Err(()),
        };

        let Ok(root_handle) = opened else {
            self.dir_read_only = true;
            self.dir_volume_label = String::from("No mounted data volume");
            self.state.set_entries(Vec::new(), false, true, self.dir_volume_label.clone());
            return;
        };

        let mut root_dir = DirClient::from(Channel::owned_within(root_handle, CALL_LIMIT_NS));
        self.dir_read_only = read_only;
        self.dir_volume_label = String::from(format_label(fmt, read_only));

        // On the "Documents" tab, enter `Documents` / `documents` and sync `path_segments` with `dir_stack`.
        // If missing, do NOT silently duplicate Home Vault entries under the Documents tab!
        if tab_idx == 1 {
            let sub_rights = if read_only { DIR_RO_RIGHTS } else { DIR_RW_RIGHTS };
            let sub = match root_dir.open_dir("Documents", sub_rights) {
                Ok(rep) => Ok(("Documents", rep.dir)),
                Err(CallError::Transport(TransportError::Revoked)) => {
                    self.on_revoked();
                    return;
                }
                Err(_) => match root_dir.open_dir("documents", sub_rights) {
                    Ok(rep) => Ok(("documents", rep.dir)),
                    Err(CallError::Transport(TransportError::Revoked)) => {
                        self.on_revoked();
                        return;
                    }
                    Err(_) => Err(()),
                },
            };
            match sub {
                Ok((sub_name, sub_ep)) => {
                    self.dir_stack.push(root_dir);
                    self.dir_stack.push(DirClient::from(Channel::owned_within(sub_ep, CALL_LIMIT_NS)));
                    self.state.push_dir(sub_name);
                    self.refresh_active_dir();
                }
                Err(()) => {
                    self.state.set_entries(Vec::new(), true, read_only, self.dir_volume_label.clone());
                    self.state.set_notice(Some(String::from("No Documents folder found on volume")));
                }
            }
            return;
        }

        self.dir_stack.push(root_dir);
        self.refresh_active_dir();
    }

    /// Enumerate entries in the active `silica.fs.Directory` via paginated `Directory::entries()`.
    fn refresh_active_dir(&mut self) {
        if self.state.is_revoked() {
            return;
        }
        let Some(active_dir) = self.dir_stack.last_mut() else {
            self.mount_tab_volume(self.state.active_tab());
            return;
        };

        let mut entries = Vec::new();
        let mut cursor = 0u64;
        for _ in 0..64 {
            match active_dir.entries(cursor) {
                Ok(page) => {
                    for e in page.entries.iter() {
                        entries.push(FileEntry::new(
                            e.name,
                            e.kind == EntryKind::Directory,
                            e.size,
                            if self.dir_read_only { "Read-only" } else { "Synced" },
                        ));
                    }
                    if page.next == 0 || page.next == cursor {
                        break;
                    }
                    cursor = page.next;
                }
                Err(CallError::Transport(TransportError::Revoked)) => {
                    self.on_revoked();
                    return;
                }
                Err(CallError::Error(DirError::NoVolume)) => {
                    self.dir_stack.clear();
                    self.dir_read_only = true;
                    self.dir_volume_label = String::from("No mounted data volume");
                    self.state.set_entries(Vec::new(), false, true, self.dir_volume_label.clone());
                    return;
                }
                Err(_) => {
                    self.state.set_notice(Some(String::from("Unable to read directory")));
                    return;
                }
            }
        }

        self.state.set_entries(entries, true, self.dir_read_only, self.dir_volume_label.clone());
    }

    /// Descend into subdirectory `name` on the active volume.
    fn open_subdir(&mut self, name: &str) {
        if self.state.is_revoked() {
            return;
        }
        let rights = if self.dir_read_only { DIR_RO_RIGHTS } else { DIR_RW_RIGHTS };
        let Some(active_dir) = self.dir_stack.last_mut() else {
            return;
        };
        match active_dir.open_dir(name, rights) {
            Ok(rep) => {
                self.dir_stack.push(DirClient::from(Channel::owned_within(rep.dir, CALL_LIMIT_NS)));
                self.state.push_dir(name);
                self.refresh_active_dir();
            }
            Err(CallError::Transport(TransportError::Revoked)) => {
                self.on_revoked();
            }
            Err(_) => {
                self.state.set_notice(Some(format!("Could not open folder '{name}'")));
            }
        }
    }

    /// Return to the parent directory on the active volume.
    fn navigate_up(&mut self) {
        if self.dir_stack.len() > 1 {
            self.dir_stack.pop();
            self.state.pop_dir();
            self.refresh_active_dir();
        }
    }

    /// Create a new subdirectory `name` and durably sync the parent directory.
    fn create_subdir(&mut self, name: &str) {
        if self.state.is_revoked() {
            return;
        }
        let Some(active_dir) = self.dir_stack.last_mut() else {
            self.state.set_notice(Some(String::from("No mounted data volume")));
            return;
        };
        if self.dir_read_only {
            self.state.set_notice(Some(String::from("Volume is read-only")));
            return;
        }
        match active_dir.create_dir(name) {
            Ok(_) => {
                let _ = active_dir.sync();
                self.refresh_active_dir();
            }
            Err(CallError::Transport(TransportError::Revoked)) => self.on_revoked(),
            Err(CallError::Error(DirError::ReadOnly)) | Err(CallError::Transport(TransportError::PermissionDenied)) => {
                self.dir_read_only = true;
                self.state.set_notice(Some(String::from("Volume is read-only")));
            }
            Err(_) => self.state.set_notice(Some(format!("Could not create folder '{name}'"))),
        }
    }

    /// Remove a file or empty directory `name` and durably sync the parent directory.
    fn delete_entry(&mut self, name: &str) {
        if self.state.is_revoked() {
            return;
        }
        let Some(active_dir) = self.dir_stack.last_mut() else {
            self.state.set_notice(Some(String::from("No mounted data volume")));
            return;
        };
        if self.dir_read_only {
            self.state.set_notice(Some(String::from("Volume is read-only")));
            return;
        }
        match active_dir.unlink(name) {
            Ok(_) => {
                let _ = active_dir.sync();
                self.refresh_active_dir();
            }
            Err(CallError::Transport(TransportError::Revoked)) => self.on_revoked(),
            Err(CallError::Error(DirError::NotEmpty)) => {
                self.state.set_notice(Some(format!("Cannot delete '{name}': folder is not empty")));
            }
            Err(CallError::Error(DirError::ReadOnly)) | Err(CallError::Transport(TransportError::PermissionDenied)) => {
                self.dir_read_only = true;
                self.state.set_notice(Some(String::from("Volume is read-only")));
            }
            Err(_) => self.state.set_notice(Some(format!("Could not delete '{name}'"))),
        }
    }

    /// Load a text file from the active directory into the built-in lightweight document editor.
    /// Files exceeding `MAX_DOC_BYTES` or containing NUL bytes open read-only to prevent silent corruption.
    fn load_file(&mut self, name: &str) {
        if self.state.is_revoked() {
            return;
        }
        let Some(active_dir) = self.dir_stack.last_mut() else {
            self.state.open_editor(name, "");
            return;
        };

        let mut f = match active_dir.open_file(name, FILE_RO_RIGHTS) {
            Ok(rep) => FileClient::from(Channel::owned_within(rep.file, CALL_LIMIT_NS)),
            Err(CallError::Transport(TransportError::Revoked)) => {
                self.on_revoked();
                return;
            }
            Err(_) => {
                self.state.set_notice(Some(format!("Could not open '{name}'")));
                return;
            }
        };

        let (file_size, mut truncated) = match f.stat() {
            Ok(rep) => {
                let sz = rep.stat.size;
                (usize::try_from(sz).unwrap_or(MAX_DOC_BYTES).min(MAX_DOC_BYTES), sz > MAX_DOC_BYTES as u64)
            }
            Err(CallError::Transport(TransportError::Revoked)) => {
                self.on_revoked();
                return;
            }
            Err(_) => (MAX_DOC_BYTES, false),
        };

        let mut bytes = Vec::with_capacity(file_size.min(4096));
        while bytes.len() < file_size {
            let want = FILE_CHUNK_BYTES.min(file_size - bytes.len()) as u32;
            match f.read(bytes.len() as u64, want) {
                Ok(rep) => {
                    if rep.data.is_empty() {
                        break;
                    }
                    bytes.extend_from_slice(rep.data);
                }
                Err(CallError::Transport(TransportError::Revoked)) => {
                    self.on_revoked();
                    return;
                }
                Err(_) => {
                    self.state.set_notice(Some(format!("Read error on '{name}'")));
                    return;
                }
            }
        }

        // If `stat()` was unavailable and we filled MAX_DOC_BYTES, probe 1 extra byte to catch truncation.
        if !truncated
            && bytes.len() == MAX_DOC_BYTES
            && let Ok(probe) = f.read(MAX_DOC_BYTES as u64, 1)
            && !probe.data.is_empty()
        {
            truncated = true;
        }

        let has_nul = bytes.contains(&0);
        if has_nul {
            let text: String = String::from_utf8_lossy(&bytes).chars().map(|c| if c == '\0' { '\u{FFFD}' } else { c }).collect();
            self.state.open_editor_read_only(name, text, "Read-only: binary file (contains NUL bytes)");
        } else if truncated {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            self.state.open_editor_read_only(
                name,
                text,
                format!("Read-only: file exceeds {} KiB editor limit (truncated preview)", MAX_DOC_BYTES / 1024),
            );
        } else if self.dir_read_only {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            self.state.open_editor_read_only(name, text, "Read-only: mounted volume is read-only");
        } else {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            self.state.open_editor(name, text);
        }
    }

    /// Write `content` atomically to `name` in the active mounted `Directory`, explicitly calling
    /// **`File::sync()`** AND **`Directory::sync()`** so every byte survives forced power-off.
    fn save_document(&mut self, name: &str, content: &str) {
        if self.state.is_revoked() {
            return;
        }
        let Some(active_dir) = self.dir_stack.last_mut() else {
            self.state.set_notice(Some(String::from("No mounted data volume — draft kept in memory")));
            return;
        };
        if self.dir_read_only {
            self.state.set_notice(Some(String::from("Volume is read-only")));
            return;
        }

        let data = content.as_bytes();

        // Preferred crash-safe CoW path: write temp file -> File::sync() -> Directory::rename() -> Directory::sync().
        let atomic_res = save_via_atomic_rename(active_dir, name, data);
        let final_res = match atomic_res {
            SaveOutcome::Synced => SaveOutcome::Synced,
            SaveOutcome::Revoked => SaveOutcome::Revoked,
            SaveOutcome::ReadOnly => SaveOutcome::ReadOnly,
            SaveOutcome::RetryDirect => save_direct_and_sync(active_dir, name, data),
            SaveOutcome::Failed(msg) => SaveOutcome::Failed(msg),
        };

        match final_res {
            SaveOutcome::Synced => {
                self.state.mark_saved();
                self.refresh_active_dir();
            }
            SaveOutcome::Revoked => {
                self.on_revoked();
            }
            SaveOutcome::ReadOnly => {
                self.dir_read_only = true;
                self.state.set_notice(Some(String::from("Volume is read-only")));
            }
            SaveOutcome::RetryDirect | SaveOutcome::Failed(_) => {
                self.state.set_notice(Some(String::from("Save failed (storage I/O error)")));
            }
        }
    }

    /// Execute one command produced by `FilesState` input or A11y dispatch.
    fn execute_command(&mut self, cmd: FilesCommand) {
        match cmd {
            FilesCommand::None => {}
            FilesCommand::SwitchTab(idx) => {
                self.mount_tab_volume(idx);
            }
            FilesCommand::OpenDir(name) => {
                self.open_subdir(&name);
            }
            FilesCommand::NavigateUp => {
                self.navigate_up();
            }
            FilesCommand::LoadFile(name) => {
                self.load_file(&name);
            }
            FilesCommand::SaveDocument { name, content } => {
                self.save_document(&name, &content);
            }
            FilesCommand::CreateDir(name) => {
                self.create_subdir(&name);
            }
            FilesCommand::DeleteEntry(name) => {
                self.delete_entry(&name);
            }
            FilesCommand::ClipboardSet(text) => {
                if let Some(active) = self.surface.as_mut() {
                    let clip = truncate_utf8(&text, MAX_CLIPBOARD_BYTES);
                    let _ = active.surface.clipboard_set(clip);
                }
            }
            FilesCommand::ClipboardGet => {
                let pasted = if let Some(active) = self.surface.as_mut() {
                    active.surface.clipboard_get().ok().map(|rep| String::from(rep.text))
                } else {
                    None
                };
                if let Some(text) = pasted {
                    let _ = self.state.paste_text(&text);
                }
            }
            FilesCommand::Refresh => {
                if self.dir_stack.is_empty() {
                    self.mount_tab_volume(self.state.active_tab());
                } else {
                    self.refresh_active_dir();
                }
            }
            FilesCommand::WindowMinimize => {
                self.tile = Tile::Minimized;
                if let Some(active) = self.surface.as_mut() {
                    let _ = active.surface.request_action(Tile::Minimized, false);
                }
            }
            FilesCommand::WindowTile => {
                let next = match self.tile {
                    Tile::Floating | Tile::Minimized => Tile::Left,
                    Tile::Left => Tile::Right,
                    Tile::Right | Tile::Maximized | Tile::Unknown(_) => Tile::Floating,
                };
                self.tile = next;
                self.state.set_maximized_or_tiled(is_maximized_or_tiled(next));
                if let Some(active) = self.surface.as_mut() {
                    let _ = active.surface.request_action(next, false);
                }
            }
            FilesCommand::WindowExpand => {
                let next = if self.tile == Tile::Maximized { Tile::Floating } else { Tile::Maximized };
                self.tile = next;
                self.state.set_maximized_or_tiled(is_maximized_or_tiled(next));
                if let Some(active) = self.surface.as_mut() {
                    let _ = active.surface.request_action(next, false);
                }
            }
            FilesCommand::WindowClose => {
                if let Some(active) = self.surface.as_mut() {
                    let _ = active.surface.request_action(self.tile, true);
                }
                self.shutdown();
            }
        }
    }

    /// Drain all queued input/configure events from the 4 KiB shared event ring.
    fn handle_surface_events(&mut self) {
        let mut events = Vec::new();
        if let Some(active) = self.surface.as_mut() {
            loop {
                match active.events_consumer.pop() {
                    Ok(Some(raw)) => {
                        if let Some(ev) = UiEvent::decode(&raw) {
                            events.push(ev);
                        }
                    }
                    Ok(None) => {
                        if active.events_consumer.sleep() {
                            break;
                        }
                    }
                    Err(_) => {
                        active.events_consumer.skip();
                    }
                }
            }
        }

        let now_ns = silica_rt::clock().now();
        let mut needs_redraw = false;
        for ev in events {
            match ev {
                UiEvent::Focus { focused } => {
                    if self.focused != focused {
                        self.focused = focused;
                        needs_redraw = true;
                    }
                    let (dirty, cmd) = self.state.handle_event_at(ev, now_ns);
                    needs_redraw |= dirty;
                    if cmd != FilesCommand::None {
                        self.execute_command(cmd);
                        needs_redraw = true;
                    }
                }
                UiEvent::Theme { dark } => {
                    let next = if dark { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz };
                    if self.theme != next {
                        self.theme = next;
                        needs_redraw = true;
                    }
                }
                UiEvent::Configure { width, height, flags } => {
                    let next_focus = (flags & 1) != 0;
                    let next_theme = if (flags & 2) != 0 { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz };
                    let next_tile = tile_from_raw((flags >> 2) & 0x7);
                    self.focused = next_focus;
                    self.theme = next_theme;
                    self.tile = next_tile;
                    self.state.set_maximized_or_tiled(is_maximized_or_tiled(next_tile));
                    if width >= 240 && height >= 200 {
                        self.resize_surface(width, height);
                    }
                    needs_redraw = true;
                }
                UiEvent::Close => {
                    self.execute_command(FilesCommand::WindowClose);
                }
                other => {
                    let (dirty, cmd) = self.state.handle_event_at(other, now_ns);
                    if dirty {
                        needs_redraw = true;
                    }
                    if cmd != FilesCommand::None {
                        self.execute_command(cmd);
                        needs_redraw = true;
                    }
                }
            }
        }

        self.sync_cursor();

        if needs_redraw {
            self.render_and_commit();
        }
    }

    /// Answer incoming `silica.ui.A11y` `snapshot` and `perform` requests on `a11y_ep`.
    fn answer_a11y(&mut self, request: &[u8], caps: CapList<Handle>, reply: &mut [u8], reply_caps: &mut CapList<Handle>) -> usize {
        let ordinal = match Header::decode(request) {
            Ok(h) if !h.reply => h.ordinal,
            _ => return status_reply(reply, reply_caps, 0, a11y::VERSION, Status::MalformedRequest),
        };
        match ordinal {
            1 => {
                let req = match a11y::SnapshotRequest::decode_message(request, caps) {
                    Ok(r) => r,
                    Err(e) => return status_reply(reply, reply_caps, 1, a11y::VERSION, refusal(e)),
                };
                let (page, total, generation) = self.a11y.snapshot_page(req.start_index, 3200);
                let wire_nodes: Vec<a11y::Node<'_>> = page.iter().map(|n| n.to_wire()).collect();
                let rep = a11y::SnapshotReply { nodes: Array::new(&wire_nodes), total, generation };
                match rep.encode_message(reply, reply_caps) {
                    Ok(n) => n,
                    Err(_) => status_reply(reply, reply_caps, 1, a11y::VERSION, Status::ReplyTooLarge),
                }
            }
            2 => {
                let req = match a11y::PerformRequest::decode_message(request, caps) {
                    Ok(r) => r,
                    Err(e) => return status_reply(reply, reply_caps, 2, a11y::VERSION, refusal(e)),
                };
                let (res, pending_cmd, redraw) = match self.state.perform_a11y_action(&mut self.a11y, req.node_id, req.action) {
                    Ok((dirty, cmd)) => (Ok(a11y::PerformReply {}), cmd, dirty),
                    Err(err) => (Err(err), FilesCommand::None, false),
                };
                let n = match res {
                    Ok(rep) => rep.encode_message(reply, reply_caps),
                    Err(err) => encode_error_reply(reply, reply_caps, 2, a11y::VERSION, &err),
                }
                .unwrap_or_else(|_| status_reply(reply, reply_caps, 2, a11y::VERSION, Status::ReplyTooLarge));

                if pending_cmd != FilesCommand::None {
                    self.execute_command(pending_cmd);
                    self.render_and_commit();
                } else if redraw {
                    self.render_and_commit();
                }
                n
            }
            _ => status_reply(reply, reply_caps, ordinal, a11y::VERSION, Status::UnknownMethod),
        }
    }

    /// Clean shutdown on `silica_rt::END` or window close.
    fn shutdown(&mut self) -> ! {
        self.surface = None;
        self.dir_stack.clear();
        let _ = &self.session;
        silica_rt::exit(0)
    }
}

enum SaveOutcome {
    Synced,
    Revoked,
    ReadOnly,
    RetryDirect,
    Failed(&'static str),
}

fn write_all_and_sync(f: &mut FileClient, data: &[u8]) -> SaveOutcome {
    let mut off = 0usize;
    while off < data.len() {
        let end = (off + FILE_CHUNK_BYTES).min(data.len());
        match f.write(off as u64, &data[off..end]) {
            Ok(rep) => {
                let wrote = rep.written as usize;
                if wrote == 0 {
                    return SaveOutcome::Failed("file write made no progress");
                }
                off = off.saturating_add(wrote);
            }
            Err(CallError::Transport(TransportError::Revoked)) => return SaveOutcome::Revoked,
            Err(CallError::Error(FileError::ReadOnly)) | Err(CallError::Transport(TransportError::PermissionDenied)) => {
                return SaveOutcome::ReadOnly;
            }
            Err(_) => return SaveOutcome::Failed("file write failed"),
        }
    }
    match f.sync() {
        Ok(_) => SaveOutcome::Synced,
        Err(CallError::Transport(TransportError::Revoked)) => SaveOutcome::Revoked,
        Err(CallError::Error(FileError::ReadOnly)) | Err(CallError::Transport(TransportError::PermissionDenied)) => SaveOutcome::ReadOnly,
        Err(_) => SaveOutcome::Failed("file sync failed"),
    }
}

fn save_via_atomic_rename(dir: &mut DirClient, name: &str, data: &[u8]) -> SaveOutcome {
    let tmp_name = format!(".{name}.tmp");
    if tmp_name.len() > 255 {
        return SaveOutcome::RetryDirect;
    }
    match dir.unlink(&tmp_name) {
        Ok(_) | Err(CallError::Error(DirError::NotFound)) => {}
        Err(CallError::Transport(TransportError::Revoked)) => return SaveOutcome::Revoked,
        Err(CallError::Error(DirError::ReadOnly)) => return SaveOutcome::ReadOnly,
        Err(_) => return SaveOutcome::RetryDirect,
    }
    let mut tmp_file = match dir.create_file(&tmp_name) {
        Ok(rep) => FileClient::from(Channel::owned_within(rep.file, CALL_LIMIT_NS)),
        Err(CallError::Transport(TransportError::Revoked)) => return SaveOutcome::Revoked,
        Err(CallError::Error(DirError::ReadOnly)) => return SaveOutcome::ReadOnly,
        Err(_) => return SaveOutcome::RetryDirect,
    };
    match write_all_and_sync(&mut tmp_file, data) {
        SaveOutcome::Synced => {}
        other => {
            let _ = dir.unlink(&tmp_name);
            return other;
        }
    }
    drop(tmp_file);
    match dir.rename(&tmp_name, name) {
        Ok(_) => {}
        Err(CallError::Transport(TransportError::Revoked)) => return SaveOutcome::Revoked,
        Err(CallError::Error(DirError::ReadOnly)) => return SaveOutcome::ReadOnly,
        Err(_) => {
            let _ = dir.unlink(&tmp_name);
            return SaveOutcome::RetryDirect;
        }
    }
    match dir.sync() {
        Ok(_) => SaveOutcome::Synced,
        Err(CallError::Transport(TransportError::Revoked)) => SaveOutcome::Revoked,
        Err(CallError::Error(DirError::ReadOnly)) | Err(CallError::Transport(TransportError::PermissionDenied)) => SaveOutcome::ReadOnly,
        Err(_) => SaveOutcome::Failed("directory sync failed"),
    }
}

fn save_direct_and_sync(dir: &mut DirClient, name: &str, data: &[u8]) -> SaveOutcome {
    let mut f = match dir.open_file(name, FILE_RW_RIGHTS) {
        Ok(rep) => FileClient::from(Channel::owned_within(rep.file, CALL_LIMIT_NS)),
        Err(CallError::Error(DirError::NotFound)) => match dir.create_file(name) {
            Ok(rep) => FileClient::from(Channel::owned_within(rep.file, CALL_LIMIT_NS)),
            Err(CallError::Transport(TransportError::Revoked)) => return SaveOutcome::Revoked,
            Err(CallError::Error(DirError::ReadOnly)) | Err(CallError::Transport(TransportError::PermissionDenied)) => {
                return SaveOutcome::ReadOnly;
            }
            Err(_) => return SaveOutcome::Failed("create_file failed"),
        },
        Err(CallError::Transport(TransportError::Revoked)) => return SaveOutcome::Revoked,
        Err(CallError::Error(DirError::ReadOnly)) | Err(CallError::Transport(TransportError::PermissionDenied)) => {
            return SaveOutcome::ReadOnly;
        }
        Err(_) => return SaveOutcome::Failed("open_file failed"),
    };

    if let Err(e) = f.truncate(0) {
        return match e {
            CallError::Transport(TransportError::Revoked) => SaveOutcome::Revoked,
            CallError::Error(FileError::ReadOnly) | CallError::Transport(TransportError::PermissionDenied) => SaveOutcome::ReadOnly,
            _ => SaveOutcome::Failed("truncate failed"),
        };
    }

    match write_all_and_sync(&mut f, data) {
        SaveOutcome::Synced => {}
        other => return other,
    }
    drop(f);

    match dir.sync() {
        Ok(_) => SaveOutcome::Synced,
        Err(CallError::Transport(TransportError::Revoked)) => SaveOutcome::Revoked,
        Err(CallError::Error(DirError::ReadOnly)) | Err(CallError::Transport(TransportError::PermissionDenied)) => SaveOutcome::ReadOnly,
        Err(_) => SaveOutcome::Failed("directory sync failed"),
    }
}

/// Clamp requested surface dimensions so the `SharedMemory` frame + render buffer fit safely
/// inside the app's remaining Untyped memory budget (never OOMing on maximize).
fn clamp_surface_dims(req_w: u32, req_h: u32, reclaimable_bytes: u64) -> (u32, u32) {
    let mut w = req_w.clamp(320, MAX_SURFACE_W);
    let mut h = req_h.clamp(240, MAX_SURFACE_H);
    let budget = mem::available().saturating_add(reclaimable_bytes);
    loop {
        let px_bytes = u64::from(w).saturating_mul(u64::from(h)).saturating_mul(4);
        let shm_bytes = px_bytes.next_power_of_two().max(4096);
        if shm_bytes.saturating_add(px_bytes).saturating_add(512 * 1024) <= budget || (w <= 480 && h <= 360) {
            return (w, h);
        }
        w = (w * 3 / 4).max(480);
        h = (h * 3 / 4).max(360);
    }
}

fn alloc_pixel_buffers(w: u32, h: u32) -> Option<(SharedMemory, Vec<u32>)> {
    let px_count = (w as usize).checked_mul(h as usize)?;
    let byte_len = px_count.checked_mul(4)?;
    let bits = byte_len.next_power_of_two().trailing_zeros().max(12) as u8;
    let shm = SharedMemory::new(bits).ok()?;
    let mut buf = Vec::new();
    buf.try_reserve_exact(px_count).ok()?;
    buf.resize(px_count, 0u32);
    Some((shm, buf))
}

fn main(info: &'static ProcessInfo) -> i64 {
    let Ok(a11y_ep) = OwnedObject::new(ObjectType::Endpoint, 0) else {
        println!("ERROR: files: failed to allocate A11y endpoint");
        return 1;
    };

    let initial_dark = info.args[0] != 0;
    let mut app = FilesApp::new(a11y_ep, initial_dark);
    app.mount_tab_volume(0);
    app.connect_surface();

    let mut listener = Listener::new(app.a11y_ep.cap());
    loop {
        match listener.recv_listening(slots::EVENTS, Wait::Forever) {
            Ok(msg) => {
                if let Some(bits) = msg.signals() {
                    if bits & silica_rt::END != 0 {
                        app.shutdown();
                    }
                    if bits & SIG_COMPOSITOR_RESTART != 0 {
                        app.connect_surface();
                    }
                    if bits & SIG_SURFACE_EVENTS != 0 {
                        app.handle_surface_events();
                    }
                    continue;
                }
                listener.answer(&msg, |req, caps, reply, reply_caps| app.answer_a11y(req, caps, reply, reply_caps));
            }
            Err(_) => {
                println!("ERROR: files: A11y listener endpoint closed");
                return 1;
            }
        }
    }
}
