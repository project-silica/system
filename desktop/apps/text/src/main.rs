//! Text owns individual document grants. No directory or volume grant is needed.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::{format, string::String, vec::Vec};
use files::{DEFAULT_NEW_DOC_NAME, FilesCommand, FilesState, MAX_DOC_BYTES};
use silica_idl_rt::{Array, CapList, ReplyBuf};
use silica_protocols::ui::a11y::Action as A11yAction;
use silica_protocols::ui::compositor::SurfaceRole;
use silica_protocols::ui::events::UiEvent;
use silica_protocols::ui::surface::Tile;
use silica_protocols::{app::activation, fs::file, session::picker};
use silica_rt::ipc::{Channel, Handle};

use silica_rt::{
    ProcessInfo,
    ipc::{Events, serve_events_until},
    slots,
    sys::Cap,
};
use silica_sdk::{
    HeaderControl, SLOT_COMPOSITOR, SLOT_PICKER, Surface,
    surface::{SIG_COMPOSITOR_RESTART, SIG_SURFACE_EVENTS, SurfaceSpec},
};
use silica_ui::{
    a11y::A11yTree,
    font::GlyphAtlas,
    tokens::{AccentColor, ThemeKind},
};

silica_rt::main!(main);
type File = file::Client<Channel, Handle>;
const CHUNK: usize = 3584;
const fn is_maximized_or_tiled(tile: Tile) -> bool {
    matches!(tile, Tile::Left | Tile::Right | Tile::Maximized)
}

struct Text {
    state: FilesState,
    atlas: GlyphAtlas,
    a11y: A11yTree,
    surface: Surface,
    current: Option<File>,
    pending: Option<(String, File)>,
    closing: bool,
    done: bool,
}

fn read_text(f: &mut File) -> Result<String, &'static str> {
    let error = "Could not read the document";
    let len = f.stat().map_err(|_| error)?.stat.size;
    if len > MAX_DOC_BYTES as u64 {
        return Err("This file exceeds the 64 KiB editing limit");
    }
    let mut bytes = Vec::with_capacity(len as usize);
    while bytes.len() < len as usize {
        let block = f.read(bytes.len() as u64, (len as usize - bytes.len()).min(CHUNK) as u32).map_err(|_| error)?;
        if block.data.is_empty() {
            return Err(error);
        }
        bytes.extend_from_slice(block.data);
    }
    if bytes.contains(&0) {
        return Err("This file contains binary data");
    }
    String::from_utf8(bytes).map_err(|_| "Only UTF-8 text files can be edited")
}
fn write_text(f: &mut File, text: &str) -> Result<(), &'static str> {
    let mut offset = 0;
    let error = "Save incomplete. Keep Text open and use Ctrl+Shift+S to save a copy.";
    while offset < text.len() {
        let n = f.write(offset as u64, &text.as_bytes()[offset..(offset + CHUNK).min(text.len())]).map_err(|_| error)?.written as usize;
        if n == 0 {
            return Err(error);
        }
        offset += n;
    }
    f.truncate(text.len() as u64).map_err(|_| error)?;
    f.sync().map_err(|_| error)?;
    Ok(())
}
impl Text {
    fn connect_surface(&mut self) {
        if !self.surface.connect() {
            return;
        }
        self.state.set_maximized_or_tiled(is_maximized_or_tiled(self.surface.tile()));
        self.state.set_accent(AccentColor::from_u8(self.surface.accent()));
        self.render_and_present();
    }

    /// Push cursor shape update to compositor only when it changed.
    fn sync_cursor(&mut self) {
        let desired = self.state.desired_cursor();
        self.surface.set_cursor(desired);
    }

    /// Render the UI into the buffer the compositor is not showing and present it.
    /// A lost compositor drops the surface; `SIG_COMPOSITOR_RESTART` reconnects.
    fn render_and_present(&mut self) {
        let theme = if self.surface.dark_theme() { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz };
        self.state.set_accent(AccentColor::from_u8(self.surface.accent()));
        let focused = self.surface.focused();
        let Some(mut canvas) = self.surface.canvas() else { return };
        self.state.render(&mut canvas, &mut self.atlas, theme, focused, &mut self.a11y);
        let _ = self.surface.push_a11y_tree(&self.a11y);
        self.surface.set_window_header(&self.state.hits().header);
        self.surface.present(&[]);
    }

    fn picker() -> picker::Client<Channel, Handle> {
        picker::Client::from(Channel::new(Cap(slots::FIRST_GRANT + SLOT_PICKER)))
    }
    fn open(&mut self, name: String, doc: Handle) {
        let mut f = File::from(Channel::owned(doc));
        match read_text(&mut f) {
            Ok(s) => {
                self.current = None;
                self.state.open_editor(name, s);
                self.pending = None;
                self.closing = false;
            }
            Err(msg) => self.state.set_notice(Some(msg.into())),
        }
    }
    fn save(&mut self, choose: bool) -> Result<(), &'static str> {
        if !choose
            && self.pending.is_none()
            && let Some(ref mut f) = self.current
        {
            write_text(f, &self.state.editor().content)?;
        } else {
            let (name, mut f) = if !choose && let Some(p) = self.pending.take() {
                p
            } else {
                let mut picker = Self::picker();
                let Ok(r) = picker.save_file(&self.state.editor().filename, "text/plain") else { return Err("Save cancelled") };
                let mut f = File::from(Channel::owned(r.file));
                let name = String::from(r.name);
                if f.stat().map_err(|_| "Cannot check destination")?.stat.size > 0 {
                    self.state.set_notice(Some(format!("Replace {name}? Press Save again to confirm or Esc to cancel.")));
                    self.pending = Some((name, f));
                    return Ok(());
                }
                (name, f)
            };
            write_text(&mut f, &self.state.editor().content)?;
            self.current = Some(f);
            self.state.editor_mut().filename = name;
        }
        self.state.mark_saved();
        self.pending = None;
        self.closing = false;
        Ok(())
    }
    fn execute_command(&mut self, cmd: FilesCommand) {
        match cmd {
            FilesCommand::SaveDocument { .. } | FilesCommand::SaveAs => {
                if let Err(msg) = self.save(matches!(cmd, FilesCommand::SaveAs)) {
                    self.state.set_notice(Some(msg.into()))
                }
            }
            FilesCommand::ResetDocument => {
                self.current = None;
                self.pending = None;
            }
            FilesCommand::Pick => {
                if let Ok(r) = Self::picker().open_file(Array::new(&["text/*"])) {
                    self.open(r.name.into(), r.file)
                }
            }
            FilesCommand::ClipboardSet(text) => {
                // Over the clipboard limit nothing is copied (never a cut copy).
                self.surface.clipboard_set(&text);
            }
            FilesCommand::ClipboardGet => {
                if let Some(text) = self.surface.clipboard_get() {
                    let _ = self.state.paste_text(&text);
                }
            }

            FilesCommand::WindowMinimize => {
                self.surface.activate(HeaderControl::Minimize);
            }
            FilesCommand::WindowTile => {
                if let Some(next) = self.surface.activate(HeaderControl::Split) {
                    self.state.set_maximized_or_tiled(is_maximized_or_tiled(next));
                }
            }
            FilesCommand::WindowExpand => {
                if let Some(next) = self.surface.activate(HeaderControl::Expand) {
                    self.state.set_maximized_or_tiled(is_maximized_or_tiled(next));
                }
            }

            FilesCommand::WindowClose => {
                if self.state.editor().dirty && !self.closing {
                    self.state.set_notice(Some("Unsaved edits. Save, or close again to discard.".into()));
                    self.closing = true;
                } else {
                    self.done = true;
                }
            }
            _ => {}
        }
    }
    /// Drain all queued input/configure events from the 4 KiB shared event ring.
    fn handle_surface_events(&mut self) {
        let mut events = Vec::new();
        self.surface.poll_events(&mut events);
        // Every configure (size, focus, theme, tile, scale) is drawn and presented.
        let mut needs_redraw = self.surface.behind() | self.state.set_accent(AccentColor::from_u8(self.surface.accent()));

        let now_ns = silica_rt::clock().now();
        for ev in events {
            if matches!(ev, UiEvent::Key { pressed: true, .. } | UiEvent::Text { .. })
                && !matches!(ev,UiEvent::Key{usage:0x16,mods,..}if mods & silica_protocols::ui::events::MOD_CTRL!=0)
            {
                needs_redraw |= self.pending.is_some() || self.closing;
                self.closing = false;
                self.pending = None;
                self.state.set_notice(None);
            }
            match ev {
                UiEvent::Configure { .. } => {
                    // The surface already re-lent its buffers for the configured size.
                    self.state.set_maximized_or_tiled(is_maximized_or_tiled(self.surface.tile()));
                    // Losing focus closes menus and clears hover.
                    let _ = self.state.handle_event_at(ev, now_ns);
                    needs_redraw = true;
                }
                UiEvent::Close => {
                    self.execute_command(FilesCommand::WindowClose);
                    needs_redraw = true;
                }
                UiEvent::A11yPerform { node_id, action } => {
                    let act = A11yAction::from_raw(action);
                    if let Ok((dirty, cmd)) = self.state.perform_a11y_action(&mut self.a11y, node_id, act) {
                        needs_redraw |= dirty;
                        if cmd != FilesCommand::None {
                            self.execute_command(cmd);
                            needs_redraw = true;
                        }
                    }
                }
                other => {
                    let (dirty, cmd) = self.state.handle_event_at(other, now_ns);
                    needs_redraw |= dirty;
                    if cmd != FilesCommand::None {
                        self.execute_command(cmd);
                        needs_redraw = true;
                    }
                }
            }
        }

        self.sync_cursor();

        if needs_redraw {
            self.render_and_present();
        }
    }
}

impl activation::Server<Handle> for Text {
    fn activate<'a>(
        &'a mut self,
        args: Array<'a, &'a str>,
        file: Option<Handle>,
        _: Option<Handle>,
        _: Option<Handle>,
        _: Option<Handle>,
        names: Array<'a, &'a str>,
    ) -> Result<activation::ActivateReply, activation::Error> {
        if self.state.editor().dirty {
            self.state.set_notice(Some("Save your changes before opening another document.".into()));
        } else if let Some(doc) = file {
            self.open(names.iter().next().unwrap_or(DEFAULT_NEW_DOC_NAME).into(), doc);
        } else if args.iter().next() == Some("new") {
            self.current = None;
            self.pending = None;
            self.state.open_new_document(DEFAULT_NEW_DOC_NAME);
        }
        self.render_and_present();
        Ok(activation::ActivateReply {})
    }
}
impl Events for Text {
    fn call(&mut self, _: u64, request: &[u8], caps: CapList<Handle>, reply: &mut dyn ReplyBuf, reply_caps: &mut CapList<Handle>) -> usize {
        activation::dispatch(self, request, caps, reply, reply_caps)
    }
    fn signals(&mut self, bits: u64) {
        if bits & silica_rt::END != 0 {
            self.done = true;
            return;
        }
        if bits & SIG_COMPOSITOR_RESTART != 0 {
            self.connect_surface();
        }
        if bits & SIG_SURFACE_EVENTS != 0 {
            self.handle_surface_events();
        }
    }
}
fn main(info: &'static ProcessInfo) -> i64 {
    let mut surface = Surface::on(
        Cap(slots::FIRST_GRANT + SLOT_COMPOSITOR),
        SurfaceSpec { title: "Text".into(), role: SurfaceRole::Normal, min_width: 320, min_height: 230, glass_height: 44 },
        720,
        500,
    );
    surface.set_initial_dark_theme(info.args[0] != 0);
    let mut app = Text {
        state: FilesState::text(),
        surface,
        atlas: GlyphAtlas::new(),
        a11y: A11yTree::new(),
        current: None,
        pending: None,
        closing: false,
        done: false,
    };
    app.connect_surface();
    serve_events_until(Cap(slots::FIRST_GRANT + silica_sdk::SLOT_ACTIVATION), slots::EVENTS, &mut app, |s| s.done);
    0
}
