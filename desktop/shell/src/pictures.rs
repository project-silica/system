//! Read only the selected home picture and icon assets declared in installed manifests.
use super::*;
use silica_pkg::app::{AppManifest, MANIFEST_FILE, MAX_MANIFEST_BYTES};
use silica_protocols::{fs::file, pkg::store};
use silica_ui::gamma::Canvas;
use silica_ui::kit::glass;
type Dir = directory::Client<Channel, Handle>;

fn read(dir: &mut Dir, path: &str, limit: usize) -> Option<Vec<u8>> {
    let mut cur = None;
    let mut segments = path.split('/').peekable();
    let mut f = loop {
        let name = segments.next()?;
        if matches!(name, "" | "." | "..") {
            return None;
        }
        let parent = cur.as_mut().unwrap_or(&mut *dir);
        if segments.peek().is_none() {
            break file::Client::<Channel, Handle>::from(Channel::owned(parent.open_file(name, FILE_RO_RIGHTS).ok()?.file));
        }
        cur = Some(Dir::from(Channel::owned(parent.open_dir(name, DIR_RO_RIGHTS).ok()?.dir)));
    };
    let size = usize::try_from(f.stat().ok()?.stat.size).ok()?;
    if size == 0 || size > limit {
        return None;
    }
    let mut buf = Vec::new();
    buf.try_reserve_exact(size).ok()?;
    while buf.len() < size {
        let n = (size - buf.len()).min(3584);
        let bytes = f.read(buf.len() as u64, n as u32).ok()?.data;
        if bytes.is_empty() || bytes.len() > n {
            return None;
        }
        buf.extend_from_slice(bytes);
    }
    Some(buf)
}

pub fn icons(requested: &[(String, String, String)]) -> Vec<(String, silica_png::Image)> {
    let mut out = Vec::new();
    if requested.is_empty() {
        return out;
    }
    let mut store = store::Client::<Channel, Handle>::from(Channel::new(Cap(slots::FIRST_GRANT + 4)));
    let mut from = 0;
    while let Ok(list) = store.list(from) {
        let ids: Vec<[u8; 32]> = list.bundles.iter().filter_map(|b| b.id.try_into().ok()).collect();
        let next = list.next;
        for digest in ids {
            let Ok(bundle) = store.open(&digest) else { continue };
            let mut root = Dir::from(Channel::owned(bundle.root));
            let Some(bytes) = read(&mut root, MANIFEST_FILE, MAX_MANIFEST_BYTES) else { continue };
            let Ok(m) = AppManifest::parse_bytes(&bytes) else { continue };
            let Some(path) = m.icon else { continue };
            if !requested.iter().any(|(id, version, icon)| *id == m.id && *version == m.version && *icon == path) {
                continue;
            }
            let Some(data) = read(&mut root, &path, 512 * 1024) else { continue };
            let Ok(img) = silica_png::decode(&data, 512 * 512) else { continue };
            let mut pixels = alloc::vec![0;64*64];
            let mut c = Canvas::new(&mut pixels, 64, 64, 64);
            let r = c.logical_bounds();
            glass::bitmap(&mut c, r, &img.pixels, img.width, img.height, false);
            out.push((m.id, silica_png::Image { width: 64, height: 64, pixels }));
        }
        if next <= from {
            break;
        }
        from = next;
    }
    out
}

impl ShellAppState {
    pub fn sync_picture(&mut self) {
        let path = self.full_prefs.as_ref().map_or("", |p| p.wallpaper.as_str());
        if self.model.locked || path.is_empty() {
            self.picture = None;
            self.picture_path.clear();
            return;
        }
        if self.picture_path == path && self.picture.as_ref().is_some_and(|p| p.lost().is_none()) {
            return;
        }
        self.picture = None;
        self.picture_path.clear();
        let Some(name) = path.strip_prefix("Pictures/") else { return };
        if name.contains('/') || !name.to_ascii_lowercase().ends_with(".png") {
            return;
        }
        let Some(home) = self.home.as_mut() else { return };
        let Some(data) = read(home, path, 3 * 1024 * 1024) else { return };
        let Ok(image) = silica_png::decode(&data, 1920 * 1080) else { return };
        drop(data);
        let spec =
            SurfaceSpec { title: String::from("Desktop picture"), role: SurfaceRole::Panel, min_width: 1, min_height: 1, glass_height: 0 };
        let mut surface = Surface::on(SLOT_COMPOSITOR, spec, self.display_w, self.display_h);
        surface.set_kind(SurfaceKind::Panel { anchor: Anchor::None, exclusive_zone: 0 });
        surface.set_event_signal(SIG_DOCK_EV);
        if !surface.connect() {
            return;
        }
        let Some(mut canvas) = surface.canvas() else { return };
        let r = canvas.logical_bounds();
        glass::silk(&mut canvas, r, self.model.prefs.dark_theme);
        glass::bitmap(&mut canvas, r, &image.pixels, image.width, image.height, true);
        if surface.present(&[]) {
            self.picture = Some(surface);
            self.picture_path = path.into();
        }
    }
}
