//! Silica Glass Desktop Shell (`shelld`) — pure `#![no_std]` library modules.
//!
//! Renders the floating Dock (`SurfaceRole::Panel`), Dock popovers (`SurfaceRole::Popup`),
//! Command Prism & `Super+Tab` Switcher (`SurfaceRole::Overlay`), Notification banners,
//! and the Lock / Login screen (`SurfaceRole::Login`) completely outside the compositor.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

mod artwork;
pub mod dock;
pub mod login;
pub mod model;
pub mod notifications;
pub mod popovers;
pub mod prism;
pub mod switcher;

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::String;
    use alloc::vec;
    use std::path::PathBuf;

    use silica_ui::font::GlyphAtlas;
    use silica_ui::gamma::Canvas;
    use silica_ui::kit::KitRuntime;
    use silica_ui::tokens::{AccentColor, Theme, ThemeKind};

    use crate::dock::{DOCK_SURFACE_H, DockView};
    use crate::login::LoginView;
    use crate::model::{
        AudioInput, AudioOutput, AudioSnapshot, HomeFileEntry, NetSnapshot, OverlayKind, PopoverKind, ShellApp, ShellGrant, ShellModel,
        ShellNotif, ShellWindow,
    };
    use crate::notifications::{BANNER_SIZE, build_banner_view};
    use crate::popovers::{build_popover_view, popover_size};
    use crate::prism::{PRISM_SIZE, build_prism_view};
    use crate::switcher::{build_switcher_view, switcher_size};

    fn sample_model(dark: bool) -> ShellModel {
        let mut m = ShellModel::new();
        m.locked = false;
        m.configured = true;
        m.user = String::from("ada");
        m.tpm_verified = true;
        m.prefs.dark_theme = dark;
        m.prefs.accent = 0;
        m.prefs.timezone = String::from("America/New_York");
        m.wall_secs = Some(1_776_264_000); // 2026-04-15 14:40:00 UTC -> 10:40 EDT
        m.apps = vec![
            ShellApp {
                app_id: String::from("files"),
                name: String::from("Files"),
                description: String::from("Browse folders and open documents"),
                version: String::from("1.0.0"),
                running: true,
                restarts: 0,
            },
            ShellApp {
                app_id: String::from("settings"),
                name: String::from("Settings"),
                description: String::from("Configure appearance, display, sound, and privacy"),
                version: String::from("1.0.0"),
                running: false,
                restarts: 0,
            },
            ShellApp {
                app_id: String::from("terminal"),
                name: String::from("Terminal"),
                description: String::from("Native command console"),
                version: String::from("1.0.0"),
                running: true,
                restarts: 0,
            },
            ShellApp {
                app_id: String::from("browser"),
                name: String::from("Browser"),
                description: String::from("Silica Servo web browser"),
                version: String::from("1.0.0"),
                running: false,
                restarts: 0,
            },
            ShellApp {
                app_id: String::from("text"),
                name: String::from("Text"),
                description: String::from("Plain-text notes and editor"),
                version: String::from("1.0.0"),
                running: false,
                restarts: 0,
            },
        ];
        m.windows = vec![
            ShellWindow {
                surface_id: 10,
                app_id: String::from("files"),
                title: String::from("Home — Files"),
                focused: true,
                minimized: false,
                fullscreen: false,
            },
            ShellWindow {
                surface_id: 11,
                app_id: String::from("terminal"),
                title: String::from("Terminal"),
                focused: false,
                minimized: false,
                fullscreen: false,
            },
        ];
        m.grants = vec![
            ShellGrant {
                grant_id: 1,
                app_id: String::from("files"),
                app_name: String::from("Files"),
                scope_label: String::from("Home directory (read-write)"),
            },
            ShellGrant {
                grant_id: 2,
                app_id: String::from("browser"),
                app_name: String::from("Browser"),
                scope_label: String::from("Network (TCP + DNS)"),
            },
            ShellGrant {
                grant_id: 3,
                app_id: String::from("terminal"),
                app_name: String::from("Terminal"),
                scope_label: String::from("Console session"),
            },
        ];
        m.notifications = vec![ShellNotif {
            id: 1,
            app_id: String::from("files"),
            title: String::from("Archive Ready"),
            body: String::from("Backup saved to Documents/backup.tar."),
            actions: vec![String::from("Open")],
            timestamp_s: 1_776_263_940,
            read: false,
        }];
        m.audio = AudioSnapshot {
            volume_pct: 72,
            muted: false,
            input_muted: false,
            outputs: vec![
                AudioOutput { id: 1, name: String::from("Built-in Speakers"), active: true },
                AudioOutput { id: 2, name: String::from("HDMI Display Audio"), active: false },
            ],
            inputs: vec![AudioInput { id: 1, name: String::from("Built-in Microphone"), active: true }],
        };
        m.net = NetSnapshot {
            ipv4: u32::from_be_bytes([10, 0, 2, 15]),
            prefix: 24,
            router: u32::from_be_bytes([10, 0, 2, 2]),
            active_conns: 3,
        };
        m.home_files = vec![
            HomeFileEntry { name: String::from("Notes.txt"), rel_path: String::from("Documents/Notes.txt"), is_dir: false },
            HomeFileEntry { name: String::from("Wallpaper.png"), rel_path: String::from("Pictures/Wallpaper.png"), is_dir: false },
        ];
        m
    }

    fn theme_for(dark: bool) -> Theme {
        let kind = if dark { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz };
        Theme::with_accent(kind, AccentColor::from_u8(0))
    }

    fn write_or_verify_golden(name: &str, w: u32, h: u32, bgra: &[u32]) {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("goldens");
        std::fs::create_dir_all(&dir).expect("create goldens dir");
        let path = dir.join(format!("{name}.png"));
        let encoded = silica_png::encode_bgra_png(w, h, bgra);
        let update = std::env::var("SILICA_UPDATE_GOLDENS").as_deref() == Ok("1");
        if update || !path.exists() {
            std::fs::write(&path, &encoded).expect("write golden");
        } else {
            let existing = std::fs::read(&path).expect("read golden");
            assert_eq!(existing, encoded, "golden mismatch for {name} (re-run with SILICA_UPDATE_GOLDENS=1 to update)");
        }
    }

    #[test]
    fn dock_drag_reorders_or_unpins_without_launching() {
        use crate::model::ShellCommand;
        use silica_protocols::ui::events::UiEvent;
        let mut m = sample_model(false);
        m.prefs.dock_pins = vec!["files".into(), "settings".into(), "terminal".into()];
        let mut dock = DockView::default();
        dock.layout = crate::dock::compute_dock_layout(1280, DOCK_SURFACE_H, &m);
        let start = dock.layout.apps[0].1;
        let end = dock.layout.apps[2].1;
        let mut drag = |x, y| {
            let pointer = |x, y, pressed| UiEvent::PointerButton { x, y, button: 1, pressed, mods: 0 };
            dock.handle_event(&pointer(start.x + 4, start.y + 4, true), &mut m);
            dock.handle_event(&UiEvent::PointerMove { x, y, mods: 0 }, &mut m);
            dock.handle_event(&pointer(x, y, false), &mut m).1
        };
        assert!(matches!(drag(end.right(),end.y+10),Some(ShellCommand::MovePin(id,2))if id=="files"));
        assert!(matches!(drag(start.x,0),Some(ShellCommand::TogglePinApp(id))if id=="files"));
        dock.launch("files", 1);
        assert!(dock.advance(180_000_001));
        assert!(dock.animating());
        dock.advance(360_000_001);
        assert!(!dock.animating());
    }
    #[test]
    fn dock_overflow_handles_twenty_apps_without_dropping() {
        let mut m = sample_model(false);
        for i in 0..15 {
            m.apps.push(ShellApp {
                app_id: format!("thirdparty-{i}"),
                name: format!("App {i}"),
                description: String::from("Installed package"),
                version: String::from("1.0"),
                running: i % 3 == 0,
                restarts: 0,
            });
        }
        m.prefs.dock_pins = m.apps.iter().map(|a| a.app_id.clone()).collect();
        let slots = m.dock_apps();
        assert_eq!(slots.len(), 20, "all 20 apps must appear in the Dock with zero drops");

        let mut dock = DockView::default();
        let mut atlas = GlyphAtlas::new();
        let th = theme_for(false);
        let mut buf = vec![0u32; (1280 * DOCK_SURFACE_H) as usize];
        let mut canvas = Canvas::new(&mut buf, 1280, DOCK_SURFACE_H, 1280);
        dock.render(&mut canvas, &mut atlas, &th, &m, true);

        assert_eq!(dock.layout.apps.len(), 20);
        assert!(dock.layout.icon_size <= 40, "icons must shrink gracefully when 20 apps fill the dock (got {})", dock.layout.icon_size);
        assert!(dock.layout.icon_size >= 32, "icons must not shrink below 32 px");
        assert!(dock.layout.pill.w <= 1280 - 24, "dock pill must stay inside screen bounds");
    }

    #[test]
    fn compact_and_hidpi_shell_geometry() {
        use silica_ui::a11y::{verify_no_sibling_overlap, verify_within_bounds};
        use silica_ui::gamma::Rect;
        let mut atlas = GlyphAtlas::new();
        let mut login = LoginView::new("ada");
        let th = theme_for(true);
        let model = sample_model(true);
        for (w, h, scale) in [(640, 360, 100), (1280, 800, 200), (960, 720, 150)] {
            let mut buf = vec![0; (w * h) as usize];
            let mut c = Canvas::new_scaled(&mut buf, w, h, w, scale);
            login.render(&mut c, &mut atlas, &th, true, false, false, "10:40", "Wednesday, April 15");
            verify_within_bounds(&login.a11y, c.logical_bounds()).unwrap();
            verify_no_sibling_overlap(&login.a11y, 0).unwrap();
            for n in login.a11y.nodes() {
                verify_no_sibling_overlap(&login.a11y, n.id).unwrap();
            }
            let ph = DOCK_SURFACE_H * u32::from(scale) / 100;
            let mut panel = Canvas::new_scaled(&mut buf, w, ph, w, scale);
            let mut dock = DockView::default();
            dock.render(&mut panel, &mut atlas, &th, &model, false);
            let viewport = Rect::new(0, 0, panel.logical_width(), DOCK_SURFACE_H);
            verify_within_bounds(&dock.a11y, viewport).unwrap();
            assert_eq!(dock.layout.pill.intersect(viewport), dock.layout.pill);
            let px = panel.get_pixel(w as i32 / 2, panel.to_phys_i32(dock.layout.pill.y + 3)).unwrap();
            assert!((1..255).contains(&(px >> 24)), "Dock must let the backdrop through");
        }
    }

    #[test]
    fn prism_opens_ready_to_type_and_repaints_replaced_buffers() {
        use silica_protocols::ui::events::UiEvent;
        let model = sample_model(false);
        let tree = build_prism_view(&model, &model.prism_results());
        let mut rt = crate::prism::prism_runtime();
        let (w, h) = PRISM_SIZE;
        let mut buf = vec![0; (w * h) as usize];
        let mut canvas = Canvas::new(&mut buf, w, h, w);
        let mut atlas = GlyphAtlas::new();
        let th = theme_for(false);
        let mut render = |rt: &mut KitRuntime| rt.render(&mut canvas, &mut atlas, &th, false, "Command Prism", true, &tree);
        assert!(!render(&mut rt).is_empty());
        assert!(render(&mut rt).is_empty());
        rt.invalidate();
        assert_eq!(render(&mut rt), vec![silica_ui::gamma::Rect::new(0, 0, w, h)]);
        let event = UiEvent::Key { usage: 0x16, pressed: true, repeat: false, mods: 0, ch: 's' as u32 };
        let out = rt.handle_event(event, &tree, 0, || None);
        assert_eq!(out.messages, vec![crate::prism::PrismMsg::QueryChanged("s".into())]);
        let row = rt.layout().find("pr_row_0".into()).unwrap().rect;
        let click = |x, pressed| UiEvent::PointerButton { x, y: row.y + 20, button: 1, pressed, mods: 0 };
        for x in [row.x + 24, row.x + 108, row.right() - 8] {
            assert!(rt.handle_event(click(x, true), &tree, 0, || None).messages.is_empty());
            assert_eq!(rt.handle_event(click(x, false), &tree, 0, || None).messages, vec![crate::prism::PrismMsg::Activate(0)]);
        }
        rt.handle_event(click(row.x + 100, true), &tree, 0, || None);
        assert!(rt.handle_event(click(row.right() + 1, false), &tree, 0, || None).messages.is_empty());
    }

    #[test]
    fn prism_deduplicates_apps_and_groups() {
        let mut m = sample_model(false);
        // Inject a duplicate app entry to verify strict deduplication.
        let dup = m.apps[0].clone();
        m.apps.push(dup);
        let results = m.prism_results();
        let files_count = results.iter().filter(|r| r.group == "Applications" && r.title == "Files").count();
        assert_eq!(files_count, 1, "duplicate apps must never appear twice in Command Prism");

        // Verify query matches across Settings and Files.
        m.prism_query = String::from("notes");
        let file_results = m.prism_results();
        assert!(file_results.iter().any(|r| r.group == "Files" && r.title == "Notes.txt"));

        m.prism_query = String::from("appear");
        assert_eq!(m.prism_results()[0].title, "Appearance");

        m.prism_query = String::from("timezone");
        let tz_results = m.prism_results();
        assert!(tz_results.iter().any(|r| r.group == "Settings" && r.title == "Date & Time"));
    }

    #[test]
    fn region_and_zone_both_apply_to_the_desktop_clock() {
        let mut model = sample_model(false);
        model.wall_secs = Some(1_704_067_200);
        model.prefs.locale = "pt-BR".into();
        model.prefs.timezone = "America/Los_Angeles".into();
        assert_eq!(model.formatted_clock().2, "31/12/2023");
        model.prefs.locale = "ja-JP".into();
        model.prefs.timezone = "UTC".into();
        assert_eq!(model.formatted_clock().2, "2024/01/01");
    }

    #[test]
    fn notification_banner_respects_dnd() {
        let mut m = sample_model(false);
        assert!(m.banner_notification().is_some());
        m.prefs.dnd = true;
        assert!(m.banner_notification().is_none(), "DND must suppress floating notification banners");
    }

    #[test]
    fn render_and_verify_shell_goldens() {
        let mut atlas = GlyphAtlas::new();
        for (dark, suffix) in [(false, "light"), (true, "dark")] {
            let m = sample_model(dark);
            let th = theme_for(dark);
            let bg = if dark { 0xFF14_1922 } else { 0xFFE6_ECF4 };

            // 1. Floating Dock Panel
            let mut dock = DockView::default();
            let mut dock_buf = vec![bg; (1280 * DOCK_SURFACE_H) as usize];
            {
                let mut c = Canvas::new(&mut dock_buf, 1280, DOCK_SURFACE_H, 1280);
                dock.render(&mut c, &mut atlas, &th, &m, true);
            }
            assert!(dock.a11y.nodes().iter().any(|n| n.name == "Telemetry Rail"));
            write_or_verify_golden(&format!("shell-dock-{suffix}"), 1280, DOCK_SURFACE_H, &dock_buf);

            // 2. Command Prism Overlay
            let mut m_prism = m.clone();
            m_prism.overlay = OverlayKind::Prism;
            let results = m_prism.prism_results();
            let tree = build_prism_view(&m_prism, &results);
            let mut rt = crate::prism::prism_runtime();
            rt.set_compositor_glass(false);
            let (pw, ph) = PRISM_SIZE;
            let mut pbuf = vec![bg; (pw * ph) as usize];
            {
                let mut c = Canvas::new(&mut pbuf, pw, ph, pw);
                rt.render(&mut c, &mut atlas, &th, false, "Command Prism", true, &tree);
            }
            write_or_verify_golden(&format!("shell-prism-{suffix}"), pw, ph, &pbuf);

            // 3. Control Center Popover
            let (cw, ch) = popover_size(&PopoverKind::ControlCenter, &m);
            let cc_tree = build_popover_view(&PopoverKind::ControlCenter, &m);
            let mut cc_rt = KitRuntime::new();
            cc_rt.set_compositor_glass(false);
            let mut cbuf = vec![bg; (cw * ch) as usize];
            {
                let mut c = Canvas::new(&mut cbuf, cw, ch, cw);
                cc_rt.render(&mut c, &mut atlas, &th, false, "Control Center", true, &cc_tree);
            }
            write_or_verify_golden(&format!("shell-control-center-{suffix}"), cw, ch, &cbuf);

            // 4. Capability Shield Popover
            let (sw, sh) = popover_size(&PopoverKind::Shield, &m);
            let sh_tree = build_popover_view(&PopoverKind::Shield, &m);
            let mut sh_rt = KitRuntime::new();
            sh_rt.set_compositor_glass(false);
            let mut sbuf = vec![bg; (sw * sh) as usize];
            {
                let mut c = Canvas::new(&mut sbuf, sw, sh, sw);
                sh_rt.render(&mut c, &mut atlas, &th, false, "Capability Shield", true, &sh_tree);
            }
            write_or_verify_golden(&format!("shell-shield-{suffix}"), sw, sh, &sbuf);

            for (kind, name) in [
                (PopoverKind::Clock, "clock"),
                (PopoverKind::Network, "network"),
                (PopoverKind::Sound, "sound"),
                (PopoverKind::AppMenu(String::from("files")), "app-menu"),
                (PopoverKind::AppMenu(String::from("browser")), "app-menu-idle"),
            ] {
                let (w, h) = popover_size(&kind, &m);
                let mut buf = vec![bg; (w * h) as usize];
                let mut rt = KitRuntime::new();
                rt.set_compositor_glass(false);
                rt.render(&mut Canvas::new(&mut buf, w, h, w), &mut atlas, &th, false, name, true, &build_popover_view(&kind, &m));
                write_or_verify_golden(&format!("shell-{name}-{suffix}"), w, h, &buf);
            }

            // Switcher, notification and lock surfaces.
            let (ww, wh) = switcher_size(&m);
            let sw_tree = build_switcher_view(&m);
            let mut sw_rt = KitRuntime::new();
            sw_rt.set_compositor_glass(false);
            let mut wbuf = vec![bg; (ww * wh) as usize];
            {
                let mut c = Canvas::new(&mut wbuf, ww, wh, ww);
                sw_rt.render(&mut c, &mut atlas, &th, false, "Switch Window", true, &sw_tree);
            }

            write_or_verify_golden(&format!("shell-switcher-{suffix}"), ww, wh, &wbuf);
            let (bw, bh) = BANNER_SIZE;
            let bn_tree = build_banner_view(&m.notifications[0]);
            let mut bn_rt = KitRuntime::new();
            bn_rt.set_compositor_glass(false);
            let mut bbuf = vec![bg; (bw * bh) as usize];
            {
                let mut c = Canvas::new(&mut bbuf, bw, bh, bw);
                bn_rt.render(&mut c, &mut atlas, &th, false, "Notification", true, &bn_tree);
            }

            write_or_verify_golden(&format!("shell-banner-{suffix}"), bw, bh, &bbuf);
            let mut login = LoginView::new(&m.user);
            let mut lbuf = vec![bg; (1280 * 720) as usize];
            {
                let mut c = Canvas::new(&mut lbuf, 1280, 720, 1280);
                let (hm, _, dl) = m.formatted_clock();
                login.render(&mut c, &mut atlas, &th, dark, true, true, &hm, &dl);
            }
            assert!(login.a11y.nodes().iter().any(|n| n.name == "Unlock Session"));
            write_or_verify_golden(&format!("shell-lock-{suffix}"), 1280, 720, &lbuf);
        }
    }

    #[test]
    fn fullscreen_hides_dock_and_screencast_shows_recording_indicator() {
        let mut m = sample_model(true);
        assert!(!m.has_fullscreen_window());
        assert!(!m.has_active_screencast());

        m.windows[0].fullscreen = true;
        assert!(m.has_fullscreen_window());
        m.windows[0].minimized = true;
        assert!(!m.has_fullscreen_window());

        let mut atlas = GlyphAtlas::new();
        let th = Theme::with_accent(ThemeKind::DarkPrism, AccentColor::Cobalt);
        let mut px_normal = vec![0u32; 1280 * (DOCK_SURFACE_H as usize)];
        let mut dock = DockView::default();
        {
            let mut canvas = Canvas::new(&mut px_normal, 1280, DOCK_SURFACE_H, 1280);
            dock.render(&mut canvas, &mut atlas, &th, &m, false);
        }

        m.grants.push(ShellGrant {
            grant_id: 99,
            app_id: String::from("servo"),
            app_name: String::from("Servo"),
            scope_label: String::from("Screen sharing: Display 1 (1280x800)"),
        });
        assert!(m.has_active_screencast());
        let mut px_sharing = vec![0u32; 1280 * (DOCK_SURFACE_H as usize)];
        {
            let mut canvas = Canvas::new(&mut px_sharing, 1280, DOCK_SURFACE_H, 1280);
            dock.render(&mut canvas, &mut atlas, &th, &m, false);
        }
        assert_ne!(px_normal, px_sharing, "Dock must show live red recording indicator when screen sharing is active");
        assert!(
            dock.a11y.nodes().iter().any(|n| n.name == "Active Capabilities" && n.value.contains("Screen sharing active")),
            "Dock A11y must announce active screen sharing"
        );

        // Microphone and Camera grants also activate the live indicator and A11y announcement.
        m.grants.pop();
        m.grants.push(ShellGrant {
            grant_id: 100,
            app_id: String::from("servo"),
            app_name: String::from("Servo"),
            scope_label: String::from("Microphone"),
        });
        m.grants.push(ShellGrant {
            grant_id: 101,
            app_id: String::from("servo"),
            app_name: String::from("Servo"),
            scope_label: String::from("Camera"),
        });
        assert!(m.has_active_microphone());
        assert!(m.has_active_camera());
        assert!(m.has_active_media_capture());
        let mut px_av = vec![0u32; 1280 * (DOCK_SURFACE_H as usize)];
        {
            let mut canvas = Canvas::new(&mut px_av, 1280, DOCK_SURFACE_H, 1280);
            dock.render(&mut canvas, &mut atlas, &th, &m, false);
        }
        assert_ne!(px_normal, px_av, "Dock must show live red indicator when Microphone/Camera is active");
        assert!(
            dock.a11y.nodes().iter().any(|n| n.name == "Active Capabilities" && n.value.contains("Microphone + Camera active")),
            "Dock A11y must announce active Microphone + Camera"
        );
    }
}
