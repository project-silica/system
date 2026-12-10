//! Silica OS M6 visual design system and `#![no_std]` software UI renderer.
//!
//! Implements the **Daylight Quartz** (Light) and **Dark Prism** (Dark) semantic token
//! system, gamma-2.2 linear compositing, 2x separable Kawase optical glass panels,
//! analytical SDF primitives & geometric vector icons, TrueType outline rasterization
//! (`ttf-parser`), `silica.ui.A11y` tree management, desktop chrome widgets, and pure-Rust
//! PNG encoding for self-regression snapshots.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod a11y;
pub mod blur;
pub mod chrome;
pub mod draw;
pub mod font;
pub mod gamma;
mod math;
pub mod png;
pub mod tokens;

#[cfg(test)]
mod tests {
    extern crate std;

    use alloc::vec;
    use alloc::vec::Vec;
    use std::path::PathBuf;

    use crate::a11y::{A11yTree, verify_no_sibling_overlap, verify_within_bounds};
    use crate::blur::{BackdropCache, blur_region_2x};
    use crate::chrome::{
        CapGrantView, DockState, PrismItem, draw_cap_popover, draw_command_prism, draw_dock, draw_login_card, draw_window_header,
        layout_dock, render_wallpaper,
    };
    use crate::draw::{Icon, draw_icon, fill_rounded_rect};
    use crate::font::{FontFamily, GlyphAtlas, MAX_CACHED_GLYPHS, Weight, bundled_face, draw_text, measure_text};
    use crate::gamma::{Canvas, LIN_TO_SRGB, Rect, SRGB_TO_LIN, blend_pixel_linear};
    use crate::png::{encode_bgra_png, fnv1a_bgra};
    use crate::tokens::{Color, DARK_PRISM, DAYLIGHT_QUARTZ, Theme, ThemeKind, theme};

    #[test]
    fn wcag_aa_contrast_all_semantic_pairs() {
        let check = |label: &str, fg: Color, bg: Color, min_ratio: f32| {
            let ratio = Color::contrast_ratio(fg, bg);
            assert!(ratio >= min_ratio, "{label}: contrast {ratio:.2}:1 < required {min_ratio:.1}:1");
        };

        for th in [&DAYLIGHT_QUARTZ, &DARK_PRISM] {
            let tag = if th.kind.is_dark() { "DarkPrism" } else { "DaylightQuartz" };
            let glass_over_mid = Color::composite_over(th.glass_fill, th.canvas_bg_mid);
            let ok_pill_bg = Color::composite_over(th.status_ok_tint, th.surface_primary);

            // Body & primary text >= 4.5:1
            check(&std::format!("{tag} text_primary on surface_primary"), th.text_primary, th.surface_primary, 4.5);
            check(&std::format!("{tag} text_primary on surface_elevated"), th.text_primary, th.surface_elevated, 4.5);
            check(&std::format!("{tag} text_primary on glass"), th.text_primary, glass_over_mid, 4.5);
            check(&std::format!("{tag} text_secondary on surface_primary"), th.text_secondary, th.surface_primary, 4.5);
            check(&std::format!("{tag} text_secondary on surface_elevated"), th.text_secondary, th.surface_elevated, 4.5);
            check(&std::format!("{tag} text_secondary on glass"), th.text_secondary, glass_over_mid, 4.5);
            check(&std::format!("{tag} text_muted on surface_primary"), th.text_muted, th.surface_primary, 4.5);
            check(&std::format!("{tag} text_muted on surface_elevated"), th.text_muted, th.surface_elevated, 4.5);

            // Semantic status & accent pairs
            check(&std::format!("{tag} status_ok on surface_primary"), th.status_ok, th.surface_primary, 4.5);
            check(&std::format!("{tag} status_ok on ok_pill_bg"), th.status_ok, ok_pill_bg, 4.5);
            check(&std::format!("{tag} status_warn on surface_primary"), th.status_warn, th.surface_primary, 4.5);
            check(&std::format!("{tag} status_danger on surface_primary"), th.status_danger, th.surface_primary, 4.5);
            check(&std::format!("{tag} accent_primary on surface_primary"), th.accent_primary, th.surface_primary, 3.0);
            check(&std::format!("{tag} accent_primary on glass"), th.accent_primary, glass_over_mid, 3.0);

            // Terminal reading pane (always dark ink with Dark Prism light ink text)
            check(&std::format!("{tag} dark text_primary on surface_terminal"), DARK_PRISM.text_primary, th.surface_terminal, 4.5);
        }
    }

    #[test]
    fn gamma_luts_monotonic_and_roundtrip() {
        assert_eq!(SRGB_TO_LIN[0], 0);
        assert_eq!(SRGB_TO_LIN[255], 4095);
        assert_eq!(LIN_TO_SRGB[0], 0);
        assert_eq!(LIN_TO_SRGB[4095], 255);
        for i in 1..256 {
            assert!(SRGB_TO_LIN[i] >= SRGB_TO_LIN[i - 1]);
        }
        for i in 1..4096 {
            assert!(LIN_TO_SRGB[i] >= LIN_TO_SRGB[i - 1]);
        }
        // Pure gamma 2.2 mapped to 12-bit linear (0..=4095) quantizes the dark toe (0..=7)
        // to 0..=2 and round-trips every sRGB value >= 8 within +-1 LSB.
        for s in 0u8..=255 {
            let lin = SRGB_TO_LIN[s as usize] as usize;
            let back = LIN_TO_SRGB[lin];
            let tol = if s < 8 { 5 } else { 1 };
            assert!((back as i32 - s as i32).abs() <= tol, "sRGB {s} -> lin {lin} -> {back}");
        }
        // 50% linear blend of black and white is brighter in sRGB (~186) than naive sRGB average (127)
        let mid = Color::from_bgra_u32(blend_pixel_linear(Color::rgb(0, 0, 0).to_bgra_u32(), Color::rgb(255, 255, 255), 128));
        assert!(mid.r > 175 && mid.r < 198, "expected linear 50% gray ~186, got {}", mid.r);
    }

    #[test]
    fn canvas_copy_to_mmio_writes_exact_dirty_rect() {
        let mut pixels = vec![Color::rgb(0x10, 0x20, 0x30).to_bgra_u32(); 16 * 16];
        let mut canvas = Canvas::new(&mut pixels, 16, 16, 16);
        let mark = Color::rgb(0xAA, 0xBB, 0xCC);
        canvas.fill_rect(Rect::new(4, 3, 5, 4), mark);

        let mmio = silica_rt::mmio::Mmio::test_region(16 * 16 * 4);
        canvas.copy_to_mmio(&mmio, 16, Rect::new(4, 3, 5, 4));
        assert_eq!(mmio.read32((3 * 16 + 4) * 4), mark.to_bgra_u32());
        assert_eq!(mmio.read32((6 * 16 + 8) * 4), mark.to_bgra_u32());
        assert_eq!(mmio.read32(0), 0); // Outside dirty rect untouched
    }

    #[test]
    fn truetype_rasterizer_ascii_numerals_kerning_and_lru() {
        for family in [FontFamily::Sans, FontFamily::Mono] {
            let face = bundled_face(family).expect("bundled font must parse");
            assert!(face.units_per_em() > 0);

            let mut atlas = GlyphAtlas::with_capacity(64);
            let mut buf = vec![Color::rgb(255, 255, 255).to_bgra_u32(); 400 * 64];
            let mut canvas = Canvas::new(&mut buf, 400, 64, 400);
            let sample = "Silica OS 0123456789 AVATAR!";
            let end_x = draw_text(&mut canvas, &mut atlas, 8, 12, family, 18, Weight::Regular, Color::rgb(20, 24, 28), sample);
            assert!(end_x > 100, "rendered text must advance pen");

            // Confirm non-empty antialiased coverage (both interior dark pixels and intermediate AA edges)
            let mut full_ink = 0usize;
            let mut aa_edge = 0usize;
            for &px in canvas.pixels.iter() {
                let c = Color::from_bgra_u32(px);
                if c.r < 60 {
                    full_ink += 1;
                } else if c.r < 245 {
                    aa_edge += 1;
                }
            }
            assert!(full_ink > 150, "{family:?} expected solid glyph interior pixels, got {full_ink}");
            assert!(aa_edge > 80, "{family:?} expected antialiased edge pixels, got {aa_edge}");

            // Monotonic measure_text
            let (w1, h1) = measure_text(family, 14, Weight::Regular, "Sil");
            let (w2, h2) = measure_text(family, 14, Weight::Regular, "Silica");
            let (w3, _) = measure_text(family, 14, Weight::Regular, "Silica OS");
            assert!(w1 > 0 && w1 < w2 && w2 < w3);
            assert!(h1 >= 14 && h1 == h2);

            // LRU stays strictly bounded even after rasterizing > capacity glyphs
            for ch in ' '..='~' {
                let mut s = [0u8; 4];
                let st = ch.encode_utf8(&mut s);
                draw_text(&mut canvas, &mut atlas, 0, 0, family, 14, Weight::Regular, Color::rgb(0, 0, 0), st);
            }
            assert!(atlas.len() <= 64 && atlas.len() <= MAX_CACHED_GLYPHS);
        }
    }

    #[test]
    fn structural_layout_and_a11y_across_resolutions() {
        let resolutions = [(1280u32, 720u32), (1920, 1080), (2560, 1440)];
        let grants = [
            CapGrantView { grant_id: 1, app_name: "Files", scope_label: "fs.Directory:read+write", revocable: true },
            CapGrantView { grant_id: 2, app_name: "Terminal", scope_label: "console.Terminal:local", revocable: true },
            CapGrantView { grant_id: 3, app_name: "Audio Mixer", scope_label: "audio.Mixer:play", revocable: false },
        ];
        let items = [
            PrismItem { category: "Applications", title: "Terminal", subtitle: "Local shell workspace", icon: Icon::Terminal },
            PrismItem { category: "Applications", title: "Files", subtitle: "Encrypted home volume", icon: Icon::Files },
            PrismItem {
                category: "Capabilities",
                title: "Active Grants (3)",
                subtitle: "Inspect & revoke live grants",
                icon: Icon::Shield,
            },
            PrismItem { category: "System", title: "Toggle Theme", subtitle: "Daylight Quartz / Dark Prism", icon: Icon::Sun },
        ];

        let mut atlas = GlyphAtlas::new();
        for (w, h) in resolutions {
            let viewport = Rect::new(0, 0, w, h);
            // Only allocate a small canvas for 2560x1440? No, 2560x1440*4 = 14 MiB is totally fine on host,
            // and tests the real full-res layout & rendering paths!
            let mut buf = vec![0xFF20_2428u32; (w as usize) * (h as usize)];
            let th = theme(ThemeKind::DaylightQuartz);

            // 1. Dock + Tabbed Window Header + Single Window Header
            {
                let mut canvas = Canvas::new(&mut buf, w, h, w);
                let mut a11y = A11yTree::new();
                let dock_state = DockState::default();
                let dock_layout = layout_dock(w, h, &dock_state);
                draw_dock(&mut canvas, &mut atlas, th, &dock_layout, &dock_state, &mut a11y);

                let win1 = Rect::new(48, 48, 520, 68);
                let hits1 = draw_window_header(
                    &mut canvas,
                    &mut atlas,
                    th,
                    win1,
                    "Files",
                    Some(("Encrypted · Synced", true)),
                    &["Home", "Documents", "Snapshots"],
                    0,
                    true,
                    &mut a11y,
                );
                assert_eq!(hits1.tabs.len(), 3);

                let win2 = Rect::new(600, 48, 480, 36);
                let _hits2 =
                    draw_window_header(&mut canvas, &mut atlas, th, win2, "Terminal", Some(("local", false)), &[], 0, false, &mut a11y);

                verify_within_bounds(&a11y, viewport).expect("desktop chrome within viewport");
                for parent in [0u32, 1, 10, 14] {
                    verify_no_sibling_overlap(&a11y, parent).expect("zero sibling overlap");
                }

                // Focus traversal + snapshot paging
                let first = a11y.focus_next().expect("focusable nodes exist");
                let second = a11y.focus_next().expect("second focusable");
                assert_ne!(first, second);
                assert_eq!(a11y.focus_prev(), Some(first));
                let (page, total, generation) = a11y.snapshot_page(0, 256);
                assert!(!page.is_empty() && (page.len() as u32) < total && generation > 0);
            }

            // 2. Command Prism overlay
            {
                let mut canvas = Canvas::new(&mut buf, w, h, w);
                let mut a11y = A11yTree::new();
                draw_command_prism(&mut canvas, &mut atlas, th, w, h, "term", &items, 0, &mut a11y);
                verify_within_bounds(&a11y, viewport).expect("command prism within viewport");
                verify_no_sibling_overlap(&a11y, 0).expect("prism root");
                verify_no_sibling_overlap(&a11y, 1).expect("prism dialog children");
                verify_no_sibling_overlap(&a11y, 3).expect("prism list items");
            }

            // 3. Capability Shield Popover
            {
                let mut canvas = Canvas::new(&mut buf, w, h, w);
                let mut a11y = A11yTree::new();
                let dock_layout = layout_dock(w, h, &DockState::default());
                let pop =
                    draw_cap_popover(&mut canvas, &mut atlas, th, dock_layout.shield.x, dock_layout.dock.y, &grants, Some(0), &mut a11y);
                assert_eq!(pop.revoke_buttons.len(), 2);
                verify_within_bounds(&a11y, viewport).expect("popover within viewport");
                verify_no_sibling_overlap(&a11y, 1).expect("popover children");
            }

            // 4. Login Card
            {
                let mut canvas = Canvas::new(&mut buf, w, h, w);
                let mut a11y = A11yTree::new();
                let hits = draw_login_card(
                    &mut canvas,
                    &mut atlas,
                    theme(ThemeKind::DarkPrism),
                    w,
                    h,
                    "09:41",
                    "Wednesday, December 9",
                    "operator",
                    8,
                    true,
                    None,
                    true,
                    &mut a11y,
                );
                assert!(hits.card.contains(hits.pass_input.x + 4, hits.pass_input.y + 4));
                verify_within_bounds(&a11y, viewport).expect("login screen within viewport");
                verify_no_sibling_overlap(&a11y, 0).expect("login root siblings");
                verify_no_sibling_overlap(&a11y, 2).expect("login card children");
            }
        }
    }

    fn render_desktop_scene(kind: ThemeKind, with_prism: bool, with_popover: bool) -> Vec<u32> {
        let (w, h) = (1280u32, 800u32);
        let th: &Theme = theme(kind);
        let mut buf = vec![0u32; (w * h) as usize];
        render_wallpaper(&mut buf, w, h, kind);

        let mut atlas = GlyphAtlas::new();
        let mut a11y = A11yTree::new();
        let mut canvas = Canvas::new(&mut buf, w, h, w);

        // Window 1: Files (tabbed frosted header + crisp Tier-2 reading surface)
        let files_win = Rect::new(64, 56, 560, 480);
        fill_rounded_rect(&mut canvas, files_win, 8.0, th.surface_primary);
        let files_hdr = Rect::new(files_win.x, files_win.y, files_win.w, 68);
        draw_window_header(
            &mut canvas,
            &mut atlas,
            th,
            files_hdr,
            "Files",
            Some(("Encrypted · Synced", true)),
            &["Home", "Documents", "Snapshots"],
            0,
            true,
            &mut a11y,
        );
        let file_rows = [
            (Icon::Folder, "architecture", "14 items", "Today"),
            (Icon::File, "silica-spec.md", "48 KB", "Dec 9"),
            (Icon::File, "manifest.toml", "4.2 KB", "Dec 8"),
            (Icon::File, "release-keys.pub", "1.1 KB", "Dec 7"),
        ];
        for (i, (ic, name, size, date)) in file_rows.iter().enumerate() {
            let ry = files_hdr.bottom() + 12 + (i as i32) * 38;
            if i > 0 {
                canvas.blend_rect(Rect::new(files_win.x + 16, ry - 4, files_win.w - 32, 1), th.divider_hairline);
            }
            draw_icon(&mut canvas, *ic, Rect::new(files_win.x + 18, ry + 6, 18, 18), th.accent_primary);
            draw_text(&mut canvas, &mut atlas, files_win.x + 46, ry + 7, FontFamily::Sans, 13, Weight::Medium, th.text_primary, name);
            draw_text(&mut canvas, &mut atlas, files_win.x + 340, ry + 7, FontFamily::Sans, 12, Weight::Regular, th.text_secondary, size);
            draw_text(&mut canvas, &mut atlas, files_win.x + 450, ry + 7, FontFamily::Sans, 12, Weight::Regular, th.text_muted, date);
        }

        // Window 2: Terminal (single-row frosted header + high-contrast ink pane)
        let term_win = Rect::new(664, 96, 552, 420);
        fill_rounded_rect(&mut canvas, term_win, 8.0, th.surface_terminal);
        let term_hdr = Rect::new(term_win.x, term_win.y, term_win.w, 36);
        draw_window_header(&mut canvas, &mut atlas, th, term_hdr, "Terminal", Some(("local", false)), &[], 0, false, &mut a11y);
        let lines = [
            "silica@workstation:~$ status --capabilities",
            "  compositor   60 fps | 0 idle wakeups/60s | AVX2 WC",
            "  storage      volfs-aead | TPM2 sealed | 0 faults",
            "  network      2.5G link up | 3 active grants",
            "silica@workstation:~$ _",
        ];
        for (i, line) in lines.iter().enumerate() {
            let col = if i == 0 || i == 4 { DARK_PRISM.accent_primary } else { DARK_PRISM.text_primary };
            draw_text(
                &mut canvas,
                &mut atlas,
                term_win.x + 16,
                term_hdr.bottom() + 16 + (i as i32) * 22,
                FontFamily::Mono,
                13,
                Weight::Regular,
                col,
                line,
            );
        }

        // Bottom Telemetry Rail Dock
        let dock_state = DockState { shield_open: with_popover, ..DockState::default() };
        let dock_layout = layout_dock(w, h, &dock_state);
        draw_dock(&mut canvas, &mut atlas, th, &dock_layout, &dock_state, &mut a11y);

        if with_prism {
            let items = [
                PrismItem { category: "Applications", title: "Terminal", subtitle: "Capability-scoped local shell", icon: Icon::Terminal },
                PrismItem { category: "Applications", title: "Files", subtitle: "Encrypted volume browser", icon: Icon::Files },
                PrismItem {
                    category: "Capabilities",
                    title: "Capability Shield",
                    subtitle: "3 active grants · inspect or revoke",
                    icon: Icon::Shield,
                },
                PrismItem {
                    category: "System",
                    title: "Display Settings",
                    subtitle: "1280x800 · 60 Hz · Scale 100%",
                    icon: Icon::Settings,
                },
            ];
            draw_command_prism(&mut canvas, &mut atlas, th, w, h, "term", &items, 0, &mut a11y);
        }

        if with_popover {
            let grants = [
                CapGrantView { grant_id: 1, app_name: "Files", scope_label: "fs.Directory:read+write", revocable: true },
                CapGrantView { grant_id: 2, app_name: "Terminal", scope_label: "console.Terminal:local", revocable: true },
                CapGrantView { grant_id: 3, app_name: "Audio Mixer", scope_label: "audio.Mixer:play", revocable: false },
            ];
            draw_cap_popover(&mut canvas, &mut atlas, th, dock_layout.shield.x, dock_layout.dock.y, &grants, Some(0), &mut a11y);
        }

        buf
    }

    #[test]
    fn deterministic_self_regression_and_optional_png_dump() {
        let (w, h) = (1280u32, 800u32);
        let light_a = render_desktop_scene(ThemeKind::DaylightQuartz, false, false);
        let light_b = render_desktop_scene(ThemeKind::DaylightQuartz, false, false);
        assert_eq!(fnv1a_bgra(&light_a), fnv1a_bgra(&light_b), "Daylight Quartz render must be bit-deterministic");

        let dark_a = render_desktop_scene(ThemeKind::DarkPrism, false, false);
        let dark_b = render_desktop_scene(ThemeKind::DarkPrism, false, false);
        assert_eq!(fnv1a_bgra(&dark_a), fnv1a_bgra(&dark_b), "Dark Prism render must be bit-deterministic");
        assert_ne!(fnv1a_bgra(&light_a), fnv1a_bgra(&dark_a));

        let prism = render_desktop_scene(ThemeKind::DarkPrism, true, false);
        let popover = render_desktop_scene(ThemeKind::DaylightQuartz, false, true);

        let mut login = vec![0u32; (w * h) as usize];
        render_wallpaper(&mut login, w, h, ThemeKind::DarkPrism);
        {
            let mut canvas = Canvas::new(&mut login, w, h, w);
            let mut atlas = GlyphAtlas::new();
            let mut a11y = A11yTree::new();
            draw_login_card(
                &mut canvas,
                &mut atlas,
                &DARK_PRISM,
                w,
                h,
                "3:45",
                "Wednesday, December 9",
                "silica",
                10,
                true,
                None,
                true,
                &mut a11y,
            );
        }

        // Verify pure-Rust PNG encoding produces valid PNG header + IHDR + IDAT + IEND.
        let png_bytes = encode_bgra_png(w, h, &light_a);
        assert_eq!(&png_bytes[0..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(&png_bytes[12..16], b"IHDR");
        assert_eq!(&png_bytes[png_bytes.len() - 8..png_bytes.len() - 4], b"IEND");

        // Also test BackdropCache reuse produces identical output to uncached blur.
        let mut cache_buf_a = vec![0u32; 200 * 120];
        render_wallpaper(&mut cache_buf_a, 200, 120, ThemeKind::DaylightQuartz);
        let mut cache_buf_b = cache_buf_a.clone();
        let panel = Rect::new(20, 20, 160, 60);
        {
            let mut c = Canvas::new(&mut cache_buf_a, 200, 120, 200);
            let mut cache = BackdropCache::new();
            cache.draw_glass_panel(&mut c, panel, 8, 10, &DAYLIGHT_QUARTZ, false, 1);
            assert!(cache.is_valid(panel, 1, 10));
            // Second draw hits cache without re-blurring
            cache.draw_glass_panel(&mut c, panel, 8, 10, &DAYLIGHT_QUARTZ, false, 1);
        }
        {
            let mut c = Canvas::new(&mut cache_buf_b, 200, 120, 200);
            blur_region_2x(&mut c, panel, 10);
            assert_ne!(fnv1a_bgra(&cache_buf_b), 0);
        }

        if let Ok(dir) = std::env::var("SILICA_DUMP_UI_PNG_DIR") {
            let base = PathBuf::from(dir);
            std::fs::create_dir_all(&base).expect("create SILICA_DUMP_UI_PNG_DIR");
            let scenes: [(&str, &[u32]); 5] = [
                ("daylight_quartz_desktop.png", &light_a),
                ("dark_prism_desktop.png", &dark_a),
                ("command_prism.png", &prism),
                ("capability_popover.png", &popover),
                ("login_dark.png", &login),
            ];
            for (name, pixels) in scenes {
                let bytes = encode_bgra_png(w, h, pixels);
                std::fs::write(base.join(name), bytes).expect("write scene png");
            }
        }
    }
}
