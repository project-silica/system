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
pub mod widgets;

#[cfg(test)]
mod tests {
    extern crate std;

    use alloc::vec;
    use alloc::vec::Vec;
    use std::path::PathBuf;

    use crate::a11y::{A11yTree, verify_no_sibling_overlap, verify_within_bounds};
    use crate::blur::{BackdropCache, BlurScratch, blur_region_2x, draw_glass_panel};
    use crate::chrome::{
        CapGrantView, DockState, LoginFocus, LoginInteraction, PrismItem, WINDOW_HEADER_H, WindowHeaderButton, WindowHeaderOpts,
        draw_audio_popover, draw_cap_popover_scrollable, draw_clock_popover, draw_command_prism_hits, draw_dock, draw_login_card_v3,
        draw_network_popover, draw_window_header_v2, layout_dock, render_wallpaper,
    };
    use crate::draw::{Icon, draw_icon, draw_pill, draw_shadow, fill_rounded_rect, fill_rounded_rect_bordered, stroke_rounded_rect};
    use crate::font::{
        FontFamily, GlyphAtlas, MAX_CACHED_GLYPHS, Weight, bundled_face, char_index_at_x, draw_text, draw_text_truncated, measure_text,
        x_for_char_index,
    };
    use crate::gamma::{Canvas, LIN_TO_SRGB, Rect, SRGB_TO_LIN, blend_pixel_linear, dither_bgra};
    use crate::png::{encode_bgra_png, fnv1a_bgra};
    use crate::tokens::{Color, DARK_PRISM, DAYLIGHT_QUARTZ, Theme, ThemeKind, theme};
    use crate::widgets::{ButtonState, ScrollbarState, SliderState};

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

            // Extended interactive semantic tokens (WCAG AA)
            let sel_over_primary = Color::composite_over(th.selection_bg, th.surface_primary);
            check(&std::format!("{tag} text_on_accent on accent_primary"), th.text_on_accent, th.accent_primary, 4.5);
            check(&std::format!("{tag} text_on_accent on accent_hover"), th.text_on_accent, th.accent_hover, 4.5);
            check(&std::format!("{tag} text_on_accent on accent_pressed"), th.text_on_accent, th.accent_pressed, 4.5);
            check(&std::format!("{tag} text_on_accent on status_danger"), th.text_on_accent, th.status_danger, 4.5);
            check(&std::format!("{tag} accent_hover on surface_primary"), th.accent_hover, th.surface_primary, 3.0);
            check(&std::format!("{tag} accent_pressed on surface_primary"), th.accent_pressed, th.surface_primary, 3.0);
            check(&std::format!("{tag} focus_ring on surface_primary"), th.focus_ring, th.surface_primary, 3.0);
            check(&std::format!("{tag} focus_ring on surface_elevated"), th.focus_ring, th.surface_elevated, 3.0);
            check(&std::format!("{tag} focus_ring on glass"), th.focus_ring, glass_over_mid, 3.0);
            check(&std::format!("{tag} text_primary on selection_bg"), th.text_primary, sel_over_primary, 4.5);
            check(&std::format!("{tag} disabled_text on disabled_fill"), th.disabled_text, th.disabled_fill, 4.5);
            check(&std::format!("{tag} scrollbar_thumb_active on surface_primary"), th.scrollbar_thumb_active, th.surface_primary, 3.0);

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
                let hits1 = draw_window_header_v2(
                    &mut canvas,
                    &mut atlas,
                    th,
                    win1,
                    &WindowHeaderOpts {
                        title: "Files",
                        badge: Some(("Encrypted · Synced", true)),
                        tabs: &["Home", "Documents", "Snapshots"],
                        active_tab: 0,
                        focused: true,
                        ..Default::default()
                    },
                    &mut a11y,
                );
                assert_eq!(hits1.tabs.len(), 3);

                let win2 = Rect::new(600, 48, 480, 36);
                let _hits2 = draw_window_header_v2(
                    &mut canvas,
                    &mut atlas,
                    th,
                    win2,
                    &WindowHeaderOpts { title: "Terminal", badge: Some(("local", false)), ..Default::default() },
                    &mut a11y,
                );

                verify_within_bounds(&a11y, viewport).expect("desktop chrome within viewport");
                for parent in [0u32, 1, 10, 14, 15] {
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
                draw_command_prism_hits(&mut canvas, &mut atlas, th, w, h, "term", &items, 0, &mut a11y);
                verify_within_bounds(&a11y, viewport).expect("command prism within viewport");
                verify_no_sibling_overlap(&a11y, 0).expect("prism root");
                verify_no_sibling_overlap(&a11y, 1).expect("prism dialog children");
                verify_no_sibling_overlap(&a11y, 3).expect("prism list items");
            }

            // 3. Capability Shield Popover
            {
                let mut canvas = Canvas::new(&mut buf, w, h, w);
                let mut a11y = A11yTree::new();
                let mut sb = ScrollbarState::new(0, 0);
                let dock_layout = layout_dock(w, h, &DockState::default());
                let pop = draw_cap_popover_scrollable(
                    &mut canvas,
                    &mut atlas,
                    th,
                    dock_layout.shield.x,
                    dock_layout.dock.y,
                    &grants,
                    Some(0),
                    &mut sb,
                    &mut a11y,
                );
                assert_eq!(pop.revoke_buttons.len(), 2);
                verify_within_bounds(&a11y, viewport).expect("popover within viewport");
                verify_no_sibling_overlap(&a11y, 1).expect("popover children");
            }

            // 4. Login Card
            {
                let mut canvas = Canvas::new(&mut buf, w, h, w);
                let mut a11y = A11yTree::new();
                let hits = draw_login_card_v3(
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
                    LoginInteraction::default(),
                    LoginFocus::Passphrase,
                    false,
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
        draw_window_header_v2(
            &mut canvas,
            &mut atlas,
            th,
            files_hdr,
            &WindowHeaderOpts {
                title: "Files",
                badge: Some(("Encrypted · Synced", true)),
                tabs: &["Home", "Documents", "Snapshots"],
                active_tab: 0,
                focused: true,
                ..Default::default()
            },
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
        draw_window_header_v2(
            &mut canvas,
            &mut atlas,
            th,
            term_hdr,
            &WindowHeaderOpts { title: "Terminal", badge: Some(("local", false)), ..Default::default() },
            &mut a11y,
        );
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
            draw_command_prism_hits(&mut canvas, &mut atlas, th, w, h, "term", &items, 0, &mut a11y);
        }

        if with_popover {
            let grants = [
                CapGrantView { grant_id: 1, app_name: "Files", scope_label: "fs.Directory:read+write", revocable: true },
                CapGrantView { grant_id: 2, app_name: "Terminal", scope_label: "console.Terminal:local", revocable: true },
                CapGrantView { grant_id: 3, app_name: "Audio Mixer", scope_label: "audio.Mixer:play", revocable: false },
            ];
            let mut sb = ScrollbarState::new(0, 0);
            draw_cap_popover_scrollable(
                &mut canvas,
                &mut atlas,
                th,
                dock_layout.shield.x,
                dock_layout.dock.y,
                &grants,
                Some(0),
                &mut sb,
                &mut a11y,
            );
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
            draw_login_card_v3(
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
                LoginInteraction::default(),
                LoginFocus::Passphrase,
                false,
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

    #[test]
    fn bayer_dither_has_zero_dc_bias_and_out_of_bounds_clip_safe() {
        let base = Color::rgb(128, 128, 128).to_bgra_u32();
        let mut sum: i32 = 0;
        for y in 0..4 {
            for x in 0..4 {
                let out = Color::from_bgra_u32(dither_bgra(base, x, y));
                let delta = (out.r as i32) - 128;
                assert!(delta.abs() <= 1, "dither offset must be within +-1 LSB, got {delta}");
                sum += delta;
            }
        }
        assert_eq!(sum, 0, "4x4 Bayer dither must have exact zero DC bias");

        // Out-of-bounds / negative / huge clip rects must never panic
        let mut buf = vec![0xFF10_2030u32; 32 * 32];
        let mut canvas = Canvas::new(&mut buf, 32, 32, 32);
        {
            let mut c = canvas.with_clip(Rect::new(-100, -50, u32::MAX, u32::MAX));
            assert_eq!(c.clip, Rect::new(0, 0, 32, 32));
            c.fill_rect(Rect::new(-10, -10, 100, 100), Color::rgb(1, 2, 3));
        }
        {
            let mut c = canvas.with_clip(Rect::new(500, 500, 100, 100));
            assert!(c.clip.is_empty());
            c.fill_rect(Rect::new(0, 0, 32, 32), Color::rgb(9, 9, 9));
        }
    }

    #[test]
    fn font_truncation_clip_and_utf8_caret_mapping() {
        let mut atlas = GlyphAtlas::new();
        let sentinel = Color::rgb(0xFF, 0x00, 0xFF).to_bgra_u32();
        let mut buf = vec![sentinel; 200 * 48];
        let mut canvas = Canvas::new(&mut buf, 200, 48, 200);

        let x = 20;
        let max_w = 72;
        let end_x = draw_text_truncated(
            &mut canvas,
            &mut atlas,
            x,
            10,
            max_w,
            FontFamily::Sans,
            14,
            Weight::Regular,
            Color::rgb(20, 24, 28),
            "Silica OS ultra-long filename with spaces    and more",
        );
        assert!(end_x >= x);
        // Strictly zero ink pixels outside x + max_w
        for py in 0..48i32 {
            for px in (x + max_w as i32)..200i32 {
                assert_eq!(canvas.get_pixel(px, py), Some(sentinel), "truncated text overflowed max_width at ({px},{py})");
            }
        }

        // UTF-8 char_index_at_x / x_for_char_index safety & roundtrip
        let sample = "Silica · café";
        for (idx, _) in sample.char_indices() {
            let px = x_for_char_index(FontFamily::Sans, 14, Weight::Regular, sample, idx);
            let back = char_index_at_x(FontFamily::Sans, 14, Weight::Regular, sample, px);
            assert!(sample.is_char_boundary(back));
            assert_eq!(back, idx, "caret roundtrip mismatch at byte {idx} (px={px})");
        }
        // Mid-codepoint byte index must clamp safely without panicking
        let mid_eacute = "Silica · caf".len() + 1;
        assert!(!sample.is_char_boundary(mid_eacute));
        let _ = x_for_char_index(FontFamily::Sans, 14, Weight::Regular, sample, mid_eacute);
        assert_eq!(char_index_at_x(FontFamily::Sans, 14, Weight::Regular, sample, -50), 0);
        assert_eq!(char_index_at_x(FontFamily::Sans, 14, Weight::Regular, sample, 10_000), sample.len());
    }

    #[test]
    fn partial_damage_glass_blur_and_shadow_interior_skip_correctness() {
        let (w, h) = (240u32, 160u32);
        let mut base = vec![0u32; (w * h) as usize];
        render_wallpaper(&mut base, w, h, ThemeKind::DarkPrism);
        // Add a high-contrast vertical stripe inside the panel region to expose any blur seam!
        for y in 0..h as usize {
            for x in 110..130usize {
                base[y * w as usize + x] = Color::rgb(240, 220, 80).to_bgra_u32();
            }
        }
        let panel = Rect::new(32, 32, 176, 96);

        // 1. Full repaint vs partial-damage clipped repaint of the right half of `panel`
        let mut full_buf = base.clone();
        {
            let mut c = Canvas::new(&mut full_buf, w, h, w);
            draw_glass_panel(&mut c, panel, 12, &DARK_PRISM, false);
        }
        let mut partial_buf = base.clone();
        let damage = Rect::new(118, 40, 70, 80); // cuts straight through the bright stripe!
        {
            let mut c = Canvas::new(&mut partial_buf, w, h, w);
            let mut clipped = c.with_clip(damage);
            let mut scratch = BlurScratch::new();
            scratch.draw_glass_panel(&mut clipped, panel, 12, &DARK_PRISM, false);
        }
        // Every pixel inside `damage` must match the full repaint bit-for-bit (zero seam!)
        for y in damage.y..damage.bottom() {
            for x in damage.x..damage.right() {
                let idx = (y as usize) * (w as usize) + (x as usize);
                assert_eq!(
                    partial_buf[idx], full_buf[idx],
                    "partial-damage glass blur seam at ({x},{y}): partial={:#x} vs full={:#x}",
                    partial_buf[idx], full_buf[idx]
                );
            }
        }

        // 2. Glass panel WITH shadow must produce identical interior glass pixels to WITHOUT shadow
        //    (shadow_ambient is strictly outside `rect` and never baked into the glass blur!)
        let mut shadow_buf = base.clone();
        {
            let mut c = Canvas::new(&mut shadow_buf, w, h, w);
            draw_glass_panel(&mut c, panel, 12, &DARK_PRISM, true);
        }
        let inner = panel.inset(14);
        for y in inner.y..inner.bottom() {
            for x in inner.x..inner.right() {
                let idx = (y as usize) * (w as usize) + (x as usize);
                assert_eq!(shadow_buf[idx], full_buf[idx], "shadow leaked into glass interior at ({x},{y})");
            }
        }

        // 3. `stroke_rounded_rect` and `draw_shadow` interior-skip under partial clip inside interior
        let bg = Color::rgb(0xAA, 0xBB, 0xCC).to_bgra_u32();
        let mut skip_buf = vec![bg; 160 * 160];
        let box_r = Rect::new(10, 10, 140, 140);
        let inner_clip = Rect::new(50, 50, 40, 40); // strictly inside core/skip zone!
        {
            let mut c = Canvas::new(&mut skip_buf, 160, 160, 160);
            let mut cc = c.with_clip(inner_clip);
            stroke_rounded_rect(&mut cc, box_r, 8.0, 2.0, Color::rgb(255, 0, 0));
            draw_shadow(&mut cc, box_r, 8.0, Color::rgba(0, 0, 0, 180), 16, 4);
        }
        for &px in &skip_buf {
            assert_eq!(px, bg, "interior-skip failed under partial clip inside rect");
        }

        // 4. `fill_rounded_rect_bordered` has zero background bleed on opaque fill+border boundary
        let neon_bg = Color::rgb(0xFF, 0x00, 0xFF).to_bgra_u32();
        let mut border_buf = vec![neon_bg; 80 * 80];
        {
            let mut c = Canvas::new(&mut border_buf, 80, 80, 80);
            fill_rounded_rect_bordered(&mut c, Rect::new(10, 10, 60, 60), 10.0, Color::rgb(250, 250, 250), Color::rgb(40, 80, 120), 2.0);
        }
        // Center pixel is exact fill; pixel on straight top border edge is exact border (no magenta bleed)
        let center = Color::from_bgra_u32(border_buf[40 * 80 + 40]);
        assert_eq!(center, Color::rgb(250, 250, 250));
        let top_border = Color::from_bgra_u32(border_buf[11 * 80 + 40]);
        assert_eq!(top_border, Color::rgb(40, 80, 120));
    }

    #[test]
    fn chrome_upgrades_dock_narrow_popovers_headers_and_login_stability() {
        let mut atlas = GlyphAtlas::new();
        let th = &DAYLIGHT_QUARTZ;

        // 1. Narrow screen dock never overflows dock.right()
        let dock_state = DockState::default();
        for screen_w in [320u32, 420, 640, 1280] {
            let dl = layout_dock(screen_w, 600, &dock_state);
            assert!(dl.dock.x >= 0 && dl.dock.right() <= screen_w as i32);
            for slot in dl.apps {
                assert!(slot.right() <= dl.dock.right());
            }
            assert!(dl.clock.right() <= dl.dock.right());
            assert!(dl.network.right() <= dl.dock.right());
            assert!(dl.audio.right() <= dl.dock.right());
            assert!(dl.shield.right() <= dl.dock.right());
        }

        // 2. WindowHeader v2: unified height 36, 4 buttons, maximized_or_tiled mode
        let mut buf = vec![0xFF20_2428u32; 800 * 600];
        {
            let mut c = Canvas::new(&mut buf, 800, 600, 800);
            let mut a11y = A11yTree::new();
            let opts = WindowHeaderOpts {
                title: "Browser",
                badge: Some(("Isolated", true)),
                tabs: &["Tab 1", "Tab 2"],
                active_tab: 0,
                hovered_tab: Some(1),
                focused: true,
                maximized_or_tiled: true,
                hovered_btn: Some(WindowHeaderButton::Close),
                pressed_btn: None,
            };
            let hits = draw_window_header_v2(&mut c, &mut atlas, th, Rect::new(0, 0, 800, WINDOW_HEADER_H + 32), &opts, &mut a11y);
            assert!(!hits.minimize.is_empty());
            assert!(hits.minimize.right() <= hits.split.x);
            assert!(hits.split.right() <= hits.expand.x);
            assert!(hits.expand.right() <= hits.close.x);
            verify_within_bounds(&a11y, Rect::new(0, 0, 800, 600)).expect("header v2 within bounds");
        }

        // 3. Dock popovers (Audio, Clock, Network) & Scrollable Capability Popover (>6 grants + hovered_revoke)
        {
            let mut c = Canvas::new(&mut buf, 800, 600, 800);
            let mut a11y = A11yTree::new();
            let slider = SliderState::new(0, 100, 70);
            let btn = ButtonState::new();
            let ah = draw_audio_popover(&mut c, &mut atlas, th, 520, 536, &slider, false, &btn, &btn, &mut a11y);
            assert!(ah.panel.contains(ah.slider_rect.x + 2, ah.slider_rect.y + 2));
            let ch = draw_clock_popover(&mut c, &mut atlas, th, 400, 536, "09:41", "Thu Dec 10", "2h 14m", false, &btn, &mut a11y);
            assert!(ch.panel.contains(ch.theme_rect.x + 2, ch.theme_rect.y + 2));
            let nh = draw_network_popover(&mut c, &mut atlas, th, 460, 536, "2.5G · eth0", true, &btn, &mut a11y);
            assert!(nh.panel.contains(nh.settings_rect.x + 2, nh.settings_rect.y + 2));
            verify_within_bounds(&a11y, Rect::new(0, 0, 800, 600)).expect("dock popovers within bounds");
        }
        {
            let grants = [
                CapGrantView { grant_id: 1, app_name: "System", scope_label: "sys.Core", revocable: false },
                CapGrantView { grant_id: 2, app_name: "Files", scope_label: "fs.Dir:rw", revocable: true },
                CapGrantView { grant_id: 3, app_name: "Term", scope_label: "tty.Local", revocable: true },
                CapGrantView { grant_id: 4, app_name: "Net", scope_label: "net.Tcp", revocable: true },
                CapGrantView { grant_id: 5, app_name: "Audio", scope_label: "audio.Play", revocable: true },
                CapGrantView { grant_id: 6, app_name: "Cam", scope_label: "vid.Cap", revocable: true },
                CapGrantView { grant_id: 7, app_name: "Browser", scope_label: "net.Tls", revocable: true },
                CapGrantView { grant_id: 8, app_name: "Printer", scope_label: "print.Job", revocable: true },
            ];
            let mut sb = ScrollbarState::new(0, 0);
            let mut c = Canvas::new(&mut buf, 800, 600, 800);
            let mut a11y = A11yTree::new();
            let top = draw_cap_popover_scrollable(&mut c, &mut atlas, th, 600, 536, &grants, Some(0), &mut sb, &mut a11y);
            assert!(sb.is_visible());
            assert!(!top.scrollbar_rect.is_empty());
            // Scroll to bottom so grant 8 is visible and revocable
            sb.set_offset(sb.max_offset());
            a11y.clear();
            let bot = draw_cap_popover_scrollable(&mut c, &mut atlas, th, 600, 536, &grants, Some(0), &mut sb, &mut a11y);
            assert!(bot.revoke_buttons.iter().any(|(gid, _)| *gid == 8), "grant 8 must be revocable after scrolling");
            verify_within_bounds(&a11y, Rect::new(0, 0, 800, 600)).expect("scrollable cap popover within bounds");
        }

        // 4. Command Prism empty state & clickable esc_rect
        {
            let mut c = Canvas::new(&mut buf, 800, 600, 800);
            let mut a11y = A11yTree::new();
            let hits = draw_command_prism_hits(&mut c, &mut atlas, th, 800, 600, "zzzz", &[], 0, &mut a11y);
            assert!(hits.rows.is_empty());
            assert!(hits.card.contains(hits.esc_rect.x + 2, hits.esc_rect.y + 2));
            verify_within_bounds(&a11y, Rect::new(0, 0, 800, 600)).expect("empty prism within bounds");
            verify_no_sibling_overlap(&a11y, 1).expect("prism dialog children non-overlapping");
        }

        // 5. Login card fixed Submit button position (with/without error) and >20 dots
        {
            let mut c = Canvas::new(&mut buf, 800, 600, 800);
            let mut a11y_ok = A11yTree::new();
            let h_ok = draw_login_card_v3(
                &mut c,
                &mut atlas,
                &DARK_PRISM,
                800,
                600,
                "09:41",
                "Thursday, Dec 10",
                "operator",
                32,
                true,
                None,
                true,
                LoginInteraction::default(),
                LoginFocus::Passphrase,
                false,
                &mut a11y_ok,
            );
            let mut a11y_err = A11yTree::new();
            let h_err = draw_login_card_v3(
                &mut c,
                &mut atlas,
                &DARK_PRISM,
                800,
                600,
                "09:41",
                "Thursday, Dec 10",
                "operator",
                32,
                true,
                Some("Invalid passphrase"),
                true,
                LoginInteraction::default(),
                LoginFocus::Submit,
                false,
                &mut a11y_err,
            );
            assert_eq!(h_ok.card, h_err.card, "login card must not resize when error appears");
            assert_eq!(h_ok.submit_btn, h_err.submit_btn, "submit button must not jump when error appears");
        }

        // 6. All new vector icons render without panicking
        {
            let mut c = Canvas::new(&mut buf, 800, 600, 800);
            let new_icons = [
                Icon::Minimize,
                Icon::Restore,
                Icon::Back,
                Icon::Forward,
                Icon::Reload,
                Icon::Stop,
                Icon::Plus,
                Icon::Minus,
                Icon::ChevronRight,
                Icon::Search,
                Icon::Copy,
                Icon::Trash,
                Icon::FolderPlus,
                Icon::Volume,
                Icon::VolumeMuted,
            ];
            for (i, ic) in new_icons.iter().enumerate() {
                draw_icon(&mut c, *ic, Rect::new(10 + (i as i32) * 28, 10, 20, 20), th.text_primary);
            }
            draw_pill(
                &mut c,
                Rect::new(10, 40, 48, 22),
                th.surface_elevated,
                Some(th.glass_border),
                Some((&mut atlas, "VeryLongPillLabel", th.text_primary)),
            );
        }
    }

    #[test]
    fn renderer_hot_path_correctness_and_throughput() {
        let (w, h) = (1280u32, 800u32);
        let px_count = (w * h) as usize;
        let mut dst = vec![Color::rgb(0x40, 0x70, 0xA0).to_bgra_u32(); px_count];
        let mut src_opaque = vec![Color::rgb(0xC0, 0x80, 0x30).to_bgra_u32(); px_count];
        let mut src_mixed = vec![Color::rgba(0xC0, 0x80, 0x30, 128).to_bgra_u32(); px_count];
        for i in (0..px_count).step_by(3) {
            src_opaque[i] = Color::rgb((i & 0xFF) as u8, ((i >> 4) & 0xFF) as u8, 0x90).to_bgra_u32();
            src_mixed[i] = Color::rgba((i & 0xFF) as u8, 0x40, 0x90, 255).to_bgra_u32();
        }
        let full = Rect::new(0, 0, w, h);
        let fill_col = Color::rgb(0x22, 0x33, 0x44);
        let blend_col = Color::rgba(0xF0, 0xE8, 0xE0, 180);

        // Verify bit-exactness of blend_rect against blend_pixel_linear for all 256 gray levels + translucent dst.
        let mut ref_buf: Vec<u32> = (0u32..512)
            .map(|i| {
                if i < 256 {
                    0xFF00_0000 | (i << 16) | (((i * 3) & 0xFF) << 8) | ((255 - i) & 0xFF)
                } else {
                    ((i - 256) << 24) | 0x0044_88CC
                }
            })
            .collect();
        let mut fast_buf = ref_buf.clone();
        for p in &mut ref_buf {
            *p = blend_pixel_linear(*p, blend_col, 255);
        }
        {
            let mut c = Canvas::new(&mut fast_buf, 64, 8, 64);
            c.blend_rect(Rect::new(0, 0, 64, 8), blend_col);
        }
        assert_eq!(fast_buf, ref_buf, "blend_rect must be bit-exact with blend_pixel_linear");

        // Measure 30 frames of each hot path in release mode.
        let iters = 30u32;
        let t0 = std::time::Instant::now();
        for _ in 0..iters {
            let mut c = Canvas::new(&mut dst, w, h, w);
            c.fill_rect(full, fill_col);
        }
        let fill_us = t0.elapsed().as_micros() / u128::from(iters);

        let t1 = std::time::Instant::now();
        for _ in 0..iters {
            let mut c = Canvas::new(&mut dst, w, h, w);
            c.blend_rect(full, blend_col);
        }
        let blend_us = t1.elapsed().as_micros() / u128::from(iters);

        let t2 = std::time::Instant::now();
        for _ in 0..iters {
            let mut c = Canvas::new(&mut dst, w, h, w);
            c.blit_bgra(&src_opaque, w, h, w, 0, 0);
        }
        let blit_opaque_us = t2.elapsed().as_micros() / u128::from(iters);

        let t3 = std::time::Instant::now();
        for _ in 0..iters {
            let mut c = Canvas::new(&mut dst, w, h, w);
            c.blit_bgra(&src_mixed, w, h, w, 0, 0);
        }
        let blit_mixed_us = t3.elapsed().as_micros() / u128::from(iters);

        let t4 = std::time::Instant::now();
        for _ in 0..iters {
            let mut c = Canvas::new(&mut dst, w, h, w);
            fill_rounded_rect(&mut c, Rect::new(40, 40, 1200, 720), 12.0, blend_col);
        }
        let rrect_us = t4.elapsed().as_micros() / u128::from(iters);

        std::eprintln!(
            "silica-ui 1280x800 per-frame: fill={fill_us}us blend={blend_us}us blit_opaque={blit_opaque_us}us blit_mixed={blit_mixed_us}us rounded_rect={rrect_us}us (sink={:#x})",
            dst[0]
        );
    }
}
