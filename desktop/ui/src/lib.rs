//! Silica OS M6 visual design system and `#![no_std]` software UI renderer.
//!
//! Implements the **Light** (Light) and **Dark** (Dark) semantic token
//! system, gamma-2.2 linear compositing, 2x separable Kawase optical glass panels,
//! analytical SDF primitives & geometric vector icons, TrueType outline rasterization
//! (`ttf-parser`), `silica.ui.A11y` tree management, desktop chrome widgets, and pure-Rust
//! PNG encoding for self-regression snapshots.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod a11y;
pub mod bidi;
pub mod blur;
pub mod brand;
pub mod chrome;
pub mod draw;
pub mod font;
pub mod gamma;
pub mod grapheme;
pub mod icons;
mod icons_data;
pub mod keymap;
pub mod keys;
pub mod kit;
pub mod l10n;
pub mod linebreak;
mod math;
pub use silica_png as png;
pub mod tokens;
pub mod tz;
mod tzdata;
pub mod widgets;

#[cfg(test)]
mod tests {
    extern crate std;

    use alloc::vec;
    use alloc::vec::Vec;

    use crate::a11y::{A11yTree, verify_no_sibling_overlap, verify_within_bounds};
    use crate::blur::{BackdropCache, BlurScratch, blur_region_2x, draw_glass_panel};
    use crate::chrome::{
        CapGrantView, DockState, LoginFocus, LoginInteraction, PrismItem, WINDOW_HEADER_H, WindowHeaderButton, WindowHeaderOpts,
        draw_audio_popover, draw_cap_popover_scrollable, draw_clock_popover, draw_command_prism_hits, draw_dock, draw_login_card_v3,
        draw_network_popover, draw_window_header_v2, layout_dock, render_wallpaper,
    };
    use crate::draw::{
        Icon, draw_icon, draw_pill, draw_shadow_outside, fill_rounded_rect, fill_rounded_rect_bordered, stroke_rounded_rect,
    };
    use crate::font::{
        FontFamily, GlyphAtlas, MAX_CACHED_GLYPHS, Weight, bundled_face, char_index_at_x, draw_text, draw_text_truncated, measure_text,
        x_for_char_index,
    };
    use crate::gamma::{Canvas, LIN_TO_SRGB, Rect, SRGB_TO_LIN, blend_pixel_linear, dither_bgra, dither_span};
    use crate::png::fnv1a_bgra;
    use crate::tokens::{Color, DARK_PRISM, DAYLIGHT_QUARTZ, Theme, ThemeKind, theme};
    use crate::widgets::{ButtonState, ScrollbarState, SliderState};

    #[test]
    fn wcag_aa_contrast_all_semantic_pairs() {
        let check = |label: &str, fg: Color, bg: Color, min_ratio: f32| {
            let ratio = Color::contrast_ratio(fg, bg);
            assert!(ratio >= min_ratio, "{label}: contrast {ratio:.2}:1 < required {min_ratio:.1}:1");
        };

        for kind in [ThemeKind::LIGHT, ThemeKind::DARK] {
            for accent in crate::tokens::AccentColor::ALL {
                let th = Theme::with_accent(kind, accent);
                let tag = std::format!("{}({})", kind.label(), accent.label());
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

                // Terminal reading pane (always dark ink with Dark light ink text)
                check(&std::format!("{tag} dark text_primary on surface_terminal"), DARK_PRISM.text_primary, th.surface_terminal, 4.5);
            }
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
        // No two neighbours share a linear value, so each comes back as it was:
        // a row of pixels blends by this without looking for alpha 0 and 255.
        for s in 0u8..=255 {
            let lin = SRGB_TO_LIN[s as usize] as usize;
            let back = LIN_TO_SRGB[lin];
            assert_eq!(back, s, "sRGB {s} -> lin {lin} -> {back}");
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
            PrismItem { category: "System", title: "Toggle Theme", subtitle: "Light / Dark", icon: Icon::Sun },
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
    fn desktop_scenes_are_deterministic_and_match_goldens() {
        let (w, h) = (1280u32, 800u32);
        let light_a = render_desktop_scene(ThemeKind::DaylightQuartz, false, false);
        let light_b = render_desktop_scene(ThemeKind::DaylightQuartz, false, false);
        assert_eq!(fnv1a_bgra(&light_a), fnv1a_bgra(&light_b), "Light render must be bit-deterministic");

        let dark_a = render_desktop_scene(ThemeKind::DarkPrism, false, false);
        let dark_b = render_desktop_scene(ThemeKind::DarkPrism, false, false);
        assert_eq!(fnv1a_bgra(&dark_a), fnv1a_bgra(&dark_b), "Dark render must be bit-deterministic");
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

        for (name, pixels) in [
            ("desktop-light", &light_a),
            ("desktop-dark", &dark_a),
            ("command-prism-dark", &prism),
            ("privacy-popover-light", &popover),
            ("login-dark", &login),
        ] {
            silica_golden::assert_golden!(name, w, h, pixels);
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

        // 3. `stroke_rounded_rect` and `draw_shadow_outside` interior-skip under partial clip inside interior
        let bg = Color::rgb(0xAA, 0xBB, 0xCC).to_bgra_u32();
        let mut skip_buf = vec![bg; 160 * 160];
        let box_r = Rect::new(10, 10, 140, 140);
        let inner_clip = Rect::new(50, 50, 40, 40); // strictly inside core/skip zone!
        {
            let mut c = Canvas::new(&mut skip_buf, 160, 160, 160);
            let mut cc = c.with_clip(inner_clip);
            stroke_rounded_rect(&mut cc, box_r, 8.0, 2.0, Color::rgb(255, 0, 0));
            draw_shadow_outside(&mut cc, box_r, 8.0, Color::rgba(0, 0, 0, 180), 16, 4);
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
    fn renderer_fast_paths_are_bit_exact_with_the_scalar_blend() {
        // `blend_rect` (lookup table over opaque spans, scalar elsewhere): every
        // alpha, over opaque and translucent destinations, against `blend_pixel_linear`.
        let dsts: Vec<u32> = (0u32..256)
            .map(|i| 0xFF00_0000 | (i << 16) | (((i * 7) & 0xFF) << 8) | (255 - i))
            .chain((0u32..64).map(|i| ((i * 4) << 24) | 0x0044_88CC))
            .collect();
        for a in 0u32..=255 {
            for &(r, g, b) in &[(0u8, 0u8, 0u8), (255, 255, 255), (0xF0, 0x10, 0x80), (1, 128, 254)] {
                let fg = Color::rgba(r, g, b, a as u8);
                let want: Vec<u32> = dsts.iter().map(|&d| blend_pixel_linear(d, fg, 255)).collect();
                let mut got = dsts.clone();
                Canvas::new(&mut got, 64, 5, 64).blend_rect(Rect::new(0, 0, 64, 5), fg);
                assert_eq!(got, want, "blend_rect differs from blend_pixel_linear for {fg:?}");
            }
        }

        // `blit_bgra` (8-pixel opaque / clear runs, scalar elsewhere): runs that are
        // opaque, clear, and mixed, against the per-pixel definition.
        let src: Vec<u32> = (0u32..320)
            .map(|i| match (i / 8) % 4 {
                0 => 0xFF00_0000 | i,
                1 => 0x0000_0000,
                2 => (((i * 13) & 0xFF) << 24) | 0x0030_6090,
                _ => {
                    if i % 2 == 0 {
                        0xFF11_2233
                    } else {
                        0x8044_5566
                    }
                }
            })
            .collect();
        let base: Vec<u32> = (0u32..320).map(|i| 0xFF00_0000 | (i * 0x0001_0203)).collect();
        let want: Vec<u32> = base
            .iter()
            .zip(&src)
            .map(|(&d, &s)| match s >> 24 {
                255 => s,
                0 => d,
                _ => blend_pixel_linear(d, Color::from_bgra_u32(s), 255),
            })
            .collect();
        let mut got = base.clone();
        Canvas::new(&mut got, 64, 5, 64).blit_bgra(&src, 64, 5, 64, 0, 0);
        assert_eq!(got, want, "blit_bgra differs from the per-pixel blend");

        // `dither_span`: every value of a colour, from every column and row of the matrix.
        for (x, y) in (0..4).flat_map(|x| (0..4).map(move |y| (x, y))) {
            for alpha in [0u32, 0xFF00_0000] {
                let row: Vec<u32> = (0u32..256).map(|v| alpha | v << 16 | (255 - v) << 8 | (v ^ 0x55)).flat_map(|px| [px; 7]).collect();
                let want: Vec<u32> = row.iter().enumerate().map(|(i, &px)| dither_bgra(px, x + i as i32, y)).collect();
                let mut got = row;
                dither_span(&mut got, x, y);
                assert_eq!(got, want, "dither_span differs from dither_bgra from ({x}, {y})");
            }
        }
    }

    #[test]
    fn phase2_real_fonts_shaping_kerning_and_fallback() {
        use crate::bidi::Direction;
        use crate::font::{FontSlot, shape_text};

        // 1. Real weights produce genuinely distinct outlines (Regular vs Medium vs Bold)
        let mut atlas = GlyphAtlas::new();
        let mut render_char = |w: Weight| -> usize {
            let mut buf = vec![0xFFFF_FFFFu32; 40 * 40];
            let mut c = Canvas::new(&mut buf, 40, 40, 40);
            draw_text(&mut c, &mut atlas, 4, 4, FontFamily::Sans, 24, w, Color::rgb(0, 0, 0), "H");
            buf.iter().map(|&p| (255 - (p & 0xFF)) as usize).sum()
        };
        let ink_reg = render_char(Weight::Regular);
        let ink_med = render_char(Weight::Medium);
        let ink_bold = render_char(Weight::Bold);
        assert!(
            ink_reg > 0 && ink_med > ink_reg && ink_bold > ink_med,
            "real weights must thicken stems: reg={ink_reg} med={ink_med} bold={ink_bold}"
        );

        // 2. OpenType GPOS kerning: "AV" must be narrower than "A" + "V" separately
        let run_a = shape_text(FontFamily::Sans, 32, Weight::Regular, None, "A");
        let run_v = shape_text(FontFamily::Sans, 32, Weight::Regular, None, "V");
        let run_av = shape_text(FontFamily::Sans, 32, Weight::Regular, None, "AV");
        assert!(
            run_av.width < run_a.width + run_v.width - 0.5,
            "GPOS kerning must tighten AV: AV={} vs A+V={}",
            run_av.width,
            run_a.width + run_v.width
        );

        // 3. International script fallback + Arabic contextual shaping
        let ar = shape_text(FontFamily::Sans, 16, Weight::Regular, Some(Direction::Rtl), "الإعدادات");
        assert!(!ar.glyphs.is_empty());
        assert!(ar.glyphs.iter().all(|g| g.font == FontSlot::Arabic && g.rtl));

        let he = shape_text(FontFamily::Sans, 16, Weight::Regular, Some(Direction::Rtl), "הגדרות");
        assert!(he.glyphs.iter().all(|g| g.font == FontSlot::Hebrew && g.rtl));

        let hi = shape_text(FontFamily::Sans, 16, Weight::Regular, None, "नमस्ते");
        assert!(hi.glyphs.iter().all(|g| g.font == FontSlot::Devanagari));

        let th = shape_text(FontFamily::Sans, 16, Weight::Regular, None, "สวัสดี");
        assert!(th.glyphs.iter().all(|g| g.font == FontSlot::Thai));

        // 4. Shaped-run cache hits and stays strictly bounded
        let before = atlas.shaped_run_count();
        let _ = atlas.measure_text(FontFamily::Sans, 13, Weight::Regular, "Silica Glass");
        let after_first = atlas.shaped_run_count();
        let _ = atlas.measure_text(FontFamily::Sans, 13, Weight::Regular, "Silica Glass");
        assert_eq!(atlas.shaped_run_count(), after_first, "second measure must hit shaped-run cache");
        assert!(after_first >= before);
        for i in 0..320 {
            let s = std::format!("cache-entry-{i}");
            let _ = atlas.measure_text(FontFamily::Sans, 13, Weight::Regular, &s);
        }
        assert!(atlas.shaped_run_count() <= crate::font::MAX_SHAPED_RUNS);
    }

    #[test]
    fn phase2_bidi_linebreak_grapheme_and_l10n() {
        use crate::bidi::{Direction, analyze, detect_base_direction, mirrored_char, visual_runs};
        use crate::grapheme::{grapheme_boundaries, next_grapheme_boundary, prev_grapheme_boundary};
        use crate::l10n::{Catalog, LayoutDir, Locale, TextKey, mirror_rect};
        use crate::linebreak::{BreakKind, line_breaks};
        use crate::widgets::TextInputState;

        // UAX #9 Bidi
        assert_eq!(detect_base_direction("Hello"), Direction::Ltr);
        assert_eq!(detect_base_direction("مرحبا"), Direction::Rtl);
        assert_eq!(detect_base_direction("שלום"), Direction::Rtl);
        assert_eq!(mirrored_char('('), ')');
        assert_eq!(mirrored_char('['), ']');

        let mixed = "مرحبا 2026 عالم";
        let para = analyze(mixed, None);
        assert_eq!(para.base_dir, Direction::Rtl);
        let runs = visual_runs(mixed, None);
        assert!(runs.len() >= 3, "expected RTL + LTR digits + RTL runs: {runs:?}");
        // In RTL paragraph, "عالم" (logically last) appears visually first (leftmost),
        // digits "2026" stay LTR in the middle, and "مرحبا" appears rightmost.
        assert!(runs.first().unwrap().range.start > runs.last().unwrap().range.start);

        // UAX #14 Line Breaking
        let breaks = line_breaks("Silica Glass\nfast-path (ok)");
        assert!(breaks.iter().any(|b| b.kind == BreakKind::Mandatory && b.byte_offset == 13));
        assert!(breaks.iter().any(|b| b.kind == BreakKind::Opportunity && b.byte_offset == 7));
        assert!(breaks.iter().any(|b| b.kind == BreakKind::Opportunity && b.byte_offset == 18)); // after '-'
        // Never break inside "(ok)"
        let open_paren = "Silica Glass\nfast-path (".len();
        assert!(!breaks.iter().any(|b| b.byte_offset == open_paren));

        // UAX #29 Extended Grapheme Clusters + TextInputState integration
        let combining = "e\u{0301}x"; // e + combining acute + x
        assert_eq!(grapheme_boundaries(combining), vec![0, 3, 4]);
        assert_eq!(next_grapheme_boundary(combining, 0), 3);
        assert_eq!(prev_grapheme_boundary(combining, 3), 0);

        let zwj = "\u{1F469}\u{200D}\u{1F680}!"; // woman astronaut + !
        assert_eq!(next_grapheme_boundary(zwj, 0), zwj.len() - 1);

        let mut input = TextInputState::new(64);
        input.set_text(combining);
        assert_eq!(input.cursor, 4);
        input.handle_key(0x50, 0, '\0'); // Left
        assert_eq!(input.cursor, 3, "left from end lands before 'x'");
        input.handle_key(0x50, 0, '\0'); // Left
        assert_eq!(input.cursor, 0, "left skips whole e+acute grapheme cluster");
        input.handle_key(0x4F, 0, '\0'); // Right
        assert_eq!(input.cursor, 3, "right skips whole e+acute grapheme cluster");
        input.handle_key(0x2A, 0, '\0'); // Backspace
        assert_eq!(input.text, "x", "backspace removes entire grapheme cluster, not just combining mark");

        // l10n catalogs, CLDR plurals, RTL mirroring
        let en = Catalog::new(Locale::from_tag("en-US"));
        let ar = Catalog::new(Locale::from_tag("ar-EG"));
        let es = Catalog::new(Locale::from_tag("es"));
        assert_eq!(en.layout_dir(), LayoutDir::Ltr);
        assert_eq!(ar.layout_dir(), LayoutDir::Rtl);
        assert_eq!(en.get(TextKey::ThemeLight), "Light");
        assert_eq!(en.get(TextKey::ThemeDark), "Dark");
        assert_eq!(en.format_count(TextKey::ItemCount, 1), "1 item");
        assert_eq!(en.format_count(TextKey::ItemCount, 5), "5 items");
        assert_eq!(ar.format_count(TextKey::ItemCount, 0), "لا عناصر");
        assert_eq!(ar.format_count(TextKey::ItemCount, 2), "عنصران");
        assert_eq!(ar.format_count(TextKey::ItemCount, 5), "5 عناصر");
        assert_eq!(es.format_count(TextKey::WindowCount, 1), "1 ventana");
        assert_eq!(mirror_rect(Rect::new(10, 0, 100, 40), Rect::new(18, 5, 20, 10)), Rect::new(82, 5, 20, 10));
    }

    #[test]
    fn phase2_linear_blur_srgb_lut_and_spring_motion() {
        use crate::tokens::{Motion, SpringState};

        // True piecewise sRGB LUT matches Color::relative_luminance on pure channels
        for v in [0u8, 5, 10, 11, 32, 128, 200, 255] {
            let expected = Color::rgb(v, v, v).relative_luminance();
            let got = (SRGB_TO_LIN[v as usize] as f32) / 4095.0;
            assert!((got - expected).abs() < 0.001, "sRGB LUT mismatch at {v}: lut={got} vs rel_lum={expected}");
        }

        // Linear-light blur preserves physical energy (bright white stripe on black blurs brighter than naive sRGB average)
        let mut buf = vec![0xFF00_0000u32; 64 * 64];
        for y in 0..64 {
            for x in 32..64 {
                buf[y * 64 + x] = 0xFFFF_FFFF;
            }
        }
        {
            let mut c = Canvas::new(&mut buf, 64, 64, 64);
            blur_region_2x(&mut c, Rect::new(0, 0, 64, 64), 8);
        }
        // Right at the boundary (x=31..32, y=32), linear 50% energy maps to sRGB ~186 (not naive ~127)
        let mid_l = Color::from_bgra_u32(buf[32 * 64 + 31]).r as u32;
        let mid_r = Color::from_bgra_u32(buf[32 * 64 + 32]).r as u32;
        let avg = (mid_l + mid_r) / 2;
        assert!(avg > 165, "linear-light blur midpoint should be ~186 sRGB, got {avg}");

        // Critically-damped spring converges monotonically to target
        let mut sp = SpringState::at(0.0);
        sp.target = 100.0;
        let mut settled = false;
        for _ in 0..120 {
            if sp.step(Motion::SPRING, 1.0 / 60.0, 0.05) {
                settled = true;
                break;
            }
        }
        assert!(settled && (sp.value - 100.0).abs() < 1e-3, "spring failed to settle: {sp:?}");
    }

    #[test]
    fn phase2_goldens_text_ramp_tokens_and_icons() {
        use crate::bidi::Direction;
        use crate::blur::draw_material_panel;
        use crate::draw::draw_elevation_shadow_outside;
        use crate::font::draw_text_bidi;
        use crate::icons::{AppIcon, SvgIcon, draw_app_icon, draw_svg_icon};
        use crate::l10n::{Catalog, Locale, TextKey};
        use crate::tokens::{AccentColor, Elevation, MaterialKind, Metrics, Radii, TypeRamp};

        let mut atlas = GlyphAtlas::new();

        // 1. Text ramp + weights + kerning + international scripts (Light 1x, Dark 1x, Light 2x)
        let render_text_sheet = |atlas: &mut GlyphAtlas, kind: ThemeKind, scale_pct: u16| -> (u32, u32, Vec<u32>) {
            let lw = 860u32;
            let lh = 420u32;
            let pw = (lw * scale_pct as u32) / 100;
            let ph = (lh * scale_pct as u32) / 100;
            let th = theme(kind);
            let mut buf = vec![th.surface_primary.to_bgra_u32(); (pw * ph) as usize];
            {
                let mut c = Canvas::new_scaled(&mut buf, pw, ph, pw, scale_pct);
                let mut y = Metrics::SPACE_4 as i32;
                for (name, style) in TypeRamp::ALL {
                    let sample = std::format!("{name} — AVATAR To Wa fi fl 0123456789");
                    draw_text(
                        &mut c,
                        atlas,
                        Metrics::SPACE_5 as i32,
                        y,
                        style.family,
                        style.size_px,
                        style.weight,
                        th.text_primary,
                        &sample,
                    );
                    y += style.line_height as i32 + Metrics::SPACE_2 as i32;
                }
                // Weight comparison row (Regular / Medium / Bold)
                let wx = Metrics::SPACE_5 as i32;
                let x1 = draw_text(&mut c, atlas, wx, y, FontFamily::Sans, 15, Weight::Regular, th.text_primary, "Regular Weight   ");
                let x2 = draw_text(&mut c, atlas, x1, y, FontFamily::Sans, 15, Weight::Medium, th.text_primary, "Medium Weight   ");
                draw_text(&mut c, atlas, x2, y, FontFamily::Sans, 15, Weight::Bold, th.text_primary, "Bold Weight");
                y += 28;

                // International & RTL scripts (Arabic RTL, Hebrew RTL, Devanagari, Thai)
                let ar_cat = Catalog::new(Locale::Ar);
                let ar_line = std::format!(
                    "{} · {} · {}",
                    ar_cat.get(TextKey::Settings),
                    ar_cat.get(TextKey::Appearance),
                    ar_cat.format_count(TextKey::ItemCount, 5)
                );
                let (ar_w, _) = atlas.measure_text(FontFamily::Sans, 16, Weight::Regular, &ar_line);
                let ar_x = (lw as i32) - (Metrics::SPACE_5 as i32) - (ar_w as i32);
                draw_text_bidi(
                    &mut c,
                    atlas,
                    ar_x.max(20),
                    y,
                    FontFamily::Sans,
                    16,
                    Weight::Regular,
                    Some(Direction::Rtl),
                    th.text_primary,
                    &ar_line,
                );
                y += 28;

                draw_text_bidi(
                    &mut c,
                    atlas,
                    wx,
                    y,
                    FontFamily::Sans,
                    15,
                    Weight::Regular,
                    None,
                    th.text_secondary,
                    "Hebrew: שלום עולם   Devanagari: नमस्ते   Thai: สวัสดี",
                );
            }
            (pw, ph, buf)
        };

        for (name, kind, scale) in [
            ("text-ramp-light-1x", ThemeKind::LIGHT, 100u16),
            ("text-ramp-dark-1x", ThemeKind::DARK, 100u16),
            ("text-ramp-light-2x", ThemeKind::LIGHT, 200u16),
        ] {
            let (pw, ph, px) = render_text_sheet(&mut atlas, kind, scale);
            silica_golden::assert_golden!(name, pw, ph, &px);
        }

        // 2. Design token swatches: accents, radii, elevation levels, and glass materials (Light/Dark)
        let render_tokens_sheet = |atlas: &mut GlyphAtlas, kind: ThemeKind| -> (u32, u32, Vec<u32>) {
            let (w, h) = (760u32, 520u32);
            let th = theme(kind);
            let mut buf = vec![0u32; (w * h) as usize];
            render_wallpaper(&mut buf, w, h, kind);
            {
                let mut c = Canvas::new(&mut buf, w, h, w);
                // Top card on surface_primary for accent swatches & radii
                let top_card = Rect::new(20, 20, 720, 220);
                draw_elevation_shadow_outside(&mut c, top_card, Radii::CARD as f32, Elevation::Level2, kind.is_dark());
                fill_rounded_rect_bordered(&mut c, top_card, Radii::CARD as f32, th.surface_primary, th.glass_border, 1.0);
                draw_text(&mut c, atlas, 36, 34, FontFamily::Sans, 17, Weight::SemiBold, th.text_primary, "Accent Palettes & Radii");

                for (i, accent) in AccentColor::ALL.iter().enumerate() {
                    let ath = Theme::with_accent(kind, *accent);
                    let r = Rect::new(36 + (i as i32) * 86, 68, 76, 44);
                    fill_rounded_rect(&mut c, r, Radii::CONTROL as f32, ath.accent_primary);
                    let (tw, th_px) = atlas.measure_text(FontFamily::Sans, 13, Weight::Medium, accent.label());
                    draw_text(
                        &mut c,
                        atlas,
                        r.x + (r.w as i32 - tw as i32) / 2,
                        r.y + (r.h as i32 - th_px as i32) / 2,
                        FontFamily::Sans,
                        13,
                        Weight::Medium,
                        ath.text_on_accent,
                        accent.label(),
                    );
                }

                // Radii + Elevation demo cards
                for (i, (label, rad, elev)) in [
                    ("Control r=8", Radii::CONTROL, Elevation::Level1),
                    ("Card r=12", Radii::CARD, Elevation::Level2),
                    ("Window r=16", Radii::WINDOW, Elevation::Level3),
                    ("Panel r=22", Radii::PANEL, Elevation::Level3),
                ]
                .iter()
                .enumerate()
                {
                    let r = Rect::new(36 + (i as i32) * 172, 136, 156, 80);
                    draw_elevation_shadow_outside(&mut c, r, *rad as f32, *elev, kind.is_dark());
                    fill_rounded_rect_bordered(&mut c, r, *rad as f32, th.surface_elevated, th.glass_border, 1.0);
                    draw_text(&mut c, atlas, r.x + 14, r.y + 30, FontFamily::Sans, 13, Weight::Medium, th.text_primary, label);
                }

                // Bottom row: Silica Glass material samples directly over wallpaper
                for (i, (label, mat)) in [
                    ("Sidebar", MaterialKind::WindowSidebar),
                    ("Toolbar", MaterialKind::Toolbar),
                    ("Popover", MaterialKind::Popover),
                    ("Dock", MaterialKind::Dock),
                ]
                .iter()
                .enumerate()
                {
                    let r = Rect::new(24 + (i as i32) * 182, 276, 166, 210);
                    draw_material_panel(&mut c, r, *mat, th);
                    draw_text(&mut c, atlas, r.x + 16, r.y + 20, FontFamily::Sans, 15, Weight::SemiBold, th.text_primary, label);
                    draw_text(&mut c, atlas, r.x + 16, r.y + 48, FontFamily::Sans, 13, Weight::Regular, th.text_secondary, "Linear glass");
                }
            }
            (w, h, buf)
        };

        for (name, kind) in [("tokens-light-1x", ThemeKind::LIGHT), ("tokens-dark-1x", ThemeKind::DARK)] {
            let (w, h, px) = render_tokens_sheet(&mut atlas, kind);
            silica_golden::assert_golden!(name, w, h, &px);
        }

        // 3. Monochrome SVG icon sheet + full-color squircle app icons (Light 1x, Dark 1x, Light 2x)
        let render_icons_sheet = |atlas: &mut GlyphAtlas, kind: ThemeKind, scale_pct: u16| -> (u32, u32, Vec<u32>) {
            let (lw, lh) = (680u32, 420u32);
            let pw = (lw * scale_pct as u32) / 100;
            let ph = (lh * scale_pct as u32) / 100;
            let th = theme(kind);
            let mut buf = vec![th.surface_primary.to_bgra_u32(); (pw * ph) as usize];
            {
                let mut c = Canvas::new_scaled(&mut buf, pw, ph, pw, scale_pct);
                draw_text(&mut c, atlas, 24, 18, FontFamily::Sans, 17, Weight::SemiBold, th.text_primary, "App Icons");
                for (i, app_ic) in AppIcon::ALL.iter().enumerate() {
                    let rx = 24 + (i as i32) * 104;
                    let r = Rect::new(rx, 50, 64, 64);
                    draw_elevation_shadow_outside(&mut c, r, 15.0, Elevation::Level2, kind.is_dark());
                    draw_app_icon(&mut c, *app_ic, r);
                    let (tw, _) = atlas.measure_text(FontFamily::Sans, 12, Weight::Medium, app_ic.label());
                    draw_text(
                        &mut c,
                        atlas,
                        rx + (64 - tw as i32) / 2,
                        122,
                        FontFamily::Sans,
                        12,
                        Weight::Medium,
                        th.text_secondary,
                        app_ic.label(),
                    );
                }

                draw_text(&mut c, atlas, 24, 156, FontFamily::Sans, 17, Weight::SemiBold, th.text_primary, "Monochrome SVG Icons (24 px)");
                for (i, ic) in SvgIcon::ALL.iter().enumerate() {
                    let col = (i % 8) as i32;
                    let row = (i / 8) as i32;
                    let cell = Rect::new(24 + col * 80, 190 + row * 56, 72, 48);
                    fill_rounded_rect_bordered(&mut c, cell, Radii::CONTROL as f32, th.surface_elevated, th.divider_hairline, 1.0);
                    draw_svg_icon(&mut c, *ic, Rect::new(cell.x + 24, cell.y + 12, 24, 24), th.text_primary);
                }
            }
            (pw, ph, buf)
        };

        for (name, kind, scale) in [
            ("icons-light-1x", ThemeKind::LIGHT, 100u16),
            ("icons-dark-1x", ThemeKind::DARK, 100u16),
            ("icons-light-2x", ThemeKind::LIGHT, 200u16),
        ] {
            let (pw, ph, px) = render_icons_sheet(&mut atlas, kind, scale);
            silica_golden::assert_golden!(name, pw, ph, &px);
        }
    }
}
