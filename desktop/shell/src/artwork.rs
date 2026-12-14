//! Dock artwork in a 48-point design grid. No bitmap resampling at small sizes.
use silica_ui::draw::{draw_line_aa, fill_circle, fill_rounded_rect, stroke_circle, stroke_rounded_rect};
use silica_ui::gamma::{Canvas, Rect};
use silica_ui::icons::AppIcon;
use silica_ui::kit::glass::gradient;
use silica_ui::tokens::Color;

pub fn tile(c: &mut Canvas<'_>, r: Rect, app: Option<AppIcon>) {
    let s = r.w as f32 / 48.;
    let x = |u: f32| r.x as f32 + s * u;
    let y = |v: f32| r.y as f32 + s * v;
    let box_at =
        |u: f32, v: f32, w: f32, h: f32| Rect::new((x(u) + 0.5) as i32, (y(v) + 0.5) as i32, (w * s + 0.5) as u32, (h * s + 0.5) as u32);
    let rgb = Color::rgb;
    let white = rgb(255, 255, 255);
    let (top, bottom) = match app {
        None => (rgb(87, 208, 255), rgb(87, 65, 233)),
        Some(AppIcon::Files) => (rgb(105, 216, 255), rgb(0, 103, 236)),
        Some(AppIcon::Terminal) => (rgb(51, 60, 82), rgb(10, 14, 26)),
        Some(AppIcon::Settings) => (rgb(226, 235, 250), rgb(135, 150, 177)),
        Some(AppIcon::Text) => (rgb(255, 218, 104), rgb(249, 135, 41)),
        Some(AppIcon::Browser) => (rgb(85, 247, 227), rgb(0, 111, 178)),
        Some(AppIcon::Generic) => (rgb(167, 156, 255), rgb(93, 77, 194)),
    };
    let radius = s * 12.5;
    fill_rounded_rect(c, Rect::new(r.x, r.y + 2, r.w, r.h), radius, Color::rgba(6, 19, 48, 48));
    gradient(c, r, radius, top, bottom);
    stroke_rounded_rect(c, r, radius, 1., white.with_alpha(88));
    match app {
        None => {
            // A folded diamond, cut into four differently lit facets.
            for i in 0..=14 {
                let d = i as f32;
                for (dir, shade) in [(-1., white), (1., rgb(174, 237, 255))] {
                    draw_line_aa(c, x(24. - d), y(24. + dir * (14. - d)), x(24.), y(24. + dir * (14. - d)), 1.65 * s, shade);
                    draw_line_aa(
                        c,
                        x(24.),
                        y(24. + dir * (14. - d)),
                        x(24. + d),
                        y(24. + dir * (14. - d)),
                        1.65 * s,
                        if dir < 0. { rgb(191, 220, 255) } else { rgb(132, 157, 255) },
                    );
                }
            }
            fill_circle(c, x(24.), y(24.), 4.2 * s, rgb(82, 85, 226));
        }
        Some(AppIcon::Files) => {
            fill_rounded_rect(c, box_at(7., 11., 16., 12.), 4. * s, rgb(203, 243, 255));
            fill_rounded_rect(c, box_at(7., 15., 34., 21.), 4. * s, rgb(203, 243, 255));
            fill_rounded_rect(c, box_at(10., 17., 28., 14.), 2. * s, rgb(57, 152, 247));
            gradient(c, box_at(7., 20., 34., 17.), 4. * s, white, rgb(200, 231, 255));
        }
        Some(AppIcon::Terminal) => {
            for end in [14., 31.] {
                draw_line_aa(c, x(11.), y(end), x(20.), y(22.5), 3.6 * s, rgb(108, 243, 217));
            }
            draw_line_aa(c, x(24.), y(32.), x(36.), y(32.), 3.6 * s, white);
        }
        Some(AppIcon::Settings) => {
            let ink = rgb(49, 63, 87);
            for (dx, dy) in [(0., 16.), (8., 13.86), (13.86, 8.), (16., 0.), (13.86, -8.), (8., -13.86)] {
                draw_line_aa(c, x(24. - dx), y(24. - dy), x(24. + dx), y(24. + dy), 4.6 * s, ink);
            }
            fill_circle(c, x(24.), y(24.), 14.5 * s, ink);
            stroke_circle(c, x(24.), y(24.), 11. * s, 1.5 * s, white.with_alpha(180));
            fill_circle(c, x(24.), y(24.), 6. * s, top);
        }
        Some(AppIcon::Browser) => {
            fill_circle(c, x(24.), y(24.), 17. * s, rgb(3, 112, 199));
            stroke_circle(c, x(24.), y(24.), 16. * s, 2.4 * s, white);
            for (dir, col) in [(-1., white), (1., rgb(255, 103, 84))] {
                for i in -3..=3 {
                    draw_line_aa(c, x(24. + i as f32), y(24. + i as f32), x(24. + 9. * dir), y(24. - 9. * dir), 1.6 * s, col);
                }
            }
        }
        Some(AppIcon::Text) => {
            fill_rounded_rect(c, box_at(10., 7., 28., 34.), 4. * s, white);
            for (v, end) in [(15., 32.), (21., 32.), (27., 32.), (33., 26.)] {
                draw_line_aa(c, x(16.), y(v), x(end), y(v), 2.4 * s, if v == 15. { bottom } else { rgb(118, 133, 154) });
            }
        }
        Some(AppIcon::Generic) => {
            for u in [10., 26.] {
                for v in [10., 26.] {
                    fill_rounded_rect(c, box_at(u, v, 12., 12.), 3. * s, white);
                }
            }
        }
    }
}
