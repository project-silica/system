use silica_ui::blur::{BlurScratch, GLASS_BLUR_RADIUS, backdrop_halo};
use silica_ui::gamma::{Canvas, Rect};
use silica_ui::tokens::{Theme, ThemeKind, material_spec};

use crate::window::MaterialRegionSpec;

#[derive(Default)]
pub struct MaterialService {
    scratch: BlurScratch,
}

impl MaterialService {
    pub const fn new() -> Self {
        Self { scratch: BlurScratch::new() }
    }

    #[inline]
    pub fn scratch_mut(&mut self) -> &mut BlurScratch {
        &mut self.scratch
    }

    pub fn max_halo(regions: &[MaterialRegionSpec], theme_kind: ThemeKind) -> i32 {
        let mut max_h = backdrop_halo(GLASS_BLUR_RADIUS);
        for r in regions {
            let spec = material_spec(r.kind, theme_kind);
            let h = backdrop_halo(spec.blur_radius);
            if h > max_h {
                max_h = h;
            }
        }
        max_h
    }

    pub fn render_region(
        &mut self,
        canvas: &mut Canvas<'_>,
        win_bounds: Rect,
        region: &MaterialRegionSpec,
        theme: &Theme,
        reduce_transparency: bool,
    ) {
        let target =
            Rect::new(win_bounds.x.saturating_add(region.rect.x), win_bounds.y.saturating_add(region.rect.y), region.rect.w, region.rect.h)
                .intersect(win_bounds);
        if target.is_empty() || target.intersect(canvas.clip).is_empty() {
            return;
        }
        if reduce_transparency {
            silica_ui::draw::fill_rounded_rect(canvas, target, region.radius as f32, theme.surface_elevated);
            silica_ui::draw::stroke_rounded_rect(canvas, target, region.radius as f32, 1.0, theme.glass_border);
            return;
        }
        let mut spec = material_spec(region.kind, theme.kind);
        spec.corner_radius = region.radius;
        spec.elevation = silica_ui::tokens::Elevation::Level0;
        self.scratch.draw_material_panel_with_spec(canvas, target, &spec, theme);
    }
}
