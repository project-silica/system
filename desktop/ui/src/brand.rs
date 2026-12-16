//! Silica's prism, shared by the first frame and Settings → About.
use crate::{gamma::Canvas, tokens::Color};

pub const SIZE: u32 = 115;
const TILE: &[u8; (SIZE * SIZE * 4) as usize] = include_bytes!(concat!(env!("OUT_DIR"), "/prism.rgba"));

/// The neutral field behind the prism extends to the screen edges on startup.
pub const BACKGROUND: Color = Color::rgb(TILE[0], TILE[1], TILE[2]);

pub fn draw(canvas: &mut Canvas<'_>, cx: i32, top: i32, opacity: u8) {
    let left = cx - SIZE as i32 / 2;
    let (pixels, _) = TILE.as_chunks::<4>();
    for (y, row) in pixels.chunks(SIZE as usize).enumerate() {
        for (x, p) in row.iter().enumerate() {
            canvas.put_pixel_aa(left + x as i32, top + y as i32, Color::rgba(p[0], p[1], p[2], opacity), p[3]);
        }
    }
}
