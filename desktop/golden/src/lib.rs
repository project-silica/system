//! Golden images: what a screen must look like, approved by a person.
//!
//! A golden is a PNG under a crate's `goldens/` directory, named after the
//! screen it shows. A test renders the screen and calls [`assert_golden!`];
//! the frame must match the golden pixel for pixel, outside regions the caller
//! names as live (a clock). On a mismatch the actual frame and a diff image are
//! written to `$SILICA_GOLDEN_OUT` (default: `<temp>/silica-golden`) for review.
//!
//! `tools/golden.sh --update` (`SILICA_GOLDEN_UPDATE=1`) rewrites the goldens
//! from what the code renders now; the PR then shows the changed images, and
//! approving the PR approves them. A golden is never created implicitly: a
//! test without one fails until it is made on purpose.

use std::path::{Path, PathBuf};

pub use silica_png::Image;
use silica_png::{decode, encode_bgra_png};

/// A rectangle of the frame the comparison skips (a value that changes on its
/// own, such as a clock): its pixels are neither compared nor, on update,
/// trusted to stay the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl Region {
    fn contains(&self, x: u32, y: u32) -> bool {
        x >= self.x && y >= self.y && x - self.x < self.width && y - self.y < self.height
    }
}

/// How two frames of the same size differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Difference {
    /// Pixels that differ in any channel, outside the skipped regions.
    pub pixels: usize,
    /// The largest difference in any one channel.
    pub max_channel: u8,
    /// The smallest rectangle holding every differing pixel: (x, y, w, h).
    pub bounds: Option<(u32, u32, u32, u32)>,
}

fn channel_delta(a: u32, b: u32) -> u8 {
    (0..4).map(|s| ((a >> (s * 8)) as u8).abs_diff((b >> (s * 8)) as u8)).max().unwrap_or(0)
}

/// Compare two frames; frames of different sizes are an error.
pub fn compare(expected: &Image, actual: &Image, skip: &[Region]) -> Result<Difference, String> {
    if (expected.width, expected.height) != (actual.width, actual.height) {
        return Err(format!("size {}x{} differs from the golden's {}x{}", actual.width, actual.height, expected.width, expected.height));
    }
    let mut d = Difference::default();
    let (mut x0, mut y0, mut x1, mut y1) = (u32::MAX, u32::MAX, 0, 0);
    for y in 0..actual.height {
        for x in 0..actual.width {
            let i = (y * actual.width + x) as usize;
            let delta = channel_delta(expected.pixels[i], actual.pixels[i]);
            if delta == 0 || skip.iter().any(|r| r.contains(x, y)) {
                continue;
            }
            d.pixels += 1;
            d.max_channel = d.max_channel.max(delta);
            (x0, y0, x1, y1) = (x0.min(x), y0.min(y), x1.max(x), y1.max(y));
        }
    }
    if d.pixels > 0 {
        d.bounds = Some((x0, y0, x1 - x0 + 1, y1 - y0 + 1));
    }
    Ok(d)
}

/// A review image: the actual frame faded to grey, differing pixels in
/// magenta, skipped regions tinted blue.
pub fn diff_image(expected: &Image, actual: &Image, skip: &[Region]) -> Vec<u32> {
    let mut out = Vec::with_capacity(actual.pixels.len());
    for y in 0..actual.height {
        for x in 0..actual.width {
            let i = (y * actual.width + x) as usize;
            let a = actual.pixels[i];
            let luma = (((a >> 16) & 0xFF) * 3 + ((a >> 8) & 0xFF) * 6 + (a & 0xFF)) / 10;
            let faded = 0xC0 + luma / 4;
            let grey = 0xFF00_0000 | faded << 16 | faded << 8 | faded;
            out.push(if skip.iter().any(|r| r.contains(x, y)) {
                0xFF00_0000 | (faded / 2) << 16 | (faded / 2) << 8 | faded
            } else if expected.pixels.get(i).is_none_or(|&e| e != a) {
                0xFFFF_00FF
            } else {
                grey
            });
        }
    }
    out
}

/// A golden's name: lower-case letters, digits and dashes, so a name read
/// from a guest's output can never leave the goldens directory.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// What [`check`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The frame matches the golden.
    Matched,
    /// The golden was (re)written from the frame (update mode).
    Written,
}

/// Where actual and diff images go for review.
pub fn review_dir() -> PathBuf {
    std::env::var_os("SILICA_GOLDEN_OUT").map_or_else(|| std::env::temp_dir().join("silica-golden"), PathBuf::from)
}

/// Whether goldens are being rewritten (`tools/golden.sh --update`).
pub fn updating() -> bool {
    std::env::var("SILICA_GOLDEN_UPDATE").is_ok_and(|v| v == "1")
}

fn write_png(path: &Path, image: &Image) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::write(path, encode_bgra_png(image.width, image.height, &image.pixels)).map_err(|e| format!("{}: {e}", path.display()))
}

/// Check `actual` against `<goldens>/<name>.png`, or rewrite the golden when
/// `update` is set (only if it changed, so unchanged goldens keep their bytes).
pub fn check(goldens: &Path, name: &str, actual: &Image, skip: &[Region], review: &Path, update: bool) -> Result<Outcome, String> {
    if !valid_name(name) {
        return Err(format!("golden name {name:?} is not lower-case letters, digits and dashes"));
    }
    let path = goldens.join(format!("{name}.png"));
    let expected = match std::fs::read(&path) {
        Ok(bytes) => Some(decode(&bytes, usize::MAX).map_err(|e| format!("{}: not a readable PNG: {e:?}", path.display()))?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let difference = match &expected {
        Some(exp) => compare(exp, actual, skip).map(Some).unwrap_or(None),
        None => None,
    };
    if difference.is_some_and(|d| d.pixels == 0) {
        return Ok(Outcome::Matched);
    }
    if update {
        write_png(&path, actual)?;
        return Ok(Outcome::Written);
    }
    let actual_path = review.join(format!("{name}.actual.png"));
    write_png(&actual_path, actual)?;
    let Some(exp) = expected else {
        return Err(format!(
            "{name}: no approved golden at {} (actual frame: {}; run tools/golden.sh --update, review the image, commit it)",
            path.display(),
            actual_path.display()
        ));
    };
    let diff_path = review.join(format!("{name}.diff.png"));
    let msg = match difference {
        None => compare(&exp, actual, skip).err().unwrap_or_default(),
        Some(d) => {
            let diff = Image { width: actual.width, height: actual.height, pixels: diff_image(&exp, actual, skip) };
            write_png(&diff_path, &diff)?;
            let (x, y, w, h) = d.bounds.unwrap_or_default();
            format!("{} pixels differ (largest channel difference {}) within {w}x{h} at {x},{y}", d.pixels, d.max_channel)
        }
    };
    Err(format!(
        "{name}: {msg}; actual: {}, diff: {} (if the change is intended: tools/golden.sh --update and commit the new golden)",
        actual_path.display(),
        diff_path.display()
    ))
}

/// Panic unless the frame matches `<crate>/goldens/<name>.png` (see the
/// crate documentation); used through [`assert_golden!`].
pub fn assert_golden(crate_dir: &str, name: &str, width: u32, height: u32, bgra: &[u32]) {
    assert_eq!(bgra.len(), width as usize * height as usize, "{name}: {width}x{height} frame has {} pixels", bgra.len());
    let actual = Image { width, height, pixels: bgra.to_vec() };
    if let Err(e) = check(&Path::new(crate_dir).join("goldens"), name, &actual, &[], &review_dir(), updating()) {
        panic!("golden {e}");
    }
}

/// `assert_golden!(name, width, height, bgra_pixels)`: the frame must match
/// the calling crate's `goldens/<name>.png`.
#[macro_export]
macro_rules! assert_golden {
    ($name:expr, $width:expr, $height:expr, $pixels:expr) => {
        $crate::assert_golden(env!("CARGO_MANIFEST_DIR"), $name, $width, $height, $pixels)
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image(px: &[u32], w: u32) -> Image {
        Image { width: w, height: px.len() as u32 / w, pixels: px.to_vec() }
    }

    #[test]
    fn differences_outside_skipped_regions_are_counted() {
        let a = image(&[0xFF000000; 16], 4);
        let mut b = a.clone();
        b.pixels[5] = 0xFF000010;
        b.pixels[15] = 0xFF100000;
        let d = compare(&a, &b, &[]).expect("same size");
        assert_eq!((d.pixels, d.max_channel, d.bounds), (2, 0x10, Some((1, 1, 3, 3))));
        let skip = [Region { x: 3, y: 3, width: 1, height: 1 }];
        assert_eq!(compare(&a, &b, &skip).expect("same size").pixels, 1);
        assert!(compare(&a, &image(&[0; 8], 4), &[]).is_err());
    }

    #[test]
    fn check_writes_review_images_and_updates_only_on_request() {
        let dir = std::env::temp_dir().join(format!("silica-golden-test-{}", std::process::id()));
        let goldens = dir.join("goldens");
        let review = dir.join("review");
        let frame = image(&[0xFF112233; 6], 3);
        // No golden: an error, with the actual frame written for review.
        assert!(check(&goldens, "screen", &frame, &[], &review, false).is_err());
        assert!(review.join("screen.actual.png").exists());
        // Update writes it; then it matches.
        assert_eq!(check(&goldens, "screen", &frame, &[], &review, true), Ok(Outcome::Written));
        assert_eq!(check(&goldens, "screen", &frame, &[], &review, false), Ok(Outcome::Matched));
        let mut other = frame.clone();
        other.pixels[0] = 0xFF000000;
        let err = check(&goldens, "screen", &other, &[], &review, false).expect_err("differs");
        assert!(err.contains("1 pixels differ"), "{err}");
        assert!(review.join("screen.diff.png").exists());
        assert!(check(&goldens, "../escape", &frame, &[], &review, true).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
