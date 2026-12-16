//! Prepare the project-silica profile artwork once on the build host. Neither
//! the compositor's first frame nor About needs a PNG decoder or a heap copy.
use std::{env, fs, path::PathBuf};

fn main() {
    let source = "icons/silica-avatar.png";
    println!("cargo:rerun-if-changed={source}");
    let image = silica_png::decode(&fs::read(source).unwrap(), 460 * 460).unwrap();
    assert_eq!((image.width, image.height), (460, 460));
    let mut rgba = Vec::new();
    for y in 0..115 {
        for x in 0..115 {
            let mut sum = [0u32; 3];
            let mut covered = 0;
            for j in (4 * y)..(4 * y + 4) {
                for i in (4 * x)..(4 * x + 4) {
                    let [b, g, r, _] = image.pixels[j * 460 + i].to_le_bytes();
                    for (channel, value) in sum.iter_mut().zip([r, g, b]) {
                        *channel += u32::from(value);
                    }
                    // Sample the rounded tile mask at the original resolution.
                    let dx = 100usize.saturating_sub(i.min(459 - i));
                    let dy = 100usize.saturating_sub(j.min(459 - j));
                    covered += u32::from(dx * dx + dy * dy <= 100 * 100);
                }
            }
            rgba.extend(sum.map(|v| ((v + 8) / 16) as u8));
            rgba.push(((covered * 255 + 8) / 16) as u8);
        }
    }
    fs::write(PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("prism.rgba"), rgba).unwrap();
}
