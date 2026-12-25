#![no_main]

use libfuzzer_sys::fuzz_target;
use silica_png::{decode, encode_bgra_png};

const MAX_PIXELS: usize = 256 * 256;

fuzz_target!(|data: &[u8]| {
    if let Ok(img) = decode(data, MAX_PIXELS) {
        assert!(img.pixels.len() <= MAX_PIXELS);
        assert_eq!(img.pixels.len(), img.width as usize * img.height as usize);
        let again = decode(&encode_bgra_png(img.width, img.height, &img.pixels), MAX_PIXELS).expect("own encoding decodes");
        assert_eq!(again, img);
    }
});
