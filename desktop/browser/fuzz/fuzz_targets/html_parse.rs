#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use silica_browser::html::Document;
use silica_browser::http::parse_response;
use silica_browser::origin::{CookieJar, Origin, Url, is_valid_fs_name, sanitize_filename};

fuzz_target!(|data: &[u8]| {
    let _ = parse_response(data);

    if let Ok(text) = core::str::from_utf8(data) {
        let _ = Document::parse(text);
        let _ = Url::parse(text);

        let safe = sanitize_filename(text);
        assert!(is_valid_fs_name(&safe), "sanitized filename must always pass valid_name");

        if let Ok(origin) = Origin::parse("https://fuzz.silica.test:8443") {
            let mut jar = CookieJar::new();
            for line in text.lines().take(16) {
                jar.ingest_set_cookie(&origin, line);
            }
            let _ = jar.cookie_header(&origin, "/", true);
        }
    }
});
