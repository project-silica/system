//! Generates the Rust module of the sample.Echo protocol into OUT_DIR.

fn main() {
    idlc::build(&silica_interfaces::sources(&["sample/echo.idl"]));
}
