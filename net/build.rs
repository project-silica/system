//! Generates the Rust module of the silica.net.Device protocol into OUT_DIR.

fn main() {
    idlc::build(&silica_interfaces::sources(&["silica/net/device.idl"]));
}
