//! Generates the Rust module of the protocol `sample.Echo` into `OUT_DIR`.

fn main() {
    idlc::build(&silica_interfaces::sources(&["sample/echo.idl"]));
}
