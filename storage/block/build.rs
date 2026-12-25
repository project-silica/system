//! Generates the Rust modules of silica.block.Device and silica.block.Partitions into OUT_DIR.

fn main() {
    idlc::build(&silica_interfaces::sources(&["silica/block/device.idl", "silica/block/partitions.idl"]));
}
