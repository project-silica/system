fn main() {
    idlc::build(&silica_interfaces::sources(&["silica/block/device.idl", "silica/block/partitions.idl"]));
}
