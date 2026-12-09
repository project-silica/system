//! Links the benchmark at an address no other program uses (they all start
//! at 0x400000), so a profile of the guest (`tools/profile.sh --fs`) tells
//! a sample of the benchmark from one of the service it measures.
fn main() {
    println!("cargo::rustc-link-arg-bins=--image-base=0x40000000");
}
