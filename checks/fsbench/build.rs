fn main() {
    println!("cargo::rustc-link-arg-bins=--image-base=0x40000000");
}
