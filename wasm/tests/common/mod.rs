//! Building test programs: clang for wasm32, rust-lld to link.

use std::path::PathBuf;
use std::process::Command;

fn lld() -> PathBuf {
    let sysroot = Command::new("rustc").args(["--print", "sysroot"]).output().expect("rustc");
    let sysroot = String::from_utf8(sysroot.stdout).unwrap();
    let host = Command::new("rustc").arg("-vV").output().expect("rustc");
    let host = String::from_utf8(host.stdout).unwrap();
    let host = host.lines().find_map(|l| l.strip_prefix("host: ")).unwrap().to_string();
    PathBuf::from(sysroot.trim()).join("lib/rustlib").join(host).join("bin/rust-lld")
}

pub fn run(cmd: &mut Command) {
    let out = cmd.output().unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
    assert!(out.status.success(), "{cmd:?}: {}", String::from_utf8_lossy(&out.stderr));
}

/// Build `programs/<name>.c` for wasm32 (exports only, no entry): its bytes.
pub fn wasm_of(name: &str, flags: &[&str]) -> Vec<u8> {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("wasm-programs");
    std::fs::create_dir_all(&dir).unwrap();
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/programs").join(format!("{name}.c"));
    let obj = dir.join(format!("{name}.o"));
    let out = dir.join(format!("{name}.wasm"));
    run(Command::new("clang")
        .args(["--target=wasm32", "-O2", "-ffp-contract=off", "-nostdlib", "-c"])
        .args(flags)
        .arg(&src)
        .arg("-o")
        .arg(&obj));
    run(Command::new(lld()).args(["-flavor", "wasm", "--no-entry", "--export-dynamic", "-o"]).arg(&out).arg(&obj));
    std::fs::read(&out).unwrap()
}
