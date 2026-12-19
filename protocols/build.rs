//! Generates the Rust modules of the system's protocols into OUT_DIR.
use std::path::PathBuf;

fn main() {
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../idl/protocols/silica");
    let files: Vec<PathBuf> = [
        "audio/device.idl",
        "audio/mixer.idl",
        "camera/device.idl",
        "gpu/device.idl",
        "gpu/context.idl",
        "gpu/buffer.idl",
        "gpu/fence.idl",
        "device/manager.idl",
        "system/manager.idl",
        "system/pressure.idl",
        "power/manager.idl",
        "input/device.idl",
        "display/device.idl",
        "ui/a11y.idl",
        "ui/surface.idl",
        "ui/screencast.idl",
        "ui/compositor.idl",
        "ui/notifications.idl",
        "app/activation.idl",
        "session/manager.idl",
        "session/picker.idl",
        "console/terminal.idl",
        "console/port.idl",
        "log/reader.idl",
        "entropy/device.idl",
        "entropy/source.idl",
        "net/tcp.idl",
        "net/udp.idl",
        "net/dns.idl",
        "remote/session.idl",
        "watchdog/device.idl",
        "tpm/device.idl",
        "fs/directory.idl",
        "fs/file.idl",
        "fs/volumes.idl",
        "fs/seal.idl",
        "media/session.idl",
        "pkg/loader.idl",
        "pkg/store.idl",
        "system/slots.idl",
    ]
    .iter()
    .map(|f| root.join(f))
    .collect();
    for f in &files {
        println!("cargo::rerun-if-changed={}", f.display());
    }
    let protocols = idlc::load(&files).unwrap_or_else(|errs| {
        for e in errs {
            println!("cargo::warning=ERROR: {e}");
        }
        std::process::exit(1)
    });
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    for p in &protocols {
        let code = idlc::rustgen::rust(p).unwrap_or_else(|errs| {
            for e in errs {
                println!("cargo::warning=ERROR: {e}");
            }
            std::process::exit(1)
        });
        std::fs::write(out.join(idlc::rustgen::file_name(p)), code).unwrap();
    }
}
