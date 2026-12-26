use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::silica::process::{CommandExt, DirAccess, Image};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

const TARGET: &str = if cfg!(target_arch = "aarch64") { "aarch64-projectsilica-silica" } else { "amd64-projectsilica-silica" };
const KERNEL_TARGET: &str = if cfg!(target_arch = "aarch64") { "aarch64-unknown-none-softfloat" } else { "x86_64-unknown-none" };

static FAILED: AtomicBool = AtomicBool::new(false);

fn test(name: &str, ok: bool) {
    println!("TEST sdk.{name} {}", if ok { "PASS" } else { "FAIL" });
    if !ok {
        FAILED.store(true, Ordering::Relaxed);
    }
}

fn run(program: &str, bits: u8, args: &[&str]) -> (bool, String) {
    run_with(program, bits, args, "")
}

fn run_with(program: &str, bits: u8, args: &[&str], typed: &str) -> (bool, String) {
    let start = Instant::now();
    let file = if program.contains('/') { program.to_string() } else { format!("/sdk/bin/{program}") };
    let image = match Image::open(file) {
        Ok(image) => image,
        Err(e) => {
            println!("$ {program}: {e}");
            return (false, String::new());
        }
    };
    let started = Command::new(program)
        .image(&image, 1 << bits)
        .args(args)
        .env_clear()
        .env("PATH", "/sdk/bin")
        .env("TMPDIR", "/work/out")
        .env("GIVEN", "seen")
        .grant_dir("sdk", "/sdk", DirAccess::Run)
        .grant_dir("work/out", "/work/out", DirAccess::ReadWrite)
        .current_dir("/work/out")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let output = started.and_then(|mut child| {
        let _ = child.stdin.take().unwrap().write_all(typed.as_bytes());
        child.wait_with_output()
    });
    match output {
        Ok(o) => {
            let said = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
            println!("$ {program} {}: {} in {:?}\n{said}", args.join(" "), o.status, start.elapsed());
            (o.status.success(), said)
        }
        Err(e) => {
            println!("$ {program}: {e}");
            (false, String::new())
        }
    }
}

fn shown(from: impl Read) -> String {
    let mut all = String::new();
    let mut from = BufReader::new(from);
    loop {
        let at = all.len();
        match from.read_line(&mut all) {
            Ok(0) | Err(_) => return all,
            Ok(_) => print!("{}", &all[at..]),
        }
    }
}

const C: &str = r#"
#include <stdio.h>
int main(int c, char **v) { printf("hello from %s\n", c > 1 ? v[1] : "C"); return 0; }
"#;
const CXX: &str = r#"
#include <algorithm>
#include <iostream>
#include <vector>
int main() {
  std::vector<int> v{3, 1, 2};
  std::sort(v.begin(), v.end());
  for (int x : v) std::cout << x << ' ';
  try { throw 7; } catch (int x) { std::cout << x << std::endl; }
}
"#;

fn c() {
    fs::write("/work/out/a.c", C).unwrap();
    fs::write("/work/out/b.cpp", CXX).unwrap();
    let flags = ["-O2", "-static-pie"];
    test("c", run("/sdk/bin/clang", 30, &[&flags[..], &["a.c", "-o", "a"]].concat()).0);
    test("c_runs", run("/work/out/a", 26, &["Silica"]).1 == "hello from Silica\n");
    test("c_typed", run_with("clang", 30, &["-x", "c", "-", "-o", "typed"], C).0);
    test("c_typed_runs", run("/work/out/typed", 26, &[]).1 == "hello from C\n");
    test("cxx", run("/sdk/bin/clang++", 30, &[&flags[..], &["b.cpp", "-o", "b"]].concat()).0);
    test("cxx_runs", run("/work/out/b", 26, &[]).1 == "1 2 3 7\n");
}

const MACROS: &str = r#"
extern crate proc_macro;
use proc_macro::{Ident, TokenStream, TokenTree};
use std::sync::atomic::{AtomicU32, Ordering};
#[proc_macro_derive(Name)]
pub fn name(item: TokenStream) -> TokenStream {
    let mut it = item.into_iter();
    while let Some(t) = it.next() { if t.to_string() == "struct" { break } }
    let n = it.next().unwrap().to_string();
    format!("impl {n} {{ pub fn name() -> &'static str {{ {n:?} }} }}").parse().unwrap()
}
#[proc_macro]
pub fn count(_: TokenStream) -> TokenStream {
    static N: AtomicU32 = AtomicU32::new(0);
    println!("printed by a macro");
    format!("{}u32", N.fetch_add(1, Ordering::Relaxed)).parse().unwrap()
}
#[proc_macro]
pub fn authority(_: TokenStream) -> TokenStream {
    let read = std::fs::read_to_string("/work/out/note").unwrap();
    let write = std::fs::write("/work/out/note", "changed").is_err();
    let create = std::fs::write("/work/out/new", "new").is_err();
    let run = std::process::Command::new("/sdk/bin/rustc").arg("-V").output().is_err();
    let env = std::env::var("GIVEN").unwrap();
    format!("({read:?}, {write}, {create}, {run}, {env:?})").parse().unwrap()
}
#[proc_macro_attribute]
pub fn renamed(args: TokenStream, item: TokenStream) -> TokenStream {
    let to = args.into_iter().next().unwrap().to_string();
    let mut fun = false;
    item.into_iter().map(|t| match t {
        TokenTree::Ident(i) if fun => { fun = false; TokenTree::Ident(Ident::new(&to, i.span())) }
        TokenTree::Ident(i) => { fun = i.to_string() == "fn"; TokenTree::Ident(i) }
        t => t,
    }).collect()
}
#[proc_macro]
pub fn panics(_: TokenStream) -> TokenStream { panic!("said by the macro") }
#[proc_macro]
pub fn exits(_: TokenStream) -> TokenStream { std::process::exit(3) }
"#;
const USER: &str = r#"
use m::{Name, authority, count, renamed};
#[derive(Name)] struct Silica;
#[renamed(b)] fn a() -> u32 { 7 }
fn main() {
    println!("{} {} {} {}", Silica::name(), count!(), count!(), b());
    println!("{:?}", authority!());
}
"#;

fn rust() {
    let rustc = "/sdk/bin/rustc";
    let (ok, said) = run(rustc, 28, &["-vV"]);
    test("rustc", ok && said.contains(&format!("host: {TARGET}")));
    let (ok, said) = run(rustc, 28, &["--print", "sysroot"]);
    test("rustc_finds_its_libraries", ok && said.trim() == "/sdk");
    fs::write("/work/out/hello.rs", "fn main() { println!(\"hello from {}\", std::env::args().nth(1).unwrap()); }").unwrap();
    test("rust", run(rustc, 30, &["--edition=2024", "-O", "hello.rs"]).0);
    test("rust_runs", run("/work/out/hello", 26, &["Silica"]).1 == "hello from Silica\n");

    fs::write("/work/out/note", "as it was").unwrap();
    fs::write("/work/out/m.rs", MACROS).unwrap();
    fs::write("/work/out/user.rs", USER).unwrap();
    test("macros", run(rustc, 30, &["--edition=2024", "--crate-type=proc-macro", "m.rs"]).0);
    test("macros_used", run(rustc, 31, &["--edition=2024", "--extern", "m=libm.so", "user.rs"]).0);
    let (ok, said) = run("/work/out/user", 26, &[]);
    test("macros_expand", ok && said.starts_with("Silica 0 1 7\n"));
    let kept = fs::read("/work/out/note").unwrap() == b"as it was" && !fs::exists("/work/out/new").unwrap();
    test("macros_only_read", kept && said.contains(r#"("as it was", true, true, true, "seen")"#));
    for (name, says) in [("panics", "said by the macro"), ("exits", "its program ended: exit status: 3")] {
        fs::write("/work/out/bad.rs", format!("m::{name}!{{}} fn main() {{}}")).unwrap();
        let (ok, said) = run(rustc, 31, &["--edition=2024", "--extern", "m=libm.so", "bad.rs"]);
        test(&format!("macro_{name}"), !ok && said.contains(says) && !said.contains("compiler unexpectedly panicked"));
    }
}

fn cargo(dir: &str, access: DirAccess, args: &[&str]) -> (bool, String) {
    cargo_with("/sdk/bin/cargo", 31, dir, dir, access, args, &[])
}

fn cargo_with(
    program: &str,
    bits: u8,
    given: &str,
    dir: &str,
    access: DirAccess,
    args: &[&str],
    env: &[(String, String)],
) -> (bool, String) {
    println!("$ cd {dir}; cargo {}", args.join(" "));
    let start = Instant::now();
    let image = Image::open(program).unwrap();
    let mut child = Command::new(program)
        .image(&image, 1 << bits)
        .args(args)
        .env_clear()
        .env("PATH", "/sdk/bin")
        .env("CARGO_HOME", "/work/home")
        .env("HOME", "/work/home")
        .env("CARGO_TARGET_DIR", "/work/target")
        .envs(env.iter().map(|(name, value)| (name, value)))
        .grant_dir("sdk", "/sdk", DirAccess::Run)
        .grant_dir(&given[1..], given, access)
        .grant_dir("work/home", "/work/home", DirAccess::ReadWrite)
        .grant_dir("work/target", "/work/target", DirAccess::ReadWrite)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let stderr = std::thread::spawn(move || shown(stderr));
    let said = shown(child.stdout.take().unwrap()) + &stderr.join().unwrap();
    let status = child.wait().unwrap();
    println!("cargo {}: {status} in {:?}", args[0], start.elapsed());
    (status.success(), said)
}

fn is_the_hosts(name: &str, made: &str) -> bool {
    let made = fs::read(made).unwrap_or_default();
    let host = fs::read(format!("/src/built/{name}")).unwrap();
    let differs = made.iter().zip(&host).position(|(a, b)| a != b);
    println!("{name}: {} bytes, the host's {}, the first that differs {differs:?}", made.len(), host.len());
    made == host
}

fn kernel() {
    let strip = "profile.release.strip='symbols'";
    let build = ["build", "--release", "--locked", "--offline", "-p", "kernel", "--target", KERNEL_TARGET, "--config", strip];
    let made = format!("/work/target/{KERNEL_TARGET}/release/kernel");
    test("kernel", cargo("/src/kernel", DirAccess::Read, &build).0);
    test("kernel_is_the_hosts", is_the_hosts("kernel", &made));
    let (ok, said) = cargo("/src/kernel", DirAccess::Read, &build);
    test("kernel_is_fresh", ok && fs::exists(&made).unwrap() && !said.contains("Compiling"));
}

fn projects() {
    let build = ["build", "--release", "--offline"];
    let made = |name: &str| format!("/work/target/{TARGET}/release/{name}");
    test("new_app", run("/sdk/bin/silica-sdk", 28, &["new", "window", "window"]).0);
    test("app", cargo("/work/out/window", DirAccess::ReadWrite, &build).0);
    test("app_is_the_hosts", is_the_hosts("window", &made("window")));
    test("sources", run("/sdk/bin/silica-sdk", 28, &["sources", "silica"]).0);
    let of = ["--manifest-path", "system/Cargo.toml", "--locked", "-p", "virtio-rng", "--config", "profile.release.strip='symbols'"];
    test("driver", cargo("/work/out/silica", DirAccess::Read, &[&build[..], &of].concat()).0);
    test("driver_is_the_hosts", is_the_hosts("virtio-rng", &made("virtio-rng")));
}

fn cargo_itself() {
    let tree = "/cargo/cargo";
    test(
        "cargo_unpacks",
        cargo_with("/sdk/bin/cargo", 31, "/cargo", tree, DirAccess::Read, &["fetch", "--locked", "--offline", "--target", TARGET], &[]).0,
    );
    let mut unpacked = fs::read_dir("/work/home/registry/src").into_iter().flatten().flatten();
    let unpacked = unpacked.next().map(|dir| dir.path().display().to_string()).unwrap_or_default();
    let maps = [("/work/target", "/built"), ("/cargo", "/source"), (&unpacked, "/crates")];
    let maps = maps.map(|(from, to)| format!("-prefix-map={from}={to}"));
    let march = if cfg!(target_arch = "aarch64") { "armv8-a" } else { "x86-64-v3" };
    let c = format!("--target={TARGET} --sysroot=/sdk/sysroot/{TARGET} -march={march} -ffile{}", maps.join(" -ffile"));
    let rust = maps.each_ref().map(|map| format!("'--remap-path{}'", map.replace("-prefix-map", "-prefix")));
    let rust = format!("target.{TARGET}.rustflags=[{}]", rust.join(","));
    let of = |tool: &str| format!("{tool}_{}", TARGET.replace('-', "_"));
    let tools = [("CC", "/sdk/bin/clang"), ("CXX", "/sdk/bin/clang++"), ("AR", "/sdk/bin/llvm-ar"), ("CFLAGS", &c), ("CXXFLAGS", &c)];
    let env = tools.map(|(tool, value)| (of(tool), value.to_string()));
    let strip = "profile.release.strip='symbols'";
    let build = ["build", "--release", "--locked", "--offline", "--target", TARGET, "--bin", "cargo", "--config", &rust, "--config", strip];
    let made = format!("/work/target/{TARGET}/release/cargo");
    test("cargo_itself", cargo_with("/sdk/bin/cargo", 32, "/cargo", tree, DirAccess::Read, &build, &env).0);
    test("cargo_is_the_hosts", is_the_hosts("cargo", &made));
    let new = ["new", "--vcs", "none", "made-by-it"];
    let made_by_it = fs::exists(&made).unwrap()
        && cargo_with(&made, 31, "/work/out", "/work/out", DirAccess::ReadWrite, &new, &[]).0
        && cargo_with(
            &made,
            31,
            "/work/out/made-by-it",
            "/work/out/made-by-it",
            DirAccess::ReadWrite,
            &["build", "--offline", "--target", TARGET],
            &[],
        )
        .0;
    let program = format!("/work/target/{TARGET}/debug/made-by-it");
    test("cargo_it_made_works", made_by_it && run(&program, 26, &[]).1 == "Hello, world!\n");
}

fn main() -> ExitCode {
    for dir in ["out", "home", "target"] {
        fs::create_dir_all(format!("/work/{dir}")).unwrap();
    }
    c();
    rust();
    kernel();
    projects();
    cargo_itself();
    ExitCode::from(FAILED.load(Ordering::Relaxed) as u8)
}
