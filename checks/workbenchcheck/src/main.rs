#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use silica_protocols::session::manager::{self as session, State};
use silica_protocols::ui::a11y::{self, Role};
use silica_protocols::ui::compositor;
use silica_rt::ipc::{Channel, Handle};
use silica_rt::mem::Object;
use silica_rt::sys::{self, Cap, ObjectType, Wait};
use silica_rt::{ProcessInfo, println, slots};

silica_rt::main!(main);

const SESSION: Cap = Cap(slots::FIRST_GRANT);
const COMPOSITOR: Cap = Cap(slots::FIRST_GRANT + 1);
const SECOND: u64 = 1_000_000_000;
const APP: &str = "silica-sdk";
const PASSPHRASE: &str = "a passphrase of this check";
const KEY: u32 = 0;
const TEXT: u32 = 6;
const ENTER: u32 = 0x28;
const CTRL: u32 = 0xe0;
const D: u32 = 0x07;
const C: u32 = 0x06;

const STEPS: [(&str, &str, &str); 8] = [
    ("new", "cargo new hello", "Cargo.toml"),
    ("folder", "cd hello", "~/hello$ "),
    ("build", "cargo build", "~/hello$ "),
    ("run", "./target/debug/hello", "Hello, world! | "),
    ("test", "cargo test", "~/hello$ "),
    ("app", "silica-sdk new window window", "Created Silica app 'window'"),
    ("not_there", "cat /apps", "cat: "),
    ("downloads", "cd /downloads", "/downloads$ "),
];
const PROGRAM: &str = "int puts(const char *); int main(void) { return puts(\"said by C\") < 0; }";

struct Check {
    compositor: compositor::Client<Channel, Handle>,
    nap: Object,
}

impl Check {
    fn until<T>(&mut self, what: &str, seconds: u64, mut look: impl FnMut(&mut Self) -> Option<T>) -> Result<T, String> {
        let clock = silica_rt::clock();
        let end = clock.now() + seconds * SECOND;
        loop {
            if let Some(found) = look(self) {
                return Ok(found);
            }
            if clock.now() >= end {
                return Err(format!("{what}: not in {seconds} s; the terminal says {:?}", self.says()));
            }
            let _ = sys::recv(self.nap.cap(), Wait::Until(clock.now() + SECOND / 20));
        }
    }

    fn node(&mut self, is: impl Fn(&a11y::Node) -> bool) -> Option<String> {
        let endpoint = self.compositor.open_a11y().ok()?.a11y;
        let mut tree = a11y::Client::<Channel, Handle>::from(Channel::owned_within(endpoint, 10 * SECOND));
        let mut from = 0;
        loop {
            let part = tree.snapshot(from).ok()?;
            let (mut count, total) = (0, part.total);
            for node in part.nodes.iter() {
                if is(&node) {
                    return Some(node.value.to_string());
                }
                count += 1;
            }
            from += count;
            if count == 0 || from >= total {
                return None;
            }
        }
    }

    fn says(&mut self) -> Option<String> {
        self.node(|node| node.role == Role::Terminal)
    }

    fn input(&mut self, kind: u32, code: u32, down: bool) -> Result<(), String> {
        self.compositor.inject_input(kind, code, i32::from(down), 0).map(drop).map_err(|e| format!("a key: {e:?}"))
    }

    fn key(&mut self, held: Option<u32>, code: u32) -> Result<(), String> {
        held.map_or(Ok(()), |held| self.input(KEY, held, true))?;
        self.input(KEY, code, true)?;
        self.input(KEY, code, false)?;
        held.map_or(Ok(()), |held| self.input(KEY, held, false))
    }

    fn line(&mut self, line: &str) -> Result<(), String> {
        for c in line.chars() {
            self.input(TEXT, c as u32, true)?;
        }
        self.until(line, 20, |c| c.says().filter(|said| said.ends_with(line)))?;
        self.key(None, ENTER)
    }

    fn start(&mut self, line: &str) -> Result<(), String> {
        self.line(line)?;
        self.until(line, 60, |c| c.says().filter(|said| said.ends_with("| ")))?;
        let _ = sys::recv(self.nap.cap(), Wait::Until(silica_rt::clock().now() + SECOND));
        self.says().filter(|said| said.ends_with("| ")).map(drop).ok_or_else(|| format!("{line}: ended: {:?}", self.says()))
    }

    fn done(&mut self, name: &str, seconds: u64, wanted: &str) -> Result<(), String> {
        let said = self.until(name, seconds, |c| c.says().filter(|said| said.ends_with("$ ")))?;
        if !said.contains(wanted) || said.starts_with("exit status") {
            return Err(format!("{name}: the terminal says {said:?}"));
        }
        println!("TEST workbench.{name} PASS");
        Ok(())
    }
}

fn run() -> Result<(), String> {
    let mut session = session::Client::<Channel, Handle>::from(Channel::within(SESSION, 10 * SECOND));
    let nap = Object::new(ObjectType::Notification, 0).map_err(|e| format!("no notification: {e:?}"))?;
    let mut check = Check { compositor: Channel::within(COMPOSITOR, 10 * SECOND).into(), nap };

    check.until("a session to log in to", 30, |_| session.status().ok().filter(|r| r.status.state == State::Locked).map(drop))?;
    session.set_credentials("silica", "", PASSPHRASE).map_err(|e| format!("setting the passphrase: {e:?}"))?;
    session.login("silica", PASSPHRASE).map_err(|e| format!("logging in: {e:?}"))?;
    check.until("the SDK among the applications", 60, |_| {
        session.apps().ok().filter(|r| r.apps.iter().any(|a| a.app_id == APP)).map(drop)
    })?;
    session.launch(APP).map_err(|e| format!("opening it: {e:?}"))?;
    check.until("its window", 60, |c| c.says())?;
    println!("TEST workbench.opens PASS");

    for (name, line, wanted) in STEPS {
        check.line(line)?;
        check.done(name, 300, wanted)?;
    }

    check.start("clang -x c - -o said")?;
    check.line(PROGRAM)?;
    check.key(Some(CTRL), D)?;
    check.done("typed_to_a_program", 120, "/downloads$ ")?;
    check.line("./said")?;
    check.done("c", 30, "said by C | ")?;
    check.start("clang -x c - -o never")?;
    check.key(Some(CTRL), C)?;
    check.done("stopped", 30, "")
}

fn main(_info: &'static ProcessInfo) -> i64 {
    match run() {
        Ok(()) => {
            println!("WORKBENCHCHECK OK");
            0
        }
        Err(e) => {
            println!("ERROR: workbenchcheck: {e}");
            1
        }
    }
}
