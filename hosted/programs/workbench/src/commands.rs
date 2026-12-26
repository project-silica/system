use crate::run::{Inbox, Job, What};
use silica_workbench::grants::{CARGO_HOME, CERTS, HOME, SDK};
use silica_workbench::line::{assignment, resolve, words};
use std::collections::BTreeMap;
use std::io::{self, ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::{fs, mem};
use terminal::{Commands, LineKind, TerminalAction, TerminalState, TerminalWindow};

const SCROLLBACK: usize = 4000;
const AT_ONCE: usize = 256;
const LINE: usize = 4096;
const SHOWN: u64 = 1 << 20;

const HELP: &str = "\
  cargo · rustc · clang · clang++ · ld.lld · llvm-ar     the tools
  ./program [arguments]                                  what they build
  cd [folder] · ls [folder] · pwd · cat file
  mkdir folder · cp from to · mv from to · rm [-r] path
  NAME=value [command] · unset NAME · env
  clear · exit
Ctrl+C stops a program, Ctrl+D ends its input.
A program may change the folder you are in and nothing else of yours. Cargo
and your own programs may use the network. /downloads is your Downloads.";

struct Session {
    cwd: PathBuf,
    env: BTreeMap<String, String>,
    job: Option<Job>,
    said: [Vec<u8>; 2],
}

pub struct Workbench {
    sessions: BTreeMap<u32, Session>,
    inbox: Inbox,
}

fn environment() -> BTreeMap<String, String> {
    let certs = format!("{CERTS}/ca-certificates.pem");
    let path = format!("{SDK}/bin:{CARGO_HOME}/bin");
    let env = [
        ("PATH", path.as_str()),
        ("HOME", HOME),
        ("CARGO_HOME", CARGO_HOME),
        ("TMPDIR", "/tmp"),
        ("SSL_CERT_FILE", &certs),
        ("CC", "clang"),
        ("CXX", "clang++"),
        ("AR", "llvm-ar"),
    ];
    env.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect()
}

fn find(name: &str, cwd: &Path) -> Option<PathBuf> {
    if name.contains('/') {
        return Some(resolve(Path::new(HOME), cwd, name)).filter(|path| path.is_file());
    }
    let dirs = [Path::new(SDK).join("bin"), Path::new(CARGO_HOME).join("bin")];
    dirs.iter().map(|dir| dir.join(name)).find(|path| path.is_file())
}

fn kind(line: &str) -> LineKind {
    let word = line.trim_start().split([':', '[', ' ']).next();
    match word {
        Some("error" | "fatal") => LineKind::Danger,
        Some("warning") => LineKind::Warn,
        _ => LineKind::Normal,
    }
}

fn place(cwd: &Path) -> String {
    match cwd.strip_prefix(HOME) {
        Ok(rest) if rest.as_os_str().is_empty() => "~".into(),
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => cwd.display().to_string(),
    }
}

fn list(dir: &Path) -> io::Result<String> {
    let mut names = fs::read_dir(dir)?
        .map(|entry| entry.map(|e| e.file_name().to_string_lossy().into_owned() + if e.path().is_dir() { "/" } else { "" }))
        .collect::<io::Result<Vec<_>>>()?;
    names.sort_unstable();
    Ok(names.join("\n"))
}

fn copy(from: &Path, to: &Path) -> io::Result<()> {
    if !from.is_dir() {
        return fs::copy(from, to).map(drop);
    }
    if to.starts_with(from) {
        return Err(io::Error::new(ErrorKind::InvalidInput, "a folder cannot be copied into itself"));
    }
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        copy(&entry.path(), &to.join(entry.file_name()))?;
    }
    Ok(())
}

fn into(from: &Path, to: PathBuf) -> PathBuf {
    match from.file_name() {
        Some(name) if to.is_dir() => to.join(name),
        _ => to,
    }
}

impl Session {
    fn path(&self, path: &str) -> PathBuf {
        resolve(Path::new(HOME), &self.cwd, path)
    }

    fn built_in(&mut self, args: &[&str]) -> Option<io::Result<String>> {
        let nothing = |done: io::Result<()>| done.map(|()| String::new());
        Some(match args {
            ["help"] => Ok(HELP.into()),
            ["pwd"] => Ok(self.cwd.display().to_string()),
            ["cd", to @ ..] if to.len() < 2 => {
                let to = self.path(to.first().unwrap_or(&"~"));
                nothing(fs::read_dir(&to).map(|_| self.cwd = to))
            }
            ["ls", of @ ..] if of.len() < 2 => list(&self.path(of.first().unwrap_or(&"."))),
            ["cat", file] => fs::File::open(self.path(file)).and_then(|file| {
                let mut bytes = Vec::new();
                file.take(SHOWN).read_to_end(&mut bytes)?;
                let text = String::from_utf8_lossy(&bytes);
                Ok(text.strip_suffix('\n').unwrap_or(&text).into())
            }),
            ["mkdir", dir] => nothing(fs::create_dir_all(self.path(dir))),
            ["cp", from, to] => {
                let from = self.path(from);
                let to = into(&from, self.path(to));
                nothing(copy(&from, &to))
            }
            ["mv", from, to] => {
                let from = self.path(from);
                let to = into(&from, self.path(to));
                nothing(fs::rename(from, to))
            }
            ["rm", file] => nothing(fs::remove_file(self.path(file))),
            ["rm", "-r", dir] => nothing(fs::remove_dir_all(self.path(dir))),
            ["env"] => Ok(self.env.iter().map(|(name, value)| format!("{name}={value}")).collect::<Vec<_>>().join("\n")),
            ["unset", name] => {
                self.env.remove(*name);
                Ok(String::new())
            }
            ["help" | "pwd" | "cd" | "ls" | "cat" | "mkdir" | "cp" | "mv" | "rm" | "env" | "unset", ..] => {
                Err(io::Error::new(ErrorKind::InvalidInput, "not so (see 'help')"))
            }
            _ => return None,
        })
    }

    fn said(&mut self, stream: usize, piece: &[u8], term: &mut TerminalState) {
        let said = &mut self.said[stream];
        for part in piece.split_inclusive(|&b| b == b'\n') {
            said.extend_from_slice(part);
            if said.ends_with(b"\n") || said.len() > LINE {
                show(said, stream, term);
            }
        }
        let rest = self.said.iter().rfind(|said| !said.is_empty());
        term.set_unfinished(&rest.map_or("".into(), |said| String::from_utf8_lossy(said)));
    }
}

fn show(said: &mut Vec<u8>, stream: usize, term: &mut TerminalState) {
    let bytes = mem::take(said);
    let line = String::from_utf8_lossy(&bytes);
    let line = line.strip_suffix('\n').unwrap_or(&line);
    term.push_line(line, if stream == 1 { kind(line) } else { LineKind::Normal });
}

impl Workbench {
    pub fn new() -> Self {
        Self { sessions: BTreeMap::new(), inbox: Inbox::new() }
    }

    pub fn take(&mut self, window: &mut TerminalWindow) -> bool {
        let mut changed = BTreeMap::new();
        for taken in 1.. {
            let Some(message) = self.inbox.next() else { break };
            let of = |s: &Session| s.job.as_ref().is_some_and(|job| job.id == message.job);
            if let Some((id, session)) = self.sessions.iter_mut().find(|(_, s)| of(s))
                && let Some((term, shown)) = window.session(*id)
            {
                match message.what {
                    What::Said(stream, piece) => session.said(stream, &piece, term),
                    What::Ended(status, took) => {
                        session.job = None;
                        term.set_unfinished("");
                        for stream in 0..2 {
                            if !session.said[stream].is_empty() {
                                show(&mut session.said[stream], stream, term);
                            }
                        }
                        match status {
                            Ok(status) if status.success() && took.as_secs() == 0 => {}
                            Ok(status) if status.success() => term.push_line(&format!("({:.1} s)", took.as_secs_f32()), LineKind::Muted),
                            Ok(status) => term.push_line(&status.to_string(), LineKind::Danger),
                            Err(e) => term.push_line(&e.to_string(), LineKind::Danger),
                        }
                        term.set_busy(false);
                    }
                }
                changed.insert(*id, shown);
            }
            if taken == AT_ONCE {
                self.inbox.again();
                break;
            }
        }
        for id in changed.keys() {
            if let Some((term, _)) = window.session(*id) {
                term.show();
            }
        }
        changed.values().any(|shown| *shown)
    }
}

impl Commands for Workbench {
    fn opened(&mut self, term: &mut TerminalState) {
        term.set_scrollback_limit(SCROLLBACK);
        term.push_line("Rust, Cargo, C and C++ for this machine. 'help' says what there is.", LineKind::Accent);
        let session = Session { cwd: HOME.into(), env: environment(), job: None, said: Default::default() };
        self.sessions.insert(term.id(), session);
    }

    fn closed(&mut self, id: u32) {
        self.sessions.remove(&id);
    }

    fn execute(&mut self, line: &str, term: &mut TerminalState) -> TerminalAction {
        let Some(session) = self.sessions.get_mut(&term.id()) else { return TerminalAction::None };
        if let Some(job) = &session.job {
            session.said = Default::default();
            term.set_unfinished("");
            job.write(line);
            return TerminalAction::Redraw;
        }
        let words = match words(line) {
            Ok(words) => words,
            Err(e) => {
                term.push_line(e, LineKind::Warn);
                return TerminalAction::Redraw;
            }
        };
        let set = words.iter().map_while(|word| assignment(word)).map(|(n, v)| (n.to_string(), v.to_string()));
        let set: Vec<_> = set.collect();
        let args = &words[set.len()..];
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        match refs[..] {
            [] => session.env.extend(set),
            ["clear"] => term.clear_scrollback(),
            ["exit"] => return TerminalAction::RequestClose,
            [name, ..] => {
                if let Some(said) = session.built_in(&refs) {
                    match said {
                        Ok(said) if said.is_empty() => {}
                        Ok(said) => term.push_line(&said, LineKind::Normal),
                        Err(e) => term.push_line(&format!("{name}: {e}"), LineKind::Danger),
                    }
                    term.set_place(&place(&session.cwd));
                } else if let Some(program) = find(name, &session.cwd) {
                    let mut env = session.env.clone();
                    env.extend(set);
                    match self.inbox.start(&program, args, &env, &session.cwd) {
                        Ok(job) => {
                            session.job = Some(job);
                            term.set_busy(true);
                        }
                        Err(e) => term.push_line(&format!("{name}: it does not start: {e}"), LineKind::Danger),
                    }
                } else {
                    term.push_line(&format!("{name}: there is no such program (see 'help')"), LineKind::Warn);
                }
            }
        }
        TerminalAction::Redraw
    }

    fn interrupt(&mut self, term: &mut TerminalState) {
        if let Some(job) = self.sessions.get(&term.id()).and_then(|s| s.job.as_ref()) {
            job.stop();
        }
    }

    fn end_input(&mut self, term: &mut TerminalState) {
        if let Some(job) = self.sessions.get_mut(&term.id()).and_then(|s| s.job.as_mut()) {
            job.end_input();
        }
    }
}
