use silica_native::{CapHandle, rights, signal_notification, slots};
use silica_sdk::app_signal_bit;
use silica_workbench::grants::{self, Access, Grants, HOME};
use silica_workbench::memory;
use silica_workbench::scratch::Scratch;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::os::silica::process::{ChildExt, CommandExt, DirAccess, Image, Stopper};
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc::{Receiver, Sender, SyncSender, TryRecvError, channel, sync_channel};
use std::thread::Builder;
use std::time::{Duration, Instant};

pub const OUTPUT: u64 = match app_signal_bit(0) {
    Some(bit) => bit,
    None => panic!("no bit for output"),
};
const PIECE: usize = 16 << 10;
const PIECES: usize = 64;

pub enum What {
    Said(usize, Vec<u8>),
    Ended(io::Result<ExitStatus>, Duration),
}

pub struct Message {
    pub job: u64,
    pub what: What,
}

pub struct Inbox {
    to: SyncSender<Message>,
    from: Receiver<Message>,
    next: u64,
    own: u64,
    scratch: Option<Scratch>,
}

#[derive(Clone)]
struct Outbox {
    job: u64,
    to: SyncSender<Message>,
}

impl Outbox {
    fn send(&self, what: What, note: &CapHandle) -> bool {
        let sent = self.to.send(Message { job: self.job, what }).is_ok();
        sent && signal_notification(note.slot())
    }
}

fn note() -> io::Result<CapHandle> {
    CapHandle::derive(slots::EVENTS, rights::WRITE, OUTPUT).ok_or(ErrorKind::OutOfMemory.into())
}

impl Inbox {
    pub fn new() -> Self {
        let (to, from) = sync_channel(PIECES);
        Self { to, from, next: 0, own: memory::own(silica_native::memory_available()), scratch: None }
    }

    pub fn next(&self) -> Option<Message> {
        match self.from.try_recv() {
            Ok(message) => Some(message),
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => None,
        }
    }

    pub fn again(&self) {
        if let Ok(note) = note() {
            signal_notification(note.slot());
        }
    }

    pub fn start(&mut self, program: &Path, args: &[String], env: &BTreeMap<String, String>, cwd: &Path) -> io::Result<Job> {
        let id = self.next;
        self.next += 1;
        let given = grants::of(program, cwd);
        let scratch = match &mut self.scratch {
            Some(scratch) => scratch,
            none => none.insert(Scratch::take(&Path::new(HOME).join(".cache/workbench"))?),
        };
        let tmp = scratch.fresh()?;
        if !memory::has_room_to_open(silica_native::memory_available(), fs::metadata(program)?.len()) {
            return Err(ErrorKind::OutOfMemory.into());
        }
        let image = Image::open(program)?;
        let start = Instant::now();
        let mut child = spawn(&image, args, env, &given, tmp.path(), self.own)?;

        let out = Outbox { job: id, to: self.to.clone() };
        let stopper = child.stopper()?;
        let stack = || Builder::new().stack_size(128 << 10);
        let (stdout, stderr) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
        let mut stdin = child.stdin.take().unwrap();
        let (input, lines) = channel::<Vec<u8>>();
        stack().spawn(move || {
            while let Ok(line) = lines.recv()
                && stdin.write_all(&line).is_ok()
            {}
        })?;
        let (note1, note2, note3) = (note()?, note()?, note()?);
        let (out1, out2) = (out.clone(), out.clone());
        let first = stack().spawn(move || pass(stdout, 0, &out1, &note1))?;
        let second = stack().spawn(move || pass(stderr, 1, &out2, &note2))?;
        stack().spawn(move || {
            let status = child.wait();
            let took = start.elapsed();
            let _ = (first.join(), second.join());
            drop(tmp);
            out.send(What::Ended(status, took), &note3);
        })?;
        Ok(Job { id, input: Some(input), stopper })
    }
}

fn pass(mut from: impl Read, stream: usize, out: &Outbox, note: &CapHandle) {
    let mut piece = vec![0; PIECE];
    while let Ok(n @ 1..) = from.read(&mut piece) {
        if !out.send(What::Said(stream, piece[..n].to_vec()), note) {
            return;
        }
    }
}

fn spawn(
    image: &Image,
    args: &[String],
    env: &BTreeMap<String, String>,
    given: &Grants,
    tmp: &Path,
    own: u64,
) -> io::Result<std::process::Child> {
    let mut command = Command::new(&args[0]);
    command.args(&args[1..]).env_clear().envs(env).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    command.current_dir(&given.start_in);
    command.grant_dir("tmp", tmp, DirAccess::ReadWrite);
    for (dir, access) in &given.dirs {
        let access = match access {
            Access::Read => DirAccess::Read,
            Access::Change => {
                fs::create_dir_all(dir)?;
                DirAccess::ReadWrite
            }
            Access::Run => DirAccess::Run,
        };
        if dir.is_dir() {
            command.grant_dir(dir.to_str().ok_or(ErrorKind::InvalidFilename)?.trim_start_matches('/'), dir, access);
        }
    }
    if given.network {
        command.grant_network();
    }
    let mut free = silica_native::memory_available();
    loop {
        let memory = memory::of_a_program(own, free).ok_or(ErrorKind::OutOfMemory)?;
        command.image(image, memory);
        match command.spawn() {
            Err(e) if e.kind() == ErrorKind::OutOfMemory => free -= free / 8,
            started => return started,
        }
    }
}

pub struct Job {
    pub id: u64,
    input: Option<Sender<Vec<u8>>>,
    stopper: Stopper,
}

impl Job {
    pub fn write(&self, line: &str) {
        if let Some(input) = &self.input {
            let _ = input.send(format!("{line}\n").into_bytes());
        }
    }

    pub fn end_input(&mut self) {
        self.input = None;
    }

    pub fn stop(&self) {
        let _ = self.stopper.stop();
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        self.stop();
    }
}
