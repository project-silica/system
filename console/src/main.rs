#![no_std]
#![no_main]

mod keys;
mod screen;

use console_grid::Grid;
use screen::Display;
use silica_idl_rt::CapList;
use silica_protocols::console::port;
use silica_protocols::console::terminal::{self, ReadLineReply, SizeReply, WriteReply};
use silica_protocols::device::manager;
use silica_protocols::input::device as input;
use silica_rt::alloc::collections::VecDeque;
use silica_rt::alloc::string::String;
use silica_rt::ipc::{Channel, Handle, Parked, Waiting, serve_parked};
use silica_rt::mem::{Memory, Object};
use silica_rt::ring::Consumer;
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{ProcessInfo, print, println, slots};

silica_rt::main!(main);

const ENDPOINT: Cap = Cap(slots::FIRST_GRANT);
const DEVICES: Cap = Cap(slots::FIRST_GRANT + 1);

const KEYS: u64 = 1;
const KEYBOARD_GONE: u64 = 2;
const DISPLAY_GONE: u64 = 4;
const PORT_BYTES: u64 = 8;
const PORT_GONE: u64 = 16;

struct Port {
    ring: Consumer<8>,
    _memory: Memory,
    driver: port::Client<Channel, Handle>,
    _handle: Handle,
    after_cr: bool,
}

struct Console {
    devices: manager::Client<Channel, Handle>,
    note: Cap,
    grid: Grid,
    display: Option<Display>,
    keys: Option<(Consumer<8>, Memory, Handle)>,
    port: Option<Port>,
    modifiers: keys::Modifiers,
    line: String,
    lines: VecDeque<String>,
    waiting: VecDeque<(u64, Parked)>,
    wants_wait: bool,
    line_out: String,
}

impl Console {
    fn show(&mut self, text: &str) {
        self.grid.write(text);
        self.update();
        print!("{text}");
        self.send_to_port(text.as_bytes());
    }

    fn send_to_port(&mut self, bytes: &[u8]) {
        let Some(p) = &mut self.port else { return };
        let mut out = silica_rt::alloc::vec::Vec::with_capacity(bytes.len() + 8);
        for &b in bytes {
            if b == b'\n' {
                out.push(b'\r');
            }
            out.push(b);
        }
        for chunk in out.chunks(2048) {
            if p.driver.write(chunk).is_err() {
                self.port = None;
                return;
            }
        }
    }

    fn update(&mut self) {
        if let Some(d) = &mut self.display
            && !d.show(&self.grid)
        {
            self.display = None;
        }
    }

    fn key(&mut self, usage: u16, down: bool) {
        match self.modifiers.key(usage, down) {
            Some(keys::Key::Char(c)) => self.char(c),
            Some(keys::Key::Backspace) => self.backspace(),
            Some(keys::Key::Enter) => self.enter(),
            None => {}
        }
    }

    fn port_byte(&mut self, b: u8) {
        let after_cr = self.port.as_mut().is_some_and(|p| core::mem::replace(&mut p.after_cr, b == b'\r'));
        match b {
            b'\r' => self.enter(),
            b'\n' if !after_cr => self.enter(),
            0x08 | 0x7F => self.backspace(),
            0x20..0x7F => self.char(b as char),
            _ => {}
        }
    }

    fn char(&mut self, c: char) {
        if self.line.len() < 1000 {
            self.line.push(c);
            if self.reading() {
                let mut b = [0u8; 4];
                self.show(c.encode_utf8(&mut b));
            }
        }
    }

    fn backspace(&mut self) {
        if self.line.pop().is_some() && self.reading() {
            self.grid.backspace();
            self.update();
            print!("\u{8} \u{8}");
            self.send_to_port(b"\x08 \x08");
        }
    }

    fn reading(&self) -> bool {
        !self.waiting.is_empty()
    }

    fn next_reader(&mut self) -> Option<Parked> {
        while let Some((_, p)) = self.waiting.pop_front() {
            if p.waiting() {
                return Some(p);
            }
        }
        None
    }

    fn enter(&mut self) {
        let line = core::mem::take(&mut self.line);
        match self.next_reader() {
            Some(p) => {
                self.show("\n");
                answer_line(p, &line);
            }
            None if self.lines.len() >= TYPEAHEAD => {
                self.show("\nconsole: a line typed ahead was dropped: 16 wait already\n");
            }
            None => self.lines.push_back(line),
        }
    }
}

const TYPEAHEAD: usize = 16;

fn answer_line(p: Parked, line: &str) {
    let mut buf = [0u8; silica_idl_rt::MAX_MESSAGE];
    let mut caps = CapList::new();
    match (ReadLineReply { line, busy: false }).encode_message(&mut buf, &mut caps) {
        Ok(n) => p.answer(&buf[..n], caps),
        Err(_) => drop(p),
    }
}

impl terminal::Server<Handle> for Console {
    fn write(&mut self, text: &str) -> WriteReply {
        let shown = silica_rt::text::printable(text);
        if shown.contains("\r\n") {
            self.show(&shown.replace("\r\n", "\n"));
        } else {
            self.show(&shown);
        }
        WriteReply {}
    }

    fn read_line<'a>(&'a mut self) -> ReadLineReply<'a> {
        match self.lines.pop_front() {
            Some(l) => {
                self.show(&l);
                self.show("\n");
                self.line_out = l;
                ReadLineReply { line: &self.line_out, busy: false }
            }
            None => {
                self.wants_wait = true;
                ReadLineReply { line: "", busy: true }
            }
        }
    }

    fn size(&mut self) -> SizeReply {
        let (columns, rows) = self.grid.size();
        SizeReply { columns, rows }
    }
}

impl Waiting for Console {
    fn call(
        &mut self,
        badge: u64,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut [u8],
        reply_caps: &mut CapList<Handle>,
        parked: &mut Option<Parked>,
    ) -> usize {
        self.wants_wait = false;
        let n = terminal::dispatch(self, request, caps, reply, reply_caps);
        if self.wants_wait {
            self.waiting.retain(|(_, p)| p.waiting());
            if !self.waiting.iter().any(|(b, _)| *b == badge)
                && let Some(p) = parked.take()
            {
                self.waiting.push_back((badge, p));
            }
            if self.waiting.len() == 1 && !self.line.is_empty() {
                let typed = core::mem::take(&mut self.line);
                self.show(&typed);
                self.line = typed;
            }
        }
        n
    }

    fn signals(&mut self, bits: u64) {
        if bits & KEYBOARD_GONE != 0 {
            self.keys = keyboard(&mut self.devices, self.note);
            println!("console: the keyboard's driver ended; {}", if self.keys.is_some() { "reading its successor" } else { "no keyboard" });
        }
        if bits & DISPLAY_GONE != 0 {
            self.display = display(&mut self.devices, self.note, &mut self.grid);
            self.update();
            println!(
                "console: the display's driver ended; {}",
                if self.display.is_some() { "showing on its successor" } else { "no display" }
            );
        }
        if bits & PORT_GONE != 0 {
            self.port = console_port(&mut self.devices, self.note);
            println!("console: the console port's driver ended; {}", if self.port.is_some() { "using its successor" } else { "no port" });
        }
        while let Some(p) = &mut self.port {
            match p.ring.pop() {
                Ok(Some(r)) => {
                    for &b in &r[1..1 + (r[0] as usize).min(7)] {
                        self.port_byte(b);
                    }
                }
                Ok(None) => {
                    if self.port.as_mut().is_some_and(|p| p.ring.sleep()) {
                        break;
                    }
                }
                Err(_) => {
                    println!("console: the console port's ring makes no sense; nothing more read from it");
                    self.port = None;
                    break;
                }
            }
        }
        loop {
            let Some((ring, _, _)) = &mut self.keys else { return };
            match ring.pop() {
                Ok(Some(r)) => self.key(u16::from_le_bytes([r[0], r[1]]), r[2] != 0),
                Ok(None) => {
                    if self.keys.as_mut().is_some_and(|(ring, _, _)| ring.sleep()) {
                        return;
                    }
                }
                Err(_) => {
                    println!("console: the keyboard's ring makes no sense; no more keys");
                    self.keys = None;
                    return;
                }
            }
        }
    }
}

pub(crate) fn lend(cap: Cap, rights: Rights, badge: u64) -> Option<Handle> {
    let slot = silica_rt::ipc::free_slot()?;
    if sys::cap_derive(slots::SPACE, slot, cap, rights, badge).is_err() {
        silica_rt::ipc::release_slot(slot);
        return None;
    }
    Some(Handle::new(Cap(slot)))
}

fn open(devices: &mut manager::Client<Channel, Handle>, class: manager::Class, note: Cap, gone: u64) -> Option<Handle> {
    let id = devices.list(class, 0).ok()?.devices.iter().next()?.id;
    Some(devices.open(id, Some(lend(note, Rights::WRITE, gone)?)).ok()?.driver)
}

fn display(devices: &mut manager::Client<Channel, Handle>, note: Cap, grid: &mut Grid) -> Option<Display> {
    let (mut d, columns, rows) = Display::new(open(devices, manager::Class::Display, note, DISPLAY_GONE)?)?;
    if grid.size() != (columns, rows) && !grid.resize(columns, rows) {
        return None;
    }
    d.show(grid).then_some(d)
}

fn input_ring() -> Option<(Consumer<8>, Memory)> {
    let memory = Memory::new(12).ok()?;
    let mut ring = Consumer::new(memory.shared(), 256)?;
    ring.sleep().then_some((ring, memory))
}

fn keyboard(devices: &mut manager::Client<Channel, Handle>, note: Cap) -> Option<(Consumer<8>, Memory, Handle)> {
    let ids: silica_rt::alloc::vec::Vec<u32> = devices.list(manager::Class::Input, 0).ok()?.devices.iter().map(|d| d.id).collect();
    for id in ids {
        let gone = lend(note, Rights::WRITE, KEYBOARD_GONE)?;
        let Ok(opened) = devices.open(id, Some(gone)) else { continue };
        let driver = opened.driver;
        let mut kb = input::Client::<Channel, Handle>::from(Channel::within(driver.cap(), silica_rt::ipc::DRIVER_CALL_LIMIT));
        let Ok(desc) = kb.describe() else { continue };
        if !matches!(desc.kind, input::Kind::Keyboard | input::Kind::Composite) {
            continue;
        }
        let (consumer, ring) = input_ring()?;
        if kb.connect(lend(ring.frame(), Rights(3), 0)?, lend(note, Rights::WRITE, KEYS)?).is_ok() {
            return Some((consumer, ring, driver));
        }
    }
    None
}

fn console_port(devices: &mut manager::Client<Channel, Handle>, note: Cap) -> Option<Port> {
    let handle = open(devices, manager::Class::Port, note, PORT_GONE)?;
    let mut driver = port::Client::<Channel, Handle>::from(Channel::within(handle.cap(), silica_rt::ipc::DRIVER_CALL_LIMIT));
    let (ring, memory) = input_ring()?;
    driver.connect(lend(memory.frame(), Rights(3), 0)?, lend(note, Rights::WRITE, PORT_BYTES)?).ok()?;
    Some(Port { ring, _memory: memory, driver, _handle: handle, after_cr: false })
}

fn main(_info: &'static ProcessInfo) -> i64 {
    let mut devices = manager::Client::<Channel, Handle>::from(Channel::new(DEVICES));
    let Ok(note) = Object::new(ObjectType::Notification, 0) else {
        println!("ERROR: console: no memory");
        return 1;
    };
    let first = open(&mut devices, manager::Class::Display, note.cap(), DISPLAY_GONE).and_then(Display::new);
    let (display, grid) = match first.and_then(|(d, columns, rows)| Grid::new(columns, rows).map(|g| (d, g))) {
        Some((d, g)) => (Some(d), g),
        None => match Grid::new(80, 25) {
            Some(g) => (None, g),
            None => {
                println!("ERROR: console: no memory for the text grid");
                return 1;
            }
        },
    };
    let keys = keyboard(&mut devices, note.cap());
    let port = console_port(&mut devices, note.cap());
    println!(
        "console: {}{}, {}",
        if display.is_some() { "on the display and the serial line" } else { "on the serial line" },
        if port.is_some() { " and the console port" } else { "" },
        if keys.is_some() { "reading the keyboard" } else { "no keyboard" }
    );
    let mut console = Console {
        devices,
        note: note.cap(),
        grid,
        display,
        keys,
        port,
        modifiers: keys::Modifiers::default(),
        line: String::new(),
        lines: VecDeque::new(),
        waiting: VecDeque::new(),
        wants_wait: false,
        line_out: String::new(),
    };
    console.update();
    serve_parked(ENDPOINT, note.cap(), &mut console)
}
