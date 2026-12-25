use silica_protocols::net::tcp::{self as proto, Endpoint, SockAddr, TcpOptions, TcpOptionsV2};
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Channel, Handle};
use silica_rt::mem::{Memory, Object};
use silica_rt::ring::{STREAM_HEADER, StreamConsumer, StreamProducer};
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};

pub use proto::{Endpoint as Peer, Error, Reason, SockAddr as IpEndpoint, TcpOptions as Options};
pub use silica_rt::ring::{Broken, Read};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Refused(Error),
    Stack,
    NoRoom,
}

impl From<silica_idl_rt::CallError<Error>> for Failure {
    fn from(e: silica_idl_rt::CallError<Error>) -> Failure {
        match e {
            silica_idl_rt::CallError::Error(e) => Failure::Refused(e),
            silica_idl_rt::CallError::Transport(_) => Failure::Stack,
        }
    }
}

enum Note {
    Own(Object),
    Shared(Cap),
}

impl Note {
    fn cap(&self) -> Cap {
        match self {
            Note::Own(o) => o.cap(),
            Note::Shared(c) => *c,
        }
    }
}

struct Listening {
    id: u32,
    bind: Option<SockAddr>,
}

pub struct Tcp {
    stack: proto::Client<Channel, Handle>,
    memory: Memory,
    block_bits: u8,
    free: Vec<u64>,
    note: Note,
    first: u32,
    restarted: u64,
    generation: u32,
    listening: Vec<Listening>,
    closing: Vec<Stream>,
    announced: bool,
}

pub struct Stream {
    id: u32,
    generation: u32,
    offset: u64,
    rx: StreamConsumer,
    tx: StreamProducer,
    requests: Handle,
    pub peer: Option<Endpoint>,
    pub local_addr: Option<SockAddr>,
    pub peer_addr: Option<SockAddr>,
}

impl Tcp {
    pub fn new(stack: Cap, memory_bits: u8) -> Result<Tcp, Failure> {
        let note = Object::new(ObjectType::Notification, 0).map_err(|_| Failure::NoRoom)?;
        Tcp::make(stack, memory_bits, 16, Note::Own(note), 0, 0)
    }

    pub fn on(stack: Cap, memory_bits: u8, note: Cap, first: u32, restarted: u64) -> Result<Tcp, Failure> {
        if first > 62 || restarted >> first != 0 {
            return Err(Failure::Refused(Error::BadArgument));
        }
        Tcp::make(stack, memory_bits, 16, Note::Shared(note), first, restarted)
    }

    fn make(stack: Cap, memory_bits: u8, block_bits: u8, note: Note, first: u32, restarted: u64) -> Result<Tcp, Failure> {
        if !(12..=24).contains(&block_bits) || block_bits > memory_bits {
            return Err(Failure::Refused(Error::BadMemory));
        }
        let stack = proto::Client::<Channel, Handle>::from(Channel::new(stack));
        let memory = Memory::new(memory_bits).map_err(|_| Failure::NoRoom)?;
        let blocks = 1usize << (memory_bits - block_bits);
        let mut free = silica_rt::alloc::vec![0u64; blocks.div_ceil(64)];
        for b in 0..blocks {
            free[b / 64] |= 1 << (b % 64);
        }
        let mut tcp = Tcp {
            stack,
            memory,
            block_bits,
            free,
            note,
            first,
            restarted,
            generation: 0,
            listening: Vec::new(),
            closing: Vec::new(),
            announced: false,
        };
        tcp.lend_memory()?;
        Ok(tcp)
    }

    fn lend_memory(&mut self) -> Result<(), Failure> {
        let frame = lend(self.memory.frame(), Rights(Rights::READ.0 | Rights::WRITE.0), 0)?;
        self.stack.add_memory(frame)?;
        Ok(())
    }

    fn ready_bit(&self) -> u64 {
        1 << self.first
    }

    fn wake_bit(&self, block: usize) -> u64 {
        let span = 63 - self.first;
        1 << (self.first + 1 + (block as u32) % span)
    }

    pub fn listen(&mut self) -> Result<(u32, u16), Failure> {
        let ready = lend(self.note.cap(), Rights::WRITE, self.ready_bit())?;
        let r = self.stack.listen_granted(ready)?;
        self.listening.push(Listening { id: r.listener, bind: None });
        self.announced = true;
        Ok((self.listening.len() as u32 - 1, r.port))
    }

    pub fn listen_v2(&mut self, bind: SockAddr) -> Result<(u32, SockAddr), Failure> {
        let ready = lend(self.note.cap(), Rights::WRITE, self.ready_bit())?;
        let r = self.stack.listen_v2(bind, ready)?;
        self.listening.push(Listening { id: r.listener, bind: Some(r.local.clone()) });
        self.announced = true;
        Ok((self.listening.len() as u32 - 1, r.local))
    }

    pub fn unlisten(&mut self, listener: u32) -> Result<(), Failure> {
        let entry = self.listening.get_mut(listener as usize).ok_or(Failure::Refused(Error::NoSuch))?;
        let id = entry.id;
        entry.id = 0;
        if id != 0 {
            self.stack.unlisten(id)?;
        }
        Ok(())
    }

    pub fn accept_ready(&self) -> bool {
        self.announced
    }

    pub fn accept(&mut self, listener: u32) -> Result<Option<Stream>, Failure> {
        match self.accept_once(listener) {
            Err(Failure::Refused(Error::NoSuch) | Failure::Stack) if (listener as usize) < self.listening.len() && self.recover() => {
                self.accept_once(listener)
            }
            r => r,
        }
    }

    fn accept_once(&mut self, listener: u32) -> Result<Option<Stream>, Failure> {
        let id = self.listening.get(listener as usize).filter(|l| l.id != 0).ok_or(Failure::Refused(Error::NoSuch))?.id;
        let (block, offset) = self.block(self.announced)?;
        let wake = lend(self.note.cap(), Rights::WRITE, self.wake_bit(block))?;
        match self.stack.accept_v2(id, offset, self.block_bits, wake) {
            Ok(r) => {
                let peer_v4 = (!r.peer.v6).then_some(Endpoint { address: (r.peer.hi >> 32) as u32, port: r.peer.port });
                self.stream(r.connection, offset, r.requests, peer_v4, Some(r.local), Some(r.peer)).map(Some)
            }
            Err(e) => {
                self.give_back(offset);
                match Failure::from(e) {
                    Failure::Refused(Error::WouldBlock) => {
                        self.announced = false;
                        Ok(None)
                    }
                    f => Err(f),
                }
            }
        }
    }

    pub fn connect(&mut self, peer: Endpoint) -> Result<Stream, Failure> {
        let sock = SockAddr { v6: false, hi: u64::from(peer.address) << 32, lo: 0, port: peer.port };
        self.connect_v2(sock)
    }

    pub fn connect_v2(&mut self, peer: SockAddr) -> Result<Stream, Failure> {
        let (block, offset) = self.block(true)?;
        let wake = lend(self.note.cap(), Rights::WRITE, self.wake_bit(block))?;
        match self.stack.connect_v2(peer.clone(), offset, self.block_bits, wake) {
            Ok(r) => {
                let peer_v4 = (!peer.v6).then_some(Endpoint { address: (peer.hi >> 32) as u32, port: peer.port });
                self.stream(r.connection, offset, r.requests, peer_v4, Some(r.local), Some(peer))
            }
            Err(e) => {
                self.give_back(offset);
                Err(e.into())
            }
        }
    }

    pub fn conn_state(&mut self, s: &Stream) -> Result<(bool, SockAddr, SockAddr, u32), Failure> {
        if s.generation != self.generation {
            return Err(Failure::Refused(Error::NoSuch));
        }
        let r = self.stack.conn_state(s.id)?;
        Ok((r.established, r.local, r.peer, r.last_error))
    }

    pub fn set_options(&mut self, s: &Stream, options: TcpOptions) -> Result<(), Failure> {
        if s.generation != self.generation {
            return Err(Failure::Refused(Error::NoSuch));
        }
        self.stack.set_options(s.id, options)?;
        Ok(())
    }

    pub fn set_options_v2(&mut self, s: &Stream, options: TcpOptionsV2) -> Result<(), Failure> {
        if s.generation != self.generation {
            return Err(Failure::Refused(Error::NoSuch));
        }
        self.stack.set_options_v2(s.id, options)?;
        Ok(())
    }

    pub fn get_options_v2(&mut self, s: &Stream) -> Result<TcpOptionsV2, Failure> {
        if s.generation != self.generation {
            return Err(Failure::Refused(Error::NoSuch));
        }
        Ok(self.stack.get_options_v2(s.id)?.options)
    }

    pub fn close(&mut self, s: Stream) -> Result<(), Failure> {
        if s.generation != self.generation {
            self.give_back(s.offset);
            return Ok(());
        }
        match self.stack.close(s.id) {
            Err(silica_idl_rt::CallError::Error(Error::WouldBlock)) => {
                self.closing.push(s);
                Ok(())
            }
            r => {
                self.give_back(s.offset);
                r.map(|_| ()).map_err(Into::into)
            }
        }
    }

    fn close_pending(&mut self, bits: u64) {
        if self.closing.is_empty() {
            return;
        }
        for s in core::mem::take(&mut self.closing) {
            let block = (s.offset >> self.block_bits) as usize;
            if s.generation != self.generation || bits & self.wake_bit(block) != 0 {
                let _ = self.close(s);
            } else {
                self.closing.push(s);
            }
        }
    }

    pub fn closing(&self) -> usize {
        self.closing.len()
    }

    pub fn wait(&mut self, deadline: Option<u64>) -> u64 {
        let bits = match sys::recv(self.note.cap(), deadline.map_or(Wait::Forever, Wait::Until)) {
            Ok(m) => m.badge,
            Err(_) => 0,
        };
        self.signalled(bits)
    }

    pub fn note(&self) -> Cap {
        self.note.cap()
    }

    pub fn signalled(&mut self, bits: u64) -> u64 {
        if bits & self.ready_bit() != 0 {
            self.announced = true;
        }
        if bits & self.restarted != 0 {
            self.recover();
        }
        self.close_pending(bits);
        bits
    }

    fn recover(&mut self) -> bool {
        if self.lend_memory().is_err() {
            return false;
        }
        self.generation = self.generation.wrapping_add(1);
        for s in core::mem::take(&mut self.closing) {
            self.give_back(s.offset);
        }
        let size = 1usize << self.block_bits;
        let m = self.memory.shared();
        let c = (size - 2 * STREAM_HEADER) / 2;
        for b in 0..(m.len() >> self.block_bits) {
            if self.free[b / 64] & (1 << (b % 64)) != 0 {
                continue;
            }
            let at = b << self.block_bits;
            if let (Some(h), Some(d)) = (m.part(at, STREAM_HEADER), m.part(at + 2 * STREAM_HEADER, c))
                && let Some(mut rx) = StreamProducer::new(h, d)
            {
                rx.close(Reason::Reset.raw());
            }
        }
        for i in 0..self.listening.len() {
            if self.listening[i].id == 0 {
                continue;
            }
            if let Ok(ready) = lend(self.note.cap(), Rights::WRITE, self.ready_bit()) {
                let id = match self.listening[i].bind.clone() {
                    Some(bind) => self.stack.listen_v2(bind, ready).ok().map(|r| r.listener),
                    None => self.stack.listen_granted(ready).ok().map(|r| r.listener),
                };
                if let Some(id) = id {
                    self.listening[i].id = id;
                    self.announced = true;
                }
            }
        }
        true
    }

    fn block(&mut self, reclaim: bool) -> Result<(usize, u64), Failure> {
        let w = match self.free.iter().position(|w| *w != 0) {
            Some(w) => w,
            None if !reclaim || self.closing.is_empty() => return Err(Failure::NoRoom),
            None => {
                let s = self.closing.remove(0);
                if s.generation == self.generation {
                    let _ = self.stack.reset(s.id);
                }
                self.give_back(s.offset);
                self.free.iter().position(|w| *w != 0).ok_or(Failure::NoRoom)?
            }
        };
        let b = w * 64 + self.free[w].trailing_zeros() as usize;
        self.free[w] &= !(1 << (b % 64));
        let offset = (b as u64) << self.block_bits;
        let m = self.memory.shared();
        for at in (offset as usize..offset as usize + 2 * STREAM_HEADER).step_by(8) {
            m.write64(at, 0);
        }
        Ok((b, offset))
    }

    fn give_back(&mut self, offset: u64) {
        let b = (offset >> self.block_bits) as usize;
        self.free[b / 64] |= 1 << (b % 64);
    }

    fn stream(
        &mut self,
        id: u32,
        offset: u64,
        requests: Handle,
        peer: Option<Endpoint>,
        local_addr: Option<SockAddr>,
        peer_addr: Option<SockAddr>,
    ) -> Result<Stream, Failure> {
        let size = 1usize << self.block_bits;
        let m = self.memory.shared();
        let c = (size - 2 * STREAM_HEADER) / 2;
        let at = offset as usize;
        let part = |o: usize, n: usize| m.part(at + o, n).ok_or(Failure::Stack);
        let rx = StreamConsumer::new(part(0, STREAM_HEADER)?, part(2 * STREAM_HEADER, c)?).ok_or(Failure::Stack)?;
        let tx = StreamProducer::new(part(STREAM_HEADER, STREAM_HEADER)?, part(2 * STREAM_HEADER + c, c)?).ok_or(Failure::Stack)?;
        Ok(Stream { id, generation: self.generation, offset, rx, tx, requests, peer, local_addr, peer_addr })
    }
}

impl Stream {
    pub fn read(&mut self, out: &mut [u8]) -> Result<Read, Broken> {
        let r = self.rx.read(out)?;
        if matches!(r, Read::Bytes(_)) && self.rx.room_needed() {
            let _ = sys::signal(self.requests.cap());
        }
        Ok(r)
    }

    pub fn write(&mut self, bytes: &[u8]) -> Result<usize, Reason> {
        if let Some(r) = self.failed() {
            return Err(r);
        }
        let n = self.tx.write(bytes);
        if n > 0 && self.tx.wake_needed() {
            let _ = sys::signal(self.requests.cap());
        }
        Ok(n)
    }

    pub fn failed(&self) -> Option<Reason> {
        self.rx.ended().map(Reason::from_raw).filter(|r| *r != Reason::Finished)
    }

    pub fn finish(&mut self) {
        self.tx.close(0);
        if self.tx.wake_needed() {
            let _ = sys::signal(self.requests.cap());
        }
    }

    pub fn sleep_read(&mut self) -> bool {
        self.rx.sleep()
    }

    pub fn sleep_write(&mut self) -> bool {
        self.failed().is_none() && self.tx.sleep_for_room()
    }
}

fn lend(cap: Cap, rights: Rights, badge: u64) -> Result<Handle, Failure> {
    let slot = silica_rt::ipc::free_slot().ok_or(Failure::NoRoom)?;
    sys::cap_derive(silica_rt::slots::SPACE, slot, cap, rights, badge).map_err(|_| {
        silica_rt::ipc::release_slot(slot);
        Failure::NoRoom
    })?;
    Ok(Handle::new(Cap(slot)))
}
