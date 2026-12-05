//! What the engine holds in memory is what its configuration says.
//!
//! The service gives the engine a share of the memory it was started with
//! (`Config`); were a client able to make the engine hold more (by writing
//! without end, by a long directory, by having the volume checked), the
//! client could end the service. Measured here with an allocator that
//! counts, the one place this crate's tests need `unsafe`.
#![allow(unsafe_code)]

use silica_fs::{Access, BLOCK, Config, Disk, Error, Fs, Kind, ROOT};

/// Bytes the thread has allocated and not freed, and the most that was.
mod counted {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    std::thread_local! {
        static NOW: Cell<usize> = const { Cell::new(0) };
        static PEAK: Cell<usize> = const { Cell::new(0) };
    }

    pub struct Counting;

    // SAFETY: every request is the system allocator's, counted.

    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let _ = NOW.try_with(|n| {
                n.set(n.get() + layout.size());
                let _ = PEAK.try_with(|p| p.set(p.get().max(n.get())));
            });
            // SAFETY: the caller's layout, passed on.
            unsafe { System.alloc(layout) }
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            let _ = NOW.try_with(|n| n.set(n.get().saturating_sub(layout.size())));
            // SAFETY: the caller's block and layout, passed on.
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    /// Start counting from here: what is held now is the base.
    pub fn mark() -> usize {
        let now = NOW.with(Cell::get);
        PEAK.with(|p| p.set(now));
        now
    }

    pub fn peak() -> usize {
        PEAK.with(Cell::get)
    }
}

#[global_allocator]
static COUNTING: counted::Counting = counted::Counting;

/// A device that allocates nothing after it is made.
struct Flat(Vec<u8>);

impl Disk for Flat {
    fn blocks(&self) -> u64 {
        (self.0.len() / BLOCK) as u64
    }
    fn read(&mut self, block: u64, out: &mut [u8; BLOCK]) -> Result<(), Error> {
        out.copy_from_slice(&self.0[block as usize * BLOCK..][..BLOCK]);
        Ok(())
    }
    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> Result<(), Error> {
        self.0[block as usize * BLOCK..][..BLOCK].copy_from_slice(data);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

/// What the service gives the engine is what the engine holds: a client
/// that writes without end, lists, reads and has the volume checked does
/// not make it hold more than its configuration says (in the service, more
/// is the service's end).
#[test]
fn memory_is_bounded_by_the_configuration() {
    let cfg = Config { nodes: 512, pages: 1024, dirty_pages: 256, dirty_nodes: 512 };
    let mut fs = Fs::format(Flat(vec![0; 16384 * BLOCK]), [5; 16], [9; 32], Access::Clear, cfg).unwrap();
    let base = counted::mark();
    let dir = fs.create(ROOT, "d", Kind::Directory, 1).unwrap();
    for n in 0..3000 {
        fs.create(dir, &format!("a-file-with-a-name-{n}"), Kind::File, 1).unwrap();
    }
    // Names looked up are kept, as many as the configuration says.
    for n in 0..3000 {
        fs.lookup(dir, &format!("a-file-with-a-name-{n}")).unwrap();
    }
    eprintln!("after creates: {} KiB", (counted::peak() - base) / 1024);
    let file = fs.create(ROOT, "f", Kind::File, 1).unwrap();
    let piece = vec![7u8; 1 << 16];
    let mut size = 0u64;
    while fs.write(file, size, &piece, 2).is_ok() {
        size += piece.len() as u64;
    }
    eprintln!("after filling ({size} bytes): {} KiB", (counted::peak() - base) / 1024);
    fs.sync().unwrap();
    fs.audit(true).unwrap();
    eprintln!("after audit: {} KiB", (counted::peak() - base) / 1024);
    let mut out = vec![0u8; 1 << 16];
    let mut at = 0;
    while at < size {
        at += fs.read(file, at, &mut out).unwrap() as u64;
    }
    fs.unlink(ROOT, "f", 3).unwrap();
    fs.sync().unwrap();
    let peak = counted::peak() - base;
    eprintln!("peak: {} KiB", peak / 1024);
    let allowed = (cfg.nodes + cfg.dirty_nodes + cfg.pages + cfg.dirty_pages) * BLOCK * 5 / 4;
    assert!(peak <= allowed, "the engine held {peak} bytes; its configuration allows {allowed}");
}
