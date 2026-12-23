//! Silica's native filesystem: copy-on-write, authenticated, encrypted,
//! and durable in one write and one flush.
//!
//! # What is on disk
//!
//! Every item (an object's metadata, a directory entry, where a file's
//! block lies) lives in one B+tree (`tree`). Each block of the volume
//! except the two superblocks is sealed with ChaCha20-Poly1305 under a
//! nonce no other write shares (`crypt`), and its tag is kept by the
//! block that points to it: the superblock's pointer to the root answers
//! for every byte, so a block that was changed, moved, or put back as it
//! once was is [`Error::Corrupt`] when read, never data. Which blocks are
//! in use is a bitmap in fixed places, replaced as a whole with the tree
//! (`space`).
//!
//! # How a change becomes durable
//!
//! Nothing durable is ever overwritten. A *checkpoint* writes the changed
//! tree nodes and bitmap blocks to blocks that were free, flushes, and then
//! writes a superblock that points at them. That is two flushes and a
//! handful of blocks, so a checkpoint is not what `sync` usually does.
//! Instead the superblock carries a log of the items changed since the
//! checkpoint (`sb::Op`): a `sync` writes the file data to free blocks
//! and one superblock whose log says where the data is, and flushes once.
//! Mounting applies the log to the checkpoint's tree. When the log
//! outgrows the superblock it continues in a chain of blocks, and when the
//! chain is long the next `sync` is a checkpoint.
//!
//! A superblock written with its data in one flush may reach the disk
//! without it. Mounting therefore reads every block the newest
//! superblock's own transaction wrote (their pointers say which) and, when
//! one is not what was written, takes the superblock before it, which that
//! transaction left whole. No cut of power at any write leaves anything
//! but the state as of one `sync` or the next.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate self as silica_fs;
#[cfg(test)]
extern crate std;

extern crate alloc;

pub(crate) mod crypt;
mod node;
mod sb;
mod space;
mod tree;
mod volume;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

pub use crypt::{Keeper, Keys, Local, Ptr, name_hash, unwrap, wrap};
pub use sb::{SLOTS, Slot};
pub use volume::{Config, FETCH_MOST, Fs};

/// Bytes in a block of the volume.
pub const BLOCK: usize = 4096;
/// The longest name an entry may have, in bytes.
pub const MAX_NAME: usize = 255;
/// The object that is the volume's root directory.
pub const ROOT: u64 = 1;
/// The largest a file may be.
pub const MAX_SIZE: u64 = 1 << 60;
/// Blocks a volume must have beyond its superblocks and bitmap.
pub(crate) const MIN_DATA: u64 = 32;

/// Why an operation was refused or failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Nothing has that name, or the object is gone.
    NotFound,
    AlreadyExists,
    NotADirectory,
    NotAFile,
    /// A directory with entries cannot be removed or replaced.
    NotEmpty,
    /// The name is empty, `.` or `..`, longer than [`MAX_NAME`], or has a
    /// `/` or a control character; or a directory was to move into itself.
    InvalidName,
    /// The volume has no room for this.
    NoSpace,
    /// The device failed. After a failed write nothing more is written:
    /// the volume is as its last `sync` left it, to be mounted again.
    Io,
    /// A block is not what was written: the device lost it, or someone
    /// changed it.
    Corrupt,
    ReadOnly,
    /// No key slot opens with what was given.
    Locked,
    /// An offset or length outside what a file can have.
    Invalid,
    /// Whoever serves the volume can keep track of no more of its objects
    /// (volumes of other systems, whose objects have no numbers).
    NoRoom,
}

/// The device a volume lies on, in blocks of [`BLOCK`] bytes.
///
/// A write may still be on its way when `write` returns; `flush` returns
/// when every write before it is durable. A read sees every write before
/// it.
pub trait Disk {
    fn blocks(&self) -> u64;
    fn read(&mut self, block: u64, out: &mut [u8; BLOCK]) -> Result<(), Error>;
    /// Read each of `blocks` into its place in `out`: all of them, or an
    /// error. A device takes many at once in little more time than one.
    fn read_many(&mut self, blocks: &[u64], out: &mut [Box<[u8; BLOCK]>]) -> Result<(), Error> {
        blocks.iter().zip(out).try_for_each(|(block, out)| self.read(*block, out))
    }
    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> Result<(), Error>;
    fn flush(&mut self) -> Result<(), Error>;
}

/// What an object is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File = 1,
    Directory = 2,
}

/// An object's metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    /// The object's number: never another object's, even after it is gone.
    pub id: u64,
    pub kind: Kind,
    /// A file's length in bytes; a directory's number of entries.
    pub size: u64,
    /// The transaction that last changed it.
    pub generation: u64,
    /// When it was last changed, as whoever changed it said.
    pub modified_ns: u64,
}

/// One entry of a directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub id: u64,
    pub kind: Kind,
    pub size: u64,
}

/// How full the volume is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    pub total_blocks: u64,
    pub free_blocks: u64,
    /// The last transaction made durable.
    pub generation: u64,
}

/// Who may open a volume.
#[derive(Clone, Copy)]
pub enum Access<'a> {
    /// Anyone: the volume key is stored beside the data.
    Clear,
    /// Whoever has this key-encryption key. When making a slot, with a
    /// nonce never used with the key before.
    Kek(&'a [u8; 32], [u8; 12]),
}

/// Whether `name` can be an entry: one path component, so no name reaches
/// outside the directory it is looked up in.
pub fn valid_name(name: &str) -> Result<(), Error> {
    let bad = name.is_empty() || name.len() > MAX_NAME || name == "." || name == "..";
    if bad || name.bytes().any(|b| b == b'/' || b < 0x20 || b == 0x7f) {
        return Err(Error::InvalidName);
    }
    Ok(())
}

/// A volume as the filesystem service serves one: this engine's, and the
/// volumes of other systems (`silica-interop`), behind one set of calls,
/// so one service's code answers `silica.fs` for all of them.
///
/// Objects are numbers; [`ROOT`] is the root directory. A volume that
/// takes no changes leaves the changing calls as they are here.
pub trait Volume {
    fn stat(&mut self, id: u64) -> Result<Stat, Error>;
    /// The object `name` is in directory `dir`.
    fn lookup(&mut self, dir: u64, name: &str) -> Result<(u64, Kind), Error>;
    /// Entries of `dir` from `cursor` on (0: the first), as many as have
    /// names of `budget` bytes together and one at least, and the cursor
    /// for the rest (0: that was all).
    fn list(&mut self, dir: u64, cursor: u64, budget: usize) -> Result<(Vec<Entry>, u64), Error>;
    /// Up to `len` bytes of file `id` from `offset`, handed to `to` in
    /// pieces with where each lies in what was asked for; how many.
    fn read_with(&mut self, id: u64, offset: u64, len: usize, to: &mut dyn FnMut(usize, &[u8])) -> Result<usize, Error>;
    /// As [`Volume::read_with`], for who keeps what it reads: the volume
    /// does not.
    fn read_through(&mut self, id: u64, offset: u64, len: usize, to: &mut dyn FnMut(usize, &[u8])) -> Result<usize, Error> {
        self.read_with(id, offset, len, to)
    }
    /// Whether [`Volume::read_in_place`] answers.
    fn reads_in_place(&self) -> bool {
        false
    }
    /// What [`Volume::read_with`] would hand over for bytes that lie in one
    /// block (`offset % BLOCK + len <= BLOCK`), where the volume keeps
    /// them: no copy. `None`: this volume does not.
    fn read_in_place(&mut self, _id: u64, _offset: u64, _len: usize) -> Result<Option<&[u8]>, Error> {
        Ok(None)
    }
    fn usage(&mut self) -> Usage;
    fn create(&mut self, _dir: u64, _name: &str, _kind: Kind, _now: u64) -> Result<u64, Error> {
        Err(Error::ReadOnly)
    }
    fn unlink(&mut self, _dir: u64, _name: &str, _now: u64) -> Result<(), Error> {
        Err(Error::ReadOnly)
    }
    fn rename(&mut self, _from: u64, _old: &str, _to: u64, _new: &str, _now: u64) -> Result<(), Error> {
        Err(Error::ReadOnly)
    }
    fn write(&mut self, _id: u64, _offset: u64, _data: &[u8], _now: u64) -> Result<(), Error> {
        Err(Error::ReadOnly)
    }
    fn truncate(&mut self, _id: u64, _size: u64, _now: u64) -> Result<(), Error> {
        Err(Error::ReadOnly)
    }
    /// Make every change so far durable.
    fn sync(&mut self) -> Result<(), Error> {
        Ok(())
    }
    /// Whether the device failed under a write: nothing more is written.
    fn failed(&self) -> bool {
        false
    }
}

pub(crate) fn zeroed() -> Box<[u8; BLOCK]> {
    vec![0u8; BLOCK].into_boxed_slice().try_into().expect("a block is BLOCK bytes")
}

#[cfg(test)]
mod tests;
