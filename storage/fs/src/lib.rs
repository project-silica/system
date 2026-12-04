//! Silica's native filesystem: copy-on-write, authenticated, encrypted,
//! and durable in one write and one flush.
//!
//! # What is on disk
//!
//! Every item (an object's metadata, a directory entry, where a file's
//! block lies) lives in one B+tree ([`tree`]). Each block of the volume
//! except the two superblocks is sealed with ChaCha20-Poly1305 under a
//! nonce no other write shares ([`crypt`]), and its tag is kept by the
//! block that points to it: the superblock's pointer to the root answers
//! for every byte, so a block that was changed, moved, or put back as it
//! once was is [`Error::Corrupt`] when read, never data. Which blocks are
//! in use is a bitmap in fixed places, replaced as a whole with the tree
//! ([`space`]).
//!
//! # How a change becomes durable
//!
//! Nothing durable is ever overwritten. A *checkpoint* writes the changed
//! tree nodes and bitmap blocks to blocks that were free, flushes, and then
//! writes a superblock that points at them. That is two flushes and a
//! handful of blocks, so a checkpoint is not what `sync` usually does.
//! Instead the superblock carries a log of the items changed since the
//! checkpoint ([`sb::Op`]): a `sync` writes the file data to free blocks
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

pub use volume::{Config, Fs};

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
}

/// The device a volume lies on, in blocks of [`BLOCK`] bytes.
///
/// A write may still be on its way when `write` returns; `flush` returns
/// when every write before it is durable. A read sees every write before
/// it.
pub trait Disk {
    fn blocks(&self) -> u64;
    fn read(&mut self, block: u64, out: &mut [u8; BLOCK]) -> Result<(), Error>;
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

pub(crate) fn zeroed() -> Box<[u8; BLOCK]> {
    vec![0u8; BLOCK].into_boxed_slice().try_into().expect("a block is BLOCK bytes")
}

#[cfg(test)]
mod tests;
