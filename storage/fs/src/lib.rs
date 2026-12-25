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

pub const BLOCK: usize = 4096;
pub const MAX_NAME: usize = 255;
pub const ROOT: u64 = 1;
pub const MAX_SIZE: u64 = 1 << 60;
pub(crate) const MIN_DATA: u64 = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    NotFound,
    AlreadyExists,
    NotADirectory,
    NotAFile,
    NotEmpty,
    InvalidName,
    NoSpace,
    Io,
    Corrupt,
    ReadOnly,
    Locked,
    Invalid,
    NoRoom,
}

pub trait Disk {
    fn blocks(&self) -> u64;
    fn read(&mut self, block: u64, out: &mut [u8; BLOCK]) -> Result<(), Error>;
    fn read_many(&mut self, blocks: &[u64], out: &mut [Box<[u8; BLOCK]>]) -> Result<(), Error> {
        blocks.iter().zip(out).try_for_each(|(block, out)| self.read(*block, out))
    }
    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> Result<(), Error>;
    fn flush(&mut self) -> Result<(), Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File = 1,
    Directory = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    pub id: u64,
    pub kind: Kind,
    pub size: u64,
    pub generation: u64,
    pub modified_ns: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub id: u64,
    pub kind: Kind,
    pub size: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    pub total_blocks: u64,
    pub free_blocks: u64,
    pub generation: u64,
}

#[derive(Clone, Copy)]
pub enum Access<'a> {
    Clear,
    Kek(&'a [u8; 32], [u8; 12]),
}

pub fn valid_name(name: &str) -> Result<(), Error> {
    let bad = name.is_empty() || name.len() > MAX_NAME || name == "." || name == "..";
    if bad || name.bytes().any(|b| b == b'/' || b < 0x20 || b == 0x7f) {
        return Err(Error::InvalidName);
    }
    Ok(())
}

pub trait Volume {
    fn stat(&mut self, id: u64) -> Result<Stat, Error>;
    fn lookup(&mut self, dir: u64, name: &str) -> Result<(u64, Kind), Error>;
    fn list(&mut self, dir: u64, cursor: u64, budget: usize) -> Result<(Vec<Entry>, u64), Error>;
    fn read_with(&mut self, id: u64, offset: u64, len: usize, to: &mut dyn FnMut(usize, &[u8])) -> Result<usize, Error>;
    fn read_through(&mut self, id: u64, offset: u64, len: usize, to: &mut dyn FnMut(usize, &[u8])) -> Result<usize, Error> {
        self.read_with(id, offset, len, to)
    }
    fn reads_in_place(&self) -> bool {
        false
    }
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
    fn set_modified(&mut self, _id: u64, _modified_ns: u64) -> Result<(), Error> {
        Err(Error::ReadOnly)
    }
    fn sync(&mut self) -> Result<(), Error> {
        Ok(())
    }
    fn failed(&self) -> bool {
        false
    }
}

pub(crate) fn zeroed() -> Box<[u8; BLOCK]> {
    vec![0u8; BLOCK].into_boxed_slice().try_into().expect("a block is BLOCK bytes")
}

#[cfg(test)]
mod tests;
