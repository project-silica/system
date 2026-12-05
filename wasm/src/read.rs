//! Reading the binary format: bytes, LEB128 numbers, names.

use crate::{Error, ValType};

pub struct Reader<'a> {
    pub bytes: &'a [u8],
    pub at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Reader { bytes, at: 0 }
    }
    pub fn done(&self) -> bool {
        self.at >= self.bytes.len()
    }
    pub fn byte(&mut self) -> Result<u8, Error> {
        let b = *self.bytes.get(self.at).ok_or(Error::Truncated)?;
        self.at += 1;
        Ok(b)
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.at.checked_add(n).ok_or(Error::Truncated)?;
        let s = self.bytes.get(self.at..end).ok_or(Error::Truncated)?;
        self.at = end;
        Ok(s)
    }
    fn uleb(&mut self, bits: u32) -> Result<u64, Error> {
        let mut v = 0u64;
        let mut shift = 0;
        loop {
            let b = self.byte()?;
            if shift + 7 > bits && (b & 0x80 != 0 || (b as u64) >> (bits - shift) != 0) {
                return Err(Error::Malformed("integer too large"));
            }
            v |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Ok(v);
            }
            shift += 7;
        }
    }
    fn sleb(&mut self, bits: u32) -> Result<i64, Error> {
        let mut v = 0i64;
        let mut shift = 0;
        loop {
            let b = self.byte()?;
            if shift + 7 >= bits {
                // The last byte there may be: no continuation, and its
                // value (seven bits, signed) must fit the bits left.
                if b & 0x80 != 0 {
                    return Err(Error::Malformed("integer too large"));
                }
                let left = bits - shift;
                let x = (((b << 1) as i8) >> 1) as i16;
                if x < -(1 << (left - 1)) || x >= 1 << (left - 1) {
                    return Err(Error::Malformed("integer too large"));
                }
                return Ok(v | (x as i64) << shift);
            }
            v |= ((b & 0x7f) as i64) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                if b & 0x40 != 0 {
                    v |= -1i64 << shift;
                }
                return Ok(v);
            }
        }
    }
    pub fn u32(&mut self) -> Result<u32, Error> {
        Ok(self.uleb(32)? as u32)
    }
    pub fn s32(&mut self) -> Result<i32, Error> {
        Ok(self.sleb(32)? as i32)
    }
    pub fn s64(&mut self) -> Result<i64, Error> {
        self.sleb(64)
    }
    /// The signed 33-bit block type index.
    pub fn s33(&mut self) -> Result<i64, Error> {
        self.sleb(33)
    }
    pub fn f32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap_or([0; 4])))
    }
    pub fn f64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap_or([0; 8])))
    }
    pub fn name(&mut self) -> Result<&'a str, Error> {
        let n = self.u32()? as usize;
        core::str::from_utf8(self.take(n)?).map_err(|_| Error::Malformed("name is not UTF-8"))
    }
    pub fn valtype(&mut self) -> Result<ValType, Error> {
        valtype(self.byte()?)
    }
}

pub fn valtype(b: u8) -> Result<ValType, Error> {
    Ok(match b {
        0x7f => ValType::I32,
        0x7e => ValType::I64,
        0x7d => ValType::F32,
        0x7c => ValType::F64,
        0x70 => ValType::FuncRef,
        0x6f => ValType::ExternRef,
        0x7b => return Err(Error::Unsupported("SIMD (v128)")),
        _ => return Err(Error::Malformed("value type")),
    })
}
