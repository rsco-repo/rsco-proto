use std::collections::BTreeMap;
use thiserror::Error;

pub const MAX_BIN_SLICE: usize = 4 * 1024 * 1024;
pub const MAX_DEPTH: usize = 24;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("unexpected eof")]
    Eof,
    #[error("invalid varint")]
    InvalidVarint,
    #[error("invalid utf8")]
    InvalidUtf8,
    #[error("length exceeds limit")]
    TooLarge,
    #[error("max nesting depth exceeded")]
    DepthExceeded,
    #[error("invalid tag: {0}")]
    InvalidTag(u8),
    #[error("invalid magic or header")]
    BadHeader,
    #[error("crypto verification failed")]
    CryptoFailed,
}

/// Compact binary value tree so arbitrary structured records cross the wire without JSON.
#[derive(Debug, Clone, PartialEq)]
pub enum BinVal {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    Arr(Vec<BinVal>),
    Map(BTreeMap<String, BinVal>),
}

impl BinVal {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            BinVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            BinVal::Int(v) => Some(*v),
            _ => None,
        }
    }
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            BinVal::Float(v) => Some(*v),
            BinVal::Int(v) => Some(*v as f64),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            BinVal::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub fn as_map(&self) -> Option<&BTreeMap<String, BinVal>> {
        match self {
            BinVal::Map(m) => Some(m),
            _ => None,
        }
    }
    pub fn as_arr(&self) -> Option<&[BinVal]> {
        match self {
            BinVal::Arr(a) => Some(a.as_slice()),
            _ => None,
        }
    }
    pub fn get(&self, key: &str) -> Option<&BinVal> {
        self.as_map().and_then(|m| m.get(key))
    }
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(|v| v.as_str())
    }
    pub fn get_i64(&self, key: &str) -> Option<i64> {
        self.get(key).and_then(|v| v.as_i64())
    }
    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(|v| v.as_bool())
    }
}

#[derive(Default)]
pub struct BinEnc {
    buf: Vec<u8>,
}

impl BinEnc {
    pub fn with_capacity(cap: usize) -> Self {
        Self { buf: Vec::with_capacity(cap) }
    }
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    pub fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn write_i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn write_f64(&mut self, v: f64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn write_varint(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.buf.push((v as u8) | 0x80);
            v >>= 7;
        }
        self.buf.push(v as u8);
    }
    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), ProtoError> {
        if bytes.len() > MAX_BIN_SLICE {
            return Err(ProtoError::TooLarge);
        }
        self.write_varint(bytes.len() as u64);
        self.buf.extend_from_slice(bytes);
        Ok(())
    }
    pub fn write_str(&mut self, s: &str) -> Result<(), ProtoError> {
        self.write_bytes(s.as_bytes())
    }
    pub fn write_val(&mut self, val: &BinVal) -> Result<(), ProtoError> {
        self.write_val_depth(val, 0)
    }
    fn write_val_depth(&mut self, val: &BinVal, depth: usize) -> Result<(), ProtoError> {
        if depth > MAX_DEPTH {
            return Err(ProtoError::DepthExceeded);
        }
        match val {
            BinVal::Null => self.write_u8(0),
            BinVal::Bool(b) => {
                self.write_u8(1);
                self.write_u8(u8::from(*b));
            }
            BinVal::Int(i) => {
                self.write_u8(2);
                self.write_i64(*i);
            }
            BinVal::Float(f) => {
                self.write_u8(3);
                self.write_f64(*f);
            }
            BinVal::Str(s) => {
                self.write_u8(4);
                self.write_str(s)?;
            }
            BinVal::Bytes(b) => {
                self.write_u8(5);
                self.write_bytes(b)?;
            }
            BinVal::Arr(arr) => {
                self.write_u8(6);
                self.write_varint(arr.len() as u64);
                for item in arr {
                    self.write_val_depth(item, depth + 1)?;
                }
            }
            BinVal::Map(map) => {
                self.write_u8(7);
                self.write_varint(map.len() as u64);
                for (k, v) in map {
                    self.write_str(k)?;
                    self.write_val_depth(v, depth + 1)?;
                }
            }
        }
        Ok(())
    }
}

pub struct BinDec<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BinDec<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }
    pub fn read_u8(&mut self) -> Result<u8, ProtoError> {
        if self.pos >= self.data.len() {
            return Err(ProtoError::Eof);
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }
    pub fn read_exact(&mut self, n: usize) -> Result<&'a [u8], ProtoError> {
        if self.pos + n > self.data.len() {
            return Err(ProtoError::Eof);
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    pub fn read_u16(&mut self) -> Result<u16, ProtoError> {
        let s = self.read_exact(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }
    pub fn read_u32(&mut self) -> Result<u32, ProtoError> {
        let s = self.read_exact(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    pub fn read_i64(&mut self) -> Result<i64, ProtoError> {
        let s = self.read_exact(8)?;
        Ok(i64::from_le_bytes(s.try_into().map_err(|_| ProtoError::Eof)?))
    }
    pub fn read_f64(&mut self) -> Result<f64, ProtoError> {
        let s = self.read_exact(8)?;
        Ok(f64::from_le_bytes(s.try_into().map_err(|_| ProtoError::Eof)?))
    }
    pub fn read_varint(&mut self) -> Result<u64, ProtoError> {
        let mut out: u64 = 0;
        let mut shift = 0u32;
        for _ in 0..10 {
            let b = self.read_u8()?;
            out |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Ok(out);
            }
            shift += 7;
        }
        Err(ProtoError::InvalidVarint)
    }
    pub fn read_bytes(&mut self) -> Result<Vec<u8>, ProtoError> {
        let len = self.read_varint()? as usize;
        if len > MAX_BIN_SLICE {
            return Err(ProtoError::TooLarge);
        }
        Ok(self.read_exact(len)?.to_vec())
    }
    pub fn read_str(&mut self) -> Result<String, ProtoError> {
        let b = self.read_bytes()?;
        String::from_utf8(b).map_err(|_| ProtoError::InvalidUtf8)
    }
    pub fn read_val(&mut self) -> Result<BinVal, ProtoError> {
        self.read_val_depth(0)
    }
    fn read_val_depth(&mut self, depth: usize) -> Result<BinVal, ProtoError> {
        if depth > MAX_DEPTH {
            return Err(ProtoError::DepthExceeded);
        }
        let tag = self.read_u8()?;
        match tag {
            0 => Ok(BinVal::Null),
            1 => Ok(BinVal::Bool(self.read_u8()? != 0)),
            2 => Ok(BinVal::Int(self.read_i64()?)),
            3 => Ok(BinVal::Float(self.read_f64()?)),
            4 => Ok(BinVal::Str(self.read_str()?)),
            5 => Ok(BinVal::Bytes(self.read_bytes()?)),
            6 => {
                let n = self.read_varint()? as usize;
                if n > 100_000 {
                    return Err(ProtoError::TooLarge);
                }
                let mut arr = Vec::with_capacity(n.min(256));
                for _ in 0..n {
                    arr.push(self.read_val_depth(depth + 1)?);
                }
                Ok(BinVal::Arr(arr))
            }
            7 => {
                let n = self.read_varint()? as usize;
                if n > 100_000 {
                    return Err(ProtoError::TooLarge);
                }
                let mut map = BTreeMap::new();
                for _ in 0..n {
                    let k = self.read_str()?;
                    let v = self.read_val_depth(depth + 1)?;
                    map.insert(k, v);
                }
                Ok(BinVal::Map(map))
            }
            other => Err(ProtoError::InvalidTag(other)),
        }
    }
}
