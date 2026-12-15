//! Telegram's TL wire format: little-endian integers, constructor IDs, padded
//! byte strings, and vectors. The codec owns its buffers and checks every read,
//! so malformed network input returns an error rather than indexing past the
//! end of a packet.

use thiserror::Error;

pub const VECTOR_CONSTRUCTOR: u32 = 0x1cb5c415;
pub const BOOL_TRUE: u32 = 0x997275b5;
pub const BOOL_FALSE: u32 = 0xbc799737;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TlError {
    #[error("unexpected end of TL data at offset {offset}: needed {needed} bytes, have {remaining}")]
    UnexpectedEof { offset: usize, needed: usize, remaining: usize },
    #[error("invalid TL bytes marker 0x{0:02x}")]
    InvalidBytesMarker(u8),
    #[error("TL byte string length {0} exceeds configured limit")]
    LengthLimit(usize),
    #[error("invalid TL boolean constructor 0x{0:08x}")]
    InvalidBool(u32),
    #[error("invalid vector constructor 0x{0:08x}")]
    InvalidVector(u32),
    #[error("negative vector length {0}")]
    NegativeVectorLength(i32),
    #[error("TL byte string padding is nonzero")]
    NonZeroPadding,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Encoder {
    bytes: Vec<u8>,
}

impl Encoder {
    pub fn new() -> Self { Self::default() }
    pub fn with_capacity(capacity: usize) -> Self { Self { bytes: Vec::with_capacity(capacity) } }
    pub fn len(&self) -> usize { self.bytes.len() }
    pub fn is_empty(&self) -> bool { self.bytes.is_empty() }
    pub fn as_slice(&self) -> &[u8] { &self.bytes }
    pub fn into_bytes(self) -> Vec<u8> { self.bytes }

    pub fn write_u32(&mut self, value: u32) { self.bytes.extend_from_slice(&value.to_le_bytes()); }
    pub fn write_i32(&mut self, value: i32) { self.bytes.extend_from_slice(&value.to_le_bytes()); }
    pub fn write_u64(&mut self, value: u64) { self.bytes.extend_from_slice(&value.to_le_bytes()); }
    pub fn write_i64(&mut self, value: i64) { self.bytes.extend_from_slice(&value.to_le_bytes()); }
    pub fn write_f64(&mut self, value: f64) { self.write_u64(value.to_bits()); }
    pub fn write_int128(&mut self, value: &[u8; 16]) { self.bytes.extend_from_slice(value); }
    pub fn write_int256(&mut self, value: &[u8; 32]) { self.bytes.extend_from_slice(value); }
    pub fn write_raw(&mut self, value: &[u8]) { self.bytes.extend_from_slice(value); }

    pub fn write_bytes(&mut self, value: &[u8]) {
        if value.len() < 254 {
            self.bytes.push(value.len() as u8);
        } else {
            self.bytes.push(254);
            let len = value.len() as u32;
            self.bytes.extend_from_slice(&len.to_le_bytes()[..3]);
        }
        self.bytes.extend_from_slice(value);
        while self.bytes.len() % 4 != 0 { self.bytes.push(0); }
    }

    pub fn write_string(&mut self, value: &str) { self.write_bytes(value.as_bytes()); }
    pub fn write_bool(&mut self, value: bool) { self.write_u32(if value { BOOL_TRUE } else { BOOL_FALSE }); }

    pub fn write_vector<T>(&mut self, values: &[T], mut write: impl FnMut(&mut Self, &T)) {
        self.write_u32(VECTOR_CONSTRUCTOR);
        self.write_i32(values.len() as i32);
        for value in values { write(self, value); }
    }
}

#[derive(Debug, Clone)]
pub struct Decoder<'a> {
    bytes: &'a [u8],
    offset: usize,
    max_bytes: usize,
}

impl<'a> Decoder<'a> {
    pub fn new(bytes: &'a [u8]) -> Self { Self { bytes, offset: 0, max_bytes: 16 * 1024 * 1024 } }
    pub fn with_limit(bytes: &'a [u8], max_bytes: usize) -> Self { Self { bytes, offset: 0, max_bytes } }
    pub fn offset(&self) -> usize { self.offset }
    pub fn remaining(&self) -> usize { self.bytes.len().saturating_sub(self.offset) }
    pub fn is_finished(&self) -> bool { self.offset == self.bytes.len() }
    pub fn finish(self) -> Result<(), TlError> {
        if self.offset == self.bytes.len() { Ok(()) }
        else { Err(TlError::UnexpectedEof { offset: self.offset, needed: self.bytes.len() - self.offset, remaining: self.bytes.len() - self.offset }) }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], TlError> {
        let remaining = self.remaining();
        if len > remaining { return Err(TlError::UnexpectedEof { offset: self.offset, needed: len, remaining }); }
        let start = self.offset;
        self.offset += len;
        Ok(&self.bytes[start..self.offset])
    }

    pub fn read_u32(&mut self) -> Result<u32, TlError> { Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap())) }
    pub fn read_i32(&mut self) -> Result<i32, TlError> { Ok(i32::from_le_bytes(self.take(4)?.try_into().unwrap())) }
    pub fn read_u64(&mut self) -> Result<u64, TlError> { Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap())) }
    pub fn read_i64(&mut self) -> Result<i64, TlError> { Ok(i64::from_le_bytes(self.take(8)?.try_into().unwrap())) }
    pub fn read_f64(&mut self) -> Result<f64, TlError> { Ok(f64::from_bits(self.read_u64()?)) }
    pub fn read_int128(&mut self) -> Result<[u8; 16], TlError> { Ok(self.take(16)?.try_into().unwrap()) }
    pub fn read_int256(&mut self) -> Result<[u8; 32], TlError> { Ok(self.take(32)?.try_into().unwrap()) }
    pub fn read_raw(&mut self, len: usize) -> Result<&'a [u8], TlError> { self.take(len) }

    pub fn read_bytes(&mut self) -> Result<&'a [u8], TlError> {
        let marker = self.take(1)?[0];
        let (len, header_len) = match marker {
            0..=253 => (marker as usize, 1),
            254 => {
                let raw = self.take(3)?;
                (u32::from_le_bytes([raw[0], raw[1], raw[2], 0]) as usize, 4)
            }
            other => return Err(TlError::InvalidBytesMarker(other)),
        };
        if len > self.max_bytes { return Err(TlError::LengthLimit(len)); }
        let data = self.take(len)?;
        let padding = (4 - ((header_len + len) % 4)) % 4;
        if self.take(padding)?.iter().any(|&byte| byte != 0) { return Err(TlError::NonZeroPadding); }
        Ok(data)
    }

    pub fn read_string(&mut self) -> Result<&'a str, TlStringError> {
        let bytes = self.read_bytes().map_err(TlStringError::Tl)?;
        core::str::from_utf8(bytes).map_err(TlStringError::Utf8)
    }

    pub fn read_bool(&mut self) -> Result<bool, TlError> {
        match self.read_u32()? { BOOL_TRUE => Ok(true), BOOL_FALSE => Ok(false), id => Err(TlError::InvalidBool(id)) }
    }

    pub fn read_vector<T>(&mut self, mut read: impl FnMut(&mut Self) -> Result<T, TlError>) -> Result<Vec<T>, TlError> {
        let id = self.read_u32()?;
        if id != VECTOR_CONSTRUCTOR { return Err(TlError::InvalidVector(id)); }
        let len = self.read_i32()?;
        if len < 0 { return Err(TlError::NegativeVectorLength(len)); }
        if len as usize > self.max_bytes / 4 { return Err(TlError::LengthLimit(len as usize)); }
        let mut values = Vec::with_capacity(len as usize);
        for _ in 0..len { values.push(read(self)?); }
        Ok(values)
    }
}

#[derive(Debug)]
pub enum TlStringError { Tl(TlError), Utf8(core::str::Utf8Error) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primitive_values_are_little_endian() {
        let mut e = Encoder::new();
        e.write_u32(0x12345678);
        e.write_i64(-2);
        assert_eq!(&e.as_slice()[..4], &[0x78, 0x56, 0x34, 0x12]);
        let mut d = Decoder::new(e.as_slice());
        assert_eq!(d.read_u32().unwrap(), 0x12345678);
        assert_eq!(d.read_i64().unwrap(), -2);
        assert!(d.is_finished());
    }

    #[test]
    fn bytes_boundaries_and_padding() {
        for len in [0, 1, 3, 4, 253, 254, 255, 256, 300] {
            let source = vec![0x5au8; len];
            let mut e = Encoder::new();
            e.write_bytes(&source);
            let mut d = Decoder::new(e.as_slice());
            assert_eq!(d.read_bytes().unwrap(), source.as_slice());
            assert!(d.is_finished());
        }
    }

    #[test]
    fn bool_uses_tl_constructors() {
        let mut e = Encoder::new();
        e.write_bool(true);
        e.write_bool(false);
        assert_eq!(&e.as_slice()[..4], &BOOL_TRUE.to_le_bytes());
        let mut d = Decoder::new(e.as_slice());
        assert!(d.read_bool().unwrap());
        assert!(!d.read_bool().unwrap());
    }

    #[test]
    fn vector_round_trip() {
        let input = vec![1i32, -2, i32::MAX];
        let mut e = Encoder::new();
        e.write_vector(&input, |e, v| e.write_i32(*v));
        let mut d = Decoder::new(e.as_slice());
        let output = d.read_vector(|d| d.read_i32()).unwrap();
        assert_eq!(output, input);
        assert!(d.is_finished());
    }

    #[test]
    fn malformed_input_is_an_error() {
        assert!(matches!(Decoder::new(&[1, 2]).read_u32(), Err(TlError::UnexpectedEof { .. })));
        assert!(matches!(Decoder::new(&[255]).read_bytes(), Err(TlError::InvalidBytesMarker(255))));
        assert!(matches!(Decoder::new(&BOOL_TRUE.to_le_bytes()).read_vector(|d| d.read_i32()), Err(TlError::InvalidVector(_))));
    }

    #[test]
    fn nonzero_padding_is_rejected() {
        let mut d = Decoder::new(&[1, b'x', 0, 1]);
        assert_eq!(d.read_bytes().unwrap_err(), TlError::NonZeroPadding);
    }

    #[test]
    fn byte_length_limit_is_enforced() {
        let mut e = Encoder::new();
        e.write_bytes(&[0u8; 20]);
        assert_eq!(Decoder::with_limit(e.as_slice(), 16).read_bytes().unwrap_err(), TlError::LengthLimit(20));
    }
}
