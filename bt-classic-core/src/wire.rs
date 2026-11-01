//! Bounded wire-format reading.
//!
//! [`Reader`] is a borrowing cursor over a byte slice. Every read is fallible
//! and returns [`Incomplete`] when the input is too short, so untrusted
//! protocol data cannot panic a parser.
//!
//! The cursor keeps the unconsumed remainder as a slice rather than an offset.
//! That keeps each bounds check to one `split_at_checked` (or `get`) and avoids
//! re-proving `offset <= len` on every field, which is the property that makes
//! it smaller than hand-written offset arithmetic in the parsers.
//!
//! Endianness is part of the method name (`le_u16`, `be_u16`) rather than a
//! parameter, so a read cannot silently default to the host endianness.
//!
//! Profile crates map [`Incomplete`] to their own malformed-input error. The
//! core maps it to [`Error::Malformed`].

use crate::error::Error;

/// A read failed because the input ended first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display, derive_more::Error)]
#[display("incomplete input")]
pub struct Incomplete;

impl From<Incomplete> for Error {
    fn from(_: Incomplete) -> Self {
        Self::Malformed
    }
}

/// A borrowing cursor over wire bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Creates a reader positioned at the start of `data`.
    pub const fn new(data: &'a [u8]) -> Self {
        Self { rest: data }
    }

    /// Returns the number of bytes left to read.
    pub const fn remaining(&self) -> usize {
        self.rest.len()
    }

    /// Returns whether the input is exhausted.
    pub const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// Returns the unread bytes without consuming them.
    pub const fn as_slice(&self) -> &'a [u8] {
        self.rest
    }

    /// Returns the next `len` bytes without consuming them.
    pub fn peek(&self, len: usize) -> Result<&'a [u8], Incomplete> {
        self.rest.get(..len).ok_or(Incomplete)
    }

    /// Consumes and returns the next `len` bytes.
    pub fn take(&mut self, len: usize) -> Result<&'a [u8], Incomplete> {
        let (taken, rest) = self.rest.split_at_checked(len).ok_or(Incomplete)?;
        self.rest = rest;
        Ok(taken)
    }

    /// Consumes and returns every remaining byte.
    pub fn rest(&mut self) -> &'a [u8] {
        let rest = self.rest;
        self.rest = &[];
        rest
    }

    /// Consumes exactly `N` bytes as an array.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], Incomplete> {
        let mut array = [0u8; N];
        array.copy_from_slice(self.take(N)?);
        Ok(array)
    }

    /// Consumes one byte.
    pub fn u8(&mut self) -> Result<u8, Incomplete> {
        Ok(self.take(1)?[0])
    }

    /// Consumes a little-endian `u16`.
    pub fn le_u16(&mut self) -> Result<u16, Incomplete> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    /// Consumes a big-endian `u16`.
    pub fn be_u16(&mut self) -> Result<u16, Incomplete> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    /// Consumes a little-endian `u32`.
    pub fn le_u32(&mut self) -> Result<u32, Incomplete> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// Consumes a big-endian `u32`.
    pub fn be_u32(&mut self) -> Result<u32, Incomplete> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// Consumes a big-endian `u64`.
    pub fn be_u64(&mut self) -> Result<u64, Incomplete> {
        let bytes = self.take(8)?;
        Ok(u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_advance_and_report_remaining() {
        let mut reader = Reader::new(&[0x34, 0x12, 0x78, 0x56, 0xaa]);
        assert_eq!(reader.remaining(), 5);
        assert_eq!(reader.le_u16().unwrap(), 0x1234);
        assert_eq!(reader.be_u16().unwrap(), 0x7856);
        assert_eq!(reader.le_u32(), Err(Incomplete));
        assert_eq!(reader.u8().unwrap(), 0xaa);
        assert!(reader.is_empty());
    }

    #[test]
    fn peek_does_not_consume() {
        let mut reader = Reader::new(&[1, 2, 3]);
        assert_eq!(reader.peek(2).unwrap(), &[1, 2]);
        assert_eq!(reader.remaining(), 3);
        assert_eq!(reader.take(2).unwrap(), &[1, 2]);
        assert_eq!(reader.u8().unwrap(), 3);
    }

    #[test]
    fn short_input_is_incomplete() {
        let mut reader = Reader::new(&[0x00]);
        assert_eq!(reader.peek(2), Err(Incomplete));
        assert_eq!(reader.take(2), Err(Incomplete));
        assert_eq!(reader.remaining(), 1);
        assert_eq!(reader.array::<2>(), Err(Incomplete));
        assert_eq!(reader.le_u32(), Err(Incomplete));
    }

    #[test]
    fn array_reads_exact_width() {
        let mut reader = Reader::new(&[1, 2, 3, 4]);
        assert_eq!(reader.array::<2>().unwrap(), [1, 2]);
        assert_eq!(reader.array::<2>().unwrap(), [3, 4]);
    }

    #[test]
    fn rest_consumes_everything() {
        let mut reader = Reader::new(&[1, 2, 3]);
        assert_eq!(reader.rest(), &[1, 2, 3]);
        assert!(reader.is_empty());
        assert_eq!(reader.rest(), &[]);
    }

    #[test]
    fn big_endian_widths() {
        let mut reader = Reader::new(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
        assert_eq!(reader.be_u32().unwrap(), 0x0102_0304);
        assert_eq!(reader.be_u32().unwrap(), 0x0506_0708);

        let mut reader = Reader::new(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
        assert_eq!(reader.be_u64().unwrap(), 0x0102_0304_0506_0708);
    }

    #[test]
    fn as_slice_does_not_consume() {
        let reader = Reader::new(&[1, 2]);
        assert_eq!(reader.as_slice(), &[1, 2]);
        assert_eq!(reader.remaining(), 2);
    }
}
