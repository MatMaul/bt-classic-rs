//! Bounded wire-format reading and writing.
//!
//! [`Reader`] and [`Writer`] are borrowing cursors over a byte slice. Every
//! operation is fallible: reads return [`Incomplete`] when the input is too
//! short and writes return [`Full`] when the output is too small, so untrusted
//! protocol data cannot panic a parser or overflow a buffer.
//!
//! Both cursors keep the unconsumed remainder as a slice rather than an offset.
//! That keeps each bounds check to one `split_at_checked` and avoids
//! re-proving `offset <= len` on every field, which is the property that makes
//! them smaller than hand-written offset arithmetic in the codecs.
//!
//! Endianness is part of the method name (`le_u16`, `be_u16`) rather than a
//! parameter, so a read or write cannot silently default to the host
//! endianness.
//!
//! Use the writer for encoders that already write into a caller-supplied
//! `&mut [u8]`. Keep encoders that append to a bounded `Vec` or fill a literal
//! fixed-size array as they are, because routing them through a slice writer
//! adds a scratch buffer and a copy.
//!
//! Profile crates map [`Incomplete`] and [`Full`] to their own errors. The core
//! maps them to [`Error::Malformed`] and [`Error::BufferTooSmall`].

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

/// A write failed because the output buffer ended first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display, derive_more::Error)]
#[display("output buffer full")]
pub struct Full;

impl From<Full> for Error {
    fn from(_: Full) -> Self {
        Self::BufferTooSmall
    }
}

/// A borrowing cursor over wire bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Creates a reader positioned at the start of `data`.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { rest: data }
    }

    /// Returns the number of bytes left to read.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.rest.len()
    }

    /// Returns whether the input is exhausted.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// Returns the unread bytes without consuming them.
    #[must_use]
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
    #[must_use]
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

/// A borrowing cursor over an output buffer.
///
/// Each write copies into the unconsumed tail and advances it, so a writer can
/// never overwrite earlier output and every write is bounds-checked once.
#[derive(Debug)]
pub struct Writer<'a> {
    rest: &'a mut [u8],
    written: usize,
}

impl<'a> Writer<'a> {
    /// Creates a writer over `out`, positioned at the start.
    #[must_use]
    pub const fn new(out: &'a mut [u8]) -> Self {
        Self {
            rest: out,
            written: 0,
        }
    }

    /// Returns the number of bytes still available.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.rest.len()
    }

    /// Returns the number of bytes written so far.
    #[must_use]
    pub const fn written(&self) -> usize {
        self.written
    }

    /// Returns whether the buffer is exhausted.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// Writes every byte in `bytes`.
    pub fn bytes(&mut self, bytes: &[u8]) -> Result<(), Full> {
        if self.rest.len() < bytes.len() {
            return Err(Full);
        }
        let rest = core::mem::take(&mut self.rest);
        let (head, tail) = rest.split_at_mut(bytes.len());
        head.copy_from_slice(bytes);
        self.rest = tail;
        self.written += bytes.len();
        Ok(())
    }

    /// Writes `count` zero bytes.
    pub fn zeros(&mut self, count: usize) -> Result<(), Full> {
        if self.rest.len() < count {
            return Err(Full);
        }
        let rest = core::mem::take(&mut self.rest);
        let (head, tail) = rest.split_at_mut(count);
        head.fill(0);
        self.rest = tail;
        self.written += count;
        Ok(())
    }

    /// Writes one byte.
    pub fn u8(&mut self, value: u8) -> Result<(), Full> {
        self.bytes(&[value])
    }

    /// Writes a little-endian `u16`.
    pub fn le_u16(&mut self, value: u16) -> Result<(), Full> {
        self.bytes(&value.to_le_bytes())
    }

    /// Writes a big-endian `u16`.
    pub fn be_u16(&mut self, value: u16) -> Result<(), Full> {
        self.bytes(&value.to_be_bytes())
    }

    /// Writes a little-endian `u32`.
    pub fn le_u32(&mut self, value: u32) -> Result<(), Full> {
        self.bytes(&value.to_le_bytes())
    }

    /// Writes a big-endian `u32`.
    pub fn be_u32(&mut self, value: u32) -> Result<(), Full> {
        self.bytes(&value.to_be_bytes())
    }

    /// Writes a little-endian `u64`.
    pub fn le_u64(&mut self, value: u64) -> Result<(), Full> {
        self.bytes(&value.to_le_bytes())
    }

    /// Writes a big-endian `u64`.
    pub fn be_u64(&mut self, value: u64) -> Result<(), Full> {
        self.bytes(&value.to_be_bytes())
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

    #[test]
    fn writer_tracks_written_and_remaining() {
        let mut buffer = [0u8; 8];
        let mut writer = Writer::new(&mut buffer);
        writer.u8(0x01).unwrap();
        writer.le_u16(0x0203).unwrap();
        writer.be_u32(0x0405_0607).unwrap();
        assert_eq!(writer.written(), 7);
        assert_eq!(writer.remaining(), 1);
        assert_eq!(&buffer, &[0x01, 0x03, 0x02, 0x04, 0x05, 0x06, 0x07, 0x00]);
    }

    #[test]
    fn writer_full_is_non_destructive() {
        let mut buffer = [0xffu8; 3];
        let mut writer = Writer::new(&mut buffer);
        writer.bytes(&[1, 2]).unwrap();
        assert_eq!(writer.bytes(&[3, 4]), Err(Full));
        assert_eq!(writer.written(), 2);
        assert_eq!(writer.remaining(), 1);
        writer.u8(3).unwrap();
        assert!(writer.is_empty());
        assert_eq!(&buffer, &[1, 2, 3]);
    }

    #[test]
    fn writer_zeros() {
        let mut buffer = [0xffu8; 4];
        let mut writer = Writer::new(&mut buffer);
        writer.u8(1).unwrap();
        writer.zeros(2).unwrap();
        assert_eq!(writer.written(), 3);
        assert_eq!(&buffer, &[1, 0, 0, 0xff]);
    }
}
