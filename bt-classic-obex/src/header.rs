//! OBEX header identifiers, parsing, and encoding.
//!
//! An OBEX header starts with a one-octet identifier. The two most significant
//! bits select the length encoding:
//!
//! | Bits | Encoding |
//! | --- | --- |
//! | `00` | UTF-16BE string with a 2-octet length (including a trailing NUL for non-empty strings) |
//! | `01` | Byte sequence with a 2-octet length |
//! | `10` | One-octet value |
//! | `11` | Four-octet value |
//!
//! The length fields include the identifier and length octets. The constants in
//! [`id`] are the complete wire identifiers used by OBEX 1.5, BIP, and AVRCP
//! cover art.

use core::fmt;

use crate::error::Error;

/// Complete OBEX header identifiers, including their length-format bits.
pub mod id {
    /// `Count`: one-octet value.
    pub const COUNT: u8 = 0xC0;
    /// `Name`: UTF-16BE string.
    pub const NAME: u8 = 0x01;
    /// `Type`: NUL-terminated byte string.
    pub const TYPE: u8 = 0x42;
    /// `Length`: four-octet value.
    pub const LENGTH: u8 = 0xC3;
    /// `Time`: ISO 8601 byte string.
    pub const TIME_ISO8601: u8 = 0x44;
    /// `Description`: UTF-16BE string.
    pub const DESCRIPTION: u8 = 0x05;
    /// `Target`: 16-octet byte string.
    pub const TARGET: u8 = 0x46;
    /// `HTTP`: byte string.
    pub const HTTP: u8 = 0x47;
    /// `Body`: byte string.
    pub const BODY: u8 = 0x48;
    /// `EndOfBody`: byte string.
    pub const END_OF_BODY: u8 = 0x49;
    /// `Who`: 16-octet byte string.
    pub const WHO: u8 = 0x4A;
    /// `ConnectionId`: four-octet value.
    pub const CONNECTION_ID: u8 = 0xCB;
    /// `ApplicationParameters`: byte string.
    pub const APPLICATION_PARAMETERS: u8 = 0x4C;
    /// `AuthenticationChallenge`: byte string.
    pub const AUTH_CHALLENGE: u8 = 0x4D;
    /// `AuthenticationResponse`: byte string.
    pub const AUTH_RESPONSE: u8 = 0x4E;
    /// `ObjectClass`: byte string.
    pub const OBJECT_CLASS: u8 = 0x51;
    /// BIP `ImageHandle`: UTF-16BE string.
    pub const IMAGE_HANDLE: u8 = 0x30;
    /// BIP `ImageDescriptor`: byte string.
    pub const IMAGE_DESCRIPTOR: u8 = 0x71;
    /// `SingleResponseMode`: one-octet value.
    pub const SRM: u8 = 0x97;
    /// `SingleResponseModeParameters`: one-octet value.
    pub const SRMP: u8 = 0x98;
}

/// Mask selecting the header length encoding.
pub const FORMAT_MASK: u8 = 0xC0;
/// UTF-16BE string with a 2-octet length.
pub const FORMAT_UNICODE: u8 = 0x00;
/// Byte sequence with a 2-octet length.
pub const FORMAT_BYTES: u8 = 0x40;
/// One-octet value.
pub const FORMAT_U8: u8 = 0x80;
/// Four-octet value.
pub const FORMAT_U32: u8 = 0xC0;

/// A borrowed OBEX header.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Header<'a> {
    id: u8,
    format: u8,
    value: &'a [u8],
}

impl<'a> Header<'a> {
    /// Parses one header from the start of `data`.
    ///
    /// Returns the header and the number of octets it occupies.
    pub fn parse(data: &'a [u8]) -> Result<(Self, usize), Error> {
        let id = *data.first().ok_or(Error::Malformed)?;
        let format = id & FORMAT_MASK;
        let (value, total) = match format {
            FORMAT_UNICODE | FORMAT_BYTES => {
                if data.len() < 3 {
                    return Err(Error::Malformed);
                }
                let length = u16::from_be_bytes([data[1], data[2]]) as usize;
                if length < 3 || length > data.len() {
                    return Err(Error::Malformed);
                }
                let raw = &data[3..length];
                if format == FORMAT_UNICODE {
                    if !raw.len().is_multiple_of(2) {
                        return Err(Error::Malformed);
                    }
                    let value = if raw.len() >= 2 && raw[raw.len() - 2..] == [0, 0] {
                        &raw[..raw.len() - 2]
                    } else {
                        raw
                    };
                    (value, length)
                } else {
                    (raw, length)
                }
            }
            FORMAT_U8 => {
                if data.len() < 2 {
                    return Err(Error::Malformed);
                }
                (&data[1..2], 2)
            }
            _ => {
                if data.len() < 5 {
                    return Err(Error::Malformed);
                }
                (&data[1..5], 5)
            }
        };
        Ok((Self { id, format, value }, total))
    }

    /// Returns the complete wire identifier.
    pub const fn id(self) -> u8 {
        self.id
    }

    /// Returns the length-format bits.
    pub const fn format(self) -> u8 {
        self.format
    }

    /// Returns the header value without the Unicode NUL terminator.
    pub const fn value(self) -> &'a [u8] {
        self.value
    }

    /// Returns whether the header uses the UTF-16BE string encoding.
    pub const fn is_unicode(self) -> bool {
        self.format == FORMAT_UNICODE
    }

    /// Returns the value of a one-octet header.
    pub fn as_u8(self) -> Option<u8> {
        (self.format == FORMAT_U8)
            .then(|| self.value.first().copied())
            .flatten()
    }

    /// Returns the value of a four-octet header.
    pub fn as_u32(self) -> Option<u32> {
        if self.format != FORMAT_U32 || self.value.len() != 4 {
            return None;
        }
        Some(u32::from_be_bytes([
            self.value[0],
            self.value[1],
            self.value[2],
            self.value[3],
        ]))
    }

    /// Decodes a Unicode or byte-sequence header into ASCII.
    ///
    /// A trailing NUL in a byte-sequence header is removed. Non-ASCII Unicode
    /// values produce [`Error::Malformed`].
    pub fn decode_ascii(self, out: &mut [u8]) -> Result<usize, Error> {
        match self.format {
            FORMAT_UNICODE => {
                let mut len = 0;
                let mut index = 0;
                while index < self.value.len() {
                    let unit = u16::from_be_bytes([self.value[index], self.value[index + 1]]);
                    index += 2;
                    if unit == 0 {
                        break;
                    }
                    if unit > 0x7f {
                        return Err(Error::Malformed);
                    }
                    if len == out.len() {
                        return Err(Error::NoResources);
                    }
                    out[len] = unit as u8;
                    len += 1;
                }
                Ok(len)
            }
            FORMAT_BYTES => {
                let mut value = self.value;
                if value.last() == Some(&0) {
                    value = &value[..value.len() - 1];
                }
                if value.len() > out.len() {
                    return Err(Error::NoResources);
                }
                out[..value.len()].copy_from_slice(value);
                Ok(value.len())
            }
            _ => Err(Error::Malformed),
        }
    }
}

impl fmt::Debug for Header<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Header")
            .field("id", &format_args!("{:#04x}", self.id))
            .field("format", &format_args!("{:#04x}", self.format))
            .field("value", &self.value)
            .finish()
    }
}

/// An iterator over the headers in an OBEX packet.
#[derive(Clone, Copy, Debug)]
pub struct HeaderIter<'a> {
    data: &'a [u8],
}

impl<'a> HeaderIter<'a> {
    /// Creates an iterator over `data`.
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// Returns the remaining unparsed header bytes.
    pub const fn remaining(self) -> &'a [u8] {
        self.data
    }
}

impl<'a> Iterator for HeaderIter<'a> {
    type Item = Result<Header<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.data.is_empty() {
            return None;
        }
        match Header::parse(self.data) {
            Ok((header, used)) => {
                self.data = &self.data[used..];
                Some(Ok(header))
            }
            Err(error) => {
                self.data = &[];
                Some(Err(error))
            }
        }
    }
}

/// A bounded copy of an OBEX header value.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Bytes<const N: usize> {
    data: [u8; N],
    len: u8,
}

impl<const N: usize> Bytes<N> {
    /// Creates an empty value.
    pub const fn new() -> Self {
        Self {
            data: [0; N],
            len: 0,
        }
    }

    /// Copies `value` into a bounded buffer.
    pub fn from_slice(value: &[u8]) -> Result<Self, Error> {
        if value.len() > N || value.len() > u8::MAX as usize {
            return Err(Error::NoResources);
        }
        let mut data = [0u8; N];
        data[..value.len()].copy_from_slice(value);
        Ok(Self {
            data,
            len: value.len() as u8,
        })
    }

    /// Returns the stored bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.data[..usize::from(self.len)]
    }

    /// Returns the stored bytes as UTF-8 when they are valid.
    pub fn as_str(&self) -> Option<&str> {
        core::str::from_utf8(self.as_slice()).ok()
    }

    /// Returns the number of stored bytes.
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns whether no bytes are stored.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl<const N: usize> Default for Bytes<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> fmt::Debug for Bytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.as_str() {
            Some(text) => f.debug_tuple("Bytes").field(&text).finish(),
            None => f.debug_tuple("Bytes").field(&self.as_slice()).finish(),
        }
    }
}

/// Builds one OBEX packet in a caller-supplied buffer.
pub struct PacketWriter<'a> {
    buffer: &'a mut [u8],
    len: usize,
}

impl<'a> PacketWriter<'a> {
    /// Starts a packet with `code` and an empty header list.
    pub fn new(buffer: &'a mut [u8], code: u8) -> Result<Self, Error> {
        if buffer.len() < 3 {
            return Err(Error::NoResources);
        }
        buffer[0] = code;
        buffer[1] = 0;
        buffer[2] = 3;
        Ok(Self { buffer, len: 3 })
    }

    /// Starts a request packet.
    pub fn request(buffer: &'a mut [u8], code: u8) -> Result<Self, Error> {
        Self::new(buffer, code)
    }

    /// Starts a response packet.
    pub fn response(buffer: &'a mut [u8], code: u8) -> Result<Self, Error> {
        Self::new(buffer, code)
    }

    /// Appends raw operation-specific parameters.
    pub fn push(&mut self, data: &[u8]) -> Result<(), Error> {
        let end = self.len.checked_add(data.len()).ok_or(Error::NoResources)?;
        if end > self.buffer.len() || end > u16::MAX as usize {
            return Err(Error::NoResources);
        }
        self.buffer[self.len..end].copy_from_slice(data);
        self.len = end;
        Ok(())
    }

    /// Appends a byte-sequence header with a 2-octet length.
    pub fn add_bytes(&mut self, id: u8, value: &[u8]) -> Result<(), Error> {
        if id & FORMAT_MASK != FORMAT_BYTES {
            return Err(Error::InvalidParameter);
        }
        let length = value.len().checked_add(3).ok_or(Error::NoResources)?;
        if length > u16::MAX as usize {
            return Err(Error::NoResources);
        }
        self.push(&[id, (length >> 8) as u8, length as u8])?;
        self.push(value)
    }

    /// Appends a byte-sequence header with a trailing NUL.
    pub fn add_nul_terminated(&mut self, id: u8, value: &[u8]) -> Result<(), Error> {
        if id & FORMAT_MASK != FORMAT_BYTES {
            return Err(Error::InvalidParameter);
        }
        let value = match value.last() {
            Some(0) => &value[..value.len() - 1],
            _ => value,
        };
        let length = value.len().checked_add(4).ok_or(Error::NoResources)?;
        if length > u16::MAX as usize {
            return Err(Error::NoResources);
        }
        self.push(&[id, (length >> 8) as u8, length as u8])?;
        self.push(value)?;
        self.push(&[0])
    }

    /// Appends a UTF-16BE string header from ASCII input.
    pub fn add_unicode_ascii(&mut self, id: u8, value: &[u8]) -> Result<(), Error> {
        if id & FORMAT_MASK != FORMAT_UNICODE {
            return Err(Error::InvalidParameter);
        }
        let string_len = if value.is_empty() {
            0
        } else {
            value
                .len()
                .checked_mul(2)
                .and_then(|value| value.checked_add(2))
                .ok_or(Error::NoResources)?
        };
        let length = string_len.checked_add(3).ok_or(Error::NoResources)?;
        if length > u16::MAX as usize {
            return Err(Error::NoResources);
        }
        self.push(&[id, (length >> 8) as u8, length as u8])?;
        for byte in value {
            if !byte.is_ascii() {
                return Err(Error::InvalidParameter);
            }
            self.push(&[0, *byte])?;
        }
        if !value.is_empty() {
            self.push(&[0, 0])?;
        }
        Ok(())
    }

    /// Appends a UTF-16BE string header from already encoded bytes.
    ///
    /// `value` must contain complete big-endian UTF-16 code units and must not
    /// include the trailing NUL.
    pub fn add_unicode_utf16(&mut self, id: u8, value: &[u8]) -> Result<(), Error> {
        if id & FORMAT_MASK != FORMAT_UNICODE || !value.len().is_multiple_of(2) {
            return Err(Error::InvalidParameter);
        }
        let terminator = if value.is_empty() { 0 } else { 2 };
        let length = value
            .len()
            .checked_add(terminator)
            .and_then(|value| value.checked_add(3))
            .ok_or(Error::NoResources)?;
        if length > u16::MAX as usize {
            return Err(Error::NoResources);
        }
        self.push(&[id, (length >> 8) as u8, length as u8])?;
        self.push(value)?;
        if terminator != 0 {
            self.push(&[0, 0])?;
        }
        Ok(())
    }

    /// Appends a one-octet value header.
    pub fn add_u8(&mut self, id: u8, value: u8) -> Result<(), Error> {
        if id & FORMAT_MASK != FORMAT_U8 {
            return Err(Error::InvalidParameter);
        }
        self.push(&[id, value])
    }

    /// Appends a four-octet value header.
    pub fn add_u32(&mut self, id: u8, value: u32) -> Result<(), Error> {
        if id & FORMAT_MASK != FORMAT_U32 {
            return Err(Error::InvalidParameter);
        }
        let bytes = value.to_be_bytes();
        self.push(&[id, bytes[0], bytes[1], bytes[2], bytes[3]])
    }

    /// Appends a `Name` header.
    pub fn add_name(&mut self, name: &[u8]) -> Result<(), Error> {
        self.add_unicode_ascii(id::NAME, name)
    }

    /// Appends a `Type` header.
    pub fn add_type(&mut self, object_type: &[u8]) -> Result<(), Error> {
        self.add_nul_terminated(id::TYPE, object_type)
    }

    /// Appends a `Target` header.
    pub fn add_target(&mut self, target: &[u8]) -> Result<(), Error> {
        self.add_bytes(id::TARGET, target)
    }

    /// Appends a `Who` header.
    pub fn add_who(&mut self, who: &[u8]) -> Result<(), Error> {
        self.add_bytes(id::WHO, who)
    }

    /// Appends a `ConnectionId` header.
    pub fn add_connection_id(&mut self, connection_id: u32) -> Result<(), Error> {
        self.add_u32(id::CONNECTION_ID, connection_id)
    }

    /// Appends a `Length` header.
    pub fn add_length(&mut self, length: u32) -> Result<(), Error> {
        self.add_u32(id::LENGTH, length)
    }

    /// Appends a `SingleResponseMode` header.
    pub fn add_srm(&mut self, value: u8) -> Result<(), Error> {
        self.add_u8(id::SRM, value)
    }

    /// Appends a `SingleResponseModeParameters` header.
    pub fn add_srmp(&mut self, value: u8) -> Result<(), Error> {
        self.add_u8(id::SRMP, value)
    }

    /// Appends a BIP `ImageHandle` header from ASCII input.
    pub fn add_image_handle(&mut self, handle: &[u8]) -> Result<(), Error> {
        self.add_unicode_ascii(id::IMAGE_HANDLE, handle)
    }

    /// Appends a BIP `ImageDescriptor` header.
    pub fn add_image_descriptor(&mut self, descriptor: &[u8]) -> Result<(), Error> {
        self.add_bytes(id::IMAGE_DESCRIPTOR, descriptor)
    }

    /// Appends an `ApplicationParameters` header.
    pub fn add_application_parameters(&mut self, parameters: &[u8]) -> Result<(), Error> {
        self.add_bytes(id::APPLICATION_PARAMETERS, parameters)
    }

    /// Appends a `Body` or `EndOfBody` header.
    pub fn add_body(&mut self, body: &[u8], end_of_body: bool) -> Result<(), Error> {
        let id = if end_of_body {
            id::END_OF_BODY
        } else {
            id::BODY
        };
        self.add_bytes(id, body)
    }

    /// Finishes the packet and returns its encoded bytes.
    pub fn finish(self) -> Result<&'a [u8], Error> {
        if self.len > u16::MAX as usize {
            return Err(Error::NoResources);
        }
        let length = self.len as u16;
        self.buffer[1..3].copy_from_slice(&length.to_be_bytes());
        Ok(&self.buffer[..self.len])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_unicode_and_byte_headers() {
        // Name "7": ID 0x01, length 7 = 3 + 2 + 2, "7\0" in UTF-16BE.
        let name = [id::NAME, 0x00, 0x07, 0x00, b'7', 0x00, 0x00];
        let (header, used) = Header::parse(&name).unwrap();
        assert_eq!(used, name.len());
        assert_eq!(header.id(), id::NAME);
        assert!(header.is_unicode());
        assert_eq!(header.value(), &[0x00, b'7']);

        let mut text = [0u8; 8];
        assert_eq!(header.decode_ascii(&mut text).unwrap(), 1);
        assert_eq!(&text[..1], b"7");

        // Type "x-bt/img-img\0": ID 0x42, length 16.
        let mut object_type = [0u8; 16];
        object_type[0] = id::TYPE;
        object_type[1..3].copy_from_slice(&16u16.to_be_bytes());
        object_type[3..15].copy_from_slice(b"x-bt/img-img");
        object_type[15] = 0;
        let (header, used) = Header::parse(&object_type).unwrap();
        assert_eq!(used, object_type.len());
        assert_eq!(header.id(), id::TYPE);
        assert!(!header.is_unicode());
        let mut text = [0u8; 16];
        assert_eq!(header.decode_ascii(&mut text).unwrap(), 12);
        assert_eq!(&text[..12], b"x-bt/img-img");
    }

    #[test]
    fn parses_value_headers() {
        let (srm, used) = Header::parse(&[id::SRM, 1]).unwrap();
        assert_eq!(used, 2);
        assert_eq!(srm.as_u8(), Some(1));

        let (connection, used) =
            Header::parse(&[id::CONNECTION_ID, 0x00, 0x00, 0x00, 0x40]).unwrap();
        assert_eq!(used, 5);
        assert_eq!(connection.as_u32(), Some(0x40));
    }

    #[test]
    fn iterates_all_headers() {
        let mut packet = [0u8; 16];
        packet[0] = id::SRM;
        packet[1] = 1;
        packet[2] = id::SRMP;
        packet[3] = 1;
        let mut iter = HeaderIter::new(&packet[..4]);
        assert_eq!(iter.next().unwrap().unwrap().as_u8(), Some(1));
        assert_eq!(iter.next().unwrap().unwrap().as_u8(), Some(1));
        assert!(iter.next().is_none());
    }

    #[test]
    fn rejects_malformed_headers() {
        assert_eq!(Header::parse(&[]), Err(Error::Malformed));
        // Truncated 2-octet length.
        assert_eq!(Header::parse(&[id::BODY, 0]), Err(Error::Malformed));
        // Length smaller than the header itself.
        assert_eq!(
            Header::parse(&[id::BODY, 0x00, 0x02]),
            Err(Error::Malformed)
        );
        // Length beyond the available bytes.
        assert_eq!(
            Header::parse(&[id::BODY, 0x00, 0x08, 1, 2]),
            Err(Error::Malformed)
        );
        // Odd UTF-16 string length.
        assert_eq!(
            Header::parse(&[id::NAME, 0x00, 0x04, 0x00]),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn writer_builds_a_get_request() {
        let mut buffer = [0u8; 64];
        let mut writer =
            PacketWriter::request(&mut buffer, crate::packet::opcode::GET_FINAL).unwrap();
        writer.add_type(b"x-bt/img-img").unwrap();
        writer.add_image_handle(b"7").unwrap();
        writer.add_srm(1).unwrap();
        let packet = writer.finish().unwrap();

        assert_eq!(packet[0], crate::packet::opcode::GET_FINAL);
        assert_eq!(
            u16::from_be_bytes([packet[1], packet[2]]) as usize,
            packet.len()
        );
        assert_eq!(
            packet,
            &[
                0x83, 0x00, 0x1c, // GET, length 28
                0x42, 0x00, 0x10, b'x', b'-', b'b', b't', b'/', b'i', b'm', b'g', b'-', b'i', b'm',
                b'g', 0x00, // Type
                0x30, 0x00, 0x07, 0x00, b'7', 0x00, 0x00, // ImageHandle "7"
                0x97, 0x01, // SRM
            ]
        );
    }

    #[test]
    fn writer_rejects_oversized_headers() {
        let mut buffer = [0u8; 8];
        let mut writer =
            PacketWriter::request(&mut buffer, crate::packet::opcode::GET_FINAL).unwrap();
        assert_eq!(
            writer.add_bytes(id::BODY, &[0u8; 8]),
            Err(Error::NoResources)
        );
    }
}
