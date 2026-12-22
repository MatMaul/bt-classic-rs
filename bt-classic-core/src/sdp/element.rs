//! SDP data elements.
//!
//! Encoding is performed by [`Value`]. Decoding is zero-copy through
//! [`Element`], which borrows the original packet. All multi-byte values are
//! big-endian, as required by SDP.

use bt_core::error::Error;

use bt_core::Uuid;

/// The maximum nesting depth accepted by the decoder.
pub const MAX_ELEMENT_DEPTH: u8 = 8;

/// The maximum number of elements returned by one sequence iterator.
///
/// This is the largest number of one-octet elements a single SDP PDU can
/// carry: the common header's parameter length is a `u16`, so no valid PDU
/// holds more than that many bytes. Iterators stop at this bound; call
/// [`ElementIter::truncated`] to distinguish the bound from the end of the
/// sequence.
pub const MAX_ELEMENTS: usize = u16::MAX as usize;

/// An SDP data-element type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ElementType {
    /// Null value.
    Nil,
    /// Unsigned integer.
    Uint,
    /// Signed integer.
    Int,
    /// UUID.
    Uuid,
    /// UTF-8 text (not necessarily valid).
    Text,
    /// Boolean.
    Bool,
    /// Data-element sequence.
    Sequence,
    /// Data-element alternative.
    Alternative,
    /// URL.
    Url,
}

impl ElementType {
    const fn from_descriptor(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Nil),
            1 => Some(Self::Uint),
            2 => Some(Self::Int),
            3 => Some(Self::Uuid),
            4 => Some(Self::Text),
            5 => Some(Self::Bool),
            6 => Some(Self::Sequence),
            7 => Some(Self::Alternative),
            8 => Some(Self::Url),
            _ => None,
        }
    }

    const fn descriptor(self) -> u8 {
        match self {
            Self::Nil => 0,
            Self::Uint => 1,
            Self::Int => 2,
            Self::Uuid => 3,
            Self::Text => 4,
            Self::Bool => 5,
            Self::Sequence => 6,
            Self::Alternative => 7,
            Self::Url => 8,
        }
    }
}

/// An owned (or statically borrowed) value used to build service records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value<'a> {
    /// Null value.
    Nil,
    /// Unsigned integer. The smallest valid width is used.
    Uint(u64),
    /// Unsigned integer encoded as exactly 16 bits.
    ///
    /// Use this for attributes whose size is fixed by a profile, such as an
    /// L2CAP PSM or a 16-bit protocol/profile version.
    Uint16(u16),
    /// Unsigned integer encoded as exactly 32 bits.
    ///
    /// Use this for SDP attributes whose value type is a 32-bit unsigned
    /// integer (`ServiceRecordHandle`, `ServiceRecordState`,
    /// `ServiceInfoTimeToLive`, `ServiceDatabaseState`) and for profile
    /// attributes with a fixed 32-bit width, such as the PBAP
    /// `SupportedFeatures` bitmask.
    Uint32(u32),
    /// Signed integer. The smallest valid width is used.
    Int(i64),
    /// UUID.
    Uuid(Uuid),
    /// Text bytes. Exposed as a string with [`Element::as_str`] when valid UTF-8.
    Text(&'a [u8]),
    /// Boolean.
    Bool(bool),
    /// Sequence of values.
    Sequence(&'a [Value<'a>]),
    /// Alternative of values.
    Alternative(&'a [Value<'a>]),
    /// URL bytes.
    Url(&'a [u8]),
}

impl Value<'_> {
    /// Returns the number of bytes used by the encoded data element.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::Nil => 1,
            Self::Uint(value) => 1 + uint_width(*value),
            Self::Uint16(_) => 3,
            Self::Uint32(_) => 5,
            Self::Int(value) => 1 + int_width(*value),
            Self::Uuid(uuid) => 1 + uuid.compact_len(),
            Self::Text(text) | Self::Url(text) => variable_header_len(text.len()) + text.len(),
            Self::Bool(_) => 2,
            Self::Sequence(values) | Self::Alternative(values) => {
                let payload: usize = values.iter().map(Value::encoded_len).sum();
                variable_header_len(payload) + payload
            }
        }
    }

    /// Writes up to `out.len()` bytes of the encoding, starting at byte
    /// `skip`.
    ///
    /// The SDP server uses this to continue an attribute value across response
    /// PDUs: a partial response may end at any byte of the encoded data element
    /// sequence, not only at an attribute boundary (Core Spec Vol 3 Part B
    /// §4.3, §4.6.2, and §4.7.2). Returns the number of bytes written.
    pub(crate) fn write_slice(&self, skip: usize, out: &mut [u8]) -> usize {
        let mut written = 0;
        let total = self.encoded_len();
        if skip < total {
            self.write_range(skip, total, out, &mut written);
        }
        written
    }

    fn write_range(&self, start: usize, end: usize, out: &mut [u8], written: &mut usize) {
        if start >= end || *written >= out.len() {
            return;
        }
        let header_len = self.header_len();
        if start < header_len {
            let mut header = [0u8; 5];
            let len = self.write_header(&mut header);
            debug_assert_eq!(len, header_len);
            let to = end.min(header_len);
            copy_range(&header[..header_len], start, to, out, written);
        }
        if *written >= out.len() || end <= header_len {
            return;
        }
        let payload_start = start.saturating_sub(header_len);
        let payload_end = end - header_len;
        self.write_payload_range(payload_start, payload_end, out, written);
    }

    fn header_len(&self) -> usize {
        match self {
            Self::Nil
            | Self::Uint(_)
            | Self::Uint16(_)
            | Self::Uint32(_)
            | Self::Int(_)
            | Self::Uuid(_)
            | Self::Bool(_) => 1,
            Self::Text(text) | Self::Url(text) => variable_header_len(text.len()),
            Self::Sequence(values) | Self::Alternative(values) => {
                let payload: usize = values.iter().map(Value::encoded_len).sum();
                variable_header_len(payload)
            }
        }
    }

    fn write_header(&self, out: &mut [u8]) -> usize {
        match self {
            Self::Nil => {
                out[0] = 0;
                1
            }
            Self::Uint(value) => {
                out[0] =
                    (ElementType::Uint.descriptor() << 3) | width_size_index(uint_width(*value));
                1
            }
            Self::Uint16(_) => {
                out[0] = (ElementType::Uint.descriptor() << 3) | width_size_index(2);
                1
            }
            Self::Uint32(_) => {
                out[0] = (ElementType::Uint.descriptor() << 3) | width_size_index(4);
                1
            }
            Self::Int(value) => {
                out[0] = (ElementType::Int.descriptor() << 3) | width_size_index(int_width(*value));
                1
            }
            Self::Uuid(uuid) => {
                let size = match uuid {
                    Uuid::Uuid16(_) => 1,
                    Uuid::Uuid32(_) => 2,
                    Uuid::Uuid128(_) => 4,
                };
                out[0] = (ElementType::Uuid.descriptor() << 3) | size;
                1
            }
            Self::Text(text) => write_variable_header(out, ElementType::Text, text.len()),
            Self::Url(text) => write_variable_header(out, ElementType::Url, text.len()),
            Self::Bool(_) => {
                out[0] = ElementType::Bool.descriptor() << 3;
                1
            }
            Self::Sequence(values) => {
                let payload: usize = values.iter().map(Value::encoded_len).sum();
                write_variable_header(out, ElementType::Sequence, payload)
            }
            Self::Alternative(values) => {
                let payload: usize = values.iter().map(Value::encoded_len).sum();
                write_variable_header(out, ElementType::Alternative, payload)
            }
        }
    }

    fn write_payload_range(&self, start: usize, end: usize, out: &mut [u8], written: &mut usize) {
        if start >= end || *written >= out.len() {
            return;
        }
        match self {
            Self::Nil => {}
            Self::Uint(value) => {
                let width = uint_width(*value);
                copy_range(&value.to_be_bytes()[8 - width..], start, end, out, written);
            }
            Self::Uint16(value) => {
                copy_range(&value.to_be_bytes(), start, end, out, written);
            }
            Self::Uint32(value) => {
                copy_range(&value.to_be_bytes(), start, end, out, written);
            }
            Self::Int(value) => {
                let width = int_width(*value);
                copy_range(&value.to_be_bytes()[8 - width..], start, end, out, written);
            }
            Self::Uuid(uuid) => match uuid {
                Uuid::Uuid16(value) => copy_range(&value.to_be_bytes(), start, end, out, written),
                Uuid::Uuid32(value) => copy_range(&value.to_be_bytes(), start, end, out, written),
                Uuid::Uuid128(value) => copy_range(value, start, end, out, written),
            },
            Self::Text(text) | Self::Url(text) => {
                copy_range(text, start, end, out, written);
            }
            Self::Bool(value) => {
                copy_range(&[u8::from(*value)], start, end, out, written);
            }
            Self::Sequence(values) | Self::Alternative(values) => {
                let mut position = 0;
                for value in *values {
                    let len = value.encoded_len();
                    if position + len <= start {
                        position += len;
                        continue;
                    }
                    if position >= end {
                        break;
                    }
                    let child_start = start.saturating_sub(position);
                    let child_end = (end - position).min(len);
                    value.write_range(child_start, child_end, out, written);
                    if *written >= out.len() {
                        return;
                    }
                    position += len;
                }
            }
        }
    }

    /// Encodes the value at the start of `out` and returns the number of bytes
    /// written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Error> {
        let needed = self.encoded_len();
        if needed > out.len() {
            return Err(Error::BufferTooSmall);
        }

        match self {
            Self::Nil => {
                out[0] = 0;
                Ok(1)
            }
            Self::Uint(value) => {
                let width = uint_width(*value);
                let size = width_size_index(width);
                out[0] = (ElementType::Uint.descriptor() << 3) | size;
                out[1..1 + width].copy_from_slice(&value.to_be_bytes()[8 - width..]);
                Ok(1 + width)
            }
            Self::Uint16(value) => {
                out[0] = (ElementType::Uint.descriptor() << 3) | width_size_index(2);
                out[1..3].copy_from_slice(&value.to_be_bytes());
                Ok(3)
            }
            Self::Uint32(value) => {
                out[0] = (ElementType::Uint.descriptor() << 3) | width_size_index(4);
                out[1..5].copy_from_slice(&value.to_be_bytes());
                Ok(5)
            }
            Self::Int(value) => {
                let width = int_width(*value);
                let size = width_size_index(width);
                out[0] = (ElementType::Int.descriptor() << 3) | size;
                out[1..1 + width].copy_from_slice(&value.to_be_bytes()[8 - width..]);
                Ok(1 + width)
            }
            Self::Uuid(uuid) => {
                let size = match uuid {
                    Uuid::Uuid16(_) => 1,
                    Uuid::Uuid32(_) => 2,
                    Uuid::Uuid128(_) => 4,
                };
                out[0] = (ElementType::Uuid.descriptor() << 3) | size;
                match uuid {
                    Uuid::Uuid16(value) => {
                        out[1..3].copy_from_slice(&value.to_be_bytes());
                    }
                    Uuid::Uuid32(value) => {
                        out[1..5].copy_from_slice(&value.to_be_bytes());
                    }
                    Uuid::Uuid128(value) => {
                        out[1..17].copy_from_slice(value);
                    }
                }
                Ok(1 + uuid.compact_len())
            }
            Self::Text(text) => encode_variable(out, ElementType::Text, text),
            Self::Url(text) => encode_variable(out, ElementType::Url, text),
            Self::Bool(value) => {
                out[0] = ElementType::Bool.descriptor() << 3;
                out[1] = u8::from(*value);
                Ok(2)
            }
            Self::Sequence(values) => encode_sequence(out, ElementType::Sequence, values),
            Self::Alternative(values) => encode_sequence(out, ElementType::Alternative, values),
        }
    }
}

fn copy_range(src: &[u8], start: usize, end: usize, out: &mut [u8], written: &mut usize) {
    if *written >= out.len() {
        return;
    }
    let end = end.min(src.len());
    let start = start.min(end);
    let n = (end - start).min(out.len() - *written);
    out[*written..*written + n].copy_from_slice(&src[start..start + n]);
    *written += n;
}

fn uint_width(value: u64) -> usize {
    if value <= u8::MAX as u64 {
        1
    } else if value <= u16::MAX as u64 {
        2
    } else if value <= u32::MAX as u64 {
        4
    } else {
        8
    }
}

fn int_width(value: i64) -> usize {
    if i8::try_from(value).is_ok() {
        1
    } else if i16::try_from(value).is_ok() {
        2
    } else if i32::try_from(value).is_ok() {
        4
    } else {
        8
    }
}

const fn width_size_index(width: usize) -> u8 {
    match width {
        1 => 0,
        2 => 1,
        4 => 2,
        _ => 3,
    }
}

const fn variable_header_len(len: usize) -> usize {
    if len <= u8::MAX as usize {
        2
    } else if len <= u16::MAX as usize {
        3
    } else {
        5
    }
}

fn write_variable_header(out: &mut [u8], element_type: ElementType, len: usize) -> usize {
    if len <= u8::MAX as usize {
        out[0] = (element_type.descriptor() << 3) | 5;
        out[1] = len as u8;
        2
    } else if len <= u16::MAX as usize {
        out[0] = (element_type.descriptor() << 3) | 6;
        out[1..3].copy_from_slice(&(len as u16).to_be_bytes());
        3
    } else {
        out[0] = (element_type.descriptor() << 3) | 7;
        out[1..5].copy_from_slice(&(len as u32).to_be_bytes());
        5
    }
}

fn encode_variable(out: &mut [u8], element_type: ElementType, data: &[u8]) -> Result<usize, Error> {
    let header = variable_header_len(data.len());
    if header + data.len() > out.len() {
        return Err(Error::BufferTooSmall);
    }
    let header = write_variable_header(out, element_type, data.len());
    out[header..header + data.len()].copy_from_slice(data);
    Ok(header + data.len())
}

fn encode_sequence(
    out: &mut [u8],
    element_type: ElementType,
    values: &[Value<'_>],
) -> Result<usize, Error> {
    let payload: usize = values.iter().map(Value::encoded_len).sum();
    let header = variable_header_len(payload);
    if header + payload > out.len() {
        return Err(Error::BufferTooSmall);
    }
    let header = write_variable_header(out, element_type, payload);
    let mut offset = header;
    for value in values {
        offset += value.encode(&mut out[offset..])?;
    }
    Ok(offset)
}

/// A decoded data element borrowing the packet.
#[derive(Clone, Copy, PartialEq, Eq, derive_more::Debug)]
#[debug("Element {{ type: {:?}, data: {:?} }}", self.element_type, self.data)]
pub struct Element<'a> {
    element_type: ElementType,
    data: &'a [u8],
    header_len: u8,
    depth: u8,
}

impl<'a> Element<'a> {
    /// Decodes one data element from the start of `input`.
    ///
    /// Returns the element and the number of bytes consumed.
    pub fn decode(input: &'a [u8]) -> Result<(Self, usize), Error> {
        Self::decode_at(input, 0)
    }

    pub(crate) fn decode_at(input: &'a [u8], depth: u8) -> Result<(Self, usize), Error> {
        if depth > MAX_ELEMENT_DEPTH {
            return Err(Error::Malformed);
        }
        let Some((&descriptor, _)) = input.split_first() else {
            return Err(Error::Malformed);
        };

        let type_bits = descriptor >> 3;
        let size_index = descriptor & 0x07;
        let Some(element_type) = ElementType::from_descriptor(type_bits) else {
            return Err(Error::Malformed);
        };

        if element_type == ElementType::Nil {
            if size_index != 0 {
                return Err(Error::Malformed);
            }
            return Ok((
                Self {
                    element_type,
                    data: &input[1..1],
                    header_len: 1,
                    depth,
                },
                1,
            ));
        }

        let (header_len, data_len): (usize, usize) = match size_index {
            0 => (1, 1),
            1 => (1, 2),
            2 => (1, 4),
            3 => (1, 8),
            4 => (1, 16),
            5 => {
                let Some(&len) = input.get(1) else {
                    return Err(Error::Malformed);
                };
                (2, usize::from(len))
            }
            6 => {
                let bytes = input.get(1..3).ok_or(Error::Malformed)?;
                (3, usize::from(u16::from_be_bytes([bytes[0], bytes[1]])))
            }
            7 => {
                let bytes = input.get(1..5).ok_or(Error::Malformed)?;
                (
                    5,
                    usize::try_from(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
                        .map_err(|_| Error::Malformed)?,
                )
            }
            _ => unreachable!(),
        };

        validate_size(element_type, size_index, data_len)?;

        let Some(total) = header_len.checked_add(data_len) else {
            return Err(Error::Malformed);
        };
        if total > input.len() {
            return Err(Error::Malformed);
        }

        Ok((
            Self {
                element_type,
                data: &input[header_len..total],
                header_len: header_len as u8,
                depth,
            },
            total,
        ))
    }

    /// Decodes every top-level element in `input`.
    #[must_use]
    pub const fn all(input: &'a [u8]) -> ElementIter<'a> {
        ElementIter {
            remaining: input,
            depth: 0,
            count: 0,
        }
    }

    /// Returns the element type.
    #[must_use]
    pub const fn element_type(&self) -> ElementType {
        self.element_type
    }

    /// Returns the raw value bytes (without the header).
    #[must_use]
    pub const fn data(&self) -> &'a [u8] {
        self.data
    }

    /// Returns the number of value bytes.
    #[must_use]
    pub const fn value_len(&self) -> usize {
        self.data.len()
    }

    /// Returns the total encoded length of this element.
    ///
    /// This is the exact number of bytes the element occupied on the wire,
    /// including the header the sender used, even when the sender chose a
    /// wider size descriptor than the value requires.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        self.header_len as usize + self.data.len()
    }

    /// Returns the decoded UUID.
    pub fn as_uuid(&self) -> Option<Uuid> {
        if self.element_type != ElementType::Uuid {
            return None;
        }
        match self.data.len() {
            2 => Some(Uuid::Uuid16(u16::from_be_bytes([
                self.data[0],
                self.data[1],
            ]))),
            4 => Some(Uuid::Uuid32(u32::from_be_bytes([
                self.data[0],
                self.data[1],
                self.data[2],
                self.data[3],
            ]))),
            16 => {
                let mut value = [0; 16];
                value.copy_from_slice(self.data);
                Some(Uuid::Uuid128(value))
            }
            _ => None,
        }
    }

    /// Returns the raw big-endian bytes of an unsigned integer.
    ///
    /// Integers may be 1, 2, 4, 8, or 16 octets (Core Spec Vol 3 Part B,
    /// Tables 3.1 and 3.2). Values wider than 8 octets do not fit in `u64`;
    /// use this accessor to inspect them without truncation.
    pub fn as_uint_bytes(&self) -> Option<&'a [u8]> {
        (self.element_type == ElementType::Uint).then_some(self.data)
    }

    /// Returns the unsigned integer value when it fits in 8 octets.
    ///
    /// Returns `None` for a valid 16-octet integer rather than truncating it;
    /// use [`Self::as_uint_bytes`] for the full value.
    pub fn as_uint(&self) -> Option<u64> {
        let data = self.as_uint_bytes()?;
        (data.len() <= 8).then(|| read_uint(data))
    }

    /// Returns the raw big-endian bytes of a signed integer.
    ///
    /// Integers may be 1, 2, 4, 8, or 16 octets (Core Spec Vol 3 Part B,
    /// Tables 3.1 and 3.2). Values wider than 8 octets do not fit in `i64`;
    /// use this accessor to inspect them without truncation.
    pub fn as_int_bytes(&self) -> Option<&'a [u8]> {
        (self.element_type == ElementType::Int).then_some(self.data)
    }

    /// Returns the signed integer value when it fits in 8 octets.
    ///
    /// Returns `None` for a valid 16-octet integer rather than truncating it;
    /// use [`Self::as_int_bytes`] for the full value.
    pub fn as_int(&self) -> Option<i64> {
        let data = self.as_int_bytes()?;
        (!data.is_empty() && data.len() <= 8).then(|| read_int(data))
    }

    /// Returns the boolean value.
    pub fn as_bool(&self) -> Option<bool> {
        if self.element_type != ElementType::Bool || self.data.len() != 1 {
            return None;
        }
        Some(self.data[0] != 0)
    }

    /// Returns the text bytes.
    pub fn as_text(&self) -> Option<&'a [u8]> {
        if self.element_type != ElementType::Text {
            return None;
        }
        Some(self.data)
    }

    /// Returns the text as UTF-8 when it is valid.
    pub fn as_str(&self) -> Option<&'a str> {
        core::str::from_utf8(self.as_text()?).ok()
    }

    /// Returns an iterator over the elements of a sequence.
    pub fn sequence(&self) -> Option<ElementIter<'a>> {
        if self.element_type != ElementType::Sequence || self.depth >= MAX_ELEMENT_DEPTH {
            return None;
        }
        Some(ElementIter {
            remaining: self.data,
            depth: self.depth + 1,
            count: 0,
        })
    }

    /// Returns an iterator over the elements of an alternative.
    pub fn alternative(&self) -> Option<ElementIter<'a>> {
        if self.element_type != ElementType::Alternative || self.depth >= MAX_ELEMENT_DEPTH {
            return None;
        }
        Some(ElementIter {
            remaining: self.data,
            depth: self.depth + 1,
            count: 0,
        })
    }
}

fn validate_size(element_type: ElementType, size_index: u8, data_len: usize) -> Result<(), Error> {
    let valid = match element_type {
        ElementType::Nil => size_index == 0,
        ElementType::Uint | ElementType::Int => matches!(size_index, 0..=4),
        ElementType::Uuid => matches!(size_index, 1 | 2 | 4),
        ElementType::Text | ElementType::Sequence | ElementType::Alternative | ElementType::Url => {
            matches!(size_index, 5..=7)
        }
        ElementType::Bool => size_index == 0,
    };
    if valid { Ok(()) } else { Err(Error::Malformed) }.and_then(|()| {
        if element_type == ElementType::Uuid && !matches!(data_len, 2 | 4 | 16) {
            Err(Error::Malformed)
        } else {
            Ok(())
        }
    })
}

/// Result of parsing an element header that may be truncated by a response
/// boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ElementHeader {
    /// A complete, structurally valid header.
    Complete {
        element_type: ElementType,
        header_len: usize,
        data_len: usize,
    },
    /// The bytes end in the middle of a valid element header.
    Incomplete,
    /// The bytes do not start with a valid element header.
    Invalid,
}

/// Reads an element header, distinguishing truncation from invalidity.
pub(crate) fn header_state(input: &[u8]) -> ElementHeader {
    let Some(&descriptor) = input.first() else {
        return ElementHeader::Incomplete;
    };
    let Some(element_type) = ElementType::from_descriptor(descriptor >> 3) else {
        return ElementHeader::Invalid;
    };
    let size_index = descriptor & 0x07;
    let shape_ok = match element_type {
        ElementType::Nil | ElementType::Bool => size_index == 0,
        ElementType::Uint | ElementType::Int => size_index <= 4,
        ElementType::Uuid => matches!(size_index, 1 | 2 | 4),
        ElementType::Text | ElementType::Url | ElementType::Sequence | ElementType::Alternative => {
            size_index >= 5
        }
    };
    if !shape_ok {
        return ElementHeader::Invalid;
    }
    let header_len = match size_index {
        0..=4 => 1,
        5 => 2,
        6 => 3,
        7 => 5,
        _ => unreachable!(),
    };
    if input.len() < header_len {
        return ElementHeader::Incomplete;
    }
    match header(input) {
        Some((element_type, header_len, data_len)) => ElementHeader::Complete {
            element_type,
            header_len,
            data_len,
        },
        None => ElementHeader::Invalid,
    }
}

/// Reads an element header without requiring the payload to be present.
///
/// Returns the element type, the header length, and the declared payload
/// length. `None` means the bytes do not start with a valid element header.
/// Some peers truncate a response mid-element; this lets a reader keep the
/// complete elements that fit.
pub(crate) fn header(input: &[u8]) -> Option<(ElementType, usize, usize)> {
    let &descriptor = input.first()?;
    let element_type = ElementType::from_descriptor(descriptor >> 3)?;
    let size_index = descriptor & 0x07;
    if element_type == ElementType::Nil {
        return (size_index == 0).then_some((element_type, 1, 0));
    }
    let (header_len, data_len) = match size_index {
        0 => (1, 1),
        1 => (1, 2),
        2 => (1, 4),
        3 => (1, 8),
        4 => (1, 16),
        5 => (2, usize::from(*input.get(1)?)),
        6 => (
            3,
            usize::from(u16::from_be_bytes([*input.get(1)?, *input.get(2)?])),
        ),
        7 => (
            5,
            usize::try_from(u32::from_be_bytes([
                *input.get(1)?,
                *input.get(2)?,
                *input.get(3)?,
                *input.get(4)?,
            ]))
            .ok()?,
        ),
        _ => unreachable!(),
    };
    validate_size(element_type, size_index, data_len).ok()?;
    Some((element_type, header_len, data_len))
}

fn read_uint(data: &[u8]) -> u64 {
    let mut value = 0u64;
    for &byte in data {
        value = (value << 8) | u64::from(byte);
    }
    value
}

fn read_int(data: &[u8]) -> i64 {
    let value = read_uint(data);
    let bits = data.len() * 8;
    if bits == 64 {
        value as i64
    } else {
        let shift = 64 - bits;
        ((value << shift) as i64) >> shift
    }
}

impl<'a> Iterator for ElementIter<'a> {
    type Item = Element<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() || self.count >= MAX_ELEMENTS {
            return None;
        }
        let (element, used) = Element::decode_at(self.remaining, self.depth).ok()?;
        self.remaining = &self.remaining[used..];
        self.count += 1;
        Some(element)
    }
}

/// A zero-copy iterator over decoded data elements.
#[derive(Clone, Copy, Debug)]
pub struct ElementIter<'a> {
    remaining: &'a [u8],
    depth: u8,
    count: usize,
}

impl<'a> ElementIter<'a> {
    /// Creates an iterator over a raw sequence payload.
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self {
            remaining: input,
            depth: 0,
            count: 0,
        }
    }

    /// Returns whether no bytes remain.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.remaining.is_empty()
    }

    /// Returns the remaining unparsed bytes.
    #[must_use]
    pub const fn remaining(&self) -> &'a [u8] {
        self.remaining
    }

    /// Returns whether iteration stopped at [`MAX_ELEMENTS`] with bytes left
    /// unparsed.
    ///
    /// `true` means [`Iterator::next`] will keep returning `None` because of
    /// the element bound, not because the sequence ended. Consumers that cannot
    /// lose data should treat it as an error; [`Self::remaining`] holds the
    /// elements that were not yielded.
    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.count >= MAX_ELEMENTS && !self.remaining.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;

    #[test]
    fn encodes_and_decodes_unsigned_integers() {
        for value in [0u64, 1, 0xff, 0x100, 0xffff, 0x1_0000, u64::MAX] {
            let mut buffer = [0u8; 16];
            let len = Value::Uint(value).encode(&mut buffer).unwrap();
            let (element, used) = Element::decode(&buffer[..len]).unwrap();
            assert_eq!(used, len);
            assert_eq!(element.element_type(), ElementType::Uint);
            assert_eq!(element.as_uint(), Some(value));
            assert_eq!(element.encoded_len(), len);
        }
    }

    #[test]
    fn uint16_is_always_two_bytes() {
        let mut buffer = [0u8; 4];
        let len = Value::Uint16(0x19).encode(&mut buffer).unwrap();
        assert_eq!(len, 3);
        assert_eq!(&buffer[..len], &[0x09, 0x00, 0x19]);
        let (element, used) = Element::decode(&buffer[..len]).unwrap();
        assert_eq!(used, len);
        assert_eq!(element.element_type(), ElementType::Uint);
        assert_eq!(element.value_len(), 2);
        assert_eq!(element.as_uint(), Some(0x19));
    }

    #[test]
    fn uint32_is_always_four_bytes() {
        let mut buffer = [0u8; 6];
        let len = Value::Uint32(0x0000_03ff).encode(&mut buffer).unwrap();
        assert_eq!(len, 5);
        assert_eq!(&buffer[..len], &[0x0a, 0x00, 0x00, 0x03, 0xff]);
        let (element, used) = Element::decode(&buffer[..len]).unwrap();
        assert_eq!(used, len);
        assert_eq!(element.element_type(), ElementType::Uint);
        assert_eq!(element.value_len(), 4);
        assert_eq!(element.as_uint(), Some(0x3ff));
    }

    #[test]
    fn encodes_and_decodes_signed_integers() {
        for value in [0i64, -1, 127, -128, 128, -129, i64::MIN, i64::MAX] {
            let mut buffer = [0u8; 16];
            let len = Value::Int(value).encode(&mut buffer).unwrap();
            let (element, used) = Element::decode(&buffer[..len]).unwrap();
            assert_eq!(used, len);
            assert_eq!(element.element_type(), ElementType::Int);
            assert_eq!(element.as_int(), Some(value));
        }
    }

    #[test]
    fn decodes_16_octet_unsigned_integers() {
        let data = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let mut bytes = [0u8; 17];
        bytes[0] = 0x0c;
        bytes[1..].copy_from_slice(&data);

        let (element, used) = Element::decode(&bytes).unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(element.element_type(), ElementType::Uint);
        assert_eq!(element.value_len(), 16);
        assert_eq!(element.encoded_len(), bytes.len());
        assert_eq!(element.as_uint(), None, "must not truncate to u64");
        assert_eq!(element.as_uint_bytes(), Some(data.as_slice()));
    }

    #[test]
    fn decodes_16_octet_signed_integers() {
        let data = [
            0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01,
        ];
        let mut bytes = [0u8; 17];
        bytes[0] = 0x14;
        bytes[1..].copy_from_slice(&data);

        let (element, used) = Element::decode(&bytes).unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(element.element_type(), ElementType::Int);
        assert_eq!(element.value_len(), 16);
        assert_eq!(element.encoded_len(), bytes.len());
        assert_eq!(element.as_int(), None, "must not truncate to i64");
        assert_eq!(element.as_int_bytes(), Some(data.as_slice()));
    }

    #[test]
    fn iterates_over_16_octet_integers_within_a_sequence() {
        let wide = [0x5a; 16];
        let mut bytes = [0u8; 32];
        let mut offset = 0;

        bytes[offset] = 0x35;
        bytes[offset + 1] = 22;
        offset += 2;
        bytes[offset..offset + 3].copy_from_slice(&[0x09, 0x12, 0x34]);
        offset += 3;
        bytes[offset] = 0x0c;
        bytes[offset + 1..offset + 17].copy_from_slice(&wide);
        offset += 17;
        bytes[offset..offset + 2].copy_from_slice(&[0x28, 0x01]);
        offset += 2;

        let (element, used) = Element::decode(&bytes[..offset]).unwrap();
        assert_eq!(used, offset);
        let mut fields = element.sequence().unwrap();

        let first = fields.next().unwrap();
        assert_eq!(first.as_uint(), Some(0x1234));

        let second = fields.next().unwrap();
        assert_eq!(second.element_type(), ElementType::Uint);
        assert_eq!(second.as_uint(), None);
        assert_eq!(second.as_uint_bytes(), Some(wide.as_slice()));

        assert_eq!(fields.next().unwrap().as_bool(), Some(true));
        assert!(fields.next().is_none());
    }

    #[test]
    fn golden_uuid_encodings() {
        let mut buffer = [0u8; 32];
        let len = Value::Uuid(Uuid::Uuid16(0x1101))
            .encode(&mut buffer)
            .unwrap();
        assert_eq!(&buffer[..len], &[0x19, 0x11, 0x01]);

        let len = Value::Uuid(Uuid::Uuid32(0x0000_1101))
            .encode(&mut buffer)
            .unwrap();
        assert_eq!(&buffer[..len], &[0x1a, 0x00, 0x00, 0x11, 0x01]);

        let custom = [0x12; 16];
        Value::Uuid(Uuid::Uuid128(custom))
            .encode(&mut buffer)
            .unwrap();
        assert_eq!(buffer[0], 0x1c);
        assert_eq!(&buffer[1..17], &custom);
    }

    #[test]
    fn sequence_round_trip() {
        let values = [Value::Uuid(Uuid::Uuid16(0x0100)), Value::Uint(0x1001)];
        let value = Value::Sequence(&values);
        let mut buffer = [0u8; 32];
        let len = value.encode(&mut buffer).unwrap();
        let (element, used) = Element::decode(&buffer[..len]).unwrap();
        assert_eq!(used, len);
        let mut iter = element.sequence().unwrap();
        assert_eq!(iter.next().unwrap().as_uuid(), Some(Uuid::Uuid16(0x0100)));
        assert_eq!(iter.next().unwrap().as_uint(), Some(0x1001));
        assert!(iter.next().is_none());
    }

    #[test]
    fn rejects_truncated_and_invalid_elements() {
        assert!(Element::decode(&[]).is_err());
        assert!(Element::decode(&[0x19, 0x11]).is_err());
        assert!(Element::decode(&[0x0b, 0x00]).is_err());
        assert!(Element::decode(&[0x09, 0x00]).is_err());
        assert!(Element::decode(&[0x00, 0xff]).is_ok());
    }

    #[test]
    fn rejects_u32_length_that_overflows_usize() {
        // Text element with size index 7 declaring a 0xffff_ffff-byte payload.
        // The header plus declared length overflows usize on 32-bit targets
        // and must be rejected rather than wrapping into a valid slice range.
        let bytes = [0x27, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(Element::decode(&bytes), Err(Error::Malformed));
        assert!(Element::all(&bytes).next().is_none());
    }

    #[test]
    fn element_iteration_reports_the_element_cap() {
        // Exactly at the bound: every one-octet Nil element is yielded and the
        // input is exhausted, so the iterator is not truncated.
        let at_cap = std::vec![0u8; MAX_ELEMENTS];
        let mut iter = Element::all(&at_cap);
        assert_eq!(iter.by_ref().count(), MAX_ELEMENTS);
        assert!(iter.remaining().is_empty());
        assert!(!iter.truncated());

        // One past the bound: iteration stops at the cap and leaves the extra
        // element unparsed instead of pretending the sequence ended.
        let over_cap = std::vec![0u8; MAX_ELEMENTS + 1];
        let mut iter = Element::all(&over_cap);
        assert_eq!(iter.by_ref().count(), MAX_ELEMENTS);
        assert_eq!(iter.remaining().len(), 1);
        assert!(iter.truncated());
    }

    #[test]
    fn depth_limit_is_enforced() {
        let l0 = [Value::Nil];
        let l1 = [Value::Sequence(&l0)];
        let l2 = [Value::Sequence(&l1)];
        let l3 = [Value::Sequence(&l2)];
        let l4 = [Value::Sequence(&l3)];
        let l5 = [Value::Sequence(&l4)];
        let l6 = [Value::Sequence(&l5)];
        let l7 = [Value::Sequence(&l6)];
        let l8 = [Value::Sequence(&l7)];
        let l9 = [Value::Sequence(&l8)];
        let nested = Value::Sequence(&l9);

        let mut buffer = [0u8; 256];
        let len = nested.encode(&mut buffer).unwrap();
        let (element, _) = Element::decode(&buffer[..len]).unwrap();
        let mut current = element;
        let mut depth = 0;
        while let Some(mut iter) = current.sequence() {
            match iter.next() {
                Some(next) => {
                    current = next;
                    depth += 1;
                }
                None => break,
            }
        }
        assert!(depth <= usize::from(MAX_ELEMENT_DEPTH));
    }

    #[test]
    fn write_slice_reassembles_every_value() {
        let text = [0x5a_u8; 300];
        let children = [Value::Uuid(Uuid::Uuid128([0x11; 16])), Value::Bool(true)];
        let nested = [
            Value::Uint(7),
            Value::Text(&text),
            Value::Sequence(&children),
        ];
        let values = [
            Value::Nil,
            Value::Uint(0x1234),
            Value::Uint16(0x0102),
            Value::Uint32(0x0102_0304),
            Value::Int(-5),
            Value::Uuid(Uuid::Uuid16(0x1101)),
            Value::Uuid(Uuid::Uuid32(0x1101_0002)),
            Value::Uuid(Uuid::Uuid128([0x22; 16])),
            Value::Text(b"hello"),
            Value::Url(b"http://example"),
            Value::Bool(false),
            Value::Sequence(&nested),
        ];

        for value in &values {
            let mut full = [0u8; 512];
            let len = value.encode(&mut full).unwrap();
            for chunk in [1usize, 2, 3, 5, 7, 64] {
                let mut assembled = [0u8; 512];
                let mut written = 0;
                while written < len {
                    let end = (written + chunk).min(len);
                    let n = value.write_slice(written, &mut assembled[written..end]);
                    assert!(n > 0, "no progress at {written} with chunk {chunk}");
                    written += n;
                }
                assert_eq!(written, len);
                assert_eq!(&assembled[..len], &full[..len], "chunk {chunk}");
            }
        }
    }

    #[test]
    fn encoded_len_matches_non_canonical_headers() {
        // Text "hello" encoded with the 32-bit length descriptor (size index 7).
        let text = [0x27, 0x00, 0x00, 0x00, 0x05, b'h', b'e', b'l', b'l', b'o'];
        let (element, used) = Element::decode(&text).unwrap();
        assert_eq!(used, text.len());
        assert_eq!(element.as_str(), Some("hello"));
        assert_eq!(element.encoded_len(), text.len());

        // An empty sequence encoded with the 16-bit length descriptor (index 6).
        let sequence = [0x36, 0x00, 0x00];
        let (element, used) = Element::decode(&sequence).unwrap();
        assert_eq!(used, sequence.len());
        assert_eq!(element.encoded_len(), sequence.len());

        // A nil element still occupies its one-byte header.
        let (element, used) = Element::decode(&[0x00]).unwrap();
        assert_eq!(used, 1);
        assert_eq!(element.encoded_len(), 1);
    }

    #[test]
    fn invalid_utf8_is_raw_bytes() {
        let value = Value::Text(&[0xff, 0xfe]);
        let mut buffer = [0u8; 8];
        let len = value.encode(&mut buffer).unwrap();
        let (element, _) = Element::decode(&buffer[..len]).unwrap();
        assert_eq!(element.as_text(), Some(&[0xff, 0xfe][..]));
        assert_eq!(element.as_str(), None);
    }
}
