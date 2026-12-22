//! SDP PDU headers, requests, responses, and bounded codecs.

use bt_core::error::Error;
use bt_core::wire::Writer;

use super::error::SdpError;
use super::{element::Element, element::ElementType, element::MAX_ELEMENTS, element::Value};
use bt_core::Uuid;

/// SDP error response PDU.
pub const PDU_ERROR_RESPONSE: u8 = 0x01;
/// SDP service search request PDU.
pub const PDU_SERVICE_SEARCH_REQUEST: u8 = 0x02;
/// SDP service search response PDU.
pub const PDU_SERVICE_SEARCH_RESPONSE: u8 = 0x03;
/// SDP service attribute request PDU.
pub const PDU_SERVICE_ATTRIBUTE_REQUEST: u8 = 0x04;
/// SDP service attribute response PDU.
pub const PDU_SERVICE_ATTRIBUTE_RESPONSE: u8 = 0x05;
/// SDP service search attribute request PDU.
pub const PDU_SERVICE_SEARCH_ATTRIBUTE_REQUEST: u8 = 0x06;
/// SDP service search attribute response PDU.
pub const PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE: u8 = 0x07;

/// The common SDP PDU header length.
pub const HEADER_LEN: usize = 5;

/// The maximum number of UUIDs in a service search pattern.
pub const MAX_SERVICE_UUIDS: usize = 12;

/// The maximum continuation state length.
pub const MAX_CONTINUATION_STATE: usize = 16;

/// The smallest valid `MaximumAttributeByteCount` (0x0007 to 0xFFFF).
pub(crate) const MIN_MAX_ATTRIBUTE_BYTES: u16 = 7;

/// A range of service attribute IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct AttributeRange {
    /// First attribute ID.
    pub start: u16,
    /// Last attribute ID (inclusive).
    pub end: u16,
}

impl AttributeRange {
    /// Creates a single-attribute range.
    #[must_use]
    pub const fn single(id: u16) -> Self {
        Self { start: id, end: id }
    }

    /// Creates a range, returning `None` when `start > end`.
    pub const fn range(start: u16, end: u16) -> Option<Self> {
        if start <= end {
            Some(Self { start, end })
        } else {
            None
        }
    }

    /// Returns whether `id` is inside the range.
    #[must_use]
    pub const fn contains(self, id: u16) -> bool {
        self.start <= id && id <= self.end
    }
}

impl From<u16> for AttributeRange {
    fn from(id: u16) -> Self {
        Self::single(id)
    }
}

/// Sorts an `AttributeIDList` into the order the spec requires.
///
/// SDP requires the attribute IDs in an `AttributeIDList` to be listed in
/// ascending order without duplication. This sorts `ranges` by their start ID
/// and rejects any overlap at compile time, so `const` lists built with
/// [`crate::sdp_discovery_attributes!`] cannot violate that requirement.
#[must_use]
pub const fn normalize_attribute_ranges<const N: usize>(
    mut ranges: [AttributeRange; N],
) -> [AttributeRange; N] {
    let mut i = 1;
    while i < N {
        let current = ranges[i];
        let mut j = i;
        while j > 0 && ranges[j - 1].start > current.start {
            ranges[j] = ranges[j - 1];
            j -= 1;
        }
        ranges[j] = current;
        i += 1;
    }

    let mut i = 1;
    while i < N {
        assert!(
            ranges[i - 1].end < ranges[i].start,
            "SDP attribute ranges must be ascending, unique, and non-overlapping"
        );
        i += 1;
    }
    ranges
}

/// A parsed SDP PDU header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct PduHeader {
    /// PDU identifier.
    pub pdu_id: u8,
    /// Client-selected transaction identifier.
    pub transaction_id: u16,
    /// Length of the parameters that follow the header.
    pub parameter_length: u16,
}

/// Splits a complete PDU into its header and parameters.
pub fn parse_pdu(pdu: &[u8]) -> Result<(PduHeader, &[u8]), SdpError> {
    if pdu.len() < HEADER_LEN {
        return Err(SdpError::InvalidPduSize);
    }
    let parameter_length = u16::from_be_bytes([pdu[3], pdu[4]]);
    if usize::from(parameter_length) != pdu.len() - HEADER_LEN {
        return Err(SdpError::InvalidPduSize);
    }
    Ok((
        PduHeader {
            pdu_id: pdu[0],
            transaction_id: u16::from_be_bytes([pdu[1], pdu[2]]),
            parameter_length,
        },
        &pdu[HEADER_LEN..],
    ))
}

/// Writes an SDP common header and returns the number of bytes written.
pub fn write_header(
    out: &mut [u8],
    pdu_id: u8,
    transaction_id: u16,
    parameter_length: u16,
) -> Result<usize, Error> {
    let mut writer = Writer::new(out);
    writer.u8(pdu_id)?;
    writer.be_u16(transaction_id)?;
    writer.be_u16(parameter_length)?;
    Ok(writer.written())
}

/// A zero-copy list of UUIDs from a service search pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UuidList<'a> {
    data: &'a [u8],
}

impl<'a> UuidList<'a> {
    /// Creates a list from the payload of a data-element sequence.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// Iterates over the UUIDs.
    #[must_use]
    pub const fn iter(&self) -> UuidIter<'a> {
        UuidIter {
            inner: Element::all(self.data),
        }
    }

    /// Returns the number of UUIDs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Returns whether the list is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

/// Iterator over a service search pattern.
#[derive(Clone, Debug)]
pub struct UuidIter<'a> {
    inner: super::element::ElementIter<'a>,
}

impl UuidIter<'_> {
    /// Returns whether the underlying element iterator hit [`MAX_ELEMENTS`].
    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.inner.truncated()
    }
}

impl Iterator for UuidIter<'_> {
    type Item = Uuid;

    fn next(&mut self) -> Option<Self::Item> {
        for element in &mut self.inner {
            if let Some(uuid) = element.as_uuid() {
                return Some(uuid);
            }
        }
        None
    }
}

/// A zero-copy list of attribute IDs and ranges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttributeRangeList<'a> {
    data: &'a [u8],
}

impl<'a> AttributeRangeList<'a> {
    /// Creates a list from the payload of a data-element sequence.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// Iterates over the attribute ranges.
    #[must_use]
    pub const fn iter(&self) -> AttributeRangeIter<'a> {
        AttributeRangeIter {
            inner: Element::all(self.data),
        }
    }

    /// Returns the number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Returns the raw bytes of the attribute-range sequence payload.
    #[must_use]
    pub(crate) const fn as_bytes(&self) -> &'a [u8] {
        self.data
    }

    /// Returns whether the list is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

/// Iterator over an attribute ID list.
#[derive(Clone, Debug)]
pub struct AttributeRangeIter<'a> {
    inner: super::element::ElementIter<'a>,
}

impl AttributeRangeIter<'_> {
    /// Returns whether the underlying element iterator hit [`MAX_ELEMENTS`].
    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.inner.truncated()
    }
}

impl Iterator for AttributeRangeIter<'_> {
    type Item = AttributeRange;

    fn next(&mut self) -> Option<Self::Item> {
        let element = self.inner.next()?;
        if element.element_type() != ElementType::Uint {
            return None;
        }
        let value = element.as_uint()?;
        match element.value_len() {
            2 => Some(AttributeRange::single(value as u16)),
            4 => {
                let value = value as u32;
                AttributeRange::range((value >> 16) as u16, value as u16)
            }
            _ => None,
        }
    }
}

/// A zero-copy attribute list: a sequence of attribute-ID/value pairs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttributeList<'a> {
    data: &'a [u8],
}

impl<'a> AttributeList<'a> {
    /// Creates an attribute list from the sequence payload.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// Creates an empty attribute list.
    #[must_use]
    pub const fn empty() -> Self {
        Self { data: &[] }
    }

    /// Iterates over the attribute pairs.
    #[must_use]
    pub const fn iter(&self) -> AttributeIter<'a> {
        AttributeIter {
            remaining: self.data,
            count: 0,
        }
    }

    /// Returns the raw sequence payload.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.data
    }

    /// Returns whether the list has no attributes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Returns an attribute value by ID.
    pub fn get(&self, id: u16) -> Option<Element<'a>> {
        self.iter()
            .find_map(|(attribute_id, value)| (attribute_id == id).then_some(value))
    }

    /// Returns the synthesized ServiceRecordHandle value when present.
    pub fn service_record_handle(&self) -> Option<u32> {
        self.get(super::server::SERVICE_RECORD_HANDLE)
            .and_then(|value| value.as_uint())
            .and_then(|value| u32::try_from(value).ok())
    }
}

/// Iterator over attribute pairs.
#[derive(Clone, Debug)]
pub struct AttributeIter<'a> {
    remaining: &'a [u8],
    count: usize,
}

impl<'a> AttributeIter<'a> {
    /// Returns the remaining unparsed bytes.
    #[must_use]
    pub const fn remaining(&self) -> &'a [u8] {
        self.remaining
    }

    /// Returns whether iteration stopped at [`MAX_ELEMENTS`] with bytes left
    /// unparsed.
    ///
    /// `true` means [`Iterator::next`] will keep returning `None` because of
    /// the element bound, not because the list ended. Consumers that cannot
    /// lose data should treat it as an error; [`Self::remaining`] holds the
    /// attributes that were not yielded.
    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.count >= MAX_ELEMENTS && !self.remaining.is_empty()
    }
}

impl<'a> Iterator for AttributeIter<'a> {
    type Item = (u16, Element<'a>);

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() || self.count >= MAX_ELEMENTS {
            return None;
        }
        let (id, used) = Element::decode(self.remaining).ok()?;
        if id.element_type() != ElementType::Uint || id.value_len() != 2 {
            return None;
        }
        let attribute_id = id.as_uint()? as u16;
        let remaining = &self.remaining[used..];
        let (value, used) = Element::decode(remaining).ok()?;
        self.remaining = &remaining[used..];
        self.count += 1;
        Some((attribute_id, value))
    }
}

/// A parsed SDP request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request<'a> {
    /// Service search request.
    ServiceSearch(ServiceSearchRequest<'a>),
    /// Service attribute request.
    ServiceAttribute(ServiceAttributeRequest<'a>),
    /// Service search attribute request.
    ServiceSearchAttribute(ServiceSearchAttributeRequest<'a>),
}

/// A service search request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceSearchRequest<'a> {
    /// Service search pattern.
    pub pattern: UuidList<'a>,
    /// Maximum number of record handles requested.
    pub max_records: u16,
    /// Request continuation state.
    pub continuation: &'a [u8],
}

/// A service attribute request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceAttributeRequest<'a> {
    /// Service record handle.
    pub record_handle: u32,
    /// Maximum attribute byte count.
    pub max_bytes: u16,
    /// Requested attribute IDs and ranges.
    pub attributes: AttributeRangeList<'a>,
    /// Request continuation state.
    pub continuation: &'a [u8],
}

/// A service search attribute request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceSearchAttributeRequest<'a> {
    /// Service search pattern.
    pub pattern: UuidList<'a>,
    /// Maximum attribute byte count.
    pub max_bytes: u16,
    /// Requested attribute IDs and ranges.
    pub attributes: AttributeRangeList<'a>,
    /// Request continuation state.
    pub continuation: &'a [u8],
}

/// Parses the parameters of an SDP request PDU.
pub fn parse_request(pdu_id: u8, parameters: &[u8]) -> Result<Request<'_>, SdpError> {
    match pdu_id {
        PDU_SERVICE_SEARCH_REQUEST => {
            let (pattern, rest) = parse_sequence(parameters)?;
            validate_uuid_list(pattern.data())?;
            if rest.len() < 2 {
                return Err(SdpError::InvalidPduSize);
            }
            let max_records = u16::from_be_bytes([rest[0], rest[1]]);
            if max_records == 0 {
                return Err(SdpError::InvalidRequestSyntax);
            }
            let continuation = parse_continuation(&rest[2..])?;
            Ok(Request::ServiceSearch(ServiceSearchRequest {
                pattern: UuidList::new(pattern.data()),
                max_records,
                continuation,
            }))
        }
        PDU_SERVICE_ATTRIBUTE_REQUEST => {
            if parameters.len() < 6 {
                return Err(SdpError::InvalidPduSize);
            }
            let record_handle =
                u32::from_be_bytes([parameters[0], parameters[1], parameters[2], parameters[3]]);
            let max_bytes = u16::from_be_bytes([parameters[4], parameters[5]]);
            if max_bytes < MIN_MAX_ATTRIBUTE_BYTES {
                return Err(SdpError::InvalidRequestSyntax);
            }
            let (attributes, rest) = parse_sequence(&parameters[6..])?;
            validate_attribute_list(attributes.data())?;
            let continuation = parse_continuation(rest)?;
            Ok(Request::ServiceAttribute(ServiceAttributeRequest {
                record_handle,
                max_bytes,
                attributes: AttributeRangeList::new(attributes.data()),
                continuation,
            }))
        }
        PDU_SERVICE_SEARCH_ATTRIBUTE_REQUEST => {
            let (pattern, rest) = parse_sequence(parameters)?;
            validate_uuid_list(pattern.data())?;
            if rest.len() < 2 {
                return Err(SdpError::InvalidPduSize);
            }
            let max_bytes = u16::from_be_bytes([rest[0], rest[1]]);
            if max_bytes < MIN_MAX_ATTRIBUTE_BYTES {
                return Err(SdpError::InvalidRequestSyntax);
            }
            let (attributes, rest) = parse_sequence(&rest[2..])?;
            validate_attribute_list(attributes.data())?;
            let continuation = parse_continuation(rest)?;
            Ok(Request::ServiceSearchAttribute(
                ServiceSearchAttributeRequest {
                    pattern: UuidList::new(pattern.data()),
                    max_bytes,
                    attributes: AttributeRangeList::new(attributes.data()),
                    continuation,
                },
            ))
        }
        _ => Err(SdpError::InvalidRequestSyntax),
    }
}

/// A parsed SDP response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Response<'a> {
    /// Service search response.
    ServiceSearch(ServiceSearchResponse<'a>),
    /// Service attribute response.
    ServiceAttribute(ServiceAttributeResponse<'a>),
    /// Service search attribute response.
    ServiceSearchAttribute(ServiceSearchAttributeResponse<'a>),
    /// Error response.
    Error(ErrorResponse),
}

/// A service search response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceSearchResponse<'a> {
    /// Total number of matching records.
    pub total_records: u16,
    /// Number of handles in this response.
    pub current_records: u16,
    /// Raw list of 32-bit handles.
    pub handles: &'a [u8],
    /// Response continuation state.
    pub continuation: &'a [u8],
}

impl<'a> ServiceSearchResponse<'a> {
    /// Iterates over the returned record handles.
    pub fn handle_iter(&self) -> impl Iterator<Item = u32> + 'a {
        self.handles
            .as_chunks::<4>()
            .0
            .iter()
            .map(|chunk| u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
    }
}

/// A service attribute response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceAttributeResponse<'a> {
    /// Returned attributes.
    pub attributes: AttributeList<'a>,
    /// Response continuation state.
    pub continuation: &'a [u8],
}

/// A service search attribute response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceSearchAttributeResponse<'a> {
    /// Attribute lists returned in this response.
    pub records: AttributeLists<'a>,
    /// Response continuation state.
    pub continuation: &'a [u8],
}

/// A sequence of per-record attribute lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttributeLists<'a> {
    data: &'a [u8],
}

impl<'a> AttributeLists<'a> {
    /// Creates a list from the outer sequence payload.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// Returns the raw bytes of the outer sequence payload.
    #[must_use]
    pub(crate) const fn as_bytes(&self) -> &'a [u8] {
        self.data
    }

    /// Iterates over the per-record attribute lists.
    #[must_use]
    pub const fn iter(&self) -> AttributeListsIter<'a> {
        AttributeListsIter {
            remaining: self.data,
        }
    }

    /// Returns the number of attribute lists.
    #[must_use]
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Returns whether the list is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

/// Iterator over per-record attribute lists.
#[derive(Clone, Debug)]
pub struct AttributeListsIter<'a> {
    remaining: &'a [u8],
}

impl<'a> Iterator for AttributeListsIter<'a> {
    type Item = AttributeList<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }
        match Element::decode(self.remaining) {
            Ok((element, used)) => {
                self.remaining = &self.remaining[used..];
                if element.element_type() != ElementType::Sequence {
                    self.remaining = &[];
                    return None;
                }
                Some(AttributeList::new(element.data()))
            }
            Err(_) => {
                // The response ends in the middle of a record. Hand back the
                // bytes that are present; the attribute reader stops at the
                // first incomplete element.
                let (element_type, header_len, _) = super::element::header(self.remaining)?;
                let available = self.remaining.get(header_len..).unwrap_or(&[]);
                self.remaining = &[];
                if element_type != ElementType::Sequence {
                    return None;
                }
                Some(AttributeList::new(available))
            }
        }
    }
}

/// An error response.
///
/// The specification defines only a 2-byte `ErrorCode` parameter for
/// `SDP_ERROR_RSP`; there are no additional parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ErrorResponse {
    /// Error code.
    pub error: SdpError,
}

/// Parses the parameters of an SDP response PDU.
pub fn parse_response(pdu_id: u8, parameters: &[u8]) -> Result<Response<'_>, SdpError> {
    match pdu_id {
        PDU_ERROR_RESPONSE => {
            if parameters.len() < 2 {
                return Err(SdpError::InvalidPduSize);
            }
            let code = u16::from_be_bytes([parameters[0], parameters[1]]);
            let error = SdpError::from_raw(code).unwrap_or(SdpError::Unknown(code));
            // Be lenient about trailing bytes: the specification defines only
            // `ErrorCode`, but some peers append implementation-defined data.
            Ok(Response::Error(ErrorResponse { error }))
        }
        PDU_SERVICE_SEARCH_RESPONSE => {
            if parameters.len() < 4 {
                return Err(SdpError::InvalidPduSize);
            }
            let total_records = u16::from_be_bytes([parameters[0], parameters[1]]);
            let current_records = u16::from_be_bytes([parameters[2], parameters[3]]);
            if current_records > total_records {
                return Err(SdpError::Malformed);
            }
            let handles_len = usize::from(current_records) * 4;
            let end = 4 + handles_len;
            if end > parameters.len() {
                return Err(SdpError::InvalidPduSize);
            }
            let continuation = parse_continuation(&parameters[end..])?;
            Ok(Response::ServiceSearch(ServiceSearchResponse {
                total_records,
                current_records,
                handles: &parameters[4..end],
                continuation,
            }))
        }
        PDU_SERVICE_ATTRIBUTE_RESPONSE => {
            let (attributes, continuation) = parse_attribute_response(parameters)?;
            Ok(Response::ServiceAttribute(ServiceAttributeResponse {
                attributes,
                continuation,
            }))
        }
        PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE => {
            let (records, continuation) = parse_attribute_lists_response(parameters)?;
            Ok(Response::ServiceSearchAttribute(
                ServiceSearchAttributeResponse {
                    records,
                    continuation,
                },
            ))
        }
        _ => Err(SdpError::Malformed),
    }
}

fn parse_attribute_response(parameters: &[u8]) -> Result<(AttributeList<'_>, &[u8]), SdpError> {
    let region = attribute_region(parameters)?;
    let data = sequence_payload(region);
    validate_attribute_pairs(data)?;
    let continuation = parse_continuation(&parameters[2 + region.len()..])?;
    Ok((AttributeList::new(data), continuation))
}

fn parse_attribute_lists_response(
    parameters: &[u8],
) -> Result<(AttributeLists<'_>, &[u8]), SdpError> {
    let region = attribute_region(parameters)?;
    let records = AttributeLists::new(sequence_payload(region));
    for list in records.iter() {
        validate_attribute_pairs(list.as_bytes())?;
    }
    let continuation = parse_continuation(&parameters[2 + region.len()..])?;
    Ok((records, continuation))
}

/// Returns the raw attribute bytes of a `ServiceAttributeResponse` or
/// `ServiceSearchAttributeResponse` parameter block.
///
/// The region starts with the data-element sequence header and covers exactly
/// `AttributeListByteCount` bytes. On a continuation response it does not carry
/// an additional outer header (Core Spec Vol 3 Part B Appendix B.3), so the
/// caller appends it verbatim to the sequence started by the first response.
pub(crate) fn attribute_region(parameters: &[u8]) -> Result<&[u8], SdpError> {
    if parameters.len() < 2 {
        return Err(SdpError::InvalidPduSize);
    }
    let count = usize::from(u16::from_be_bytes([parameters[0], parameters[1]]));
    // §4.6.2/§4.7.2: the byte count range is 0x0002..=0xFFFF.
    if count < 2 {
        return Err(SdpError::InvalidPduSize);
    }
    let end = 2 + count;
    if end > parameters.len() {
        return Err(SdpError::InvalidPduSize);
    }
    Ok(&parameters[2..end])
}

/// Splits an attribute response's parameter block into its raw attribute bytes
/// and continuation state.
pub(crate) fn attribute_continuation(parameters: &[u8]) -> Result<(&[u8], &[u8]), SdpError> {
    let region = attribute_region(parameters)?;
    let continuation = parse_continuation(&parameters[2 + region.len()..])?;
    Ok((region, continuation))
}

/// Returns the header length and declared payload length when `input` starts
/// with a sequence element whose declared length exceeds the bytes present.
///
/// A partial response advertises the sequence length of the complete assembled
/// list even though only a prefix is included (Core Spec Vol 3 Part B §4.3).
pub(crate) fn incomplete_sequence(input: &[u8]) -> Option<(usize, usize)> {
    let (element_type, header_len, declared) = super::element::header(input)?;
    if element_type != ElementType::Sequence {
        return None;
    }
    let available = input.len().checked_sub(header_len)?;
    (declared > available).then_some((header_len, declared))
}

/// Returns the payload of the outer SEQUENCE element.
///
/// A peer may truncate the attribute list to fit a response while leaving the
/// declared element length pointing past the included bytes (the CSR stack in
/// some headsets does this). The byte count field is authoritative, so an
/// element that claims more bytes than are present is clamped instead of
/// rejected; any incomplete trailing element is ignored by the attribute
/// reader.
fn sequence_payload(input: &[u8]) -> &[u8] {
    match Element::decode(input) {
        Ok((element, _)) if element.element_type() == ElementType::Sequence => element.data(),
        Ok(_) => &[],
        Err(_) => match super::element::header(input) {
            Some((ElementType::Sequence, header_len, _)) => input.get(header_len..).unwrap_or(&[]),
            _ => &[],
        },
    }
}

fn parse_sequence(input: &[u8]) -> Result<(Element<'_>, &[u8]), SdpError> {
    // No bytes at all means the mandatory sequence parameter is missing, so the
    // parameter length is inconsistent with the request structure (0x0004).
    if input.is_empty() {
        return Err(SdpError::InvalidPduSize);
    }
    // The parameter length was validated by `parse_pdu`, so a data element that
    // is present but fails to decode is a syntax error in the request body
    // (0x0003), not a PDU-size inconsistency.
    let (element, used) = Element::decode(input).map_err(|_| SdpError::InvalidRequestSyntax)?;
    if element.element_type() != ElementType::Sequence {
        return Err(SdpError::InvalidRequestSyntax);
    }
    Ok((element, &input[used..]))
}

fn parse_continuation(input: &[u8]) -> Result<&[u8], SdpError> {
    let Some((&length, _)) = input.split_first() else {
        return Err(SdpError::InvalidPduSize);
    };
    let length = usize::from(length);
    if length > MAX_CONTINUATION_STATE {
        return Err(SdpError::InvalidContinuationState);
    }
    if input.len() != 1 + length {
        return Err(SdpError::InvalidPduSize);
    }
    Ok(&input[1..])
}

fn validate_uuid_list(data: &[u8]) -> Result<(), SdpError> {
    let mut remaining = data;
    let mut count = 0;
    // Walk the payload element by element and fail on any byte that does not
    // start a well-formed element. `Element::all` silently stops at the first
    // undecodable element, which would accept a valid prefix followed by
    // malformed trailing bytes (Core Spec Vol 3 Part B §4.4/§4.5.1).
    while !remaining.is_empty() {
        let (element, used) =
            Element::decode(remaining).map_err(|_| SdpError::InvalidRequestSyntax)?;
        if element.element_type() != ElementType::Uuid {
            return Err(SdpError::InvalidRequestSyntax);
        }
        count += 1;
        if count > MAX_SERVICE_UUIDS {
            return Err(SdpError::InvalidRequestSyntax);
        }
        remaining = &remaining[used..];
    }
    if count == 0 {
        return Err(SdpError::InvalidRequestSyntax);
    }
    Ok(())
}

fn validate_attribute_list(data: &[u8]) -> Result<(), SdpError> {
    // The list is bounded by the PDU size: each entry is at least a two-octet
    // unsigned data element, so the loop terminates on any input. The spec
    // places no fixed entry limit on `AttributeIDList`.
    let mut remaining = data;
    while !remaining.is_empty() {
        // Decode explicitly instead of using `Element::all`, which would stop
        // at the first undecodable entry and silently drop trailing malformed
        // bytes (Core Spec Vol 3 Part B §4.4/§4.6.1).
        let (element, used) =
            Element::decode(remaining).map_err(|_| SdpError::InvalidRequestSyntax)?;
        if element.element_type() != ElementType::Uint {
            return Err(SdpError::InvalidRequestSyntax);
        }
        let value = element.as_uint().ok_or(SdpError::InvalidRequestSyntax)?;
        match element.value_len() {
            2 => {}
            4 => {
                let start = (value >> 16) as u16;
                let end = value as u16;
                if start > end {
                    return Err(SdpError::InvalidRequestSyntax);
                }
            }
            _ => return Err(SdpError::InvalidRequestSyntax),
        }
        remaining = &remaining[used..];
    }
    Ok(())
}

fn validate_attribute_pairs(data: &[u8]) -> Result<(), SdpError> {
    let mut remaining = data;
    while !remaining.is_empty() {
        let Some((id, used)) = decode_pair_element(remaining)? else {
            // The response ends in the middle of an element. The complete
            // pairs before it are still usable.
            return Ok(());
        };
        if id.element_type() != ElementType::Uint || id.value_len() != 2 {
            return Err(SdpError::Malformed);
        }
        remaining = &remaining[used..];
        let Some((_, used)) = decode_pair_element(remaining)? else {
            return Ok(());
        };
        remaining = &remaining[used..];
    }
    Ok(())
}

/// Decodes one element, returning `None` when `input` ends mid-element.
fn decode_pair_element(input: &[u8]) -> Result<Option<(Element<'_>, usize)>, SdpError> {
    if input.is_empty() {
        return Ok(None);
    }
    match Element::decode(input) {
        Ok((element, used)) => Ok(Some((element, used))),
        Err(_) => match super::element::header(input) {
            Some((_, header_len, data_len))
                if header_len
                    .checked_add(data_len)
                    .is_none_or(|total| total > input.len()) =>
            {
                Ok(None)
            }
            _ => Err(SdpError::Malformed),
        },
    }
}

// ---- encoders ----

/// Returns the encoded size of a sequence header for `payload_len`.
#[must_use]
pub(crate) fn sequence_header_len(payload_len: usize) -> usize {
    if payload_len <= u8::MAX as usize {
        2
    } else if payload_len <= u16::MAX as usize {
        3
    } else {
        5
    }
}

/// Writes a data-element sequence header.
pub(crate) fn write_sequence_header(
    out: &mut [u8],
    payload_len: usize,
    alternative: bool,
) -> Result<usize, Error> {
    let mut writer = Writer::new(out);
    write_sequence_header_to(&mut writer, payload_len, alternative)?;
    Ok(writer.written())
}

/// Writes a data-element sequence header into an existing writer.
fn write_sequence_header_to(
    writer: &mut Writer<'_>,
    payload_len: usize,
    alternative: bool,
) -> Result<(), Error> {
    let type_bits = if alternative { 7 } else { 6 };
    if payload_len <= u8::MAX as usize {
        writer.u8((type_bits << 3) | 5)?;
        writer.u8(payload_len as u8)?;
    } else if payload_len <= u16::MAX as usize {
        writer.u8((type_bits << 3) | 6)?;
        writer.be_u16(payload_len as u16)?;
    } else {
        writer.u8((type_bits << 3) | 7)?;
        writer.be_u32(payload_len as u32)?;
    }
    Ok(())
}

/// Encoded length of an attribute ID (a 16-bit unsigned data element).
pub(crate) const ATTRIBUTE_ID_LEN: usize = 3;

/// Writes an attribute ID as a 16-bit unsigned data element.
pub(crate) fn write_attribute_id(out: &mut [u8], id: u16) -> Result<usize, Error> {
    let mut writer = Writer::new(out);
    write_attribute_id_to(&mut writer, id)?;
    Ok(writer.written())
}

/// Writes an attribute ID as a 16-bit unsigned data element into an existing
/// writer.
fn write_attribute_id_to(writer: &mut Writer<'_>, id: u16) -> Result<(), Error> {
    writer.u8(0x09)?;
    writer.be_u16(id)?;
    Ok(())
}

/// Returns the encoded size of an attribute pair.
#[must_use]
pub(crate) fn attribute_pair_len(id: u16, value: &Value<'_>) -> usize {
    let _ = id;
    ATTRIBUTE_ID_LEN + value.encoded_len()
}

/// Writes up to `out.len()` bytes of an attribute pair, starting at byte
/// `skip`, and returns `(written, total_len)`.
///
/// This lets the server split a single attribute across continuation PDUs at
/// any byte boundary (Core Spec Vol 3 Part B §4.3/§4.6.2). The attribute ID is
/// re-encoded from the start of each PDU as needed.
pub(crate) fn write_attribute_pair_slice(
    out: &mut [u8],
    id: u16,
    value: &Value<'_>,
    skip: usize,
) -> Result<(usize, usize), Error> {
    let total = attribute_pair_len(id, value);
    let mut written = 0usize;
    if skip < ATTRIBUTE_ID_LEN {
        let id_bytes = [0x09, (id >> 8) as u8, id as u8];
        let end = ATTRIBUTE_ID_LEN.min(total);
        let n = (end - skip).min(out.len());
        out[..n].copy_from_slice(&id_bytes[skip..skip + n]);
        written = n;
    }
    if written < out.len() {
        let position = skip + written;
        if position >= ATTRIBUTE_ID_LEN {
            let value_skip = position - ATTRIBUTE_ID_LEN;
            written += value.write_slice(value_skip, &mut out[written..]);
        }
    }
    Ok((written, total))
}

/// Writes an attribute pair.
pub(crate) fn write_attribute_pair(
    out: &mut [u8],
    id: u16,
    value: &Value<'_>,
) -> Result<usize, Error> {
    let id_len = write_attribute_id(out, id)?;
    let value_len = value.encode(&mut out[id_len..])?;
    Ok(id_len + value_len)
}

/// Writes an attribute list as a data-element sequence.
pub(crate) fn write_attribute_list(
    out: &mut [u8],
    pairs: &[(u16, Value<'_>)],
) -> Result<usize, Error> {
    let payload: usize = pairs
        .iter()
        .map(|(id, value)| attribute_pair_len(*id, value))
        .sum();
    let header = write_sequence_header(out, payload, false)?;
    let mut offset = header;
    for (id, value) in pairs {
        offset += write_attribute_pair(&mut out[offset..], *id, value)?;
    }
    Ok(offset)
}

/// Writes a list of attribute lists as a data-element sequence.
pub(crate) fn write_attribute_lists(
    out: &mut [u8],
    records: &[&[(u16, Value<'_>)]],
) -> Result<usize, Error> {
    let payload: usize = records
        .iter()
        .map(|pairs| {
            let inner: usize = pairs
                .iter()
                .map(|(id, value)| attribute_pair_len(*id, value))
                .sum();
            sequence_header_len(inner) + inner
        })
        .sum();
    let header = write_sequence_header(out, payload, false)?;
    let mut offset = header;
    for pairs in records {
        offset += write_attribute_list(&mut out[offset..], pairs)?;
    }
    Ok(offset)
}

/// Encodes a full service search request.
pub fn encode_service_search_request(
    out: &mut [u8],
    transaction_id: u16,
    pattern: &[Uuid],
    max_records: u16,
    continuation: &[u8],
) -> Result<usize, Error> {
    if out.len() < HEADER_LEN {
        return Err(Error::BufferTooSmall);
    }
    if pattern.is_empty() || pattern.len() > MAX_SERVICE_UUIDS {
        return Err(Error::InvalidParameter);
    }
    if max_records == 0 {
        return Err(Error::InvalidParameter);
    }
    if continuation.len() > MAX_CONTINUATION_STATE {
        return Err(Error::InvalidParameter);
    }
    let mut offset = HEADER_LEN;
    offset += encode_uuid_sequence(&mut out[offset..], pattern)?;
    offset += write_u16(&mut out[offset..], max_records)?;
    offset += write_continuation(&mut out[offset..], continuation)?;
    let parameter_length = u16::try_from(offset - HEADER_LEN).map_err(|_| Error::BufferTooSmall)?;
    write_header(
        out,
        PDU_SERVICE_SEARCH_REQUEST,
        transaction_id,
        parameter_length,
    )?;
    Ok(offset)
}

/// Encodes a full service attribute request.
pub fn encode_service_attribute_request(
    out: &mut [u8],
    transaction_id: u16,
    record_handle: u32,
    max_bytes: u16,
    attributes: &[AttributeRange],
    continuation: &[u8],
) -> Result<usize, Error> {
    if out.len() < HEADER_LEN {
        return Err(Error::BufferTooSmall);
    }
    if max_bytes < MIN_MAX_ATTRIBUTE_BYTES {
        return Err(Error::InvalidParameter);
    }
    if continuation.len() > MAX_CONTINUATION_STATE {
        return Err(Error::InvalidParameter);
    }
    let mut offset = HEADER_LEN;
    offset += write_u32(&mut out[offset..], record_handle)?;
    offset += write_u16(&mut out[offset..], max_bytes)?;
    offset += encode_attribute_ranges(&mut out[offset..], attributes)?;
    offset += write_continuation(&mut out[offset..], continuation)?;
    finish_request(out, PDU_SERVICE_ATTRIBUTE_REQUEST, transaction_id, offset)
}

/// Encodes a full service attribute request from an already encoded
/// `AttributeIDList` sequence.
///
/// The client retains the encoded list between the original request and its
/// continuations, so it can be replayed without materializing every range.
pub(crate) fn encode_service_attribute_request_with_list(
    out: &mut [u8],
    transaction_id: u16,
    record_handle: u32,
    max_bytes: u16,
    attribute_list: &[u8],
    continuation: &[u8],
) -> Result<usize, Error> {
    if out.len() < HEADER_LEN {
        return Err(Error::BufferTooSmall);
    }
    if max_bytes < MIN_MAX_ATTRIBUTE_BYTES {
        return Err(Error::InvalidParameter);
    }
    if continuation.len() > MAX_CONTINUATION_STATE {
        return Err(Error::InvalidParameter);
    }
    let mut offset = HEADER_LEN;
    offset += write_u32(&mut out[offset..], record_handle)?;
    offset += write_u16(&mut out[offset..], max_bytes)?;
    offset += write_slice(&mut out[offset..], attribute_list)?;
    offset += write_continuation(&mut out[offset..], continuation)?;
    finish_request(out, PDU_SERVICE_ATTRIBUTE_REQUEST, transaction_id, offset)
}

/// Encodes a full service search attribute request.
pub fn encode_service_search_attribute_request(
    out: &mut [u8],
    transaction_id: u16,
    pattern: &[Uuid],
    max_bytes: u16,
    attributes: &[AttributeRange],
    continuation: &[u8],
) -> Result<usize, Error> {
    if out.len() < HEADER_LEN {
        return Err(Error::BufferTooSmall);
    }
    if pattern.is_empty() || pattern.len() > MAX_SERVICE_UUIDS {
        return Err(Error::InvalidParameter);
    }
    if max_bytes < MIN_MAX_ATTRIBUTE_BYTES {
        return Err(Error::InvalidParameter);
    }
    if continuation.len() > MAX_CONTINUATION_STATE {
        return Err(Error::InvalidParameter);
    }
    let mut offset = HEADER_LEN;
    offset += encode_uuid_sequence(&mut out[offset..], pattern)?;
    offset += write_u16(&mut out[offset..], max_bytes)?;
    offset += encode_attribute_ranges(&mut out[offset..], attributes)?;
    offset += write_continuation(&mut out[offset..], continuation)?;
    finish_request(
        out,
        PDU_SERVICE_SEARCH_ATTRIBUTE_REQUEST,
        transaction_id,
        offset,
    )
}

/// Encodes a full service search attribute request from an already encoded
/// `AttributeIDList` sequence.
pub(crate) fn encode_service_search_attribute_request_with_list(
    out: &mut [u8],
    transaction_id: u16,
    pattern: &[Uuid],
    max_bytes: u16,
    attribute_list: &[u8],
    continuation: &[u8],
) -> Result<usize, Error> {
    if out.len() < HEADER_LEN {
        return Err(Error::BufferTooSmall);
    }
    if pattern.is_empty() || pattern.len() > MAX_SERVICE_UUIDS {
        return Err(Error::InvalidParameter);
    }
    if max_bytes < MIN_MAX_ATTRIBUTE_BYTES {
        return Err(Error::InvalidParameter);
    }
    if continuation.len() > MAX_CONTINUATION_STATE {
        return Err(Error::InvalidParameter);
    }
    let mut offset = HEADER_LEN;
    offset += encode_uuid_sequence(&mut out[offset..], pattern)?;
    offset += write_u16(&mut out[offset..], max_bytes)?;
    offset += write_slice(&mut out[offset..], attribute_list)?;
    offset += write_continuation(&mut out[offset..], continuation)?;
    finish_request(
        out,
        PDU_SERVICE_SEARCH_ATTRIBUTE_REQUEST,
        transaction_id,
        offset,
    )
}

/// Encodes a full service search response.
pub fn encode_service_search_response(
    out: &mut [u8],
    transaction_id: u16,
    total_records: u16,
    handles: &[u32],
    continuation: &[u8],
) -> Result<usize, Error> {
    if out.len() < HEADER_LEN {
        return Err(Error::BufferTooSmall);
    }
    let current = u16::try_from(handles.len()).map_err(|_| Error::InvalidParameter)?;
    if current > total_records || continuation.len() > MAX_CONTINUATION_STATE {
        return Err(Error::InvalidParameter);
    }
    let mut offset = HEADER_LEN;
    offset += write_u16(&mut out[offset..], total_records)?;
    offset += write_u16(&mut out[offset..], current)?;
    for handle in handles {
        offset += write_u32(&mut out[offset..], *handle)?;
    }
    offset += write_continuation(&mut out[offset..], continuation)?;
    let parameter_length = u16::try_from(offset - HEADER_LEN).map_err(|_| Error::BufferTooSmall)?;
    write_header(
        out,
        PDU_SERVICE_SEARCH_RESPONSE,
        transaction_id,
        parameter_length,
    )?;
    Ok(offset)
}

/// Encodes a full service attribute response.
pub fn encode_service_attribute_response(
    out: &mut [u8],
    transaction_id: u16,
    attributes: &[(u16, Value<'_>)],
    continuation: &[u8],
) -> Result<usize, Error> {
    if out.len() < HEADER_LEN + 2 {
        return Err(Error::BufferTooSmall);
    }
    if continuation.len() > MAX_CONTINUATION_STATE {
        return Err(Error::InvalidParameter);
    }
    let mut offset = HEADER_LEN;
    let count_at = offset;
    offset += 2;
    let written = write_attribute_list(&mut out[offset..], attributes)?;
    let count = u16::try_from(written).map_err(|_| Error::BufferTooSmall)?;
    out[count_at..count_at + 2].copy_from_slice(&count.to_be_bytes());
    offset += written;
    offset += write_continuation(&mut out[offset..], continuation)?;
    let parameter_length = u16::try_from(offset - HEADER_LEN).map_err(|_| Error::BufferTooSmall)?;
    write_header(
        out,
        PDU_SERVICE_ATTRIBUTE_RESPONSE,
        transaction_id,
        parameter_length,
    )?;
    Ok(offset)
}

/// Encodes a full service search attribute response.
pub fn encode_service_search_attribute_response(
    out: &mut [u8],
    transaction_id: u16,
    records: &[&[(u16, Value<'_>)]],
    continuation: &[u8],
) -> Result<usize, Error> {
    if out.len() < HEADER_LEN + 2 {
        return Err(Error::BufferTooSmall);
    }
    if continuation.len() > MAX_CONTINUATION_STATE {
        return Err(Error::InvalidParameter);
    }
    let mut offset = HEADER_LEN;
    let count_at = offset;
    offset += 2;
    let written = write_attribute_lists(&mut out[offset..], records)?;
    let count = u16::try_from(written).map_err(|_| Error::BufferTooSmall)?;
    out[count_at..count_at + 2].copy_from_slice(&count.to_be_bytes());
    offset += written;
    offset += write_continuation(&mut out[offset..], continuation)?;
    let parameter_length = u16::try_from(offset - HEADER_LEN).map_err(|_| Error::BufferTooSmall)?;
    write_header(
        out,
        PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE,
        transaction_id,
        parameter_length,
    )?;
    Ok(offset)
}

/// Encodes an error response.
pub fn encode_error_response(
    out: &mut [u8],
    transaction_id: u16,
    error: SdpError,
) -> Result<usize, Error> {
    if out.len() < HEADER_LEN {
        return Err(Error::BufferTooSmall);
    }
    if !error.is_protocol_error() {
        return Err(Error::InvalidParameter);
    }
    let mut offset = HEADER_LEN;
    offset += write_u16(&mut out[offset..], error.as_raw())?;
    let parameter_length = u16::try_from(offset - HEADER_LEN).map_err(|_| Error::BufferTooSmall)?;
    write_header(out, PDU_ERROR_RESPONSE, transaction_id, parameter_length)?;
    Ok(offset)
}

fn finish_request(
    out: &mut [u8],
    pdu_id: u8,
    transaction_id: u16,
    offset: usize,
) -> Result<usize, Error> {
    let parameter_length = u16::try_from(offset - HEADER_LEN).map_err(|_| Error::BufferTooSmall)?;
    write_header(out, pdu_id, transaction_id, parameter_length)?;
    Ok(offset)
}

fn encode_uuid_sequence(out: &mut [u8], pattern: &[Uuid]) -> Result<usize, Error> {
    let payload: usize = pattern.iter().map(|uuid| 1 + uuid.compact_len()).sum();
    let header = write_sequence_header(out, payload, false)?;
    let mut offset = header;
    for uuid in pattern {
        offset += Value::Uuid(*uuid).encode(&mut out[offset..])?;
    }
    Ok(offset)
}

pub(crate) fn encode_attribute_ranges(
    out: &mut [u8],
    ranges: &[AttributeRange],
) -> Result<usize, Error> {
    let mut previous_end = None;
    for range in ranges {
        if range.start > range.end || previous_end.is_some_and(|end| range.start <= end) {
            return Err(Error::InvalidParameter);
        }
        previous_end = Some(range.end);
    }
    let payload: usize = ranges
        .iter()
        .map(|range| if range.start == range.end { 3 } else { 5 })
        .sum();
    let mut writer = Writer::new(out);
    write_sequence_header_to(&mut writer, payload, false)?;
    for range in ranges {
        if range.start == range.end {
            write_attribute_id_to(&mut writer, range.start)?;
        } else {
            writer.u8(0x0a)?; // unsigned 32-bit integer
            let value = (u32::from(range.start) << 16) | u32::from(range.end);
            writer.be_u32(value)?;
        }
    }
    Ok(writer.written())
}

fn write_u16(out: &mut [u8], value: u16) -> Result<usize, Error> {
    let mut writer = Writer::new(out);
    writer.be_u16(value)?;
    Ok(writer.written())
}

fn write_u32(out: &mut [u8], value: u32) -> Result<usize, Error> {
    let mut writer = Writer::new(out);
    writer.be_u32(value)?;
    Ok(writer.written())
}

fn write_continuation(out: &mut [u8], continuation: &[u8]) -> Result<usize, Error> {
    if continuation.len() > MAX_CONTINUATION_STATE {
        return Err(Error::InvalidParameter);
    }
    let mut writer = Writer::new(out);
    writer.u8(continuation.len() as u8)?;
    writer.bytes(continuation)?;
    Ok(writer.written())
}

fn write_slice(out: &mut [u8], data: &[u8]) -> Result<usize, Error> {
    let mut writer = Writer::new(out);
    writer.bytes(data)?;
    Ok(writer.written())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn round_trip_service_search_request() {
        let pattern = [Uuid::Uuid16(0x1101), Uuid::Uuid32(0x0000_0100)];
        let mut buffer = [0u8; 128];
        let len = encode_service_search_request(&mut buffer, 0x1234, &pattern, 8, &[]).unwrap();
        let (header, parameters) = parse_pdu(&buffer[..len]).unwrap();
        assert_eq!(header.pdu_id, PDU_SERVICE_SEARCH_REQUEST);
        assert_eq!(header.transaction_id, 0x1234);
        let Request::ServiceSearch(request) = parse_request(header.pdu_id, parameters).unwrap()
        else {
            panic!("wrong request type");
        };
        assert_eq!(request.max_records, 8);
        assert_eq!(request.pattern.iter().collect::<Vec<_>>(), pattern.to_vec());
        assert!(request.continuation.is_empty());
    }

    #[test]
    fn round_trip_service_attribute_request() {
        let ranges = [
            AttributeRange::single(0x0000),
            AttributeRange::range(0x0001, 0x0004).unwrap(),
            AttributeRange::single(0x0100),
        ];
        let mut buffer = [0u8; 128];
        let len = encode_service_attribute_request(
            &mut buffer,
            7,
            0x0001_0002,
            0x0200,
            &ranges,
            &[1, 2, 3],
        )
        .unwrap();
        let (header, parameters) = parse_pdu(&buffer[..len]).unwrap();
        let Request::ServiceAttribute(request) = parse_request(header.pdu_id, parameters).unwrap()
        else {
            panic!("wrong request type");
        };
        assert_eq!(request.record_handle, 0x0001_0002);
        assert_eq!(request.max_bytes, 0x0200);
        assert_eq!(
            request.attributes.iter().collect::<Vec<_>>(),
            ranges.to_vec()
        );
        assert_eq!(request.continuation, &[1, 2, 3]);
    }

    #[test]
    fn truncated_pair_element_with_u32_length_does_not_overflow() {
        // Size index 7 declares a 0xffff_ffff-byte payload. Header plus length
        // overflows usize on 32-bit targets; that must still be treated as a
        // truncated element rather than panicking.
        let bytes = [0x27, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(decode_pair_element(&bytes), Ok(None));
    }

    #[test]
    fn attribute_list_accepts_16_octet_integer_values() {
        let wide = [0x11; 16];
        let mut data = [0u8; 32];
        let mut offset = 0;

        data[offset..offset + 3].copy_from_slice(&[0x09, 0x00, 0x01]);
        offset += 3;
        data[offset] = 0x0c;
        data[offset + 1..offset + 17].copy_from_slice(&wide);
        offset += 17;
        data[offset..offset + 3].copy_from_slice(&[0x09, 0x00, 0x02]);
        offset += 3;
        data[offset..offset + 3].copy_from_slice(&[0x25, 0x01, b'x']);
        offset += 3;

        let list = AttributeList::new(&data[..offset]);
        let mut attributes = list.iter();

        let (id, value) = attributes.next().unwrap();
        assert_eq!(id, 0x0001);
        assert_eq!(value.element_type(), ElementType::Uint);
        assert_eq!(value.as_uint(), None, "must not truncate to u64");
        assert_eq!(value.as_uint_bytes(), Some(wide.as_slice()));

        let (id, value) = attributes.next().unwrap();
        assert_eq!(id, 0x0002);
        assert_eq!(value.as_text(), Some(b"x".as_slice()));
        assert!(attributes.next().is_none());
    }

    #[test]
    fn attribute_iteration_reports_the_element_cap() {
        fn pairs(count: usize) -> Vec<u8> {
            // Attribute ID 0x0001 as a two-octet unsigned integer, then a Nil
            // value: the smallest attribute pair, four octets.
            let mut data = Vec::with_capacity(count * 4);
            for _ in 0..count {
                data.extend_from_slice(&[0x09, 0x00, 0x01, 0x00]);
            }
            data
        }

        // Exactly at the bound: every pair is yielded and the list is fully
        // consumed, so the iterator is not truncated.
        let at_cap = pairs(MAX_ELEMENTS);
        let mut iter = AttributeList::new(&at_cap).iter();
        assert_eq!(iter.by_ref().count(), MAX_ELEMENTS);
        assert!(iter.remaining().is_empty());
        assert!(!iter.truncated());

        // One past the bound: iteration stops at the cap and leaves the extra
        // pair unparsed instead of pretending the list ended.
        let over_cap = pairs(MAX_ELEMENTS + 1);
        let mut iter = AttributeList::new(&over_cap).iter();
        assert_eq!(iter.by_ref().count(), MAX_ELEMENTS);
        assert_eq!(iter.remaining().len(), 4);
        assert!(iter.truncated());
    }

    #[test]
    fn golden_attribute_id_encoding() {
        let mut buffer = [0u8; 64];
        let len = encode_attribute_ranges(
            &mut buffer,
            &[
                AttributeRange::single(0x0000),
                AttributeRange::range(0x0001, 0x0004).unwrap(),
            ],
        )
        .unwrap();
        assert_eq!(
            &buffer[..len],
            &[0x35, 0x08, 0x09, 0x00, 0x00, 0x0a, 0x00, 0x01, 0x00, 0x04]
        );
    }

    #[test]
    fn round_trip_service_search_attribute_response() {
        let values = [Value::Uuid(bt_core::Uuid::Uuid16(0x1101))];
        let record_a = [
            (0x0000u16, Value::Uint(0x0001_0000)),
            (0x0001u16, Value::Sequence(&values)),
        ];
        let record_b = [(0x0000u16, Value::Uint(0x0001_0001))];
        let records: [&[(u16, Value<'_>)]; 2] = [&record_a, &record_b];
        let mut buffer = [0u8; 128];
        let len = encode_service_search_attribute_response(&mut buffer, 9, &records, &[]).unwrap();
        let (header, parameters) = parse_pdu(&buffer[..len]).unwrap();
        let Response::ServiceSearchAttribute(response) =
            parse_response(header.pdu_id, parameters).unwrap()
        else {
            panic!("wrong response type");
        };
        assert_eq!(response.records.len(), 2);
        let mut iter = response.records.iter();
        let first = iter.next().unwrap();
        assert_eq!(first.service_record_handle(), Some(0x0001_0000));
        assert_eq!(
            first
                .get(0x0001)
                .unwrap()
                .sequence()
                .unwrap()
                .next()
                .unwrap()
                .as_uuid(),
            Some(bt_core::Uuid::Uuid16(0x1101))
        );
        let second = iter.next().unwrap();
        assert_eq!(second.service_record_handle(), Some(0x0001_0001));
    }

    #[test]
    fn rejects_inconsistent_lengths() {
        let mut buffer = [0u8; 32];
        let len = encode_error_response(&mut buffer, 1, SdpError::InvalidRequestSyntax).unwrap();
        buffer[4] = buffer[4].wrapping_add(1);
        assert_eq!(parse_pdu(&buffer[..len]), Err(SdpError::InvalidPduSize));
    }

    #[test]
    fn error_response_preserves_reserved_code() {
        let mut buffer = [0u8; 32];
        let len = encode_error_response(&mut buffer, 7, SdpError::Unknown(0x1234)).unwrap();
        let (header, parameters) = parse_pdu(&buffer[..len]).unwrap();
        assert_eq!(
            parse_response(header.pdu_id, parameters),
            Ok(Response::Error(ErrorResponse {
                error: SdpError::Unknown(0x1234),
            }))
        );

        // A reserved code from a peer is preserved rather than remapped to
        // `InvalidRequestSyntax`.
        assert_eq!(
            parse_response(PDU_ERROR_RESPONSE, &[0x00, 0x42]),
            Ok(Response::Error(ErrorResponse {
                error: SdpError::Unknown(0x0042),
            }))
        );
    }

    #[test]
    fn arbitrary_bytes_do_not_panic() {
        let mut state = 0x1234_5678u32;
        let mut bytes = [0u8; 64];
        for len in 0..=bytes.len() {
            for byte in &mut bytes {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *byte = (state >> 16) as u8;
            }
            let input = &bytes[..len];
            let _ = Element::decode(input);
            let _ = Element::all(input).count();
            if let Ok((header, parameters)) = parse_pdu(input) {
                let _ = parse_request(header.pdu_id, parameters);
                let _ = parse_response(header.pdu_id, parameters);
            }
        }
    }

    #[test]
    fn accepts_more_than_sixteen_attribute_ranges() {
        let mut ranges = [AttributeRange::single(0); 32];
        for (index, range) in ranges.iter_mut().enumerate() {
            *range = AttributeRange::single(0x0100 + index as u16);
        }
        let mut buffer = [0u8; 256];
        let len = encode_service_attribute_request(&mut buffer, 1, 0, 16, &ranges, &[]).unwrap();
        let (header, parameters) = parse_pdu(&buffer[..len]).unwrap();
        let Request::ServiceAttribute(request) = parse_request(header.pdu_id, parameters).unwrap()
        else {
            panic!("wrong request type");
        };
        assert_eq!(
            request.attributes.iter().collect::<Vec<_>>(),
            ranges.to_vec()
        );
    }

    #[test]
    fn accepts_more_than_sixteen_ranges_in_a_search_attribute_request() {
        let mut ranges = [AttributeRange::single(0); 24];
        for (index, range) in ranges.iter_mut().enumerate() {
            let start = 0x0100 + 2 * index as u16;
            *range = AttributeRange::range(start, start + 1).unwrap();
        }
        let pattern = [Uuid::Uuid16(0x1101)];
        let mut buffer = [0u8; 256];
        let len =
            encode_service_search_attribute_request(&mut buffer, 1, &pattern, 16, &ranges, &[])
                .unwrap();
        let (header, parameters) = parse_pdu(&buffer[..len]).unwrap();
        let Request::ServiceSearchAttribute(request) =
            parse_request(header.pdu_id, parameters).unwrap()
        else {
            panic!("wrong request type");
        };
        assert_eq!(
            request.attributes.iter().collect::<Vec<_>>(),
            ranges.to_vec()
        );
    }

    #[test]
    fn rejects_invalid_attribute_range_entries() {
        // A sequence payload containing a non-unsigned element and an
        // unsigned element with the wrong width is still a syntax error.
        for payload in [&[0x19, 0x11, 0x01][..], &[0x08, 0x01][..]] {
            let mut parameters = [0u8; 16];
            parameters[..4].copy_from_slice(&0x0001_2345u32.to_be_bytes());
            parameters[4..6].copy_from_slice(&16u16.to_be_bytes());
            parameters[6] = 0x35;
            parameters[7] = payload.len() as u8;
            parameters[8..8 + payload.len()].copy_from_slice(payload);
            parameters[8 + payload.len()] = 0;
            let end = 9 + payload.len();
            assert_eq!(
                parse_request(PDU_SERVICE_ATTRIBUTE_REQUEST, &parameters[..end]),
                Err(SdpError::InvalidRequestSyntax)
            );
        }
    }

    #[test]
    fn rejects_out_of_range_request_limits() {
        let mut buffer = [0u8; 64];
        let pattern = [Uuid::Uuid16(0x1101)];
        let ranges = [AttributeRange::single(0)];

        assert_eq!(
            encode_service_search_request(&mut buffer, 1, &pattern, 0, &[]),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            encode_service_attribute_request(
                &mut buffer,
                1,
                0,
                MIN_MAX_ATTRIBUTE_BYTES - 1,
                &ranges,
                &[]
            ),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            encode_service_search_attribute_request(
                &mut buffer,
                1,
                &pattern,
                MIN_MAX_ATTRIBUTE_BYTES - 1,
                &ranges,
                &[]
            ),
            Err(Error::InvalidParameter)
        );

        assert!(encode_service_search_request(&mut buffer, 1, &pattern, 1, &[]).is_ok());
        assert!(
            encode_service_attribute_request(
                &mut buffer,
                1,
                0,
                MIN_MAX_ATTRIBUTE_BYTES,
                &ranges,
                &[]
            )
            .is_ok()
        );
        assert!(
            encode_service_search_attribute_request(
                &mut buffer,
                1,
                &pattern,
                MIN_MAX_ATTRIBUTE_BYTES,
                &ranges,
                &[]
            )
            .is_ok()
        );
    }

    #[test]
    fn malformed_request_element_is_invalid_syntax() {
        // A reserved data-element type descriptor (0xf8) in an otherwise
        // correctly sized service search request.
        const REQUEST: [u8; 10] = [0x02, 0x00, 0x01, 0x00, 0x05, 0xf8, 0x00, 0x00, 0x00, 0x00];

        let (header, parameters) = parse_pdu(&REQUEST).unwrap();
        assert_eq!(
            parse_request(header.pdu_id, parameters),
            Err(SdpError::InvalidRequestSyntax)
        );
    }

    #[test]
    fn trailing_malformed_search_pattern_is_invalid_syntax() {
        // A valid UUID16 followed by a reserved type descriptor (0xf8): the
        // declared sequence payload is consumed in full, so the trailing byte
        // must be rejected rather than silently dropped.
        const RESERVED: [u8; 14] = [
            0x02, 0x00, 0x01, 0x00, 0x09, 0x35, 0x04, 0x19, 0x11, 0x01, 0xf8, 0x00, 0x01, 0x00,
        ];
        // A valid UUID16 followed by a UUID16 header whose payload is missing.
        const TRUNCATED: [u8; 14] = [
            0x02, 0x00, 0x01, 0x00, 0x09, 0x35, 0x04, 0x19, 0x11, 0x01, 0x19, 0x00, 0x01, 0x00,
        ];

        for request in [&RESERVED[..], &TRUNCATED[..]] {
            let (header, parameters) = parse_pdu(request).unwrap();
            assert_eq!(
                parse_request(header.pdu_id, parameters),
                Err(SdpError::InvalidRequestSyntax)
            );
        }
    }

    #[test]
    fn trailing_malformed_attribute_list_is_invalid_syntax() {
        // A valid 16-bit attribute ID followed by a reserved type descriptor
        // (0xf8) inside the declared AttributeIDList sequence.
        const REQUEST: [u8; 18] = [
            0x04, 0x00, 0x01, 0x00, 0x0d, // header, parameter length 13
            0x00, 0x00, 0x00, 0x00, // service record handle
            0x00, 0x10, // maximum attribute byte count
            0x35, 0x04, 0x09, 0x00, 0x01, 0xf8, // sequence: uint16 ID + reserved
            0x00, // continuation state length
        ];

        let (header, parameters) = parse_pdu(&REQUEST).unwrap();
        assert_eq!(
            parse_request(header.pdu_id, parameters),
            Err(SdpError::InvalidRequestSyntax)
        );
    }

    #[test]
    fn attribute_byte_count_below_two_is_rejected() {
        assert_eq!(
            attribute_region(&[0x00, 0x00]),
            Err(SdpError::InvalidPduSize)
        );
        assert_eq!(
            attribute_region(&[0x00, 0x01, 0x00]),
            Err(SdpError::InvalidPduSize)
        );
        assert_eq!(
            attribute_region(&[0x00, 0x02, 0x00, 0x00]),
            Ok(&[0x00, 0x00][..])
        );
    }

    #[test]
    fn missing_request_parameter_body_is_invalid_pdu_size() {
        assert_eq!(
            parse_request(PDU_SERVICE_SEARCH_REQUEST, &[]),
            Err(SdpError::InvalidPduSize)
        );
    }

    #[test]
    fn truncated_request_parameter_keeps_pdu_size_error() {
        // A valid pattern sequence and max-record count would need two more
        // parameter bytes; their absence is a length inconsistency.
        const REQUEST: [u8; 10] = [0x02, 0x00, 0x01, 0x00, 0x05, 0x35, 0x03, 0x19, 0x11, 0x01];

        let (header, parameters) = parse_pdu(&REQUEST).unwrap();
        assert_eq!(
            parse_request(header.pdu_id, parameters),
            Err(SdpError::InvalidPduSize)
        );
    }

    /// Captured from a Bose speaker whose SDP server truncated the attribute
    /// list to fit its L2CAP MTU while leaving the enclosing SEQUENCE lengths
    /// pointing past the included bytes. The byte count is authoritative.
    #[test]
    fn truncated_search_attribute_response_keeps_complete_attributes() {
        const RESPONSE: [u8; 81] = [
            0x07, 0x00, 0x01, 0x00, 0x4c, 0x00, 0x47, 0x36, 0x00, 0x48, 0x36, 0x00, 0x45, 0x09,
            0x00, 0x01, 0x35, 0x03, 0x19, 0x11, 0x0c, 0x09, 0x00, 0x04, 0x35, 0x10, 0x35, 0x06,
            0x19, 0x01, 0x00, 0x09, 0x00, 0x17, 0x35, 0x06, 0x19, 0x00, 0x17, 0x09, 0x01, 0x04,
            0x09, 0x00, 0x0d, 0x35, 0x10, 0x35, 0x06, 0x19, 0x01, 0x00, 0x09, 0x00, 0x1b, 0x35,
            0x06, 0x19, 0x00, 0x17, 0x09, 0x01, 0x04, 0x09, 0x00, 0x09, 0x35, 0x08, 0x35, 0x06,
            0x19, 0x11, 0x0e, 0x09, 0x01, 0x06, 0x09, 0x03, 0x02, 0x00, 0x04,
        ];

        let (header, parameters) = parse_pdu(&RESPONSE).unwrap();
        assert_eq!(header.pdu_id, PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE);
        let Response::ServiceSearchAttribute(response) =
            parse_response(header.pdu_id, parameters).unwrap()
        else {
            panic!("wrong response type");
        };
        assert_eq!(response.continuation, &[0x00, 0x04]);

        let records: Vec<_> = response.records.iter().collect();
        assert_eq!(records.len(), 1);
        let record = records[0];
        for id in [0x0001, 0x0004, 0x000d, 0x0009] {
            assert!(record.get(id).is_some(), "attribute {id:#06x} was dropped");
        }
        // The response ends inside the 0x0302 attribute, so it is not usable.
        assert!(record.get(0x0302).is_none());
    }
}
