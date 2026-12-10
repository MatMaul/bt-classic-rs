//! SDP server: static service records, matching, and continuation.
//!
//! The server database is a [`ServiceSet`](super::ServiceSet) supplied through
//! [`crate::HostConfig`]. The set is validated when the stack is created.
//! Requests are processed synchronously into the caller's bounded buffer.

use crate::collections::Vec;

use crate::addr::ConnHandle;

use super::Uuid;
use super::element::Value;
use super::error::SdpError;
use super::pdu::{self, AttributeRange, HEADER_LEN, MAX_ATTRIBUTE_RANGES, MAX_SERVICE_UUIDS};
use super::service::Service;

/// The L2CAP PSM used by SDP.
pub const SDP_PSM: u16 = 0x0001;
/// The standard L2CAP PSM used by RFCOMM.
pub const RFCOMM_PSM: u16 = 0x0003;

/// ServiceRecordHandle attribute ID.
pub const SERVICE_RECORD_HANDLE: u16 = 0x0000;
/// ServiceClassIDList attribute ID.
pub const SERVICE_CLASS_ID_LIST: u16 = 0x0001;
/// ServiceRecordState attribute ID.
pub const SERVICE_RECORD_STATE: u16 = 0x0002;
/// ServiceID attribute ID.
pub const SERVICE_ID: u16 = 0x0003;
/// ProtocolDescriptorList attribute ID.
pub const PROTOCOL_DESCRIPTOR_LIST: u16 = 0x0004;
/// BrowseGroupList attribute ID.
pub const BROWSE_GROUP_LIST: u16 = 0x0005;
/// LanguageBaseAttributeIDList attribute ID.
pub const LANGUAGE_BASE_ATTRIBUTE_ID_LIST: u16 = 0x0006;
/// ServiceInfoTimeToLive attribute ID.
pub const SERVICE_INFO_TIME_TO_LIVE: u16 = 0x0007;
/// ServiceAvailability attribute ID.
pub const SERVICE_AVAILABILITY: u16 = 0x0008;
/// BluetoothProfileDescriptorList attribute ID.
pub const BLUETOOTH_PROFILE_DESCRIPTOR_LIST: u16 = 0x0009;
/// DocumentationURL attribute ID.
pub const DOCUMENTATION_URL: u16 = 0x000a;
/// ClientExecutableURL attribute ID.
pub const CLIENT_EXECUTABLE_URL: u16 = 0x000b;
/// IconURL attribute ID.
pub const ICON_URL: u16 = 0x000c;
/// AdditionalProtocolDescriptorLists attribute ID.
pub const ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST: u16 = 0x000d;

/// ServiceName attribute ID (base language offset zero).
pub const SERVICE_NAME: u16 = 0x0100;
/// ProviderName attribute ID (base language offset zero).
pub const PROVIDER_NAME: u16 = 0x0102;

/// Language code for English (`en`) in a `LanguageBaseAttributeIDList`.
pub const LANGUAGE_ENGLISH: u16 = 0x656e;
/// Encoding code for UTF-8 in a `LanguageBaseAttributeIDList`.
pub const ENCODING_UTF8: u16 = 0x006a;

/// `GoepL2capPsm` attribute ID shared by OBEX-based profiles.
pub const GOEP_L2CAP_PSM: u16 = 0x0200;
/// `SupportedFeatures` attribute ID shared by A2DP, AVRCP, and HFP.
pub const SUPPORTED_FEATURES: u16 = 0x0311;

/// A service attribute in the static database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attribute {
    /// Attribute ID.
    pub id: u16,
    /// Attribute value.
    pub value: Value<'static>,
}

impl Attribute {
    /// Creates a service attribute. Usable in `static` initializers.
    #[must_use]
    pub const fn new(id: u16, value: Value<'static>) -> Self {
        Self { id, value }
    }
}

/// A service record in the static database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceRecord {
    /// Unique record handle.
    pub handle: u32,
    /// Attributes in strictly ascending ID order.
    pub attributes: &'static [Attribute],
}

impl ServiceRecord {
    /// Creates a service record. Usable in `static` initializers.
    #[must_use]
    pub const fn new(handle: u32, attributes: &'static [Attribute]) -> Self {
        Self { handle, attributes }
    }

    /// Returns an attribute by ID.
    pub fn attribute(&self, id: u16) -> Option<&'static Attribute> {
        self.attributes.iter().find(|attribute| attribute.id == id)
    }

    /// Iterates over the UUIDs in `ServiceClassIDList`.
    pub fn service_class_ids(&self) -> impl Iterator<Item = Uuid> + '_ {
        self.attribute(SERVICE_CLASS_ID_LIST)
            .and_then(|attribute| match attribute.value {
                Value::Sequence(values) => Some(values.iter()),
                _ => None,
            })
            .into_iter()
            .flatten()
            .filter_map(|value| match value {
                Value::Uuid(uuid) => Some(*uuid),
                _ => None,
            })
    }

    fn matches(&self, pattern: &[Uuid]) -> bool {
        if pattern.is_empty() {
            return false;
        }
        pattern.iter().all(|wanted| {
            self.attributes
                .iter()
                .any(|attribute| value_contains_uuid(attribute.value, *wanted))
        })
    }
}

/// Returns whether `value` contains `wanted` in any nested sequence.
///
/// Service search patterns are matched against every UUID in a service
/// record, not only `ServiceClassIDList`. In particular, AVCTP peers search
/// for the AVCTP protocol UUID, which lives in the protocol descriptor lists.
fn value_contains_uuid(value: Value<'_>, wanted: Uuid) -> bool {
    match value {
        Value::Uuid(uuid) => uuid.matches(wanted),
        Value::Sequence(values) | Value::Alternative(values) => values
            .iter()
            .any(|value| value_contains_uuid(*value, wanted)),
        _ => false,
    }
}

/// Validates one service record at compile time.
///
/// This is the `const`-evaluable counterpart of [`validate_records`]. The
/// `sdp_record!` macro invokes it so a malformed record fails to compile
/// instead of failing when the stack starts. It is public only so the exported
/// macro can reach it; do not call it directly.
///
/// Unlike [`validate_record`], it also requires an explicit
/// `ServiceRecordHandle` attribute: every macro-generated record carries one,
/// and a compiled record has no runtime point at which to synthesize it.
#[doc(hidden)]
pub const fn const_validate(record: &ServiceRecord) {
    let mut index = 0;
    let mut previous: Option<u16> = None;
    let mut handle_seen = false;
    let mut class_list_seen = false;
    while index < record.attributes.len() {
        let attribute = &record.attributes[index];
        if let Some(previous) = previous
            && attribute.id <= previous
        {
            panic!("SDP service record attributes must be in strictly ascending ID order");
        }
        previous = Some(attribute.id);

        if attribute.id == SERVICE_RECORD_HANDLE {
            handle_seen = true;
            match attribute.value {
                Value::Uint(value) if value == record.handle as u64 => {}
                _ => panic!("SDP ServiceRecordHandle attribute must match the record handle"),
            }
        }

        if attribute.id == SERVICE_CLASS_ID_LIST {
            class_list_seen = true;
            match attribute.value {
                Value::Sequence(values) => {
                    if values.is_empty() {
                        panic!("SDP ServiceClassIDList must not be empty");
                    }
                    let mut value_index = 0;
                    while value_index < values.len() {
                        if !matches!(values[value_index], Value::Uuid(_)) {
                            panic!("SDP ServiceClassIDList must contain only UUIDs");
                        }
                        value_index += 1;
                    }
                }
                _ => panic!("SDP ServiceClassIDList must be a sequence"),
            }
        }
        index += 1;
    }
    if !handle_seen {
        panic!("SDP service record must contain a ServiceRecordHandle attribute");
    }
    if !class_list_seen {
        panic!("SDP service record must contain a ServiceClassIDList attribute");
    }
}

/// Validates one service record.
///
/// This is the per-record part of [`validate_records`]. It is also used by the
/// service registry, which stores records behind [`Service`] wrappers.
///
/// A record must contain a non-empty `ServiceClassIDList` of UUIDs, as required
/// by SDP §5.1 and §5.1.2. `ServiceRecordHandle` is checked against
/// [`ServiceRecord::handle`] when present; a record that omits the attribute is
/// still accepted because the server synthesizes the final attribute from
/// `handle` when it serves the record.
pub fn validate_record(record: &ServiceRecord) -> Result<(), SdpError> {
    let mut previous_id = None;
    let mut class_list_seen = false;
    for attribute in record.attributes {
        if let Some(previous) = previous_id
            && attribute.id <= previous
        {
            return Err(SdpError::InvalidRequestSyntax);
        }
        previous_id = Some(attribute.id);

        if attribute.id == SERVICE_RECORD_HANDLE {
            match attribute.value {
                Value::Uint(value) if value == u64::from(record.handle) => {}
                _ => return Err(SdpError::InvalidServiceRecordHandle),
            }
        }

        if attribute.id == SERVICE_CLASS_ID_LIST {
            class_list_seen = true;
            let Value::Sequence(values) = attribute.value else {
                return Err(SdpError::InvalidRequestSyntax);
            };
            if values.is_empty() {
                return Err(SdpError::InvalidRequestSyntax);
            }
            if !values.iter().all(|value| matches!(value, Value::Uuid(_))) {
                return Err(SdpError::InvalidRequestSyntax);
            }
        }
    }
    if !class_list_seen {
        return Err(SdpError::InvalidRequestSyntax);
    }
    Ok(())
}

/// Validates a static service database.
///
/// The check enforces unique record handles, strictly ascending unique
/// attribute IDs, and a present, non-empty, UUID-only `ServiceClassIDList`.
pub fn validate_records(records: &[ServiceRecord]) -> Result<(), SdpError> {
    for (index, record) in records.iter().enumerate() {
        for (other_index, other) in records.iter().enumerate() {
            if other_index != index && other.handle == record.handle {
                return Err(SdpError::InvalidServiceRecordHandle);
            }
        }
        validate_record(record)?;
    }
    Ok(())
}

/// A server transaction retained across continuation requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestKind {
    Search,
    Attribute,
    SearchAttribute,
}

#[derive(Clone)]
struct Transaction {
    cid: super::ChannelId,
    kind: RequestKind,
    token: [u8; 2],
    pattern: Vec<Uuid, MAX_SERVICE_UUIDS>,
    ranges: Vec<AttributeRange, MAX_ATTRIBUTE_RANGES>,
    record_handle: u32,
    total_matches: u16,
    db_cursor: usize,
    attr_cursor: usize,
    returned: u16,
    /// Whether this transaction is a continuation of an earlier request.
    continued: bool,
    /// Whether records may be split between response chunks.
    splitting: bool,
}

impl Transaction {
    fn new(cid: super::ChannelId) -> Self {
        Self {
            cid,
            kind: RequestKind::Search,
            token: [0; 2],
            pattern: Vec::new(),
            ranges: Vec::new(),
            record_handle: 0,
            total_matches: 0,
            db_cursor: 0,
            attr_cursor: 0,
            returned: 0,
            continued: false,
            splitting: false,
        }
    }
}

/// The bounded SDP server state.
pub(crate) struct ServerState<const MAX_CHANNELS: usize> {
    transactions: Vec<Transaction, MAX_CHANNELS>,
    next_token: u16,
    protocol_errors: u32,
}

impl<const MAX_CHANNELS: usize> ServerState<MAX_CHANNELS> {
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self {
            transactions: Vec::new(),
            next_token: 1,
            protocol_errors: 0,
        }
    }

    #[must_use]
    pub(crate) const fn protocol_errors(&self) -> u32 {
        self.protocol_errors
    }

    pub(crate) fn remove_channel(&mut self, cid: super::ChannelId) {
        let mut kept = Vec::new();
        for transaction in &self.transactions {
            if transaction.cid != cid {
                let _ = kept.push(transaction.clone());
            }
        }
        self.transactions = kept;
    }

    /// Processes one SDP PDU and writes a response into `out`.
    ///
    /// Returns the response length, or zero when the PDU must be dropped.
    #[must_use]
    pub(crate) fn handle_pdu(
        &mut self,
        _handle: ConnHandle,
        cid: super::ChannelId,
        pdu: &[u8],
        records: &[Service],
        remote_mtu: u16,
        out: &mut [u8],
    ) -> usize {
        let Ok((header, parameters)) = pdu::parse_pdu(pdu) else {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            if pdu.len() >= HEADER_LEN {
                let transaction_id = u16::from_be_bytes([pdu[1], pdu[2]]);
                return self.error_response(transaction_id, SdpError::InvalidPduSize, out);
            }
            return 0;
        };

        let request = match pdu::parse_request(header.pdu_id, parameters) {
            Ok(request) => request,
            Err(error) => {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                return self.error_response(header.transaction_id, error, out);
            }
        };

        let mtu = usize::from(remote_mtu).min(out.len());
        if mtu < HEADER_LEN + 4 {
            return self.error_response(
                header.transaction_id,
                SdpError::InsufficientResources,
                out,
            );
        }

        match self.handle_request(cid, request, records, mtu, out) {
            Ok(length) => {
                if length >= HEADER_LEN {
                    out[1..3].copy_from_slice(&header.transaction_id.to_be_bytes());
                }
                length
            }
            Err(error) => {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                self.error_response(header.transaction_id, error, out)
            }
        }
    }

    fn handle_request(
        &mut self,
        cid: super::ChannelId,
        request: pdu::Request<'_>,
        records: &[Service],
        mtu: usize,
        out: &mut [u8],
    ) -> Result<usize, SdpError> {
        match request {
            pdu::Request::ServiceSearch(request) => {
                let mut transaction = self.begin(
                    cid,
                    RequestKind::Search,
                    request.continuation,
                    |transaction| {
                        transaction.pattern.clear();
                        for uuid in request.pattern.iter() {
                            transaction
                                .pattern
                                .push(uuid)
                                .map_err(|_| SdpError::InsufficientResources)?;
                        }
                        let total = records
                            .iter()
                            .filter(|record| record.matches(&transaction.pattern))
                            .count();
                        transaction.total_matches = u16::try_from(total)
                            .unwrap_or(u16::MAX)
                            .min(request.max_records);
                        Ok(())
                    },
                )?;
                self.write_search_response(&mut transaction, records, mtu, out)
            }
            pdu::Request::ServiceAttribute(request) => {
                if records
                    .iter()
                    .all(|record| record.handle != request.record_handle)
                {
                    return Err(SdpError::InvalidServiceRecordHandle);
                }
                let mut transaction = self.begin(
                    cid,
                    RequestKind::Attribute,
                    request.continuation,
                    |transaction| {
                        transaction.record_handle = request.record_handle;
                        transaction.ranges.clear();
                        for range in request.attributes.iter() {
                            transaction
                                .ranges
                                .push(range)
                                .map_err(|_| SdpError::InsufficientResources)?;
                        }
                        Ok(())
                    },
                )?;
                self.write_attribute_response(
                    &mut transaction,
                    records,
                    request.max_bytes,
                    mtu,
                    out,
                )
            }
            pdu::Request::ServiceSearchAttribute(request) => {
                let mut transaction = self.begin(
                    cid,
                    RequestKind::SearchAttribute,
                    request.continuation,
                    |transaction| {
                        transaction.pattern.clear();
                        for uuid in request.pattern.iter() {
                            transaction
                                .pattern
                                .push(uuid)
                                .map_err(|_| SdpError::InsufficientResources)?;
                        }
                        transaction.ranges.clear();
                        for range in request.attributes.iter() {
                            transaction
                                .ranges
                                .push(range)
                                .map_err(|_| SdpError::InsufficientResources)?;
                        }
                        let total = records
                            .iter()
                            .filter(|record| record.matches(&transaction.pattern))
                            .count();
                        transaction.total_matches = u16::try_from(total).unwrap_or(u16::MAX);
                        Ok(())
                    },
                )?;
                self.write_search_attribute_response(
                    &mut transaction,
                    records,
                    request.max_bytes,
                    mtu,
                    out,
                )
            }
        }
    }

    fn begin<F>(
        &mut self,
        cid: super::ChannelId,
        kind: RequestKind,
        continuation: &[u8],
        configure: F,
    ) -> Result<Transaction, SdpError>
    where
        F: FnOnce(&mut Transaction) -> Result<(), SdpError>,
    {
        if continuation.is_empty() {
            self.remove_channel(cid);
            let mut transaction = Transaction::new(cid);
            transaction.kind = kind;
            configure(&mut transaction)?;
            Ok(transaction)
        } else {
            if continuation.len() != 2 {
                return Err(SdpError::InvalidContinuationState);
            }
            let mut transaction = self
                .transactions
                .iter()
                .find(|transaction| transaction.cid == cid)
                .cloned()
                .ok_or(SdpError::InvalidContinuationState)?;
            if transaction.kind != kind || transaction.token != [continuation[0], continuation[1]] {
                return Err(SdpError::InvalidContinuationState);
            }
            transaction.continued = true;
            Ok(transaction)
        }
    }

    fn commit(&mut self, transaction: &Transaction, more: bool) -> [u8; 2] {
        self.remove_channel(transaction.cid);
        if !more {
            return [0; 2];
        }
        let token = self.next_token.to_be_bytes();
        self.next_token = self.next_token.wrapping_add(1);
        let mut stored = transaction.clone();
        stored.token = token;
        let _ = self.transactions.push(stored);
        token
    }

    fn write_search_response(
        &mut self,
        transaction: &mut Transaction,
        records: &[Service],
        mtu: usize,
        out: &mut [u8],
    ) -> Result<usize, SdpError> {
        let reserved = HEADER_LEN + 4 + 3;
        if mtu < reserved {
            return Err(SdpError::InsufficientResources);
        }
        let mut offset = HEADER_LEN + 4;
        let limit = mtu.saturating_sub(3);
        let mut current = 0u16;

        let mut index = transaction.db_cursor;
        while index < records.len() {
            let record = &records[index];
            index += 1;
            if !record.matches(&transaction.pattern) {
                continue;
            }
            if transaction.returned >= transaction.total_matches {
                break;
            }
            if offset + 4 > limit {
                break;
            }
            out[offset..offset + 4].copy_from_slice(&record.handle.to_be_bytes());
            offset += 4;
            transaction.returned += 1;
            transaction.db_cursor = index;
            current += 1;
        }

        let more = transaction.returned < transaction.total_matches;
        let token = self.commit(transaction, more);
        if more {
            out[offset] = 2;
            out[offset + 1..offset + 3].copy_from_slice(&token);
            offset += 3;
        } else {
            out[offset] = 0;
            offset += 1;
        }

        out[HEADER_LEN..HEADER_LEN + 2].copy_from_slice(&transaction.total_matches.to_be_bytes());
        out[HEADER_LEN + 2..HEADER_LEN + 4].copy_from_slice(&current.to_be_bytes());
        let parameter_length =
            u16::try_from(offset - HEADER_LEN).map_err(|_| SdpError::InsufficientResources)?;
        out[0] = pdu::PDU_SERVICE_SEARCH_RESPONSE;
        out[3..5].copy_from_slice(&parameter_length.to_be_bytes());
        Ok(offset)
    }

    fn write_attribute_response(
        &mut self,
        transaction: &mut Transaction,
        records: &[Service],
        requested_max: u16,
        mtu: usize,
        out: &mut [u8],
    ) -> Result<usize, SdpError> {
        let record = records
            .iter()
            .find(|record| record.handle == transaction.record_handle)
            .ok_or(SdpError::InvalidServiceRecordHandle)?;
        let fixed = HEADER_LEN + 2 + 3;
        if mtu < fixed {
            return Err(SdpError::InsufficientResources);
        }
        let max_list = usize::from(requested_max).min(mtu - fixed);
        if max_list < 2 {
            return Err(SdpError::InsufficientResources);
        }

        let total = count_selected(record, &transaction.ranges, 0);
        let cursor = transaction.attr_cursor;
        if cursor > total {
            return Err(SdpError::InvalidContinuationState);
        }

        let mut payload = 0usize;
        let mut end = cursor;
        let selected = selected_attributes(record, &transaction.ranges, cursor);
        for (id, value) in selected {
            let needed = pdu::attribute_pair_len(id, &value);
            let header = pdu::sequence_header_len(payload + needed);
            if header + payload + needed > max_list {
                break;
            }
            payload += needed;
            end += 1;
        }
        if end == cursor && cursor < total {
            return Err(SdpError::InsufficientResources);
        }

        let header = pdu::write_sequence_header(&mut out[HEADER_LEN + 2..], payload, false)
            .map_err(|_| SdpError::InsufficientResources)?;
        let mut offset = HEADER_LEN + 2 + header;
        let mut selected = selected_attributes(record, &transaction.ranges, cursor);
        for _ in cursor..end {
            let (id, value) = selected.next().ok_or(SdpError::InvalidContinuationState)?;
            offset += pdu::write_attribute_pair(&mut out[offset..], id, &value)
                .map_err(|_| SdpError::InsufficientResources)?;
        }
        let list_len = offset - (HEADER_LEN + 2);
        transaction.attr_cursor = end;

        let more = end < total;
        let token = self.commit(transaction, more);
        if more {
            if offset + 3 > mtu {
                return Err(SdpError::InsufficientResources);
            }
            out[offset] = 2;
            out[offset + 1..offset + 3].copy_from_slice(&token);
            offset += 3;
        } else {
            out[offset] = 0;
            offset += 1;
        }

        let list_len = u16::try_from(list_len).map_err(|_| SdpError::InsufficientResources)?;
        out[HEADER_LEN..HEADER_LEN + 2].copy_from_slice(&list_len.to_be_bytes());
        let parameter_length =
            u16::try_from(offset - HEADER_LEN).map_err(|_| SdpError::InsufficientResources)?;
        out[0] = pdu::PDU_SERVICE_ATTRIBUTE_RESPONSE;
        out[3..5].copy_from_slice(&parameter_length.to_be_bytes());
        Ok(offset)
    }

    fn write_search_attribute_response(
        &mut self,
        transaction: &mut Transaction,
        records: &[Service],
        requested_max: u16,
        mtu: usize,
        out: &mut [u8],
    ) -> Result<usize, SdpError> {
        if !transaction.continued {
            transaction.splitting = !whole_record_fits(records, transaction, requested_max, mtu);
        }
        if transaction.splitting {
            self.write_search_attribute_response_split(
                transaction,
                records,
                requested_max,
                mtu,
                out,
            )
        } else {
            self.write_search_attribute_response_whole(
                transaction,
                records,
                requested_max,
                mtu,
                out,
            )
        }
    }

    /// Writes whole attribute lists per response.
    ///
    /// This is the traditional SDP shape: every response carries its own outer
    /// sequence header whose length covers exactly this chunk. Our own client
    /// parses that form, so it is used whenever a complete record fits in the
    /// response.
    fn write_search_attribute_response_whole(
        &mut self,
        transaction: &mut Transaction,
        records: &[Service],
        requested_max: u16,
        mtu: usize,
        out: &mut [u8],
    ) -> Result<usize, SdpError> {
        let fixed = HEADER_LEN + 2 + 3;
        if mtu < fixed + 1 {
            return Err(SdpError::InsufficientResources);
        }
        let max_lists = usize::from(requested_max).min(mtu - fixed);
        if max_lists < 3 {
            return Err(SdpError::InsufficientResources);
        }
        let limit = (HEADER_LEN + 2 + max_lists).min(mtu.saturating_sub(3));
        let payload_start = HEADER_LEN + 2 + 3;
        let mut offset = payload_start;
        let mut index = transaction.db_cursor;
        let mut written_records = 0usize;

        while index < records.len() {
            let record = &records[index];
            index += 1;
            if !record.matches(&transaction.pattern) {
                continue;
            }
            let payload: usize = selected_attributes(record, &transaction.ranges, 0)
                .map(|(id, value)| pdu::attribute_pair_len(id, &value))
                .sum();
            if payload == 0 {
                continue;
            }
            let record_len = pdu::sequence_header_len(payload) + payload;
            if offset + record_len > limit {
                if written_records == 0 {
                    return Err(SdpError::InsufficientResources);
                }
                break;
            }
            let header = pdu::write_sequence_header(&mut out[offset..], payload, false)
                .map_err(|_| SdpError::InsufficientResources)?;
            offset += header;
            for (id, value) in selected_attributes(record, &transaction.ranges, 0) {
                offset += pdu::write_attribute_pair(&mut out[offset..], id, &value)
                    .map_err(|_| SdpError::InsufficientResources)?;
            }
            transaction.db_cursor = index;
            written_records += 1;
        }

        let more = next_matching_record(
            records,
            &transaction.pattern,
            &transaction.ranges,
            transaction.db_cursor,
        )
        .is_some();
        let token = self.commit(transaction, more);

        let payload =
            u16::try_from(offset - payload_start).map_err(|_| SdpError::InsufficientResources)?;
        out[HEADER_LEN + 2] = 0x36; // sequence, 16-bit length
        out[HEADER_LEN + 3..HEADER_LEN + 5].copy_from_slice(&payload.to_be_bytes());
        let list_len = 3 + payload;

        if more {
            if offset + 3 > mtu {
                return Err(SdpError::InsufficientResources);
            }
            out[offset] = 2;
            out[offset + 1..offset + 3].copy_from_slice(&token);
            offset += 3;
        } else {
            out[offset] = 0;
            offset += 1;
        }

        out[HEADER_LEN..HEADER_LEN + 2].copy_from_slice(&list_len.to_be_bytes());
        let parameter_length =
            u16::try_from(offset - HEADER_LEN).map_err(|_| SdpError::InsufficientResources)?;
        out[0] = pdu::PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE;
        out[3..5].copy_from_slice(&parameter_length.to_be_bytes());
        Ok(offset)
    }

    /// Writes attribute lists incrementally, splitting a record between
    /// responses when even one whole record does not fit.
    ///
    /// The first response's outer sequence length covers every record across
    /// all continuations, and continuation responses append raw list bytes
    /// without another outer header. This is the shape Zephyr's SDP client
    /// reassembles.
    fn write_search_attribute_response_split(
        &mut self,
        transaction: &mut Transaction,
        records: &[Service],
        requested_max: u16,
        mtu: usize,
        out: &mut [u8],
    ) -> Result<usize, SdpError> {
        let base = HEADER_LEN + 2;
        let first = !transaction.continued;
        // A Service Search Attribute response starts with a single data-element
        // sequence that spans every record. Only the first PDU carries that
        // header; continuation PDUs append more attribute lists to it.
        let outer_header = if first { 3 } else { 0 };

        if mtu < base + outer_header + 1 {
            return Err(SdpError::InsufficientResources);
        }
        let max_list_bytes = usize::from(requested_max).min(mtu - base);
        if max_list_bytes < outer_header + 1 {
            return Err(SdpError::InsufficientResources);
        }
        let hard_limit = base + max_list_bytes;
        let payload_start = base + outer_header;

        if first {
            let total = search_attribute_payload_len(records, transaction);
            let total = u16::try_from(total).map_err(|_| SdpError::InsufficientResources)?;
            out[base] = 0x36; // sequence, 16-bit length
            out[base + 1..base + 3].copy_from_slice(&total.to_be_bytes());
        }

        let start_db_cursor = transaction.db_cursor;
        let start_attr_cursor = transaction.attr_cursor;

        // Leave room for the one-byte empty continuation state. If the response
        // turns out to need a continuation token, retry with room for its two
        // extra bytes so the split can still be represented.
        let mut limit = hard_limit.saturating_sub(1);
        let (mut offset, mut more) =
            write_search_attribute_lists(transaction, records, out, payload_start, limit)?;
        if more && offset + 3 > hard_limit {
            let tighter = hard_limit.saturating_sub(3);
            if tighter < payload_start {
                return Err(SdpError::InsufficientResources);
            }
            transaction.db_cursor = start_db_cursor;
            transaction.attr_cursor = start_attr_cursor;
            limit = tighter;
            (offset, more) =
                write_search_attribute_lists(transaction, records, out, payload_start, limit)?;
        }
        if more && offset == payload_start {
            return Err(SdpError::InsufficientResources);
        }

        let list_len = u16::try_from(offset - base).map_err(|_| SdpError::InsufficientResources)?;
        let token = self.commit(transaction, more);

        if more {
            if offset + 3 > hard_limit {
                return Err(SdpError::InsufficientResources);
            }
            out[offset] = 2;
            out[offset + 1..offset + 3].copy_from_slice(&token);
            offset += 3;
        } else {
            if offset + 1 > hard_limit {
                return Err(SdpError::InsufficientResources);
            }
            out[offset] = 0;
            offset += 1;
        }

        out[HEADER_LEN..HEADER_LEN + 2].copy_from_slice(&list_len.to_be_bytes());
        let parameter_length =
            u16::try_from(offset - HEADER_LEN).map_err(|_| SdpError::InsufficientResources)?;
        out[0] = pdu::PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE;
        out[3..5].copy_from_slice(&parameter_length.to_be_bytes());
        Ok(offset)
    }

    fn error_response(&self, transaction_id: u16, error: SdpError, out: &mut [u8]) -> usize {
        if !error.is_protocol_error() {
            return 0;
        }
        pdu::encode_error_response(out, transaction_id, error, &[]).unwrap_or(0)
    }
}

fn count_selected(record: &ServiceRecord, ranges: &[AttributeRange], skip: usize) -> usize {
    selected_attributes(record, ranges, skip).count()
}

fn selected_attributes<'a>(
    record: &'a ServiceRecord,
    ranges: &'a [AttributeRange],
    skip: usize,
) -> SelectedAttributes<'a> {
    SelectedAttributes::new(record, ranges, skip)
}

struct SelectedAttributes<'a> {
    record: &'a ServiceRecord,
    ranges: &'a [AttributeRange],
    synthesize_handle: bool,
    index: usize,
    skip: usize,
}

impl<'a> SelectedAttributes<'a> {
    fn new(record: &'a ServiceRecord, ranges: &'a [AttributeRange], skip: usize) -> Self {
        let synthesize_handle = record.attribute(SERVICE_RECORD_HANDLE).is_none()
            && ranges
                .iter()
                .any(|range| range.contains(SERVICE_RECORD_HANDLE));
        Self {
            record,
            ranges,
            synthesize_handle,
            index: 0,
            skip,
        }
    }
}

impl Iterator for SelectedAttributes<'_> {
    type Item = (u16, Value<'static>);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let item = if self.synthesize_handle {
                self.synthesize_handle = false;
                Some((
                    SERVICE_RECORD_HANDLE,
                    Value::Uint(u64::from(self.record.handle)),
                ))
            } else if self.index < self.record.attributes.len() {
                let attribute = self.record.attributes[self.index];
                self.index += 1;
                Some((attribute.id, attribute.value))
            } else {
                None
            }?;

            if !self.ranges.iter().any(|range| range.contains(item.0)) {
                continue;
            }
            if self.skip > 0 {
                self.skip -= 1;
                continue;
            }
            return Some(item);
        }
    }
}

/// Returns whether the first matching record fits completely in one response,
/// leaving room for the outer sequence header and a continuation token.
fn whole_record_fits(
    records: &[Service],
    transaction: &Transaction,
    requested_max: u16,
    mtu: usize,
) -> bool {
    let fixed = HEADER_LEN + 2 + 3;
    if mtu < fixed + 1 {
        return false;
    }
    let max_lists = usize::from(requested_max).min(mtu - fixed);
    if max_lists < 3 {
        return false;
    }
    let limit = (HEADER_LEN + 2 + max_lists).min(mtu.saturating_sub(3));
    let room = limit.saturating_sub(HEADER_LEN + 2 + 3);

    records
        .iter()
        .filter(|record| record.matches(&transaction.pattern))
        .find_map(|record| {
            let payload: usize = selected_attributes(record, &transaction.ranges, 0)
                .map(|(id, value)| pdu::attribute_pair_len(id, &value))
                .sum();
            (payload > 0).then(|| pdu::sequence_header_len(payload) + payload)
        })
        .is_some_and(|record_len| record_len <= room)
}

fn next_matching_record(
    records: &[Service],
    pattern: &[Uuid],
    ranges: &[AttributeRange],
    start: usize,
) -> Option<usize> {
    records
        .iter()
        .enumerate()
        .skip(start)
        .find(|(_, record)| record.matches(pattern) && count_selected(record, ranges, 0) > 0)
        .map(|(index, _)| index)
}

/// Returns the total encoded size of every matching record's attribute list,
/// including the per-record sequence headers. This is the length advertised by
/// the outer sequence header of a Service Search Attribute response.
fn search_attribute_payload_len(records: &[Service], transaction: &Transaction) -> usize {
    records
        .iter()
        .filter(|record| record.matches(&transaction.pattern))
        .map(|record| {
            let payload: usize = selected_attributes(record, &transaction.ranges, 0)
                .map(|(id, value)| pdu::attribute_pair_len(id, &value))
                .sum();
            if payload == 0 {
                0
            } else {
                pdu::sequence_header_len(payload) + payload
            }
        })
        .sum()
}

/// Writes as many complete attribute pairs as fit in `out[..limit]`, splitting
/// a record between chunks when necessary.
///
/// A record's sequence header is written only when its first attribute pair
/// follows, and its declared length covers the whole record. Continuation
/// chunks therefore append pairs directly to the sequence advertised by the
/// first chunk.
fn write_search_attribute_lists(
    transaction: &mut Transaction,
    records: &[Service],
    out: &mut [u8],
    start: usize,
    limit: usize,
) -> Result<(usize, bool), SdpError> {
    let mut offset = start;
    let mut index = transaction.db_cursor;
    let mut skip = transaction.attr_cursor;

    while index < records.len() {
        let record = &records[index];
        if !record.matches(&transaction.pattern) {
            index += 1;
            skip = 0;
            continue;
        }

        let total = count_selected(record, &transaction.ranges, 0);
        if skip > total {
            return Err(SdpError::InvalidContinuationState);
        }
        if skip == total {
            index += 1;
            skip = 0;
            continue;
        }

        let payload: usize = selected_attributes(record, &transaction.ranges, 0)
            .map(|(id, value)| pdu::attribute_pair_len(id, &value))
            .sum();

        if skip == 0 {
            let first = selected_attributes(record, &transaction.ranges, 0)
                .next()
                .map(|(id, value)| pdu::attribute_pair_len(id, &value))
                .ok_or(SdpError::InvalidContinuationState)?;
            let header = pdu::sequence_header_len(payload);
            if offset + header + first > limit {
                break;
            }
            offset += pdu::write_sequence_header(&mut out[offset..], payload, false)
                .map_err(|_| SdpError::InsufficientResources)?;
        }

        let mut selected = selected_attributes(record, &transaction.ranges, skip);
        let mut position = skip;
        while position < total {
            let (id, value) = selected.next().ok_or(SdpError::InvalidContinuationState)?;
            let needed = pdu::attribute_pair_len(id, &value);
            if offset + needed > limit {
                break;
            }
            offset += pdu::write_attribute_pair(&mut out[offset..], id, &value)
                .map_err(|_| SdpError::InsufficientResources)?;
            position += 1;
        }

        if position < total {
            transaction.db_cursor = index;
            transaction.attr_cursor = position;
            return Ok((offset, true));
        }

        index += 1;
        skip = 0;
        transaction.db_cursor = index;
        transaction.attr_cursor = 0;
    }

    Ok((offset, false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sdp::pdu;

    static CLASSES: &[Value<'static>] = &[Value::Uuid(Uuid::Uuid16(0x1101))];
    static ATTRS: &[Attribute] = &[
        Attribute {
            id: SERVICE_CLASS_ID_LIST,
            value: Value::Sequence(CLASSES),
        },
        Attribute {
            id: 0x0100,
            value: Value::Text(b"hello"),
        },
        Attribute {
            id: 0x0101,
            value: Value::Text(b"world"),
        },
    ];
    static RECORDS: &[ServiceRecord] = &[
        ServiceRecord {
            handle: 0x000b_0001,
            attributes: ATTRS,
        },
        ServiceRecord {
            handle: 0x000b_0002,
            attributes: ATTRS,
        },
    ];
    static SERVICES: [Service; 2] = [Service::new(&RECORDS[0]), Service::new(&RECORDS[1])];

    static BULK_TEXT: &[u8] = b"0123456789abcdefghij";
    static BULK_ATTRS: &[Attribute] = &[
        Attribute {
            id: SERVICE_CLASS_ID_LIST,
            value: Value::Sequence(CLASSES),
        },
        Attribute {
            id: 0x0100,
            value: Value::Text(BULK_TEXT),
        },
        Attribute {
            id: 0x0101,
            value: Value::Text(BULK_TEXT),
        },
        Attribute {
            id: 0x0102,
            value: Value::Text(BULK_TEXT),
        },
        Attribute {
            id: 0x0103,
            value: Value::Text(BULK_TEXT),
        },
    ];
    static BULK_RECORDS: &[ServiceRecord] = &[ServiceRecord {
        handle: 0x000b_0001,
        attributes: BULK_ATTRS,
    }];
    static BULK_SERVICES: [Service; 1] = [Service::new(&BULK_RECORDS[0])];

    #[test]
    fn selected_sizes_are_small() {
        let ranges = [
            AttributeRange::single(0),
            AttributeRange::single(1),
            AttributeRange::single(0x100),
        ];
        let payload: usize = selected_attributes(&RECORDS[0], &ranges, 0)
            .map(|(id, value)| pdu::attribute_pair_len(id, &value))
            .collect::<std::vec::Vec<_>>()
            .iter()
            .sum();
        assert_eq!(payload, 26);
    }

    #[test]
    fn arbitrary_requests_do_not_panic() {
        let mut state = 0x9e37_79b9u32;
        let mut server = ServerState::<8>::new();
        let handle = ConnHandle::new(1).unwrap();
        let cid = crate::ChannelId::new(0x40).unwrap();
        let mut bytes = [0u8; 64];
        let mut response = [0u8; 672];
        for len in 0..=bytes.len() {
            for byte in &mut bytes {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *byte = (state >> 16) as u8;
            }
            let _ = server.handle_pdu(handle, cid, &bytes[..len], &SERVICES, 672, &mut response);
        }
    }

    #[test]
    fn search_attribute_response_splits_under_a_small_mtu() {
        // A whole record does not fit in a 64-byte L2CAP PDU, so the server
        // must spread it over continuation responses. Zephyr's SDP client uses
        // exactly this MTU.
        use crate::sdp::element::{Element, ElementType};

        let pattern = [Uuid::Uuid16(0x1101)];
        let ranges = [AttributeRange::range(0x0000, 0xffff).unwrap()];
        let mut request = [0u8; 128];
        let mut response = [0u8; 64];
        let mut continuation = std::vec::Vec::new();
        let mut assembled = std::vec::Vec::new();
        let mut total = None;
        let mut requests = 0;

        let mut server = ServerState::<8>::new();
        let handle = ConnHandle::new(1).unwrap();
        let cid = crate::ChannelId::new(0x40).unwrap();

        loop {
            let request_len = pdu::encode_service_search_attribute_request(
                &mut request,
                1,
                &pattern,
                64,
                &ranges,
                &continuation,
            )
            .unwrap();
            let len = server.handle_pdu(
                handle,
                cid,
                &request[..request_len],
                &BULK_SERVICES,
                64,
                &mut response,
            );
            assert_eq!(response[0], pdu::PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE);
            let (_, parameters) = pdu::parse_pdu(&response[..len]).unwrap();
            let count = usize::from(u16::from_be_bytes([parameters[0], parameters[1]]));
            let payload_end = 2 + count;

            if total.is_none() {
                assert_eq!(parameters[2], 0x36);
                total = Some(usize::from(u16::from_be_bytes([
                    parameters[3],
                    parameters[4],
                ])));
                assembled.extend_from_slice(&parameters[5..payload_end]);
            } else {
                assembled.extend_from_slice(&parameters[2..payload_end]);
            }

            let state_len = usize::from(parameters[payload_end]);
            if state_len == 0 {
                break;
            }
            continuation = parameters[payload_end + 1..payload_end + 1 + state_len].to_vec();
            requests += 1;
            assert!(requests < 16, "continuation never completed");
        }

        let total = total.expect("first response carries the outer sequence");
        assert_eq!(assembled.len(), total, "reassembled record length");
        let mut lists = Element::all(&assembled);
        let record = lists.next().expect("one attribute list");
        assert_eq!(record.element_type(), ElementType::Sequence);
        assert!(lists.next().is_none());
        let attributes = pdu::AttributeList::new(record.data());
        let ids: std::vec::Vec<u16> = attributes.iter().map(|(id, _)| id).collect();
        assert_eq!(ids, [0x0000, 0x0001, 0x0100, 0x0101, 0x0102, 0x0103]);
    }

    #[test]
    fn search_attribute_request_without_matches_gets_an_empty_response() {
        // A TWS earbud searching for its AVRCP target after the A2DP stream is
        // up. A host that exports no AVRCP record must still answer, or the
        // earbud's SDP client times out and it drops the link.
        const REQUEST: &[u8] = &[
            0x06, 0x00, 0x00, 0x00, 0x19, 0x35, 0x06, 0x19, 0x11, 0x0c, 0x19, 0x00, 0x17, 0x02,
            0x00, 0x35, 0x0c, 0x09, 0x00, 0x01, 0x09, 0x00, 0x04, 0x09, 0x00, 0x09, 0x09, 0x03,
            0x11, 0x00,
        ];
        let mut server = ServerState::<8>::new();
        let mut response = [0u8; 672];
        let len = server.handle_pdu(
            ConnHandle::new(1).unwrap(),
            super::super::ChannelId::new(0x42).unwrap(),
            REQUEST,
            &SERVICES,
            679,
            &mut response,
        );
        assert_eq!(
            response[..len][0],
            pdu::PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE
        );
        assert_eq!(&response[..len][5..7], &[0x00, 0x03]);
    }

    #[test]
    fn search_attribute_response_fits() {
        let pattern = [Uuid::Uuid16(0x1101)];
        let ranges = [
            AttributeRange::single(0),
            AttributeRange::single(1),
            AttributeRange::single(0x100),
        ];
        let mut request = [0u8; 128];
        let request_len = pdu::encode_service_search_attribute_request(
            &mut request,
            1,
            &pattern,
            30,
            &ranges,
            &[],
        )
        .unwrap();
        let mut server = ServerState::<8>::new();
        let mut response = [0u8; 672];
        let len = server.handle_pdu(
            ConnHandle::new(1).unwrap(),
            super::super::ChannelId::new(0x40).unwrap(),
            &request[..request_len],
            &SERVICES,
            672,
            &mut response,
        );
        assert_eq!(response[0], pdu::PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE);
        assert!(len <= response.len());
    }

    static VECTOR_CLASSES: &[Value<'static>] = &[Value::Uuid(Uuid::Uuid16(0x1101))];
    static VECTOR_ATTRS: &[Attribute] = &[
        Attribute {
            id: SERVICE_CLASS_ID_LIST,
            value: Value::Sequence(VECTOR_CLASSES),
        },
        Attribute {
            id: 0x0100,
            value: Value::Text(b"hello"),
        },
        Attribute {
            id: 0x0101,
            value: Value::Text(b"world"),
        },
    ];
    static VECTOR_RECORDS: &[ServiceRecord] = &[ServiceRecord {
        handle: 0x0001_2345,
        attributes: VECTOR_ATTRS,
    }];
    static VECTOR_SERVICES: [Service; 1] = [Service::new(&VECTOR_RECORDS[0])];

    #[test]
    fn golden_server_responses_match_the_corpus() {
        let corpus =
            bt_classic_test_vectors::load().expect("embedded SDP server vectors must validate");
        assert!(!corpus.sdp_server.is_empty());

        for vector in &corpus.sdp_server {
            let mut server = ServerState::<4>::new();
            let handle = ConnHandle::new(1).unwrap();
            let cid = crate::ChannelId::new(0x40).unwrap();
            let mut response = [0u8; 1024];

            for (request, expected) in vector.requests.iter().zip(&vector.responses) {
                let len =
                    server.handle_pdu(handle, cid, request, &VECTOR_SERVICES, 1024, &mut response);
                assert_eq!(
                    &response[..len],
                    expected.as_slice(),
                    "{}: response PDU",
                    vector.id
                );
            }
        }
    }

    static PNP_CLASSES: &[Value<'static>] = &[Value::Uuid(Uuid::Uuid16(0x1200))];
    static PNP_BROWSE: &[Value<'static>] = &[Value::Uuid(Uuid::Uuid16(0x1002))];
    static PNP_ATTRS: &[Attribute] = &[
        Attribute {
            id: SERVICE_RECORD_HANDLE,
            value: Value::Uint(0x000b_0001),
        },
        Attribute {
            id: SERVICE_CLASS_ID_LIST,
            value: Value::Sequence(PNP_CLASSES),
        },
        Attribute {
            id: BROWSE_GROUP_LIST,
            value: Value::Sequence(PNP_BROWSE),
        },
        Attribute {
            id: 0x0200,
            value: Value::Uint16(0x0103),
        },
        Attribute {
            id: 0x0201,
            value: Value::Uint16(0x02e5),
        },
        Attribute {
            id: 0x0202,
            value: Value::Uint16(0x0001),
        },
        Attribute {
            id: 0x0203,
            value: Value::Uint16(0x0001),
        },
        Attribute {
            id: 0x0204,
            value: Value::Bool(true),
        },
        Attribute {
            id: 0x0205,
            value: Value::Uint16(1),
        },
    ];
    static PNP_RECORDS: &[ServiceRecord] = &[ServiceRecord {
        handle: 0x000b_0001,
        attributes: PNP_ATTRS,
    }];
    static PNP_SERVICES: [Service; 1] = [Service::new(&PNP_RECORDS[0])];

    #[test]
    fn pnp_information_query_returns_the_device_id_record() {
        // This is the first query the Bose QC35 sends: the PnP Information
        // service with attributes 0x0200..=0x0205. An empty answer makes it
        // abandon service discovery before it ever looks for Audio Source.
        let pattern = [Uuid::Uuid16(0x1200)];
        let ranges = [
            AttributeRange::single(0x0200),
            AttributeRange::single(0x0201),
            AttributeRange::single(0x0202),
            AttributeRange::single(0x0203),
            AttributeRange::single(0x0204),
            AttributeRange::single(0x0205),
        ];
        let mut request = [0u8; 64];
        let len = pdu::encode_service_search_attribute_request(
            &mut request,
            0,
            &pattern,
            512,
            &ranges,
            &[],
        )
        .unwrap();
        let mut response = [0u8; 672];
        let mut server = ServerState::<8>::new();
        let handle = ConnHandle::new(1).unwrap();
        let cid = crate::ChannelId::new(0x40).unwrap();
        let n = server.handle_pdu(
            handle,
            cid,
            &request[..len],
            &PNP_SERVICES,
            679,
            &mut response,
        );

        let (header, parameters) = pdu::parse_pdu(&response[..n]).unwrap();
        let pdu::Response::ServiceSearchAttribute(response) =
            pdu::parse_response(header.pdu_id, parameters).unwrap()
        else {
            panic!("expected a service search attribute response");
        };
        let mut records = response.records.iter();
        let record = records.next().expect("the PnP record must match");
        let ids: std::vec::Vec<u16> = record.iter().map(|(id, _)| id).collect();
        assert_eq!(ids, [0x0200, 0x0201, 0x0202, 0x0203, 0x0204, 0x0205]);
        assert!(records.next().is_none());
    }

    #[test]
    fn record_without_class_list_is_rejected() {
        static ATTRIBUTES: &[Attribute] = &[Attribute {
            id: SERVICE_NAME,
            value: Value::Text(b"no class"),
        }];
        static RECORD: ServiceRecord = ServiceRecord {
            handle: 0x000b_0001,
            attributes: ATTRIBUTES,
        };

        assert_eq!(
            validate_record(&RECORD),
            Err(SdpError::InvalidRequestSyntax)
        );
        assert_eq!(
            validate_records(&[RECORD]),
            Err(SdpError::InvalidRequestSyntax)
        );
    }

    #[test]
    fn record_with_empty_class_list_is_rejected() {
        static EMPTY: &[Value<'static>] = &[];
        static ATTRIBUTES: &[Attribute] = &[Attribute {
            id: SERVICE_CLASS_ID_LIST,
            value: Value::Sequence(EMPTY),
        }];
        static RECORD: ServiceRecord = ServiceRecord {
            handle: 0x000b_0001,
            attributes: ATTRIBUTES,
        };

        assert_eq!(
            validate_record(&RECORD),
            Err(SdpError::InvalidRequestSyntax)
        );
    }

    #[test]
    fn record_with_non_uuid_class_entry_is_rejected() {
        static CLASSES: &[Value<'static>] = &[Value::Uint16(0x1101)];
        static ATTRIBUTES: &[Attribute] = &[Attribute {
            id: SERVICE_CLASS_ID_LIST,
            value: Value::Sequence(CLASSES),
        }];
        static RECORD: ServiceRecord = ServiceRecord {
            handle: 0x000b_0001,
            attributes: ATTRIBUTES,
        };

        assert_eq!(
            validate_record(&RECORD),
            Err(SdpError::InvalidRequestSyntax)
        );
    }

    #[test]
    fn record_with_a_valid_class_list_is_accepted() {
        // `ATTRS` has a non-empty UUID `ServiceClassIDList` but no explicit
        // `ServiceRecordHandle`; the handle attribute is synthesized.
        assert_eq!(validate_record(&RECORDS[0]), Ok(()));
        assert_eq!(validate_records(RECORDS), Ok(()));
    }

    #[test]
    fn missing_handle_attribute_is_synthesized_from_the_record_handle() {
        let ranges = [AttributeRange::single(SERVICE_RECORD_HANDLE)];
        let mut attributes = selected_attributes(&RECORDS[0], &ranges, 0);
        assert_eq!(
            attributes.next(),
            Some((
                SERVICE_RECORD_HANDLE,
                Value::Uint(u64::from(RECORDS[0].handle))
            ))
        );
        assert!(attributes.next().is_none());
    }

    #[test]
    fn mismatched_handle_attribute_is_rejected() {
        static ATTRIBUTES: &[Attribute] = &[
            Attribute {
                id: SERVICE_RECORD_HANDLE,
                value: Value::Uint(0x000b_0002),
            },
            Attribute {
                id: SERVICE_CLASS_ID_LIST,
                value: Value::Sequence(CLASSES),
            },
        ];
        static RECORD: ServiceRecord = ServiceRecord {
            handle: 0x000b_0001,
            attributes: ATTRIBUTES,
        };

        assert_eq!(
            validate_record(&RECORD),
            Err(SdpError::InvalidServiceRecordHandle)
        );
    }
}
