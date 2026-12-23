//! Per-stack SDP client and server state.

use bt_core::{debug, warn};

use bt_core::collections::Vec;

use crate::OwnerId;
use crate::l2cap::ChannelId;
use bt_core::addr::ConnHandle;
use bt_core::error::Error;
use bt_core::time::{Duration, Instant, earliest};

use super::element::{ElementHeader, ElementType, header_state};
use super::error::SdpError;
use super::server::ServerState;
use super::service::ServiceSet;
use super::{
    client::ClientEvent, client::RequestContext, client::RequestKind, client::SDP_EFFECTS,
};
use super::{
    pdu, pdu::AttributeRange, pdu::MAX_CONTINUATION_STATE, pdu::MAX_SERVICE_UUIDS,
    pdu::MIN_MAX_ATTRIBUTE_BYTES,
};
use bt_core::Uuid;

/// SDP configuration.
#[derive(Clone, Copy, Debug)]
pub struct SdpConfig {
    /// Local services advertised by the SDP server. When non-empty and valid, SDP
    /// is served on PSM `0x0001` and incoming channels are accepted
    /// automatically.
    pub services: ServiceSet,
    /// Maximum time to wait for a single response or continuation.
    ///
    /// Clamped by [`Self::transaction_timeout`].
    pub response_timeout: Duration,
    /// Overall time limit for one client transaction, including every
    /// continuation round.
    pub transaction_timeout: Duration,
}

impl Default for SdpConfig {
    fn default() -> Self {
        Self {
            services: ServiceSet::empty(),
            response_timeout: Duration::from_secs(30),
            transaction_timeout: Duration::from_secs(120),
        }
    }
}

impl SdpConfig {
    /// Validates the configured service registry.
    pub fn validate(&self) -> Result<(), SdpError> {
        self.services.validate()
    }
}

/// Capacity of the per-client SDP response buffer.
///
/// This bounds one assembled attribute list (a Service Attribute record) or the
/// bytes of one response PDU. Multi-record Service Search Attribute responses
/// are delivered record by record and may span any number of continuations; a
/// single record that does not fit this buffer fails with
/// [`SdpError::NoResources`].
pub(crate) const SDP_RESPONSE_CAPACITY: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClientState {
    /// The L2CAP channel is being opened.
    Connecting,
    /// The channel is open and no transaction is active.
    Idle,
    /// A request is waiting for its response.
    WaitingResponse,
    /// A partial response was received and the application may continue.
    WaitingForContinue,
    /// A raw request is waiting for its response.
    WaitingRaw,
}

/// State of a streaming Service Search Attribute response.
///
/// `response` holds complete record elements at `[0..records_end]` followed by
/// the partial next element (if any). Records are delivered from the complete
/// region before the next continuation is requested, so `records_end` is the
/// compaction point when the next PDU arrives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SearchAttributeStream {
    /// Declared payload length of the outer attribute-list sequence.
    declared: usize,
    /// Payload bytes received so far, including this PDU's segment.
    received: usize,
    /// End of the complete record elements in `response`.
    records_end: usize,
}

struct Client<const L2CAP_MTU: usize> {
    handle: ConnHandle,
    owner: OwnerId,
    cid: ChannelId,
    state: ClientState,
    transaction_id: u16,
    request: Option<RequestContext<L2CAP_MTU>>,
    response: Vec<u8, SDP_RESPONSE_CAPACITY>,
    pending_events: usize,
    records_seen: u16,
    deadline: Option<Instant>,
    /// Overall deadline for the active transaction, not extended by
    /// continuation rounds.
    transaction_deadline: Option<Instant>,
    /// Declared payload length of an attribute-list sequence that spans
    /// continuation responses. Zero when no sequence is being accumulated.
    accum_declared: usize,
    /// Payload bytes of that sequence accumulated in `response` so far.
    accum_have: usize,
    /// Header length of the sequence element at the start of `response`'s
    /// attribute region.
    accum_header_len: usize,
    /// Streaming state for a Service Search Attribute sequence whose complete
    /// reassembly does not fit `response`.
    stream: Option<SearchAttributeStream>,
    /// Records and the terminal `Complete`/`More`/`Error` event that have been
    /// parsed from `response` but not yet delivered to the application.
    delivery: Option<Delivery>,
}

/// A prepared request whose wire PDU is in `SdpState::tx_scratch`.
///
/// The client state is only advanced by [`SdpState::commit_prepared`] after
/// `l2cap.send` accepts the PDU, so a transient `WouldBlock` leaves the
/// transaction in its previous state and can be retried.
pub(crate) struct PreparedSdpRequest<const L2CAP_MTU: usize> {
    handle: ConnHandle,
    transaction_id: u16,
    now: Instant,
    timeout: Duration,
    transaction_timeout: Duration,
    kind: PreparedKind<L2CAP_MTU>,
}

enum PreparedKind<const L2CAP_MTU: usize> {
    Begin(RequestContext<L2CAP_MTU>),
    Continue,
    Raw,
}

impl<const L2CAP_MTU: usize> Client<L2CAP_MTU> {
    fn new(handle: ConnHandle, owner: OwnerId, cid: ChannelId) -> Self {
        Self {
            handle,
            owner,
            cid,
            state: ClientState::Connecting,
            transaction_id: 0,
            request: None,
            response: Vec::new(),
            pending_events: 0,
            records_seen: 0,
            deadline: None,
            transaction_deadline: None,
            accum_declared: 0,
            accum_have: 0,
            accum_header_len: 0,
            stream: None,
            delivery: None,
        }
    }

    fn begin(
        &mut self,
        request: RequestContext<L2CAP_MTU>,
        transaction_id: u16,
        now: Instant,
        timeout: Duration,
        transaction_timeout: Duration,
    ) {
        self.request = Some(request);
        self.transaction_id = transaction_id;
        self.state = ClientState::WaitingResponse;
        self.records_seen = 0;
        self.transaction_deadline = Some(now.wrapping_add(transaction_timeout));
        self.arm_response_deadline(now, timeout);
        self.clear_accumulation();
        self.delivery = None;
    }

    /// Arms the per-response deadline without extending past the transaction
    /// deadline.
    fn arm_response_deadline(&mut self, now: Instant, timeout: Duration) {
        self.deadline = earliest([Some(now.wrapping_add(timeout)), self.transaction_deadline]);
    }

    fn clear_accumulation(&mut self) {
        self.accum_declared = 0;
        self.accum_have = 0;
        self.accum_header_len = 0;
        self.stream = None;
    }

    /// Appends a continuation response's raw attribute bytes to the sequence
    /// started by the first response.
    ///
    /// Returns whether the declared sequence is complete and, when it is not,
    /// the continuation state from this response.
    fn append_continuation<'a>(
        &mut self,
        data: &'a [u8],
        kind: RequestKind,
    ) -> Result<ContinuationStep<'a>, SdpError> {
        let expected = match kind {
            RequestKind::Attribute => pdu::PDU_SERVICE_ATTRIBUTE_RESPONSE,
            RequestKind::SearchAttributes => pdu::PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE,
            RequestKind::Search => return Err(SdpError::Malformed),
        };
        let (header, parameters) = pdu::parse_pdu(data)?;
        if header.transaction_id != self.transaction_id {
            return Err(SdpError::Malformed);
        }
        if header.pdu_id == pdu::PDU_ERROR_RESPONSE {
            return match pdu::parse_response(header.pdu_id, parameters)? {
                pdu::Response::Error(error) => Err(error.error),
                _ => Err(SdpError::Malformed),
            };
        }
        if header.pdu_id != expected {
            return Err(SdpError::Malformed);
        }
        let (payload, continuation) = pdu::attribute_continuation(parameters)?;

        let attribute_start = pdu::HEADER_LEN + 2;
        let attribute_len = self
            .accum_header_len
            .checked_add(self.accum_have)
            .ok_or(SdpError::Malformed)?;
        let write_at = attribute_start
            .checked_add(attribute_len)
            .ok_or(SdpError::Malformed)?;
        let new_attribute_len = attribute_len
            .checked_add(payload.len())
            .ok_or(SdpError::Malformed)?;
        let new_payload = self
            .accum_have
            .checked_add(payload.len())
            .ok_or(SdpError::Malformed)?;
        if new_payload > self.accum_declared {
            return Err(SdpError::Malformed);
        }
        // Reserve room for the empty continuation state that ends the
        // reassembled response.
        let needed = attribute_start
            .checked_add(new_attribute_len)
            .and_then(|end| end.checked_add(1))
            .ok_or(SdpError::Malformed)?;
        if needed > self.response.capacity() {
            return Err(SdpError::Malformed);
        }

        self.response
            .resize(attribute_start + new_attribute_len, 0)
            .map_err(|_| SdpError::Malformed)?;
        self.response[write_at..write_at + payload.len()].copy_from_slice(payload);
        self.accum_have = new_payload;

        // The sequence ends when the declared length is reached or the server
        // stops offering continuation. A peer that truncates without a token
        // keeps the prefix it sent; the sequence reader clamps it.
        if self.accum_have == self.accum_declared || continuation.is_empty() {
            self.finish_assembled_response(expected, &[])?;
            Ok(ContinuationStep::Complete)
        } else {
            self.finish_assembled_response(expected, continuation)?;
            Ok(ContinuationStep::More(continuation))
        }
    }

    /// Rewrites the reassembled response header, attribute-list byte count, and
    /// continuation state in `response`.
    fn finish_assembled_response(
        &mut self,
        pdu_id: u8,
        continuation: &[u8],
    ) -> Result<(), SdpError> {
        let attribute_start = pdu::HEADER_LEN + 2;
        let attribute_len = self
            .accum_header_len
            .checked_add(self.accum_have)
            .ok_or(SdpError::Malformed)?;
        let attribute_len_u16 = u16::try_from(attribute_len).map_err(|_| SdpError::Malformed)?;
        let attribute_end = attribute_start
            .checked_add(attribute_len)
            .ok_or(SdpError::Malformed)?;
        let total = attribute_end
            .checked_add(1 + continuation.len())
            .ok_or(SdpError::Malformed)?;
        if total > self.response.capacity() {
            return Err(SdpError::Malformed);
        }
        self.response
            .resize(total, 0)
            .map_err(|_| SdpError::Malformed)?;
        self.response[attribute_end] =
            u8::try_from(continuation.len()).map_err(|_| SdpError::Malformed)?;
        self.response[attribute_end + 1..total].copy_from_slice(continuation);
        let parameter_len =
            u16::try_from(total - pdu::HEADER_LEN).map_err(|_| SdpError::Malformed)?;
        self.response[0] = pdu_id;
        self.response[1..3].copy_from_slice(&self.transaction_id.to_be_bytes());
        self.response[3..5].copy_from_slice(&parameter_len.to_be_bytes());
        self.response[pdu::HEADER_LEN..pdu::HEADER_LEN + 2]
            .copy_from_slice(&attribute_len_u16.to_be_bytes());
        Ok(())
    }

    /// Starts streaming a Service Search Attribute response whose complete
    /// sequence does not fit `response`.
    ///
    /// `response` currently holds the raw first response PDU. The payload bytes
    /// following the outer sequence header are moved to the start of the
    /// buffer and parsed into complete record elements.
    fn begin_search_attribute_stream(
        &mut self,
        header_len: usize,
        declared: usize,
        available: usize,
        continuation: &[u8],
        now: Instant,
        timeout: Duration,
    ) -> Result<(), SdpError> {
        let start = pdu::HEADER_LEN
            .checked_add(2)
            .and_then(|value| value.checked_add(header_len))
            .ok_or(SdpError::Malformed)?;
        let end = start.checked_add(available).ok_or(SdpError::Malformed)?;
        if end > self.response.len() {
            return Err(SdpError::Malformed);
        }
        self.response.copy_within(start..end, 0);
        self.response.truncate(available);
        self.stream = Some(SearchAttributeStream {
            declared,
            received: available,
            records_end: 0,
        });
        let scan = self.scan_search_attribute_stream();
        self.apply_search_attribute_stream(scan, continuation, now, timeout);
        Ok(())
    }

    /// Appends one continuation segment to a streaming Service Search Attribute
    /// response and extracts the records that became complete.
    fn continue_search_attribute_stream(
        &mut self,
        payload: &[u8],
        continuation: &[u8],
        now: Instant,
        timeout: Duration,
    ) -> Result<(), SdpError> {
        let Some(stream) = self.stream.as_ref() else {
            return Err(SdpError::Malformed);
        };
        let records_end = stream.records_end;
        let declared = stream.declared;
        let received = stream.received;
        if records_end != 0 {
            let len = self.response.len();
            if records_end > len {
                return Err(SdpError::Malformed);
            }
            let partial_len = len - records_end;
            self.response.copy_within(records_end..len, 0);
            self.response.truncate(partial_len);
            if let Some(stream) = self.stream.as_mut() {
                stream.records_end = 0;
            }
        }
        let new_received = received
            .checked_add(payload.len())
            .ok_or(SdpError::Malformed)?;
        if new_received > declared {
            return Err(SdpError::Malformed);
        }
        self.response
            .extend_from_slice(payload)
            .map_err(|_| SdpError::NoResources)?;
        if let Some(stream) = self.stream.as_mut() {
            stream.received = new_received;
        }
        let scan = self.scan_search_attribute_stream();
        self.apply_search_attribute_stream(scan, continuation, now, timeout);
        Ok(())
    }

    /// Scans complete record elements at the start of `response`.
    ///
    /// The complete elements stay at `[0..records_end]`; a trailing partial
    /// element follows them. An invalid element or one larger than the buffer
    /// is reported in the result while keeping the records that were already
    /// complete.
    fn scan_search_attribute_stream(&mut self) -> StreamScan {
        let mut pos = 0usize;
        let mut count = 0u16;
        let mut error = None;
        let len = self.response.len();
        while pos < len {
            match header_state(&self.response[pos..]) {
                ElementHeader::Incomplete => break,
                ElementHeader::Invalid => {
                    error = Some(SdpError::Malformed);
                    break;
                }
                ElementHeader::Complete {
                    element_type,
                    header_len,
                    data_len,
                } => {
                    if element_type != ElementType::Sequence {
                        error = Some(SdpError::Malformed);
                        break;
                    }
                    let Some(total) = header_len.checked_add(data_len) else {
                        error = Some(SdpError::Malformed);
                        break;
                    };
                    if total > self.response.capacity() {
                        error = Some(SdpError::NoResources);
                        break;
                    }
                    let Some(end) = pos.checked_add(total) else {
                        error = Some(SdpError::Malformed);
                        break;
                    };
                    if end > len {
                        break;
                    }
                    pos = end;
                    match count.checked_add(1) {
                        Some(next) => count = next,
                        None => {
                            error = Some(SdpError::Malformed);
                            break;
                        }
                    }
                }
            }
        }
        if let Some(stream) = self.stream.as_mut() {
            stream.records_end = pos;
        }
        StreamScan {
            records_end: pos,
            count,
            error,
        }
    }

    /// Installs the delivery cursor and next state after a streaming scan.
    fn apply_search_attribute_stream(
        &mut self,
        scan: StreamScan,
        continuation: &[u8],
        now: Instant,
        timeout: Duration,
    ) {
        self.records_seen = self.records_seen.saturating_add(scan.count);
        let complete = self
            .stream
            .as_ref()
            .is_some_and(|stream| stream.received == stream.declared || continuation.is_empty());
        let terminal = if let Some(error) = scan.error {
            self.response.truncate(scan.records_end);
            self.state = ClientState::Idle;
            self.request = None;
            self.deadline = None;
            self.transaction_deadline = None;
            self.clear_accumulation();
            Terminal::Error(error)
        } else if complete {
            // A peer may truncate the sequence without a token; keep the
            // complete records and drop an incomplete trailing element.
            self.response.truncate(scan.records_end);
            self.state = ClientState::Idle;
            self.request = None;
            self.deadline = None;
            self.transaction_deadline = None;
            self.clear_accumulation();
            Terminal::Complete {
                total_records: self.records_seen,
            }
        } else {
            if let Some(context) = self.request.as_mut() {
                context.continuation.clear();
                let _ = context.continuation.extend_from_slice(continuation);
            }
            self.state = ClientState::WaitingForContinue;
            self.arm_response_deadline(now, timeout);
            Terminal::More
        };
        self.delivery = Some(Delivery {
            records: RecordCursor::SearchAttributes {
                cursor: 0,
                end: scan.records_end,
            },
            remaining: scan.count,
            terminal,
        });
    }

    /// Returns the next parsed record, or the terminal event once every record
    /// has been delivered.
    ///
    /// Records are pulled from the retained response on demand so a response
    /// may carry far more records than any fixed event queue. A failure to
    /// advance the cursor is reported as an explicit error rather than
    /// silently dropping records.
    fn next_delivery_event(&mut self) -> Option<ClientEvent> {
        let mut delivery = self.delivery?;
        if delivery.remaining == 0 {
            self.delivery = None;
            return Some(delivery.terminal_event(self.handle, self.owner));
        }
        match delivery.next_record(self.response.as_slice(), self.handle, self.owner) {
            Some(event) => {
                delivery.remaining -= 1;
                self.delivery = Some(delivery);
                Some(event)
            }
            None => {
                self.delivery = None;
                Some(ClientEvent::Error {
                    handle: self.handle,
                    owner: self.owner,
                    error: SdpError::Malformed,
                })
            }
        }
    }
}

enum ContinuationStep<'a> {
    Complete,
    More(&'a [u8]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StreamScan {
    records_end: usize,
    count: u16,
    error: Option<SdpError>,
}

/// Where the next record of a parsed response can be found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecordCursor {
    /// The response contributed no records (an incomplete attribute sequence).
    None,
    /// A service-search response: contiguous 32-bit handles.
    Search { handles: usize, index: u16 },
    /// A single service-attribute record.
    Attribute {
        offset: usize,
        len: usize,
        record_handle: u32,
        emitted: bool,
    },
    /// A service-search-attribute response: a sequence of record lists.
    SearchAttributes { cursor: usize, end: usize },
}

impl RecordCursor {
    fn next_record(
        &mut self,
        raw: &[u8],
        handle: ConnHandle,
        owner: OwnerId,
    ) -> Option<ClientEvent> {
        match self {
            Self::None => None,
            Self::Search { handles, index } => {
                let start = handles.checked_add(usize::from(*index).checked_mul(4)?)?;
                let end = start.checked_add(4)?;
                let bytes = raw.get(start..end)?;
                let record_handle = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                *index = (*index).checked_add(1)?;
                Some(ClientEvent::ServiceRecord {
                    handle,
                    owner,
                    record_handle,
                    offset: 0,
                    len: 0,
                })
            }
            Self::Attribute {
                offset,
                len,
                record_handle,
                emitted,
            } => {
                if *emitted {
                    return None;
                }
                *emitted = true;
                Some(ClientEvent::ServiceRecord {
                    handle,
                    owner,
                    record_handle: *record_handle,
                    offset: *offset,
                    len: *len,
                })
            }
            Self::SearchAttributes { cursor, end } => {
                let region = raw.get(*cursor..*end)?;
                let list = pdu::AttributeLists::new(region).iter().next()?;
                let offset = offset_in(list.as_bytes(), raw).ok()?;
                *cursor = offset.checked_add(list.as_bytes().len())?;
                Some(ClientEvent::ServiceRecord {
                    handle,
                    owner,
                    record_handle: list.service_record_handle().unwrap_or(0),
                    offset,
                    len: list.as_bytes().len(),
                })
            }
        }
    }
}

/// Records parsed from one response plus the terminal event that follows them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Delivery {
    records: RecordCursor,
    remaining: u16,
    terminal: Terminal,
}

impl Delivery {
    fn next_record(
        &mut self,
        raw: &[u8],
        handle: ConnHandle,
        owner: OwnerId,
    ) -> Option<ClientEvent> {
        self.records.next_record(raw, handle, owner)
    }

    fn terminal_event(self, handle: ConnHandle, owner: OwnerId) -> ClientEvent {
        match self.terminal {
            Terminal::Complete { total_records } => ClientEvent::Complete {
                handle,
                owner,
                total_records,
            },
            Terminal::More => ClientEvent::More { handle, owner },
            Terminal::Error(error) => ClientEvent::Error {
                handle,
                owner,
                error,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Terminal {
    Complete { total_records: u16 },
    More,
    Error(SdpError),
}

/// The SDP state owned by the stack.
pub(crate) struct SdpState<
    const MAX_CONNECTIONS: usize,
    const MAX_CHANNELS: usize,
    const L2CAP_MTU: usize,
> {
    config: SdpConfig,
    clients: Vec<Option<Client<L2CAP_MTU>>, MAX_CONNECTIONS>,
    server: ServerState<MAX_CHANNELS, L2CAP_MTU>,
    tx_scratch: Vec<u8, L2CAP_MTU>,
    tx_len: usize,
    next_transaction_id: u16,
    config_error: Option<SdpError>,
}

impl<const MAX_CONNECTIONS: usize, const MAX_CHANNELS: usize, const L2CAP_MTU: usize>
    SdpState<MAX_CONNECTIONS, MAX_CHANNELS, L2CAP_MTU>
{
    #[must_use]
    pub(crate) fn new(config: SdpConfig) -> Self {
        let config_error = config.validate().err();
        if config_error.is_some() {
            warn!(
                "sdp",
                "server disabled by invalid records",
                text("check record handles and attribute order")
            );
        }
        let mut tx_scratch = Vec::new();
        let _ = tx_scratch.resize(L2CAP_MTU, 0);
        Self {
            config,
            clients: Vec::new(),
            server: ServerState::new(),
            tx_scratch,
            tx_len: 0,
            next_transaction_id: 1,
            config_error,
        }
    }

    pub(crate) const fn config_error(&self) -> Option<SdpError> {
        self.config_error
    }

    #[must_use]
    pub(crate) const fn server_enabled(&self) -> bool {
        self.config_error.is_none() && !self.config.services.is_empty()
    }

    #[must_use]
    pub(crate) const fn protocol_errors(&self) -> u32 {
        self.server.protocol_errors()
    }

    #[must_use]
    pub(crate) fn tx_scratch(&self) -> &[u8] {
        &self.tx_scratch[..self.tx_len]
    }

    // ---- client lifecycle ----

    pub(crate) fn start_connect(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        owner: OwnerId,
    ) -> Result<(), Error> {
        if self.client_index(handle).is_some() {
            return Err(Error::WouldBlock);
        }
        let index = self.free_client_slot().ok_or(Error::NoResources)?;
        self.clients[index] = Some(Client::new(handle, owner, cid));
        Ok(())
    }

    fn free_client_slot(&mut self) -> Option<usize> {
        if let Some(index) = self.clients.iter().position(Option::is_none) {
            return Some(index);
        }
        if self.clients.len() >= MAX_CONNECTIONS {
            return None;
        }
        let index = self.clients.len();
        self.clients.push(None).ok()?;
        Some(index)
    }

    #[must_use]
    pub(crate) fn has_client(&self, handle: ConnHandle) -> bool {
        self.client_index(handle).is_some()
    }

    pub(crate) fn client_cid(&self, handle: ConnHandle) -> Option<ChannelId> {
        self.clients
            .iter()
            .flatten()
            .find(|client| client.handle == handle)
            .map(|client| client.cid)
    }

    /// Returns the owner of the SDP client on `handle`, if any.
    pub(crate) fn client_owner(&self, handle: ConnHandle) -> Option<OwnerId> {
        self.clients
            .iter()
            .flatten()
            .find(|client| client.handle == handle)
            .map(|client| client.owner)
    }

    /// Checks that `owner` owns the SDP client transaction on `handle`.
    pub(crate) fn authorize_client(&self, handle: ConnHandle, owner: OwnerId) -> Result<(), Error> {
        let index = self.client_index(handle).ok_or(Error::NotFound)?;
        let client = self.clients[index].as_ref().ok_or(Error::NotFound)?;
        if client.owner == owner {
            Ok(())
        } else {
            Err(Error::NotOwner)
        }
    }

    /// Returns the most recent response retained for the client on `handle`.
    ///
    /// An attribute list split across continuations is reported as the
    /// reassembled PDU.
    pub(crate) fn client_response(&self, handle: ConnHandle) -> Option<&[u8]> {
        let index = self.client_index(handle)?;
        self.clients[index]
            .as_ref()
            .map(|client| client.response.as_slice())
    }

    pub(crate) fn on_channel_opened(&mut self, handle: ConnHandle, cid: ChannelId) {
        if let Some(client) = self.client_mut(handle)
            && client.cid == cid
            && client.state == ClientState::Connecting
        {
            client.state = ClientState::Idle;
        }
    }

    #[must_use]
    pub(crate) fn on_channel_closed(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
    ) -> Vec<ClientEvent, SDP_EFFECTS> {
        let mut effects = Vec::new();
        self.server.remove_channel(cid);
        let index = self
            .clients
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|client| client.cid == cid));
        if let Some(index) = index {
            let (active, owner) =
                self.clients[index]
                    .as_ref()
                    .map_or((false, OwnerId::UNOWNED), |client| {
                        (
                            client.delivery.is_some()
                                || !matches!(
                                    client.state,
                                    ClientState::Idle | ClientState::Connecting
                                ),
                            client.owner,
                        )
                    });
            self.clients[index] = None;
            if active {
                warn!(
                    "sdp",
                    "channel closed mid-request",
                    u16("handle", handle.raw()),
                    u16("cid", cid.raw())
                );
                let _ = effects.push(ClientEvent::Error {
                    handle,
                    owner,
                    error: SdpError::ConnectionClosed,
                });
            }
        }
        effects
    }

    pub(crate) fn client_for_cid(&self, cid: ChannelId) -> Option<ConnHandle> {
        self.clients
            .iter()
            .flatten()
            .find(|client| client.cid == cid)
            .map(|client| client.handle)
    }

    fn client_index(&self, handle: ConnHandle) -> Option<usize> {
        self.clients
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|client| client.handle == handle))
    }

    fn client_mut(&mut self, handle: ConnHandle) -> Option<&mut Client<L2CAP_MTU>> {
        let index = self.client_index(handle)?;
        self.clients[index].as_mut()
    }

    /// Returns the next parsed SDP record or terminal event awaiting delivery.
    ///
    /// Records are pulled lazily from the retained response, so a response may
    /// carry more records than any fixed event queue without dropping any.
    pub(crate) fn next_client_event(&mut self) -> Option<ClientEvent> {
        for slot in &mut self.clients {
            let Some(client) = slot.as_mut() else {
                continue;
            };
            if client.delivery.is_none() {
                continue;
            }
            if let Some(event) = client.next_delivery_event() {
                return Some(event);
            }
        }
        None
    }

    // ---- client requests ----

    pub(crate) fn prepare_search(
        &mut self,
        handle: ConnHandle,
        pattern: &[Uuid],
        max_records: u16,
        now: Instant,
    ) -> Result<(ChannelId, PreparedSdpRequest<L2CAP_MTU>), Error> {
        if pattern.is_empty() || pattern.len() > MAX_SERVICE_UUIDS {
            return Err(Error::InvalidParameter);
        }
        if max_records == 0 {
            return Err(Error::InvalidParameter);
        }
        let index = self.ready_client(handle)?;
        let cid = self.clients[index].as_ref().ok_or(Error::NotFound)?.cid;
        let transaction_id = self.allocate_transaction_id();
        let length = pdu::encode_service_search_request(
            &mut self.tx_scratch,
            transaction_id,
            pattern,
            max_records,
            &[],
        )?;
        self.tx_len = length;

        let mut pattern_vec = Vec::new();
        pattern_vec
            .extend_from_slice(pattern)
            .map_err(|_| Error::InvalidParameter)?;
        let context = RequestContext {
            kind: RequestKind::Search,
            pattern: pattern_vec,
            attributes: Vec::new(),
            record_handle: 0,
            max_records,
            max_bytes: 0,
            continuation: Vec::new(),
        };
        Ok((
            cid,
            PreparedSdpRequest {
                handle,
                transaction_id,
                now,
                timeout: self.config.response_timeout,
                transaction_timeout: self.config.transaction_timeout,
                kind: PreparedKind::Begin(context),
            },
        ))
    }

    pub(crate) fn prepare_get_attributes(
        &mut self,
        handle: ConnHandle,
        record_handle: u32,
        attributes: &[AttributeRange],
        max_bytes: u16,
        now: Instant,
    ) -> Result<(ChannelId, PreparedSdpRequest<L2CAP_MTU>), Error> {
        if max_bytes < MIN_MAX_ATTRIBUTE_BYTES {
            return Err(Error::InvalidParameter);
        }
        let attribute_list = self.encode_attribute_list(attributes)?;
        let index = self.ready_client(handle)?;
        let cid = self.clients[index].as_ref().ok_or(Error::NotFound)?.cid;
        let transaction_id = self.allocate_transaction_id();
        let length = pdu::encode_service_attribute_request_with_list(
            &mut self.tx_scratch,
            transaction_id,
            record_handle,
            max_bytes,
            &attribute_list,
            &[],
        )?;
        self.tx_len = length;

        let context = RequestContext {
            kind: RequestKind::Attribute,
            pattern: Vec::new(),
            attributes: attribute_list,
            record_handle,
            max_records: 0,
            max_bytes,
            continuation: Vec::new(),
        };
        Ok((
            cid,
            PreparedSdpRequest {
                handle,
                transaction_id,
                now,
                timeout: self.config.response_timeout,
                transaction_timeout: self.config.transaction_timeout,
                kind: PreparedKind::Begin(context),
            },
        ))
    }

    /// Encodes an `AttributeIDList` for retention across continuation requests.
    ///
    /// The list is kept as its encoded sequence rather than as individual
    /// ranges: the spec bounds the entry count only by the PDU size, while the
    /// concrete bound here is the stack's L2CAP MTU, which already caps the
    /// request.
    fn encode_attribute_list(
        &self,
        attributes: &[AttributeRange],
    ) -> Result<Vec<u8, L2CAP_MTU>, Error> {
        let mut list = Vec::new();
        list.resize(L2CAP_MTU, 0)
            .map_err(|_| Error::BufferTooSmall)?;
        let length = pdu::encode_attribute_ranges(&mut list, attributes)?;
        list.truncate(length);
        Ok(list)
    }

    pub(crate) fn prepare_search_attributes(
        &mut self,
        handle: ConnHandle,
        pattern: &[Uuid],
        attributes: &[AttributeRange],
        max_bytes: u16,
        now: Instant,
    ) -> Result<(ChannelId, PreparedSdpRequest<L2CAP_MTU>), Error> {
        if pattern.is_empty() || pattern.len() > MAX_SERVICE_UUIDS {
            return Err(Error::InvalidParameter);
        }
        if max_bytes < MIN_MAX_ATTRIBUTE_BYTES {
            return Err(Error::InvalidParameter);
        }
        let attribute_list = self.encode_attribute_list(attributes)?;
        let index = self.ready_client(handle)?;
        let cid = self.clients[index].as_ref().ok_or(Error::NotFound)?.cid;
        let transaction_id = self.allocate_transaction_id();
        let length = pdu::encode_service_search_attribute_request_with_list(
            &mut self.tx_scratch,
            transaction_id,
            pattern,
            max_bytes,
            &attribute_list,
            &[],
        )?;
        self.tx_len = length;

        let mut pattern_vec = Vec::new();
        pattern_vec
            .extend_from_slice(pattern)
            .map_err(|_| Error::InvalidParameter)?;
        let context = RequestContext {
            kind: RequestKind::SearchAttributes,
            pattern: pattern_vec,
            attributes: attribute_list,
            record_handle: 0,
            max_records: 0,
            max_bytes,
            continuation: Vec::new(),
        };
        Ok((
            cid,
            PreparedSdpRequest {
                handle,
                transaction_id,
                now,
                timeout: self.config.response_timeout,
                transaction_timeout: self.config.transaction_timeout,
                kind: PreparedKind::Begin(context),
            },
        ))
    }

    pub(crate) fn prepare_continue(
        &mut self,
        handle: ConnHandle,
        now: Instant,
    ) -> Result<(ChannelId, PreparedSdpRequest<L2CAP_MTU>), Error> {
        let index = self.client_index(handle).ok_or(Error::NotFound)?;
        let (cid, context) = {
            let client = self.clients[index].as_ref().ok_or(Error::NotFound)?;
            if client.state != ClientState::WaitingForContinue {
                return Err(Error::UnexpectedEvent);
            }
            if client.pending_events != 0 || client.delivery.is_some() {
                return Err(Error::WouldBlock);
            }
            if client
                .transaction_deadline
                .is_some_and(|deadline| Instant::reached(now, deadline))
            {
                warn!(
                    "sdp",
                    "transaction timeout reached",
                    u16("handle", handle.raw())
                );
                if let Some(client) = self.clients[index].as_mut() {
                    client.state = ClientState::Idle;
                    client.request = None;
                    client.deadline = None;
                    client.transaction_deadline = None;
                    client.clear_accumulation();
                }
                return Err(Error::Timeout);
            }
            (
                client.cid,
                client.request.clone().ok_or(Error::UnexpectedEvent)?,
            )
        };
        let transaction_id = self.allocate_transaction_id();
        let continuation = context.continuation.as_slice();
        let length = match context.kind {
            RequestKind::Search => pdu::encode_service_search_request(
                &mut self.tx_scratch,
                transaction_id,
                &context.pattern,
                context.max_records,
                continuation,
            )?,
            RequestKind::Attribute => pdu::encode_service_attribute_request_with_list(
                &mut self.tx_scratch,
                transaction_id,
                context.record_handle,
                context.max_bytes,
                &context.attributes,
                continuation,
            )?,
            RequestKind::SearchAttributes => {
                pdu::encode_service_search_attribute_request_with_list(
                    &mut self.tx_scratch,
                    transaction_id,
                    &context.pattern,
                    context.max_bytes,
                    &context.attributes,
                    continuation,
                )?
            }
        };
        self.tx_len = length;
        Ok((
            cid,
            PreparedSdpRequest {
                handle,
                transaction_id,
                now,
                timeout: self.config.response_timeout,
                transaction_timeout: self.config.transaction_timeout,
                kind: PreparedKind::Continue,
            },
        ))
    }

    pub(crate) fn prepare_raw(
        &mut self,
        handle: ConnHandle,
        pdu: &[u8],
        now: Instant,
    ) -> Result<(ChannelId, PreparedSdpRequest<L2CAP_MTU>), Error> {
        if pdu.len() > L2CAP_MTU {
            return Err(Error::BufferTooSmall);
        }
        let index = self.ready_client(handle)?;
        let cid = self.clients[index].as_ref().ok_or(Error::NotFound)?.cid;
        self.tx_scratch[..pdu.len()].copy_from_slice(pdu);
        self.tx_len = pdu.len();
        Ok((
            cid,
            PreparedSdpRequest {
                handle,
                transaction_id: 0,
                now,
                timeout: self.config.response_timeout,
                transaction_timeout: self.config.transaction_timeout,
                kind: PreparedKind::Raw,
            },
        ))
    }

    /// Advances the client state after the prepared PDU was accepted by L2CAP.
    pub(crate) fn commit_prepared(&mut self, prepared: PreparedSdpRequest<L2CAP_MTU>) {
        let Some(client) = self.client_mut(prepared.handle) else {
            return;
        };
        match prepared.kind {
            PreparedKind::Begin(context) => client.begin(
                context,
                prepared.transaction_id,
                prepared.now,
                prepared.timeout,
                prepared.transaction_timeout,
            ),
            PreparedKind::Continue => {
                client.transaction_id = prepared.transaction_id;
                client.state = ClientState::WaitingResponse;
                client.arm_response_deadline(prepared.now, prepared.timeout);
            }
            PreparedKind::Raw => {
                client.request = None;
                client.state = ClientState::WaitingRaw;
                client.transaction_deadline = None;
                client.deadline = Some(prepared.now.wrapping_add(prepared.timeout));
                client.clear_accumulation();
                client.delivery = None;
            }
        }
    }

    pub(crate) fn abort_request(&mut self, handle: ConnHandle) {
        if let Some(client) = self.client_mut(handle) {
            debug!("sdp", "request aborted", u16("handle", handle.raw()));
            client.state = ClientState::Idle;
            client.request = None;
            client.deadline = None;
            client.transaction_deadline = None;
            client.clear_accumulation();
            client.delivery = None;
        }
    }

    pub(crate) fn note_event_enqueued(&mut self, handle: ConnHandle) {
        if let Some(client) = self.client_mut(handle) {
            client.pending_events = client.pending_events.saturating_add(1);
        }
    }

    pub(crate) fn note_event_resolved(&mut self, handle: ConnHandle) {
        if let Some(client) = self.client_mut(handle) {
            client.pending_events = client.pending_events.saturating_sub(1);
        }
    }

    pub(crate) fn attributes(
        &self,
        handle: ConnHandle,
        offset: usize,
        len: usize,
    ) -> Option<&[u8]> {
        let index = self.client_index(handle)?;
        let client = self.clients[index].as_ref()?;
        let end = offset.checked_add(len)?;
        client.response.as_slice().get(offset..end)
    }

    // ---- ingress ----

    #[must_use]
    pub(crate) fn client_receive(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        data: &[u8],
        now: Instant,
    ) -> Vec<ClientEvent, SDP_EFFECTS> {
        let mut effects = Vec::new();
        let timeout = self.config.response_timeout;
        let Some(index) = self.client_index(handle) else {
            return effects;
        };
        let Some(client) = self.clients[index].as_mut() else {
            return effects;
        };
        if client.cid != cid {
            return effects;
        }
        let owner = client.owner;
        // A response is still being delivered record by record. Accepting a new
        // PDU would overwrite the retained bytes those records reference, so
        // reject it explicitly instead of losing them.
        if client.delivery.is_some() {
            let _ = effects.push(ClientEvent::Error {
                handle,
                owner,
                error: SdpError::Malformed,
            });
            return effects;
        }

        // An oversized Service Search Attribute response is delivered record by
        // record as continuations arrive.
        if client.stream.is_some() {
            let Some(context) = client.request.clone() else {
                client.clear_accumulation();
                client.state = ClientState::Idle;
                client.deadline = None;
                client.transaction_deadline = None;
                let _ = effects.push(ClientEvent::Error {
                    handle,
                    owner,
                    error: SdpError::Malformed,
                });
                return effects;
            };
            if client.state != ClientState::WaitingResponse {
                client.clear_accumulation();
                client.state = ClientState::Idle;
                client.request = None;
                client.deadline = None;
                client.transaction_deadline = None;
                let _ = effects.push(ClientEvent::Error {
                    handle,
                    owner,
                    error: SdpError::Malformed,
                });
                return effects;
            }
            return receive_stream_continuation(client, handle, data, now, timeout, &context);
        }

        // An attribute-list sequence started by an earlier response is being
        // reassembled. Appendix B.3 continuation PDUs carry the remainder of
        // that sequence without another outer header, so append the raw bytes
        // instead of parsing this PDU in isolation.
        if client.accum_declared != 0 {
            let Some(context) = client.request.clone() else {
                client.clear_accumulation();
                client.state = ClientState::Idle;
                client.deadline = None;
                client.transaction_deadline = None;
                let _ = effects.push(ClientEvent::Error {
                    handle,
                    owner,
                    error: SdpError::Malformed,
                });
                return effects;
            };
            if client.state != ClientState::WaitingResponse {
                client.clear_accumulation();
                client.state = ClientState::Idle;
                client.request = None;
                client.deadline = None;
                client.transaction_deadline = None;
                let _ = effects.push(ClientEvent::Error {
                    handle,
                    owner,
                    error: SdpError::Malformed,
                });
                return effects;
            }
            return receive_continuation(client, handle, data, now, timeout, &context);
        }

        client.response.clear();
        if client.response.extend_from_slice(data).is_err() {
            warn!(
                "sdp",
                "response too large",
                u16("handle", handle.raw()),
                u16("len", data.len().min(u16::MAX as usize) as u16)
            );
            client.clear_accumulation();
            client.state = ClientState::Idle;
            client.request = None;
            client.deadline = None;
            client.transaction_deadline = None;
            let _ = effects.push(ClientEvent::Error {
                handle,
                owner,
                error: SdpError::Malformed,
            });
            return effects;
        }

        if client.state == ClientState::WaitingRaw {
            let len = client.response.len();
            let _ = effects.push(ClientEvent::Raw {
                handle,
                owner,
                offset: 0,
                len,
            });
            client.state = ClientState::Idle;
            client.deadline = None;
            client.transaction_deadline = None;
            return effects;
        }

        if client.state != ClientState::WaitingResponse {
            let _ = effects.push(ClientEvent::Error {
                handle,
                owner,
                error: SdpError::Malformed,
            });
            client.clear_accumulation();
            client.state = ClientState::Idle;
            client.request = None;
            client.deadline = None;
            client.transaction_deadline = None;
            return effects;
        }

        let transaction_id = client.transaction_id;
        let Some(context) = client.request.clone() else {
            client.clear_accumulation();
            client.state = ClientState::Idle;
            client.deadline = None;
            client.transaction_deadline = None;
            let _ = effects.push(ClientEvent::Error {
                handle,
                owner,
                error: SdpError::Malformed,
            });
            return effects;
        };

        let parsed = parse_response(client.response.as_slice(), transaction_id, &context);
        match parsed {
            Ok(parsed) => {
                if let Some(partial) = parsed.partial {
                    // The sequence spans future continuations. When the complete
                    // sequence fits the response buffer, keep it and emit
                    // records once the declared length is complete; otherwise
                    // stream per-record elements for Service Search Attribute.
                    let needed = pdu::HEADER_LEN
                        .checked_add(2)
                        .and_then(|value| value.checked_add(partial.header_len))
                        .and_then(|value| value.checked_add(partial.declared))
                        .and_then(|value| value.checked_add(1));
                    let fits = needed.is_some_and(|value| value <= client.response.capacity());
                    if !fits {
                        if context.kind == RequestKind::SearchAttributes
                            && parsed.continuation_len != 0
                        {
                            let result = (
                                partial.header_len,
                                partial.declared,
                                partial.available,
                                &parsed.continuation[..parsed.continuation_len],
                            );
                            if let Err(error) = client.begin_search_attribute_stream(
                                result.0, result.1, result.2, result.3, now, timeout,
                            ) {
                                client.clear_accumulation();
                                client.state = ClientState::Idle;
                                client.request = None;
                                client.deadline = None;
                                client.transaction_deadline = None;
                                let _ = effects.push(ClientEvent::Error {
                                    handle,
                                    owner,
                                    error,
                                });
                            }
                            return effects;
                        }
                        warn!(
                            "sdp",
                            "partial response exceeds the reassembly limit",
                            u16("handle", handle.raw())
                        );
                        client.clear_accumulation();
                        client.state = ClientState::Idle;
                        client.request = None;
                        client.deadline = None;
                        client.transaction_deadline = None;
                        let _ = effects.push(ClientEvent::Error {
                            handle,
                            owner,
                            error: SdpError::NoResources,
                        });
                        return effects;
                    }
                    if parsed.continuation_len == 0 {
                        warn!(
                            "sdp",
                            "partial response rejected",
                            u16("handle", handle.raw())
                        );
                        client.clear_accumulation();
                        client.state = ClientState::Idle;
                        client.request = None;
                        client.deadline = None;
                        client.transaction_deadline = None;
                        let _ = effects.push(ClientEvent::Error {
                            handle,
                            owner,
                            error: SdpError::Malformed,
                        });
                        return effects;
                    }
                    client.accum_header_len = partial.header_len;
                    client.accum_declared = partial.declared;
                    client.accum_have = partial.available;
                }
                apply_parsed_response(client, parsed, context.kind, now, timeout);
            }
            Err(error) => {
                warn!(
                    "sdp",
                    "response rejected",
                    u16("handle", handle.raw()),
                    u16("len", client.response.len().min(u16::MAX as usize) as u16)
                );
                client.clear_accumulation();
                client.state = ClientState::Idle;
                client.request = None;
                client.deadline = None;
                client.transaction_deadline = None;
                let _ = effects.push(ClientEvent::Error {
                    handle,
                    owner,
                    error,
                });
            }
        }
        effects
    }

    pub(crate) fn server_receive(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        data: &[u8],
        remote_mtu: u16,
    ) -> Option<usize> {
        if self.config_error.is_some() || self.config.services.is_empty() {
            return None;
        }
        let length = self.server.handle_pdu(
            handle,
            cid,
            data,
            self.config.services.as_slice(),
            remote_mtu,
            &mut self.tx_scratch,
        );
        self.tx_len = length;
        Some(length)
    }

    // ---- timers ----

    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.clients
            .iter()
            .flatten()
            .filter_map(|client| client.deadline)
            .fold(None, |earliest: Option<Instant>, deadline| match earliest {
                Some(current) if Instant::reached(deadline, current) => Some(current),
                _ => Some(deadline),
            })
    }

    #[must_use]
    pub(crate) fn handle_timeout(&mut self, now: Instant) -> Vec<ClientEvent, SDP_EFFECTS> {
        let mut effects = Vec::new();
        for slot in &mut self.clients {
            let Some(client) = slot.as_mut() else {
                continue;
            };
            let Some(deadline) = client.deadline else {
                continue;
            };
            if !Instant::reached(now, deadline) {
                continue;
            }
            let active = !matches!(client.state, ClientState::Idle | ClientState::Connecting);
            let handle = client.handle;
            let owner = client.owner;
            client.state = ClientState::Idle;
            client.request = None;
            client.deadline = None;
            client.transaction_deadline = None;
            client.clear_accumulation();
            client.delivery = None;
            if active {
                warn!("sdp", "response timeout", u16("handle", handle.raw()));
                let _ = effects.push(ClientEvent::Error {
                    handle,
                    owner,
                    error: SdpError::Timeout,
                });
            }
        }
        effects
    }

    fn ready_client(&self, handle: ConnHandle) -> Result<usize, Error> {
        let index = self.client_index(handle).ok_or(Error::NotFound)?;
        let client = self.clients[index].as_ref().ok_or(Error::NotFound)?;
        if client.pending_events != 0 || client.delivery.is_some() {
            return Err(Error::WouldBlock);
        }
        if client.state != ClientState::Idle {
            return Err(Error::UnexpectedEvent);
        }
        Ok(index)
    }

    fn allocate_transaction_id(&mut self) -> u16 {
        let value = self.next_transaction_id;
        self.next_transaction_id = self.next_transaction_id.wrapping_add(1);
        value
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PartialSequence {
    header_len: usize,
    declared: usize,
    available: usize,
}

struct ParsedResponse {
    /// Where the returned records can be found in the retained response.
    records: RecordCursor,
    /// Number of records still to deliver from `records`.
    remaining: u16,
    continuation: [u8; MAX_CONTINUATION_STATE],
    continuation_len: usize,
    total_records: u16,
    records_in_response: u16,
    partial: Option<PartialSequence>,
}

/// Returns the sequence progress when the response carries an attribute-list
/// sequence that continues in a later PDU.
fn partial_attribute_sequence(parameters: &[u8]) -> Option<PartialSequence> {
    let region = pdu::attribute_region(parameters).ok()?;
    let (header_len, declared) = pdu::incomplete_sequence(region)?;
    let available = region.len().checked_sub(header_len)?;
    Some(PartialSequence {
        header_len,
        declared,
        available,
    })
}

fn parse_response<const L2CAP_MTU: usize>(
    raw: &[u8],
    transaction_id: u16,
    context: &RequestContext<L2CAP_MTU>,
) -> Result<ParsedResponse, SdpError> {
    let (header, parameters) = pdu::parse_pdu(raw)?;
    if header.transaction_id != transaction_id {
        return Err(SdpError::Malformed);
    }
    let expected = match context.kind {
        RequestKind::Search => pdu::PDU_SERVICE_SEARCH_RESPONSE,
        RequestKind::Attribute => pdu::PDU_SERVICE_ATTRIBUTE_RESPONSE,
        RequestKind::SearchAttributes => pdu::PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE,
    };

    let mut continuation = [0u8; MAX_CONTINUATION_STATE];
    let total_records;
    let mut records_in_response = 0u16;
    let mut records = RecordCursor::None;
    let mut remaining = 0u16;
    let continuation_len;
    let mut partial = match context.kind {
        RequestKind::Attribute | RequestKind::SearchAttributes => {
            partial_attribute_sequence(parameters)
        }
        RequestKind::Search => None,
    };

    let parsed = pdu::parse_response(header.pdu_id, parameters)?;
    match parsed {
        pdu::Response::Error(error) => return Err(error.error),
        pdu::Response::ServiceSearch(response) => {
            if header.pdu_id != expected {
                return Err(SdpError::Malformed);
            }
            total_records = response.total_records;
            records_in_response = response.current_records;
            records = RecordCursor::Search {
                handles: offset_in(response.handles, raw)?,
                index: 0,
            };
            remaining = response.current_records;
            continuation_len = response.continuation.len();
            copy_continuation(&mut continuation, response.continuation)?;
        }
        pdu::Response::ServiceAttribute(response) => {
            if header.pdu_id != expected {
                return Err(SdpError::Malformed);
            }
            // Without a continuation token there is nothing to append; keep
            // the behaviour of delivering the attributes that are present and
            // letting the sequence reader clamp a truncated element.
            if response.continuation.is_empty() {
                partial = None;
            }
            if partial.is_none() {
                total_records = 1;
                records_in_response = 1;
                let attributes = response.attributes.as_bytes();
                records = RecordCursor::Attribute {
                    offset: offset_in(attributes, raw)?,
                    len: attributes.len(),
                    record_handle: context.record_handle,
                    emitted: false,
                };
                remaining = 1;
            } else {
                total_records = 0;
            }
            continuation_len = response.continuation.len();
            copy_continuation(&mut continuation, response.continuation)?;
        }
        pdu::Response::ServiceSearchAttribute(response) => {
            if header.pdu_id != expected {
                return Err(SdpError::Malformed);
            }
            if response.continuation.is_empty() {
                partial = None;
            }
            if partial.is_none() {
                let payload = response.records.as_bytes();
                let start = offset_in(payload, raw)?;
                let end = start
                    .checked_add(payload.len())
                    .ok_or(SdpError::Malformed)?;
                let count = u16::try_from(response.records.iter().count())
                    .map_err(|_| SdpError::Malformed)?;
                records_in_response = count;
                remaining = count;
                records = RecordCursor::SearchAttributes { cursor: start, end };
            }
            total_records = records_in_response;
            continuation_len = response.continuation.len();
            copy_continuation(&mut continuation, response.continuation)?;
        }
    }

    Ok(ParsedResponse {
        records,
        remaining,
        continuation,
        continuation_len,
        total_records,
        records_in_response,
        partial,
    })
}

fn apply_parsed_response<const L2CAP_MTU: usize>(
    client: &mut Client<L2CAP_MTU>,
    parsed: ParsedResponse,
    kind: RequestKind,
    now: Instant,
    timeout: Duration,
) {
    match kind {
        RequestKind::Search => client.records_seen = parsed.total_records,
        RequestKind::Attribute => client.records_seen = 1,
        RequestKind::SearchAttributes => {
            client.records_seen = client
                .records_seen
                .saturating_add(parsed.records_in_response);
        }
    }

    let terminal = if parsed.continuation_len == 0 {
        Terminal::Complete {
            total_records: client.records_seen,
        }
    } else {
        Terminal::More
    };
    client.delivery = Some(Delivery {
        records: parsed.records,
        remaining: parsed.remaining,
        terminal,
    });

    if parsed.continuation_len == 0 {
        debug!(
            "sdp",
            "response complete",
            u16("handle", client.handle.raw()),
            u16("records", client.records_seen)
        );
        client.state = ClientState::Idle;
        client.request = None;
        client.deadline = None;
        client.transaction_deadline = None;
        client.clear_accumulation();
    } else {
        let continuation = parsed.continuation;
        let len = parsed.continuation_len;
        if let Some(context) = client.request.as_mut() {
            context.continuation.clear();
            let _ = context.continuation.extend_from_slice(&continuation[..len]);
        }
        client.state = ClientState::WaitingForContinue;
        client.arm_response_deadline(now, timeout);
        debug!(
            "sdp",
            "continuation pending",
            u16("handle", client.handle.raw())
        );
    }
}

fn receive_continuation<const L2CAP_MTU: usize>(
    client: &mut Client<L2CAP_MTU>,
    handle: ConnHandle,
    data: &[u8],
    now: Instant,
    timeout: Duration,
    context: &RequestContext<L2CAP_MTU>,
) -> Vec<ClientEvent, SDP_EFFECTS> {
    let mut effects = Vec::new();
    match client.append_continuation(data, context.kind) {
        Ok(ContinuationStep::Complete) => {
            let transaction_id = client.transaction_id;
            let parsed = parse_response(client.response.as_slice(), transaction_id, context);
            match parsed {
                Ok(parsed) => {
                    apply_parsed_response(client, parsed, context.kind, now, timeout);
                }
                Err(error) => {
                    warn!(
                        "sdp",
                        "assembled response rejected",
                        u16("handle", handle.raw())
                    );
                    client.clear_accumulation();
                    client.state = ClientState::Idle;
                    client.request = None;
                    client.deadline = None;
                    client.transaction_deadline = None;
                    let _ = effects.push(ClientEvent::Error {
                        handle,
                        owner: client.owner,
                        error,
                    });
                }
            }
        }
        Ok(ContinuationStep::More(continuation)) => {
            if let Some(context) = client.request.as_mut() {
                context.continuation.clear();
                let _ = context.continuation.extend_from_slice(continuation);
            }
            client.state = ClientState::WaitingForContinue;
            client.arm_response_deadline(now, timeout);
            // Deliver the terminal event through the same pull path as the
            // records so a full application event queue cannot drop it.
            client.delivery = Some(Delivery {
                records: RecordCursor::None,
                remaining: 0,
                terminal: Terminal::More,
            });
            debug!("sdp", "continuation pending", u16("handle", handle.raw()));
        }
        Err(error) => {
            warn!("sdp", "continuation rejected", u16("handle", handle.raw()));
            client.clear_accumulation();
            client.state = ClientState::Idle;
            client.request = None;
            client.deadline = None;
            client.transaction_deadline = None;
            let _ = effects.push(ClientEvent::Error {
                handle,
                owner: client.owner,
                error,
            });
        }
    }
    effects
}

fn receive_stream_continuation<const L2CAP_MTU: usize>(
    client: &mut Client<L2CAP_MTU>,
    handle: ConnHandle,
    data: &[u8],
    now: Instant,
    timeout: Duration,
    _context: &RequestContext<L2CAP_MTU>,
) -> Vec<ClientEvent, SDP_EFFECTS> {
    let mut effects = Vec::new();
    let result = (|| -> Result<(), SdpError> {
        let (header, parameters) = pdu::parse_pdu(data)?;
        if header.transaction_id != client.transaction_id {
            return Err(SdpError::Malformed);
        }
        if header.pdu_id == pdu::PDU_ERROR_RESPONSE {
            return match pdu::parse_response(header.pdu_id, parameters)? {
                pdu::Response::Error(error) => Err(error.error),
                _ => Err(SdpError::Malformed),
            };
        }
        if header.pdu_id != pdu::PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE {
            return Err(SdpError::Malformed);
        }
        let (payload, continuation) = pdu::attribute_continuation(parameters)?;
        client.continue_search_attribute_stream(payload, continuation, now, timeout)
    })();
    if let Err(error) = result {
        warn!("sdp", "continuation rejected", u16("handle", handle.raw()));
        client.clear_accumulation();
        client.state = ClientState::Idle;
        client.request = None;
        client.deadline = None;
        client.transaction_deadline = None;
        client.delivery = None;
        let _ = effects.push(ClientEvent::Error {
            handle,
            owner: client.owner,
            error,
        });
    }
    effects
}

fn copy_continuation(
    destination: &mut [u8; MAX_CONTINUATION_STATE],
    source: &[u8],
) -> Result<(), SdpError> {
    if source.len() > MAX_CONTINUATION_STATE {
        return Err(SdpError::Malformed);
    }
    destination[..source.len()].copy_from_slice(source);
    Ok(())
}

fn offset_in(attributes: &[u8], response: &[u8]) -> Result<usize, SdpError> {
    let base = response.as_ptr() as usize;
    let pointer = attributes.as_ptr() as usize;
    pointer
        .checked_sub(base)
        .filter(|offset| {
            offset
                .checked_add(attributes.len())
                .is_some_and(|end| end <= response.len())
        })
        .ok_or(SdpError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HANDLE: ConnHandle = match ConnHandle::new(1) {
        Some(handle) => handle,
        None => unreachable!(),
    };

    fn attribute_pair(id: u16, value: &[u8]) -> std::vec::Vec<u8> {
        let mut pair = std::vec::Vec::new();
        pair.push(0x09);
        pair.extend_from_slice(&id.to_be_bytes());
        pair.extend_from_slice(value);
        pair
    }

    fn uint32_value(value: u32) -> std::vec::Vec<u8> {
        let mut bytes = std::vec::Vec::new();
        bytes.push(0x0a);
        bytes.extend_from_slice(&value.to_be_bytes());
        bytes
    }

    fn text_value(text: &[u8]) -> std::vec::Vec<u8> {
        let mut bytes = std::vec::Vec::new();
        bytes.push(0x25);
        bytes.push(text.len() as u8);
        bytes.extend_from_slice(text);
        bytes
    }

    fn sequence(payload: &[u8]) -> std::vec::Vec<u8> {
        let mut bytes = sequence_header(payload.len());
        bytes.extend_from_slice(payload);
        bytes
    }

    /// Builds a sequence header that advertises `declared` payload bytes; the
    /// caller supplies only a prefix of that payload for a partial response.
    fn sequence_header(declared: usize) -> std::vec::Vec<u8> {
        let mut bytes = std::vec::Vec::new();
        bytes.push(0x36);
        bytes.extend_from_slice(&(declared as u16).to_be_bytes());
        bytes
    }

    fn response_pdu(
        pdu_id: u8,
        transaction_id: u16,
        attribute_bytes: &[u8],
        continuation: &[u8],
    ) -> std::vec::Vec<u8> {
        let mut pdu = std::vec::Vec::new();
        pdu.push(pdu_id);
        pdu.extend_from_slice(&transaction_id.to_be_bytes());
        let parameter_len = 2 + attribute_bytes.len() + 1 + continuation.len();
        pdu.extend_from_slice(&(parameter_len as u16).to_be_bytes());
        pdu.extend_from_slice(&(attribute_bytes.len() as u16).to_be_bytes());
        pdu.extend_from_slice(attribute_bytes);
        pdu.push(continuation.len() as u8);
        pdu.extend_from_slice(continuation);
        pdu
    }

    fn search_response_pdu(
        transaction_id: u16,
        total_records: u16,
        handles: &[u32],
        continuation: &[u8],
    ) -> std::vec::Vec<u8> {
        let mut pdu = std::vec::Vec::new();
        pdu.push(0x03);
        pdu.extend_from_slice(&transaction_id.to_be_bytes());
        let parameter_len = 4 + handles.len() * 4 + 1 + continuation.len();
        pdu.extend_from_slice(&(parameter_len as u16).to_be_bytes());
        pdu.extend_from_slice(&total_records.to_be_bytes());
        pdu.extend_from_slice(&(handles.len() as u16).to_be_bytes());
        for handle in handles {
            pdu.extend_from_slice(&handle.to_be_bytes());
        }
        pdu.push(continuation.len() as u8);
        pdu.extend_from_slice(continuation);
        pdu
    }

    /// Feeds one response and drains every record and the terminal event.
    fn receive(
        state: &mut SdpState<1, 1, 672>,
        cid: ChannelId,
        pdu: &[u8],
    ) -> std::vec::Vec<ClientEvent> {
        let mut effects: std::vec::Vec<ClientEvent> = state
            .client_receive(HANDLE, cid, pdu, Instant::ZERO)
            .into_iter()
            .collect();
        while let Some(effect) = state.next_client_event() {
            effects.push(effect);
        }
        effects
    }

    fn client_state() -> (SdpState<1, 1, 672>, ChannelId) {
        let cid = ChannelId::new(0x40).expect("channel id");
        let mut state = SdpState::<1, 1, 672>::new(SdpConfig::default());
        state
            .start_connect(HANDLE, cid, OwnerId::UNOWNED)
            .expect("connect");
        state.on_channel_opened(HANDLE, cid);
        (state, cid)
    }

    fn records(
        state: &SdpState<1, 1, 672>,
        effects: &[ClientEvent],
    ) -> std::vec::Vec<(u32, std::vec::Vec<u8>)> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                ClientEvent::ServiceRecord {
                    record_handle,
                    offset,
                    len,
                    ..
                } => Some((
                    *record_handle,
                    state
                        .attributes(HANDLE, *offset, *len)
                        .expect("attributes")
                        .to_vec(),
                )),
                _ => None,
            })
            .collect()
    }

    fn complete(effects: &[ClientEvent]) -> bool {
        effects
            .iter()
            .any(|effect| matches!(effect, ClientEvent::Complete { .. }))
    }

    trait Prepare {
        fn start_search(
            &mut self,
            pattern: &[Uuid],
            max_records: u16,
            now: Instant,
        ) -> Result<ChannelId, Error>;
        fn start_get_attributes(
            &mut self,
            record_handle: u32,
            attributes: &[AttributeRange],
            max_bytes: u16,
            now: Instant,
        ) -> Result<ChannelId, Error>;
        fn start_search_attributes(
            &mut self,
            pattern: &[Uuid],
            attributes: &[AttributeRange],
            max_bytes: u16,
            now: Instant,
        ) -> Result<ChannelId, Error>;
        fn start_continue(&mut self, now: Instant) -> Result<ChannelId, Error>;
    }

    impl Prepare for SdpState<1, 1, 672> {
        fn start_search(
            &mut self,
            pattern: &[Uuid],
            max_records: u16,
            now: Instant,
        ) -> Result<ChannelId, Error> {
            let (cid, prepared) = self.prepare_search(HANDLE, pattern, max_records, now)?;
            self.commit_prepared(prepared);
            Ok(cid)
        }

        fn start_get_attributes(
            &mut self,
            record_handle: u32,
            attributes: &[AttributeRange],
            max_bytes: u16,
            now: Instant,
        ) -> Result<ChannelId, Error> {
            let (cid, prepared) =
                self.prepare_get_attributes(HANDLE, record_handle, attributes, max_bytes, now)?;
            self.commit_prepared(prepared);
            Ok(cid)
        }

        fn start_search_attributes(
            &mut self,
            pattern: &[Uuid],
            attributes: &[AttributeRange],
            max_bytes: u16,
            now: Instant,
        ) -> Result<ChannelId, Error> {
            let (cid, prepared) =
                self.prepare_search_attributes(HANDLE, pattern, attributes, max_bytes, now)?;
            self.commit_prepared(prepared);
            Ok(cid)
        }

        fn start_continue(&mut self, now: Instant) -> Result<ChannelId, Error> {
            let (cid, prepared) = self.prepare_continue(HANDLE, now)?;
            self.commit_prepared(prepared);
            Ok(cid)
        }
    }

    #[test]
    fn prepare_rejects_out_of_range_request_limits() {
        let (mut state, _cid) = client_state();
        let pattern = [Uuid::Uuid16(0x1101)];
        let ranges = [AttributeRange::single(0)];

        assert_eq!(
            state.start_search(&pattern, 0, Instant::ZERO),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            state.start_get_attributes(
                0x0001_2345,
                &ranges,
                MIN_MAX_ATTRIBUTE_BYTES - 1,
                Instant::ZERO,
            ),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            state.start_search_attributes(
                &pattern,
                &ranges,
                MIN_MAX_ATTRIBUTE_BYTES - 1,
                Instant::ZERO,
            ),
            Err(Error::InvalidParameter)
        );
    }

    #[test]
    fn prepare_accepts_more_than_sixteen_attribute_ranges() {
        let mut ranges = [AttributeRange::single(0); 24];
        for (index, range) in ranges.iter_mut().enumerate() {
            *range = AttributeRange::single(0x0100 + index as u16);
        }

        let (mut state, _cid) = client_state();
        state
            .start_get_attributes(0x0001_2345, &ranges, 672, Instant::ZERO)
            .expect("get attributes");
        let (header, parameters) = pdu::parse_pdu(state.tx_scratch()).expect("encoded request");
        let pdu::Request::ServiceAttribute(request) =
            pdu::parse_request(header.pdu_id, parameters).expect("parsed request")
        else {
            panic!("wrong request type");
        };
        assert_eq!(
            request.attributes.iter().collect::<std::vec::Vec<_>>(),
            ranges.to_vec()
        );

        let (mut state, _cid) = client_state();
        state
            .start_search_attributes(&[Uuid::Uuid16(0x1101)], &ranges, 672, Instant::ZERO)
            .expect("search attributes");
        let (header, parameters) = pdu::parse_pdu(state.tx_scratch()).expect("encoded request");
        let pdu::Request::ServiceSearchAttribute(request) =
            pdu::parse_request(header.pdu_id, parameters).expect("parsed request")
        else {
            panic!("wrong request type");
        };
        assert_eq!(
            request.attributes.iter().collect::<std::vec::Vec<_>>(),
            ranges.to_vec()
        );
    }

    #[test]
    fn continuation_replays_more_than_sixteen_attribute_ranges() {
        let mut ranges = [AttributeRange::single(0); 24];
        for (index, range) in ranges.iter_mut().enumerate() {
            *range = AttributeRange::single(0x0100 + index as u16);
        }

        let (mut state, cid) = client_state();
        state
            .start_get_attributes(0x0001_2345, &ranges, 672, Instant::ZERO)
            .expect("get attributes");
        state.clients[0].as_mut().expect("client").state = ClientState::WaitingForContinue;
        assert_eq!(state.start_continue(Instant::ZERO), Ok(cid));

        let (header, parameters) = pdu::parse_pdu(state.tx_scratch()).expect("encoded request");
        let pdu::Request::ServiceAttribute(request) =
            pdu::parse_request(header.pdu_id, parameters).expect("parsed request")
        else {
            panic!("wrong request type");
        };
        assert_eq!(
            request.attributes.iter().collect::<std::vec::Vec<_>>(),
            ranges.to_vec()
        );
    }

    #[test]
    fn search_attribute_continuation_resumes_mid_record() {
        let (mut state, cid) = client_state();
        state
            .start_search_attributes(
                &[Uuid::Uuid16(0x1101)],
                &[AttributeRange::range(0, 0xffff).unwrap()],
                672,
                Instant::ZERO,
            )
            .expect("request");

        let first_pair = attribute_pair(0x0000, &uint32_value(1));
        let second_pair = attribute_pair(0x0100, &text_value(b"ab"));
        let mut record_payload = first_pair.clone();
        record_payload.extend_from_slice(&second_pair);
        let record = sequence(&record_payload);

        // The outer sequence spans the complete record; only the record header
        // and its first attribute pair arrive in the first response.
        let mut first_region = sequence_header(record.len());
        first_region.extend_from_slice(&record[..3 + first_pair.len()]);
        let first = response_pdu(0x07, 1, &first_region, &[0xaa]);
        let effects = receive(&mut state, cid, &first);
        assert!(
            effects
                .iter()
                .any(|effect| matches!(effect, ClientEvent::More { .. })),
            "first partial response asks for continuation"
        );
        assert!(records(&state, &effects).is_empty());
        assert!(!complete(&effects));

        state.start_continue(Instant::ZERO).expect("continue");
        let second = response_pdu(0x07, 2, &second_pair, &[]);
        let effects = receive(&mut state, cid, &second);
        let records = records(&state, &effects);
        assert_eq!(records.len(), 1, "the record is emitted exactly once");
        assert_eq!(records[0].1, record_payload);
        assert!(complete(&effects));
    }

    #[test]
    fn search_attribute_continuation_starts_with_a_record_header() {
        let (mut state, cid) = client_state();
        state
            .start_search_attributes(
                &[Uuid::Uuid16(0x1101)],
                &[AttributeRange::range(0, 0xffff).unwrap()],
                672,
                Instant::ZERO,
            )
            .expect("request");

        let first_payload = attribute_pair(0x0000, &uint32_value(1));
        let second_payload = attribute_pair(0x0000, &uint32_value(2));
        let first_record = sequence(&first_payload);
        let second_record = sequence(&second_payload);

        let mut outer_payload = first_record.clone();
        outer_payload.extend_from_slice(&second_record);
        let mut first_region = sequence_header(outer_payload.len());
        first_region.extend_from_slice(&first_record);
        let first = response_pdu(0x07, 1, &first_region, &[0xbb]);
        let effects = receive(&mut state, cid, &first);
        assert!(
            effects
                .iter()
                .any(|effect| matches!(effect, ClientEvent::More { .. }))
        );
        assert!(records(&state, &effects).is_empty());

        state.start_continue(Instant::ZERO).expect("continue");
        // The continuation begins with the next record's own sequence header.
        let second = response_pdu(0x07, 2, &second_record, &[]);
        let effects = receive(&mut state, cid, &second);
        let records = records(&state, &effects);
        assert_eq!(records.len(), 2, "both records are emitted exactly once");
        assert_eq!(records[0].0, 1);
        assert_eq!(records[1].0, 2);
        assert_eq!(records[0].1, first_payload);
        assert_eq!(records[1].1, second_payload);
        assert!(complete(&effects));
    }

    #[test]
    fn service_attribute_continuation_assembles_the_sequence() {
        let (mut state, cid) = client_state();
        state
            .start_get_attributes(
                0x0001_2345,
                &[AttributeRange::range(0, 0xffff).unwrap()],
                672,
                Instant::ZERO,
            )
            .expect("request");

        let first_pair = attribute_pair(0x0000, &uint32_value(1));
        let second_pair = attribute_pair(0x0100, &text_value(b"ab"));
        let mut payload = first_pair.clone();
        payload.extend_from_slice(&second_pair);

        let mut first_region = sequence_header(payload.len());
        first_region.extend_from_slice(&payload[..first_pair.len()]);
        let first = response_pdu(0x05, 1, &first_region, &[0xcc]);
        let effects = receive(&mut state, cid, &first);
        assert!(
            effects
                .iter()
                .any(|effect| matches!(effect, ClientEvent::More { .. }))
        );
        assert!(records(&state, &effects).is_empty());

        state.start_continue(Instant::ZERO).expect("continue");
        let second = response_pdu(0x05, 2, &second_pair, &[]);
        let effects = receive(&mut state, cid, &second);
        let records = records(&state, &effects);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].0, 0x0001_2345);
        assert_eq!(records[0].1, payload);
        assert!(complete(&effects));
    }

    #[test]
    fn truncated_sequence_without_continuation_keeps_the_prefix() {
        // A peer that cuts the attribute list and stops without a continuation
        // token gets the same treatment as the existing truncated-attribute
        // path: the complete prefix is delivered and the sequence is clamped.
        let (mut state, cid) = client_state();
        state
            .start_search_attributes(
                &[Uuid::Uuid16(0x1101)],
                &[AttributeRange::range(0, 0xffff).unwrap()],
                672,
                Instant::ZERO,
            )
            .expect("request");

        let pair = attribute_pair(0x0000, &uint32_value(1));
        let record = sequence(&pair);
        let mut region = sequence_header(record.len() + 7);
        region.extend_from_slice(&record);
        let response = response_pdu(0x07, 1, &region, &[]);
        let effects = receive(&mut state, cid, &response);
        let records = records(&state, &effects);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].1, pair);
        assert!(complete(&effects));
    }

    fn request_transaction_id(state: &SdpState<1, 1, 672>) -> u16 {
        pdu::parse_pdu(state.tx_scratch())
            .expect("outgoing request")
            .0
            .transaction_id
    }

    #[test]
    fn uncommitted_prepare_leaves_the_client_retryable() {
        let (mut state, _cid) = client_state();
        let ranges = [AttributeRange::single(0x0000)];

        // Simulate `l2cap.send` returning WouldBlock: the prepared request is
        // dropped without commit and the client stays idle.
        let (_cid, prepared) = state
            .prepare_get_attributes(HANDLE, 0x0001_2345, &ranges, 672, Instant::ZERO)
            .expect("prepare");
        drop(prepared);
        assert_eq!(state.clients[0].as_ref().unwrap().state, ClientState::Idle);

        let (_cid, prepared) = state
            .prepare_get_attributes(HANDLE, 0x0001_2345, &ranges, 672, Instant::ZERO)
            .expect("retry prepare");
        state.commit_prepared(prepared);
        assert_eq!(
            state.clients[0].as_ref().unwrap().state,
            ClientState::WaitingResponse
        );
    }

    #[test]
    fn uncommitted_continue_keeps_the_partial_transaction() {
        let (mut state, cid) = client_state();
        state
            .start_search_attributes(
                &[Uuid::Uuid16(0x1101)],
                &[AttributeRange::range(0, 0xffff).unwrap()],
                672,
                Instant::ZERO,
            )
            .expect("request");
        let txid = request_transaction_id(&state);
        let pair = attribute_pair(0x0000, &uint32_value(1));
        let record = sequence(&pair);
        let mut region = sequence_header(record.len());
        region.extend_from_slice(&record[..3]);
        let first = response_pdu(0x07, txid, &region, &[0xcc]);
        let effects = receive(&mut state, cid, &first);
        assert!(
            effects
                .iter()
                .any(|effect| matches!(effect, ClientEvent::More { .. }))
        );
        assert_eq!(
            state.clients[0].as_ref().unwrap().state,
            ClientState::WaitingForContinue
        );

        // A WouldBlock on the continuation leaves WaitingForContinue and the
        // stored continuation state intact, so the same call can be retried.
        let (_cid, prepared) = state
            .prepare_continue(HANDLE, Instant::ZERO)
            .expect("prepare continue");
        drop(prepared);
        assert_eq!(
            state.clients[0].as_ref().unwrap().state,
            ClientState::WaitingForContinue
        );
        let (_cid, prepared) = state
            .prepare_continue(HANDLE, Instant::ZERO)
            .expect("retry prepare continue");
        state.commit_prepared(prepared);
        assert_eq!(
            state.clients[0].as_ref().unwrap().state,
            ClientState::WaitingResponse
        );
        let txid = request_transaction_id(&state);
        let second = response_pdu(0x07, txid, &pair, &[]);
        let effects = receive(&mut state, cid, &second);
        assert_eq!(records(&state, &effects).len(), 1);
    }

    #[test]
    fn search_attribute_stream_delivers_records_beyond_the_reassembly_buffer() {
        let (mut state, cid) = client_state();
        state
            .start_search_attributes(
                &[Uuid::Uuid16(0x1101)],
                &[AttributeRange::range(0, 0xffff).unwrap()],
                672,
                Instant::ZERO,
            )
            .expect("request");

        // Every record is small, but the complete sequence exceeds the 4096
        // byte reassembly buffer, so it must be delivered record by record.
        let count = (SDP_RESPONSE_CAPACITY / 11 + 20) as u32;
        let mut payload = std::vec::Vec::new();
        for index in 0..count {
            payload.extend_from_slice(&sequence(&attribute_pair(0x0000, &uint32_value(index))));
        }
        assert!(payload.len() > SDP_RESPONSE_CAPACITY);

        let mut pos = 0usize;
        let mut delivered = std::vec::Vec::new();
        let mut first = true;
        let mut total = 0u16;
        while pos < payload.len() {
            let end = (pos + 600).min(payload.len());
            let chunk = &payload[pos..end];
            let continuation = if end < payload.len() {
                &[0xaa][..]
            } else {
                &[][..]
            };
            let txid = if first {
                request_transaction_id(&state)
            } else {
                state.start_continue(Instant::ZERO).expect("continue");
                request_transaction_id(&state)
            };
            let region = if first {
                let mut region = sequence_header(payload.len());
                region.extend_from_slice(chunk);
                region
            } else {
                chunk.to_vec()
            };
            let response = response_pdu(0x07, txid, &region, continuation);
            let effects = receive(&mut state, cid, &response);
            delivered.extend(records(&state, &effects).into_iter().map(|record| record.0));
            for effect in &effects {
                if let ClientEvent::Complete { total_records, .. } = effect {
                    total = *total_records;
                }
            }
            first = false;
            pos = end;
        }

        assert_eq!(
            delivered,
            (0..count).collect::<std::vec::Vec<_>>(),
            "every record is delivered exactly once"
        );
        assert_eq!(total, u16::try_from(count).unwrap());
    }

    #[test]
    fn oversized_single_record_is_rejected_after_delivering_complete_records() {
        let (mut state, cid) = client_state();
        state
            .start_search_attributes(
                &[Uuid::Uuid16(0x1101)],
                &[AttributeRange::range(0, 0xffff).unwrap()],
                672,
                Instant::ZERO,
            )
            .expect("request");

        let txid = request_transaction_id(&state);
        let first_record = sequence(&attribute_pair(0x0000, &uint32_value(1)));
        let second_record = sequence(&attribute_pair(0x0000, &uint32_value(2)));
        let mut region = sequence_header(5000);
        region.extend_from_slice(&first_record);
        region.extend_from_slice(&second_record);
        // The next record declares more than the reassembly buffer holds.
        region.extend_from_slice(&sequence_header(SDP_RESPONSE_CAPACITY + 1));
        let response = response_pdu(0x07, txid, &region, &[0x01]);
        let effects = receive(&mut state, cid, &response);

        assert_eq!(delivered_handles(&effects), [1, 2]);
        assert!(effects.iter().any(|effect| matches!(
            effect,
            ClientEvent::Error {
                error: SdpError::NoResources,
                ..
            }
        )));
    }

    fn delivered_handles(effects: &[ClientEvent]) -> std::vec::Vec<u32> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                ClientEvent::ServiceRecord { record_handle, .. } => Some(*record_handle),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn search_response_delivers_more_than_sixteen_records() {
        let (mut state, cid) = client_state();
        state
            .start_search(&[Uuid::Uuid16(0x1101)], 32, Instant::ZERO)
            .expect("request");

        let handles: std::vec::Vec<u32> = (0..24).map(|index| 0x1000 + index).collect();
        let response = search_response_pdu(1, 24, &handles, &[]);
        let effects = receive(&mut state, cid, &response);

        assert_eq!(delivered_handles(&effects), handles);
        assert!(effects.iter().any(|effect| matches!(
            effect,
            ClientEvent::Complete {
                total_records: 24,
                ..
            }
        )));
    }

    #[test]
    fn partial_search_response_delivers_more_than_sixteen_records_then_more() {
        let (mut state, cid) = client_state();
        state
            .start_search(&[Uuid::Uuid16(0x1101)], 40, Instant::ZERO)
            .expect("request");

        let handles: std::vec::Vec<u32> = (0..20).map(|index| 0x2000 + index).collect();
        let response = search_response_pdu(1, 40, &handles, &[0x01]);
        let effects = receive(&mut state, cid, &response);

        assert_eq!(delivered_handles(&effects), handles);
        assert!(
            effects
                .iter()
                .any(|effect| matches!(effect, ClientEvent::More { .. }))
        );
        assert!(!complete(&effects));
        state
            .start_continue(Instant::ZERO)
            .expect("continuation is available once every record has been delivered");
    }

    #[test]
    fn many_continuation_rounds_complete_with_default_config() {
        let (mut state, cid) = client_state();
        let total = 12u16;
        state
            .start_search(&[Uuid::Uuid16(0x1101)], total, Instant::ZERO)
            .expect("request");

        for index in 0..total {
            let handle = [0x3000 + u32::from(index)];
            let continuation = if index + 1 < total {
                &[u8::try_from(index + 1).unwrap()][..]
            } else {
                &[][..]
            };
            let response = search_response_pdu(index + 1, total, &handle, continuation);
            let effects = receive(&mut state, cid, &response);
            assert_eq!(delivered_handles(&effects), handle);
            if index + 1 < total {
                assert!(
                    effects
                        .iter()
                        .any(|effect| matches!(effect, ClientEvent::More { .. }))
                );
                state
                    .start_continue(Instant::ZERO)
                    .expect("continuation rounds are bounded by time, not count");
            } else {
                assert!(complete(&effects));
            }
        }
    }

    #[test]
    fn transaction_timeout_bounds_continuation_rounds() {
        let cid = ChannelId::new(0x40).expect("channel id");
        let mut state = SdpState::<1, 1, 672>::new(SdpConfig {
            transaction_timeout: Duration::from_secs(5),
            ..SdpConfig::default()
        });
        state
            .start_connect(HANDLE, cid, OwnerId::UNOWNED)
            .expect("connect");
        state.on_channel_opened(HANDLE, cid);
        state
            .start_search(&[Uuid::Uuid16(0x1101)], 4, Instant::ZERO)
            .expect("request");

        let response = search_response_pdu(1, 4, &[0x1000], &[0x01]);
        let effects = receive(&mut state, cid, &response);
        assert!(
            effects
                .iter()
                .any(|effect| matches!(effect, ClientEvent::More { .. }))
        );
        let deadline = Instant::from_micros(5_000_000);
        assert_eq!(state.next_deadline(), Some(deadline));
        assert_eq!(state.start_continue(deadline), Err(Error::Timeout));
        assert_eq!(state.clients[0].as_ref().unwrap().state, ClientState::Idle);
    }

    #[test]
    fn search_attribute_response_delivers_more_than_sixteen_records() {
        let (mut state, cid) = client_state();
        state
            .start_search_attributes(
                &[Uuid::Uuid16(0x1101)],
                &[AttributeRange::range(0, 0xffff).unwrap()],
                672,
                Instant::ZERO,
            )
            .expect("request");

        let mut records = std::vec::Vec::new();
        for index in 0..20u32 {
            records.extend_from_slice(&sequence(&attribute_pair(0x0000, &uint32_value(index))));
        }
        let region = sequence(&records);
        let response = response_pdu(0x07, 1, &region, &[]);
        let effects = receive(&mut state, cid, &response);

        assert_eq!(
            delivered_handles(&effects),
            (0..20).collect::<std::vec::Vec<_>>()
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            ClientEvent::Complete {
                total_records: 20,
                ..
            }
        )));
    }

    #[test]
    fn response_while_records_are_pending_is_reported_not_dropped() {
        let (mut state, cid) = client_state();
        state
            .start_search(&[Uuid::Uuid16(0x1101)], 32, Instant::ZERO)
            .expect("request");

        let handles: std::vec::Vec<u32> = (0..24).map(|index| 0x3000 + index).collect();
        let response = search_response_pdu(1, 24, &handles, &[]);
        let immediate = state.client_receive(HANDLE, cid, &response, Instant::ZERO);
        assert!(immediate.is_empty(), "records are delivered lazily");

        // A second PDU before the first response is drained cannot overwrite
        // the bytes the pending records reference.
        let rejected = state.client_receive(HANDLE, cid, &response, Instant::ZERO);
        assert!(rejected.iter().any(|effect| matches!(
            effect,
            ClientEvent::Error {
                error: SdpError::Malformed,
                ..
            }
        )));

        let mut delivered = std::vec::Vec::new();
        while let Some(effect) = state.next_client_event() {
            if let ClientEvent::ServiceRecord { record_handle, .. } = effect {
                delivered.push(record_handle);
            }
        }
        assert_eq!(delivered, handles, "no record is lost after the error");
    }
}
