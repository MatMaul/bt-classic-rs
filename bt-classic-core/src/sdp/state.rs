//! Per-stack SDP client and server state.

use crate::{debug, warn};

use crate::collections::Vec;

use crate::addr::ConnHandle;
use crate::error::Error;
use crate::l2cap::ChannelId;
use crate::time::{Duration, Instant};

use super::Uuid;
use super::client::{ClientEvent, RequestContext, RequestKind, SDP_EFFECTS};
use super::error::SdpError;
use super::pdu::{
    self, AttributeRange, MAX_ATTRIBUTE_RANGES, MAX_CONTINUATION_STATE, MAX_SERVICE_UUIDS,
};
use super::server::ServerState;
use super::service::ServiceSet;

/// SDP configuration.
#[derive(Clone, Copy, Debug)]
pub struct SdpConfig {
    /// Local services advertised by the SDP server. When non-empty and valid, SDP
    /// is served on PSM `0x0001` and incoming channels are accepted
    /// automatically.
    pub services: ServiceSet,
    /// Maximum time to wait for a response or continuation.
    pub response_timeout: Duration,
    /// Maximum number of continuation rounds for one client transaction.
    pub max_continuations: u8,
}

impl Default for SdpConfig {
    fn default() -> Self {
        Self {
            services: ServiceSet::empty(),
            response_timeout: Duration::from_secs(30),
            max_continuations: 8,
        }
    }
}

impl SdpConfig {
    /// Validates the configured service registry.
    pub fn validate(&self) -> Result<(), SdpError> {
        self.services.validate()
    }
}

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

struct Client<const L2CAP_MTU: usize> {
    handle: ConnHandle,
    cid: ChannelId,
    state: ClientState,
    transaction_id: u16,
    request: Option<RequestContext>,
    response: Vec<u8, L2CAP_MTU>,
    pending_events: usize,
    records_seen: u16,
    rounds: u8,
    deadline: Option<Instant>,
}

impl<const L2CAP_MTU: usize> Client<L2CAP_MTU> {
    fn new(handle: ConnHandle, cid: ChannelId) -> Self {
        Self {
            handle,
            cid,
            state: ClientState::Connecting,
            transaction_id: 0,
            request: None,
            response: Vec::new(),
            pending_events: 0,
            records_seen: 0,
            rounds: 0,
            deadline: None,
        }
    }

    fn begin(
        &mut self,
        request: RequestContext,
        transaction_id: u16,
        now: Instant,
        timeout: Duration,
    ) {
        self.request = Some(request);
        self.transaction_id = transaction_id;
        self.state = ClientState::WaitingResponse;
        self.records_seen = 0;
        self.rounds = 0;
        self.deadline = Some(now.wrapping_add(timeout));
    }
}

/// The SDP state owned by the stack.
pub(crate) struct SdpState<
    const MAX_CONNECTIONS: usize,
    const MAX_CHANNELS: usize,
    const L2CAP_MTU: usize,
> {
    config: SdpConfig,
    clients: Vec<Option<Client<L2CAP_MTU>>, MAX_CONNECTIONS>,
    server: ServerState<MAX_CHANNELS>,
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
    ) -> Result<(), Error> {
        if self.client_index(handle).is_some() {
            return Err(Error::WouldBlock);
        }
        let index = self.free_client_slot().ok_or(Error::NoResources)?;
        self.clients[index] = Some(Client::new(handle, cid));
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

    /// Returns the most recent raw response retained for the client on `handle`.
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
            let active = self.clients[index].as_ref().is_some_and(|client| {
                !matches!(client.state, ClientState::Idle | ClientState::Connecting)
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

    // ---- client requests ----

    pub(crate) fn prepare_search(
        &mut self,
        handle: ConnHandle,
        pattern: &[Uuid],
        max_records: u16,
        now: Instant,
    ) -> Result<ChannelId, Error> {
        if pattern.is_empty() || pattern.len() > MAX_SERVICE_UUIDS {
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
            ranges: Vec::new(),
            record_handle: 0,
            max_records,
            max_bytes: 0,
            continuation: Vec::new(),
        };
        let timeout = self.config.response_timeout;
        let client = self.clients[index].as_mut().ok_or(Error::NotFound)?;
        client.begin(context, transaction_id, now, timeout);
        Ok(cid)
    }

    pub(crate) fn prepare_get_attributes(
        &mut self,
        handle: ConnHandle,
        record_handle: u32,
        attributes: &[AttributeRange],
        max_bytes: u16,
        now: Instant,
    ) -> Result<ChannelId, Error> {
        if attributes.len() > MAX_ATTRIBUTE_RANGES {
            return Err(Error::InvalidParameter);
        }
        let index = self.ready_client(handle)?;
        let cid = self.clients[index].as_ref().ok_or(Error::NotFound)?.cid;
        let transaction_id = self.allocate_transaction_id();
        let length = pdu::encode_service_attribute_request(
            &mut self.tx_scratch,
            transaction_id,
            record_handle,
            max_bytes,
            attributes,
            &[],
        )?;
        self.tx_len = length;

        let mut ranges = Vec::new();
        ranges
            .extend_from_slice(attributes)
            .map_err(|_| Error::InvalidParameter)?;
        let context = RequestContext {
            kind: RequestKind::Attribute,
            pattern: Vec::new(),
            ranges,
            record_handle,
            max_records: 0,
            max_bytes,
            continuation: Vec::new(),
        };
        let timeout = self.config.response_timeout;
        let client = self.clients[index].as_mut().ok_or(Error::NotFound)?;
        client.begin(context, transaction_id, now, timeout);
        Ok(cid)
    }

    pub(crate) fn prepare_search_attributes(
        &mut self,
        handle: ConnHandle,
        pattern: &[Uuid],
        attributes: &[AttributeRange],
        max_bytes: u16,
        now: Instant,
    ) -> Result<ChannelId, Error> {
        if pattern.is_empty() || pattern.len() > MAX_SERVICE_UUIDS {
            return Err(Error::InvalidParameter);
        }
        if attributes.len() > MAX_ATTRIBUTE_RANGES {
            return Err(Error::InvalidParameter);
        }
        let index = self.ready_client(handle)?;
        let cid = self.clients[index].as_ref().ok_or(Error::NotFound)?.cid;
        let transaction_id = self.allocate_transaction_id();
        let length = pdu::encode_service_search_attribute_request(
            &mut self.tx_scratch,
            transaction_id,
            pattern,
            max_bytes,
            attributes,
            &[],
        )?;
        self.tx_len = length;

        let mut pattern_vec = Vec::new();
        pattern_vec
            .extend_from_slice(pattern)
            .map_err(|_| Error::InvalidParameter)?;
        let mut ranges = Vec::new();
        ranges
            .extend_from_slice(attributes)
            .map_err(|_| Error::InvalidParameter)?;
        let context = RequestContext {
            kind: RequestKind::SearchAttributes,
            pattern: pattern_vec,
            ranges,
            record_handle: 0,
            max_records: 0,
            max_bytes,
            continuation: Vec::new(),
        };
        let timeout = self.config.response_timeout;
        let client = self.clients[index].as_mut().ok_or(Error::NotFound)?;
        client.begin(context, transaction_id, now, timeout);
        Ok(cid)
    }

    pub(crate) fn prepare_continue(
        &mut self,
        handle: ConnHandle,
        now: Instant,
    ) -> Result<ChannelId, Error> {
        let index = self.client_index(handle).ok_or(Error::NotFound)?;
        let (cid, context) = {
            let client = self.clients[index].as_ref().ok_or(Error::NotFound)?;
            if client.state != ClientState::WaitingForContinue {
                return Err(Error::UnexpectedEvent);
            }
            if client.pending_events != 0 {
                return Err(Error::WouldBlock);
            }
            if client.rounds >= self.config.max_continuations {
                warn!(
                    "sdp",
                    "continuation limit reached",
                    u16("handle", handle.raw()),
                    u16("rounds", u16::from(client.rounds))
                );
                if let Some(client) = self.clients[index].as_mut() {
                    client.state = ClientState::Idle;
                    client.request = None;
                    client.deadline = None;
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
            RequestKind::Attribute => pdu::encode_service_attribute_request(
                &mut self.tx_scratch,
                transaction_id,
                context.record_handle,
                context.max_bytes,
                &context.ranges,
                continuation,
            )?,
            RequestKind::SearchAttributes => pdu::encode_service_search_attribute_request(
                &mut self.tx_scratch,
                transaction_id,
                &context.pattern,
                context.max_bytes,
                &context.ranges,
                continuation,
            )?,
        };
        self.tx_len = length;
        let timeout = self.config.response_timeout;
        let client = self.clients[index].as_mut().ok_or(Error::NotFound)?;
        client.transaction_id = transaction_id;
        client.state = ClientState::WaitingResponse;
        client.rounds = client.rounds.saturating_add(1);
        client.deadline = Some(now.wrapping_add(timeout));
        Ok(cid)
    }

    pub(crate) fn prepare_raw(
        &mut self,
        handle: ConnHandle,
        pdu: &[u8],
        now: Instant,
    ) -> Result<ChannelId, Error> {
        if pdu.len() > L2CAP_MTU {
            return Err(Error::BufferTooSmall);
        }
        let index = self.ready_client(handle)?;
        let cid = self.clients[index].as_ref().ok_or(Error::NotFound)?.cid;
        self.tx_scratch[..pdu.len()].copy_from_slice(pdu);
        self.tx_len = pdu.len();
        let timeout = self.config.response_timeout;
        let client = self.clients[index].as_mut().ok_or(Error::NotFound)?;
        client.request = None;
        client.state = ClientState::WaitingRaw;
        client.deadline = Some(now.wrapping_add(timeout));
        Ok(cid)
    }

    pub(crate) fn abort_request(&mut self, handle: ConnHandle) {
        if let Some(client) = self.client_mut(handle) {
            debug!("sdp", "request aborted", u16("handle", handle.raw()));
            client.state = ClientState::Idle;
            client.request = None;
            client.deadline = None;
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
        client.response.clear();
        if client.response.extend_from_slice(data).is_err() {
            warn!(
                "sdp",
                "response too large",
                u16("handle", handle.raw()),
                u16("len", data.len().min(u16::MAX as usize) as u16)
            );
            client.state = ClientState::Idle;
            client.request = None;
            client.deadline = None;
            let _ = effects.push(ClientEvent::Error {
                handle,
                error: SdpError::Malformed,
            });
            return effects;
        }

        if client.state == ClientState::WaitingRaw {
            let len = client.response.len();
            let _ = effects.push(ClientEvent::Raw {
                handle,
                offset: 0,
                len,
            });
            client.state = ClientState::Idle;
            client.deadline = None;
            return effects;
        }

        if client.state != ClientState::WaitingResponse {
            let _ = effects.push(ClientEvent::Error {
                handle,
                error: SdpError::Malformed,
            });
            client.state = ClientState::Idle;
            client.request = None;
            client.deadline = None;
            return effects;
        }

        let transaction_id = client.transaction_id;
        let Some(context) = client.request.clone() else {
            client.state = ClientState::Idle;
            client.deadline = None;
            let _ = effects.push(ClientEvent::Error {
                handle,
                error: SdpError::Malformed,
            });
            return effects;
        };

        let parsed = parse_response(handle, client.response.as_slice(), transaction_id, &context);
        match parsed {
            Ok(parsed) => {
                for effect in parsed.effects {
                    let _ = effects.push(effect);
                }
                match context.kind {
                    RequestKind::Search => client.records_seen = parsed.total_records,
                    RequestKind::Attribute => client.records_seen = 1,
                    RequestKind::SearchAttributes => {
                        client.records_seen = client
                            .records_seen
                            .saturating_add(parsed.records_in_response);
                    }
                }

                if parsed.continuation_len == 0 {
                    debug!(
                        "sdp",
                        "response complete",
                        u16("handle", handle.raw()),
                        u16("records", client.records_seen)
                    );
                    let _ = effects.push(ClientEvent::Complete {
                        handle,
                        total_records: client.records_seen,
                    });
                    client.state = ClientState::Idle;
                    client.request = None;
                    client.deadline = None;
                } else {
                    let continuation = parsed.continuation;
                    let len = parsed.continuation_len;
                    if let Some(context) = client.request.as_mut() {
                        context.continuation.clear();
                        let _ = context.continuation.extend_from_slice(&continuation[..len]);
                    }
                    client.state = ClientState::WaitingForContinue;
                    client.deadline = Some(now.wrapping_add(timeout));
                    debug!("sdp", "continuation pending", u16("handle", handle.raw()));
                    let _ = effects.push(ClientEvent::More { handle });
                }
            }
            Err(error) => {
                warn!(
                    "sdp",
                    "response rejected",
                    u16("handle", handle.raw()),
                    u16("len", client.response.len().min(u16::MAX as usize) as u16)
                );
                client.state = ClientState::Idle;
                client.request = None;
                client.deadline = None;
                let _ = effects.push(ClientEvent::Error { handle, error });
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
            client.state = ClientState::Idle;
            client.request = None;
            client.deadline = None;
            if active {
                warn!("sdp", "response timeout", u16("handle", handle.raw()));
                let _ = effects.push(ClientEvent::Error {
                    handle,
                    error: SdpError::Timeout,
                });
            }
        }
        effects
    }

    fn ready_client(&self, handle: ConnHandle) -> Result<usize, Error> {
        let index = self.client_index(handle).ok_or(Error::NotFound)?;
        let client = self.clients[index].as_ref().ok_or(Error::NotFound)?;
        if client.pending_events != 0 {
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

struct ParsedResponse {
    effects: Vec<ClientEvent, SDP_EFFECTS>,
    continuation: [u8; MAX_CONTINUATION_STATE],
    continuation_len: usize,
    total_records: u16,
    records_in_response: u16,
}

fn parse_response(
    handle: ConnHandle,
    raw: &[u8],
    transaction_id: u16,
    context: &RequestContext,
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

    let mut effects = Vec::new();
    let mut continuation = [0u8; MAX_CONTINUATION_STATE];
    let total_records;
    let mut records_in_response = 0u16;
    let continuation_len;

    let parsed = pdu::parse_response(header.pdu_id, parameters)?;
    match parsed {
        pdu::Response::Error(error) => return Err(error.error),
        pdu::Response::ServiceSearch(response) => {
            if header.pdu_id != expected {
                return Err(SdpError::Malformed);
            }
            total_records = response.total_records;
            records_in_response = response.current_records;
            for record_handle in response.handle_iter() {
                let _ = effects.push(ClientEvent::ServiceRecord {
                    handle,
                    record_handle,
                    offset: 0,
                    len: 0,
                });
            }
            continuation_len = response.continuation.len();
            copy_continuation(&mut continuation, response.continuation)?;
        }
        pdu::Response::ServiceAttribute(response) => {
            if header.pdu_id != expected {
                return Err(SdpError::Malformed);
            }
            total_records = 1;
            records_in_response = 1;
            let offset = offset_in(response.attributes.as_bytes(), raw)?;
            let _ = effects.push(ClientEvent::ServiceRecord {
                handle,
                record_handle: context.record_handle,
                offset,
                len: response.attributes.as_bytes().len(),
            });
            continuation_len = response.continuation.len();
            copy_continuation(&mut continuation, response.continuation)?;
        }
        pdu::Response::ServiceSearchAttribute(response) => {
            if header.pdu_id != expected {
                return Err(SdpError::Malformed);
            }
            for list in response.records.iter() {
                let offset = offset_in(list.as_bytes(), raw)?;
                let record_handle = list.service_record_handle().unwrap_or(0);
                let _ = effects.push(ClientEvent::ServiceRecord {
                    handle,
                    record_handle,
                    offset,
                    len: list.as_bytes().len(),
                });
                records_in_response = records_in_response.saturating_add(1);
            }
            total_records = records_in_response;
            continuation_len = response.continuation.len();
            copy_continuation(&mut continuation, response.continuation)?;
        }
    }

    Ok(ParsedResponse {
        effects,
        continuation,
        continuation_len,
        total_records,
        records_in_response,
    })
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
