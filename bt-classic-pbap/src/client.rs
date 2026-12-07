//! The sans-IO PBAP client equipment (PCE) facade.
//!
//! A client discovers the peer's Phonebook Access Server over SDP, chooses the
//! advertised OBEX bearer, and issues PullPhoneBook, PullvCardListing,
//! PullvCardEntry, SETPATH, and ABORT operations. L2CAP is selected when the
//! record advertises it; RFCOMM is used otherwise. The application owns the
//! shared `RfcommSession` and applies the RFCOMM actions this facade emits.

use bt_classic_core::{
    ConnHandle, CoreEventHandler, Event, HostOps, Instant, L2capAction, L2capEvent, LinkEvent,
    OwnerId, Registrar, SdpEvent, Timeline, sdp::SDP_PSM,
};
use bt_classic_obex::sdp::{Bearer, BearerPreference};
use bt_classic_obex::{
    GetRequest, ObexAction, ObexEvent, ObexL2cap, ObexL2capConfig, ObexRfcomm, ObexRfcommConfig,
};
use bt_classic_rfcomm::{RfcommEvent, ServerChannel};

use crate::params::ApplicationParameters;
use crate::profile::{
    ClientEvent, ClientState, MAX_PATH, MAX_PATH_ELEMENT, ObjectType, PSE, PbapConfig,
    SETPATH_DONT_CREATE, TARGET,
};
use crate::sdp::{self, Discovery, SdpAction};
use crate::{Error, MAX_SEARCH_VALUE};

struct FolderNavigation {
    path: [u8; MAX_PATH],
    len: u8,
    offset: u8,
}

/// A sans-IO Phonebook Access client.
///
/// `PACKET`, `BODY`, `ACTIONS`, `EVENTS`, and `OUT` are the corresponding OBEX
/// core and adapter capacities.
pub struct PbapClient<
    const PACKET: usize = 512,
    const BODY: usize = 512,
    const ACTIONS: usize = 8,
    const EVENTS: usize = 8,
    const OUT: usize = 4,
> {
    l2cap: ObexL2cap<PACKET, BODY, ACTIONS, EVENTS, OUT>,
    rfcomm: ObexRfcomm<PACKET, BODY, ACTIONS, EVENTS, OUT>,
    discovery: Discovery,
    preference: BearerPreference,
    bearer: Option<Bearer>,
    handle: Option<ConnHandle>,
    state: ClientState,
    active: Option<ObjectType>,
    folder: Option<FolderNavigation>,
    pending_folder_step: bool,
    error: Option<Error>,
    now: Instant,
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> bt_classic_obex::ObexActionSource for PbapClient<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn poll_obex_action(&mut self) -> Option<ObexAction<'_>> {
        PbapClient::poll_action(self)
    }

    fn obex_send_complete(&mut self, result: Result<(), bt_classic_rfcomm::Error>) {
        PbapClient::send_complete(self, result);
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> PbapClient<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    /// Creates a PBAP client.
    pub fn new(config: PbapConfig) -> Result<Self, Error> {
        let mut obex = config.obex;
        obex.target = Some(TARGET);
        let l2cap = ObexL2cap::new(
            bt_classic_obex::ObexRole::Client,
            ObexL2capConfig {
                obex,
                security: config.security,
                params: config.l2cap_params,
                discovery_uuid: PSE,
                sdp_max_bytes: config.sdp_max_bytes,
            },
        )?;
        let rfcomm = ObexRfcomm::new(
            bt_classic_obex::ObexRole::Client,
            ObexRfcommConfig {
                obex,
                security: config.security,
                server_channel: config.rfcomm_server_channel,
                discovery_uuid: PSE,
                sdp_max_bytes: config.sdp_max_bytes,
                preference: config.preference,
            },
        )?;
        Ok(Self {
            l2cap,
            rfcomm,
            discovery: sdp::discovery(),
            preference: config.preference,
            bearer: None,
            handle: None,
            state: ClientState::Idle,
            active: None,
            folder: None,
            pending_folder_step: false,
            error: None,
            now: Instant::ZERO,
        })
    }

    /// Returns the current client state.
    #[must_use]
    pub const fn state(&self) -> ClientState {
        self.state
    }

    /// Returns the ACL connection handle.
    #[must_use]
    pub const fn handle(&self) -> Option<ConnHandle> {
        self.handle
    }

    /// Returns the selected OBEX bearer.
    #[must_use]
    pub const fn bearer(&self) -> Option<Bearer> {
        self.bearer
    }

    /// Returns the OBEX connection identifier.
    pub fn connection_id(&self) -> Option<u32> {
        match self.bearer {
            Some(Bearer::L2cap { .. }) => self.l2cap.connection_id(),
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.connection_id(),
            None => None,
        }
    }

    /// Returns the local L2CAP channel for the L2CAP bearer.
    #[must_use]
    pub const fn channel(&self) -> Option<bt_classic_core::ChannelId> {
        self.l2cap.channel()
    }

    /// Returns the local RFCOMM DLCI for the RFCOMM bearer.
    #[must_use]
    pub const fn dlci(&self) -> Option<u8> {
        self.rfcomm.dlci()
    }

    /// Returns whether the OBEX connection is established.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        match self.bearer {
            Some(Bearer::L2cap { .. }) => self.l2cap.is_connected(),
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.is_connected(),
            None => false,
        }
    }

    /// Returns the peer's maximum OBEX packet length.
    #[must_use]
    pub const fn peer_max_packet(&self) -> u16 {
        match self.bearer {
            Some(Bearer::L2cap { .. }) => self.l2cap.peer_max_packet(),
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.peer_max_packet(),
            None => 0,
        }
    }

    /// Returns the number of dropped events.
    #[must_use]
    pub const fn events_dropped(&self) -> u32 {
        self.l2cap
            .events_dropped()
            .saturating_add(self.rfcomm.events_dropped())
    }

    /// Returns the number of malformed packets observed.
    #[must_use]
    pub const fn protocol_errors(&self) -> u32 {
        self.l2cap
            .protocol_errors()
            .saturating_add(self.rfcomm.protocol_errors())
    }

    /// Registers the OBEX L2CAP PSM with the L2CAP bearer policy.
    ///
    /// A client using RFCOMM registers the RFCOMM PSM on the `RfcommSession` it
    /// shares with the application.
    pub fn register_psms(
        &self,
        stack: &mut impl bt_classic_core::HostOps,
        owner: OwnerId,
    ) -> Result<(), bt_classic_core::Error> {
        self.l2cap.register_psms(stack, owner)
    }

    /// Starts a session by discovering the peer's PSE service over SDP.
    pub fn connect(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error> {
        self.now = now;
        if self.discovery.is_active() {
            return Err(Error::UnexpectedState);
        }
        self.handle = Some(handle);
        self.discovery.start(handle)?;
        self.state = ClientState::Discovering;
        Ok(())
    }

    /// Starts a session against a known OBEX PSM (L2CAP bearer).
    pub fn connect_direct(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        psm: u16,
    ) -> Result<(), Error> {
        self.now = now;
        self.handle = Some(handle);
        self.bearer = Some(Bearer::L2cap { psm });
        self.l2cap.connect_direct(now, handle, psm)?;
        self.state = ClientState::Connecting;
        Ok(())
    }

    /// Starts a session against a known RFCOMM server channel.
    pub fn connect_channel(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        server_channel: ServerChannel,
    ) -> Result<(), Error> {
        self.now = now;
        self.handle = Some(handle);
        self.bearer = Some(Bearer::Rfcomm { server_channel });
        self.rfcomm.connect_channel(now, handle, server_channel)?;
        self.state = ClientState::Connecting;
        Ok(())
    }

    /// Closes the OBEX connection.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        self.folder = None;
        self.pending_folder_step = false;
        self.state = ClientState::Disconnecting;
        match self.bearer {
            Some(Bearer::L2cap { .. }) => self.l2cap.disconnect(now)?,
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.disconnect(now)?,
            None => {}
        }
        Ok(())
    }

    /// Returns to the root folder.
    pub fn set_root(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        self.require_connected()?;
        self.folder = None;
        self.session_set_path(now, SETPATH_DONT_CREATE, Some(b""))?;
        self.state = ClientState::Transferring;
        Ok(())
    }

    /// Navigates to an absolute folder path such as `/telecom/pb`.
    pub fn set_folder(&mut self, now: Instant, path: &[u8]) -> Result<(), Error> {
        self.now = now;
        self.require_connected()?;
        if path.len() > MAX_PATH {
            return Err(Error::NoResources);
        }
        let mut stored = [0u8; MAX_PATH];
        stored[..path.len()].copy_from_slice(path);
        let folder = FolderNavigation {
            path: stored,
            len: path.len() as u8,
            offset: 0,
        };
        self.session_set_path(now, SETPATH_DONT_CREATE, Some(b""))?;
        self.folder = Some(folder);
        self.state = ClientState::Transferring;
        Ok(())
    }

    /// Issues one `SETPATH` request.
    pub fn set_path(&mut self, now: Instant, flags: u8, name: Option<&[u8]>) -> Result<(), Error> {
        self.now = now;
        self.require_connected()?;
        self.folder = None;
        self.session_set_path(now, flags, name)?;
        self.state = ClientState::Transferring;
        Ok(())
    }

    /// Pulls a phonebook with `path` (for example `/telecom/pb.vcf`).
    pub fn pull_phonebook(
        &mut self,
        now: Instant,
        path: &[u8],
        parameters: &ApplicationParameters,
    ) -> Result<(), Error> {
        self.get(now, ObjectType::Phonebook, Some(path), parameters)
    }

    /// Requests only the number of entries in `path`.
    pub fn get_phonebook_size(&mut self, now: Instant, path: &[u8]) -> Result<(), Error> {
        self.pull_phonebook(now, path, &ApplicationParameters::size_request())
    }

    /// Pulls a vCard listing.
    pub fn pull_vcard_listing(
        &mut self,
        now: Instant,
        name: Option<&[u8]>,
        parameters: &ApplicationParameters,
    ) -> Result<(), Error> {
        self.get(now, ObjectType::VCardListing, name, parameters)
    }

    /// Requests only the number of entries in a vCard listing.
    pub fn get_vcard_listing_size(
        &mut self,
        now: Instant,
        name: Option<&[u8]>,
    ) -> Result<(), Error> {
        self.pull_vcard_listing(now, name, &ApplicationParameters::size_request())
    }

    /// Pulls one vCard entry by handle or file name.
    pub fn pull_vcard(
        &mut self,
        now: Instant,
        name: &[u8],
        parameters: &ApplicationParameters,
    ) -> Result<(), Error> {
        self.get(now, ObjectType::VCard, Some(name), parameters)
    }

    /// Looks up contacts by telephone number.
    pub fn lookup_by_number(
        &mut self,
        now: Instant,
        number: &[u8],
        parameters: &ApplicationParameters,
    ) -> Result<(), Error> {
        if number.len() > MAX_SEARCH_VALUE {
            return Err(Error::NoResources);
        }
        let mut parameters = *parameters;
        parameters.search_property = Some(crate::SearchProperty::Number);
        parameters.search_value = Some(bt_classic_obex::Bytes::from_slice(number)?);
        self.pull_vcard_listing(now, None, &parameters)
    }

    /// Issues an `ABORT` request for the active operation.
    pub fn abort(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        self.require_connected()?;
        match self.bearer {
            Some(Bearer::L2cap { .. }) => self.l2cap.abort(now)?,
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.abort(now)?,
            None => return Err(Error::UnexpectedState),
        }
        self.state = ClientState::Transferring;
        Ok(())
    }

    /// Handles a normalized core event.
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        self.now = now;
        self.l2cap.handle_core_event(now, event)?;
        self.rfcomm.handle_core_event(now, event)?;
        match event.link() {
            Some(LinkEvent::Connected { handle, .. }) => {
                if self.handle.is_none() {
                    self.handle = Some(handle);
                }
            }
            Some(LinkEvent::Disconnected { .. }) => {
                self.discovery.reset();
                self.handle = None;
                self.folder = None;
                self.pending_folder_step = false;
                self.active = None;
                self.bearer = None;
                self.state = ClientState::Idle;
            }
            Some(LinkEvent::SecurityRequired { .. }) => {
                self.state = ClientState::WaitingForSecurity;
            }
            _ => {}
        }
        if let Some(l2cap) = event.l2cap() {
            match l2cap {
                L2capEvent::Opened {
                    handle,
                    cid,
                    psm,
                    direction,
                    ..
                } if psm == SDP_PSM => {
                    self.discovery
                        .on_channel_opened(handle, cid, psm, direction);
                }
                L2capEvent::Closed { cid, .. } => {
                    let closed_early = self.discovery.on_channel_closed(cid).is_err();
                    if closed_early {
                        self.discovery.reset();
                        if self.state == ClientState::Discovering {
                            self.state = ClientState::Idle;
                            self.set_error(Error::NotFound);
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(sdp) = event.sdp() {
            self.handle_sdp(sdp)?;
        }
        Ok(())
    }

    /// Consumes an RFCOMM event from the application's shared session.
    pub fn handle_rfcomm_event(
        &mut self,
        now: Instant,
        event: &RfcommEvent<'_>,
    ) -> Result<(), Error> {
        self.now = now;
        if matches!(self.bearer, Some(Bearer::L2cap { .. })) {
            return Ok(());
        }
        self.rfcomm
            .handle_rfcomm_event(now, event)
            .map_err(Error::from)
    }

    /// Advances time-based state.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
        self.l2cap.handle_timeout(now);
        self.rfcomm.handle_timeout(now);
    }

    /// Returns the next timer deadline.
    pub fn next_deadline(&self) -> Option<Instant> {
        match (self.l2cap.next_deadline(), self.rfcomm.next_deadline()) {
            (Some(a), Some(b)) => Some(if Instant::reached(b, a) { b } else { a }),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Returns the next action to apply.
    pub fn poll_action(&mut self) -> Option<ObexAction<'_>> {
        if self.pending_folder_step {
            self.pending_folder_step = false;
            if let Err(error) = self.advance_folder() {
                self.folder = None;
                self.state = ClientState::Connected;
                self.set_error(error);
            }
        }

        if let Some(action) = self.discovery.pop_action() {
            return Some(ObexAction::L2cap(match action {
                SdpAction::Connect(handle) => L2capAction::SdpConnect { handle },
                SdpAction::Search(handle) => L2capAction::SdpSearch {
                    handle,
                    pattern: self.discovery.pattern(),
                    attributes: self.discovery.attributes(),
                    max_bytes: self.l2cap.config().sdp_max_bytes,
                },
                SdpAction::Continue(handle) => L2capAction::SdpContinue { handle },
                SdpAction::Disconnect(handle) => L2capAction::SdpDisconnect { handle },
            }));
        }

        match self.bearer {
            Some(Bearer::L2cap { .. }) => self.l2cap.poll_action().map(ObexAction::L2cap),
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.poll_action(),
            None => None,
        }
    }

    /// Commits or retries the RFCOMM send most recently returned by
    /// [`Self::poll_action`].
    pub fn send_complete(&mut self, result: Result<(), bt_classic_rfcomm::Error>) {
        self.rfcomm.send_complete(result);
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<ClientEvent<'_>> {
        if let Some(error) = self.error.take() {
            return Some(ClientEvent::Error(error));
        }
        let active = self.active;
        let event = match self.bearer {
            Some(Bearer::L2cap { .. }) => self.l2cap.poll_event()?,
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.poll_event()?,
            None => return None,
        };
        Some(match event {
            ObexEvent::Connected {
                handle,
                connection_id,
                ..
            } => {
                self.state = ClientState::Connected;
                ClientEvent::Connected {
                    handle,
                    connection_id,
                }
            }
            ObexEvent::Response { handle, response } => {
                let parameters = match response.headers.application_parameters {
                    Some(raw) => match ApplicationParameters::parse(raw.as_slice()) {
                        Ok(parameters) => Some(parameters),
                        Err(error) => {
                            self.error = Some(error);
                            None
                        }
                    },
                    None => None,
                };
                ClientEvent::Response {
                    handle,
                    object: active,
                    code: response.code,
                    length: response.headers.length,
                    parameters,
                }
            }
            ObexEvent::Data { handle, data, end } => {
                let Some(object) = active else {
                    return Some(ClientEvent::Error(Error::UnexpectedState));
                };
                ClientEvent::Data {
                    handle,
                    object,
                    data,
                    end,
                }
            }
            ObexEvent::Complete { handle, response } => {
                let object = self.active.take();
                let mut folder_pending = false;
                if self.folder.is_some() {
                    if response.is_success() {
                        self.pending_folder_step = true;
                        folder_pending = true;
                    } else {
                        self.folder = None;
                    }
                }
                self.state = if folder_pending {
                    ClientState::Transferring
                } else {
                    ClientState::Connected
                };
                ClientEvent::Complete {
                    handle,
                    object,
                    response,
                }
            }
            ObexEvent::Disconnected { handle, reason } => {
                self.state = ClientState::Idle;
                self.active = None;
                self.folder = None;
                self.pending_folder_step = false;
                self.bearer = None;
                ClientEvent::Disconnected { handle, reason }
            }
            ObexEvent::SecurityRequired {
                handle,
                requirements,
            } => {
                self.state = ClientState::WaitingForSecurity;
                ClientEvent::SecurityRequired {
                    handle,
                    requirements,
                }
            }
            ObexEvent::Request { .. } => ClientEvent::Error(Error::UnexpectedState),
            ObexEvent::Error(error) => {
                if !matches!(error, bt_classic_obex::Error::Timeout) {
                    self.active = None;
                    if matches!(
                        self.state,
                        ClientState::Connecting | ClientState::Discovering
                    ) {
                        self.state = ClientState::Idle;
                    }
                }
                ClientEvent::Error(error.into())
            }
        })
    }

    fn handle_sdp(&mut self, event: SdpEvent<'_>) -> Result<(), Error> {
        match event {
            SdpEvent::ServiceRecord { attributes, .. } => {
                self.discovery.on_record(
                    sdp::parse_record_with_preference(attributes, self.preference)
                        .map(|info| info.usable_for_client().then_some(info))
                        .map_err(|_| sdp::DiscoveryError::NotFound),
                );
            }
            SdpEvent::More { handle } => self.discovery.on_more(handle),
            SdpEvent::Complete { handle, .. } => {
                if !self.discovery.is_active() {
                    return Ok(());
                }
                let result = self.discovery.on_complete(handle).map_err(Error::from);
                match result {
                    Ok(info) => match info.bearer {
                        Some(Bearer::L2cap { psm }) => {
                            self.bearer = Some(Bearer::L2cap { psm });
                            self.l2cap.connect_direct(self.now, handle, psm)?;
                            self.state = ClientState::Connecting;
                        }
                        Some(Bearer::Rfcomm { server_channel }) => {
                            self.bearer = Some(Bearer::Rfcomm { server_channel });
                            self.rfcomm
                                .connect_channel(self.now, handle, server_channel)?;
                            self.state = ClientState::Connecting;
                        }
                        None => {
                            self.state = ClientState::Idle;
                            self.set_error(Error::NotFound);
                        }
                    },
                    Err(error) => {
                        self.state = ClientState::Idle;
                        self.set_error(error);
                    }
                }
            }
            SdpEvent::Error { handle, error } => {
                if self.discovery.is_active() {
                    let _ = self.discovery.on_error(handle, error);
                    self.state = ClientState::Idle;
                    self.set_error(Error::Sdp(error));
                }
            }
        }
        Ok(())
    }

    fn get(
        &mut self,
        now: Instant,
        object: ObjectType,
        name: Option<&[u8]>,
        parameters: &ApplicationParameters,
    ) -> Result<(), Error> {
        self.now = now;
        self.require_connected()?;
        let mut encoded = [0u8; bt_classic_obex::MAX_APPLICATION_PARAMETERS];
        let length = parameters.encode(&mut encoded)?;
        let request = GetRequest {
            name,
            object_type: Some(object.as_bytes()),
            application_parameters: (length != 0).then_some(&encoded[..length]),
            ..GetRequest::default()
        };
        match self.bearer {
            Some(Bearer::L2cap { .. }) => self.l2cap.get_with(now, request)?,
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.get_with(now, request)?,
            None => return Err(Error::UnexpectedState),
        }
        self.active = Some(object);
        self.state = ClientState::Transferring;
        Ok(())
    }

    fn session_set_path(
        &mut self,
        now: Instant,
        flags: u8,
        name: Option<&[u8]>,
    ) -> Result<(), Error> {
        match self.bearer {
            Some(Bearer::L2cap { .. }) => self.l2cap.set_path_with(now, flags, name)?,
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.set_path_with(now, flags, name)?,
            None => return Err(Error::UnexpectedState),
        }
        Ok(())
    }

    fn advance_folder(&mut self) -> Result<(), Error> {
        let Some(folder) = self.folder.as_ref() else {
            return Ok(());
        };
        let mut segment = [0u8; MAX_PATH_ELEMENT];
        let mut length = 0;
        let mut index = usize::from(folder.offset);
        while index < usize::from(folder.len) {
            let byte = folder.path[index];
            index += 1;
            if byte == b'/' {
                if length != 0 {
                    break;
                }
                continue;
            }
            if length == segment.len() {
                return Err(Error::NoResources);
            }
            segment[length] = byte;
            length += 1;
        }
        if length == 0 {
            self.folder = None;
            self.state = ClientState::Connected;
            return Ok(());
        }
        self.session_set_path(self.now, SETPATH_DONT_CREATE, Some(&segment[..length]))?;
        if let Some(folder) = self.folder.as_mut() {
            folder.offset = index as u8;
        }
        Ok(())
    }

    fn require_connected(&self) -> Result<(), Error> {
        if self.is_connected() {
            Ok(())
        } else {
            Err(Error::UnexpectedState)
        }
    }

    fn set_error(&mut self, error: Error) {
        if self.error.is_none() {
            self.error = Some(error);
        }
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> CoreEventHandler for PbapClient<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    type Error = Error;

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
        PbapClient::handle_core_event(self, now, event)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Registrar for PbapClient<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn register<S: HostOps>(&self, stack: &mut S, owner: OwnerId) -> Result<(), Error> {
        Registrar::register(&self.l2cap, stack, owner)?;
        Ok(())
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Timeline for PbapClient<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn handle_timeout(&mut self, now: Instant) {
        PbapClient::handle_timeout(self, now);
    }

    fn next_deadline(&self) -> Option<Instant> {
        PbapClient::next_deadline(self)
    }
}
