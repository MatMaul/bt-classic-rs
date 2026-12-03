//! The sans-IO PBAP client equipment (PCE) facade.
//!
//! A client discovers the peer's Phonebook Access Server over SDP, opens the
//! OBEX channel, and issues PullPhoneBook, PullvCardListing, PullvCardEntry,
//! SETPATH, and ABORT operations. The facade owns one
//! [`bt_classic_obex::ObexSession`] and one SDP discovery state machine, and
//! returns [`bt_classic_core::L2capAction`] values for both.

use bt_classic_core::{
    ActionSource, ConnHandle, Event, Instant, L2capAction, SdpEvent, sdp::SDP_PSM,
};
use bt_classic_obex::{GetRequest, ObexConfig, ObexEvent, ObexRole, ObexSession};

use crate::params::ApplicationParameters;
use crate::profile::{
    ClientEvent, ClientState, MAX_PATH, MAX_PATH_ELEMENT, ObjectType, PSE, PSM,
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
/// `PACKET`, `BODY`, `ACTIONS`, `EVENTS`, and `OUT` are the corresponding
/// [`ObexSession`] capacities.
pub struct PbapClient<
    const PACKET: usize = 512,
    const BODY: usize = 512,
    const ACTIONS: usize = 8,
    const EVENTS: usize = 8,
    const OUT: usize = 2,
> {
    session: ObexSession<PACKET, BODY, ACTIONS, EVENTS, OUT>,
    discovery: Discovery,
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
> ActionSource for PbapClient<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    type Action<'a>
        = L2capAction<'a>
    where
        Self: 'a;

    fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        PbapClient::poll_action(self)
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
    ///
    /// The supplied [`ObexConfig`] is adjusted to use the PBAP OBEX target UUID
    /// and to search for the PSE service over SDP.
    pub fn new(mut config: ObexConfig) -> Result<Self, Error> {
        config.target = Some(TARGET);
        config.discovery_uuid = PSE;
        Ok(Self {
            session: ObexSession::new(ObexRole::Client, config)?,
            discovery: sdp::discovery(),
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

    /// Returns the OBEX connection identifier.
    pub fn connection_id(&self) -> Option<u32> {
        self.session.connection_id()
    }

    /// Returns the local L2CAP channel.
    #[must_use]
    pub const fn channel(&self) -> Option<bt_classic_core::ChannelId> {
        self.session.channel()
    }

    /// Returns whether the OBEX connection is established.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        self.session.is_connected()
    }

    /// Returns the peer's maximum OBEX packet length.
    #[must_use]
    pub const fn peer_max_packet(&self) -> u16 {
        self.session.peer_max_packet()
    }

    /// Returns the number of dropped events.
    #[must_use]
    pub const fn events_dropped(&self) -> u32 {
        self.session.events_dropped()
    }

    /// Returns the number of malformed packets observed.
    #[must_use]
    pub const fn protocol_errors(&self) -> u32 {
        self.session.protocol_errors()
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

    /// Starts a session against a known OBEX PSM without SDP discovery.
    pub fn connect_direct(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        psm: u16,
    ) -> Result<(), Error> {
        self.now = now;
        self.handle = Some(handle);
        self.session.connect_direct(now, handle, psm)?;
        self.state = ClientState::Connecting;
        Ok(())
    }

    /// Closes the OBEX connection.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        self.folder = None;
        self.pending_folder_step = false;
        self.state = ClientState::Disconnecting;
        self.session.disconnect(now)?;
        Ok(())
    }

    /// Returns to the root folder.
    pub fn set_root(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        self.require_connected()?;
        self.folder = None;
        self.session
            .set_path_with(now, SETPATH_DONT_CREATE, Some(b""))?;
        self.state = ClientState::Transferring;
        Ok(())
    }

    /// Navigates to an absolute folder path such as `/telecom/pb`.
    ///
    /// The client first returns to the root and then sends one `SETPATH` per
    /// path element. Empty elements and duplicate separators are ignored.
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
        self.session
            .set_path_with(now, SETPATH_DONT_CREATE, Some(b""))?;
        // Keep the navigation only after the first request was accepted, so a
        // busy action queue cannot leave a half-started folder walk behind.
        self.folder = Some(folder);
        self.state = ClientState::Transferring;
        Ok(())
    }

    /// Issues one `SETPATH` request.
    pub fn set_path(&mut self, now: Instant, flags: u8, name: Option<&[u8]>) -> Result<(), Error> {
        self.now = now;
        self.require_connected()?;
        self.folder = None;
        self.session.set_path_with(now, flags, name)?;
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
    ///
    /// `name` is relative to the current folder; pass `None` for the current
    /// folder itself.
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
        self.session.abort(now)?;
        self.state = ClientState::Transferring;
        Ok(())
    }

    /// Handles a normalized core event.
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        self.now = now;
        self.session.handle_core_event(now, event)?;
        match event.link() {
            Some(bt_classic_core::LinkEvent::Connected { handle, .. }) => {
                if self.handle.is_none() {
                    self.handle = Some(handle);
                }
            }
            Some(bt_classic_core::LinkEvent::Disconnected { .. }) => {
                self.discovery.reset();
                self.handle = None;
                self.folder = None;
                self.pending_folder_step = false;
                self.active = None;
                self.state = ClientState::Idle;
            }
            _ => {}
        }
        if let Some(l2cap) = event.l2cap() {
            match l2cap {
                bt_classic_core::L2capEvent::Opened {
                    handle,
                    cid,
                    psm,
                    direction,
                    ..
                } if psm == SDP_PSM => {
                    self.discovery
                        .on_channel_opened(handle, cid, psm, direction);
                }
                bt_classic_core::L2capEvent::Closed { cid, .. } => {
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

    /// Advances time-based state.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
        self.session.handle_timeout(now);
    }

    /// Returns the next timer deadline.
    #[must_use]
    pub const fn next_deadline(&self) -> Option<Instant> {
        self.session.next_deadline()
    }

    /// Returns the next action to apply to the core.
    pub fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        if self.pending_folder_step {
            self.pending_folder_step = false;
            if let Err(error) = self.advance_folder() {
                self.folder = None;
                self.state = ClientState::Connected;
                self.set_error(error);
            }
        }

        if let Some(action) = self.discovery.pop_action() {
            return Some(match action {
                SdpAction::Connect(handle) => L2capAction::SdpConnect { handle },
                SdpAction::Search(handle) => L2capAction::SdpSearch {
                    handle,
                    pattern: self.discovery.pattern(),
                    attributes: self.discovery.attributes(),
                    max_bytes: self.session.config().sdp_max_bytes,
                },
                SdpAction::Continue(handle) => L2capAction::SdpContinue { handle },
                SdpAction::Disconnect(handle) => L2capAction::SdpDisconnect { handle },
            });
        }

        self.session.poll_action()
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<ClientEvent<'_>> {
        if let Some(error) = self.error.take() {
            return Some(ClientEvent::Error(error));
        }
        let active = self.active;
        let event = self.session.poll_event()?;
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
                    sdp::parse_record(attributes)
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
                    Ok(info) => {
                        let psm = info.psm.unwrap_or(PSM);
                        self.session.connect_direct(self.now, handle, psm)?;
                        self.state = ClientState::Connecting;
                    }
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
        self.session.get_with(
            now,
            GetRequest {
                name,
                object_type: Some(object.as_bytes()),
                application_parameters: (length != 0).then_some(&encoded[..length]),
                ..GetRequest::default()
            },
        )?;
        self.active = Some(object);
        self.state = ClientState::Transferring;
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
        self.session
            .set_path_with(self.now, SETPATH_DONT_CREATE, Some(&segment[..length]))?;
        // Advance only after the request was queued: a full action queue or
        // output queue must not skip a path element.
        if let Some(folder) = self.folder.as_mut() {
            folder.offset = index as u8;
        }
        Ok(())
    }

    fn require_connected(&self) -> Result<(), Error> {
        if self.session.is_connected() {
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
