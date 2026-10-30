//! The role-neutral AVCTP/AVRCP state machine shared by both facades.

use bt_classic_core::{debug, info, warn};

use bt_classic_core::collections::Deque;
use bt_classic_core::{
    BdAddr, ChannelDirection, ChannelId, ConnHandle, ConnectionResult, DEFAULT_MTU, Instant,
    L2capAction, L2capChannelParams, SecurityRequirements, SecurityState, Status, sdp::SDP_PSM,
};
use bt_classic_obex::{
    BipClient, BipClientEvent, BipObjectType, BipServer, BipServerEvent, ImageHandle, ObexConfig,
    ObexInput, ObexState, ResponseCode,
};

use crate::avc::{
    self, Ctype, Message as AvcMessage, OPCODE_SUBUNIT_INFO, OPCODE_UNIT_INFO, SUBUNIT_ID_IGNORE,
    SUBUNIT_PANEL, SUBUNIT_UNIT,
};
use crate::avctp::{
    self, AvctpError, BROWSING_PSM, CONTROL_PSM, Framer, MessageType, PROFILE_ID, Reassembler,
};
use crate::error::Error;
use crate::pdu::{
    self, AttributeIds, AvrcpStatus, BrowsingCommand, Command, ElementAttribute,
    MEDIA_ATTRIBUTE_ALBUM, MEDIA_ATTRIBUTE_ALL, MEDIA_ATTRIBUTE_ARTIST,
    MEDIA_ATTRIBUTE_DEFAULT_COVER_ART, MEDIA_ATTRIBUTE_GENRE, MEDIA_ATTRIBUTE_SONG_LENGTH,
    MEDIA_ATTRIBUTE_TITLE, MEDIA_ATTRIBUTE_TOTAL_TRACKS, MEDIA_ATTRIBUTE_TRACK, NotificationEvent,
    NotificationValue, PDU_CHANGE_PATH, PDU_GENERAL_REJECT, PDU_GET_CAPABILITIES,
    PDU_GET_ELEMENT_ATTRIBUTES, PDU_GET_FOLDER_ITEMS, PDU_GET_ITEM_ATTRIBUTES, PDU_GET_PLAY_STATUS,
    PDU_GET_TOTAL_NUMBER_OF_ITEMS, PDU_REGISTER_NOTIFICATION, PDU_SEARCH, PDU_SET_ABSOLUTE_VOLUME,
    PDU_SET_BROWSED_PLAYER, PduError, PlayStatus, PlayStatusInfo,
};
use crate::profile::{
    AvrcpConfig, AvrcpEvent, AvrcpInput, AvrcpRole, AvrcpState, CoverArtKind, MAX_CONTROL_MESSAGE,
    MAX_EVENTS, MAX_METADATA, MAX_METADATA_BLOCKS, PassthroughOperation, TargetConfig,
};
use crate::sdp::{self, Discovery, SdpAction, discovery};

/// Maximum number of queued control L2CAP operations.
const MAX_ACTIONS: usize = 8;

/// Maximum number of outstanding controller transactions.
const MAX_TRANSACTIONS: usize = 8;

/// Maximum number of queued target notification registrations.
const MAX_REGISTRATIONS: usize = 8;

/// Maximum number of queued control messages.
const MAX_CONTROL_OUT: usize = 4;

/// Maximum number of queued browsing messages.
const MAX_BROWSING_OUT: usize = 2;

/// Largest packet accepted from the peer, matching the default L2CAP MTU.
const MAX_PACKET: usize = 672;

#[derive(Clone, Copy, Debug)]
struct OutMessage {
    transaction: u8,
    message_type: MessageType,
    len: u16,
    data: [u8; MAX_CONTROL_MESSAGE],
}

impl OutMessage {
    fn new(transaction: u8, message_type: MessageType, payload: &[u8]) -> Result<Self, Error> {
        if payload.len() > MAX_CONTROL_MESSAGE {
            return Err(Error::NoResources);
        }
        let mut data = [0u8; MAX_CONTROL_MESSAGE];
        data[..payload.len()].copy_from_slice(payload);
        Ok(Self {
            transaction,
            message_type,
            len: payload.len() as u16,
            data,
        })
    }
}

struct Channel<const OUT: usize> {
    cid: Option<ChannelId>,
    mtu: u16,
    rx: Reassembler<MAX_CONTROL_MESSAGE>,
    out: Deque<OutMessage, OUT>,
    framer: Framer<MAX_CONTROL_MESSAGE>,
    frame: [u8; MAX_PACKET],
    frame_len: usize,
    frame_returned: bool,
}

impl<const OUT: usize> Channel<OUT> {
    const fn new() -> Self {
        Self {
            cid: None,
            mtu: DEFAULT_MTU,
            rx: Reassembler::new(),
            out: Deque::new(),
            framer: Framer::new(),
            frame: [0; MAX_PACKET],
            frame_len: 0,
            frame_returned: false,
        }
    }

    fn open(&mut self, cid: ChannelId, mtu: u16) {
        self.cid = Some(cid);
        self.mtu = mtu.clamp(avctp::START_HEADER_LEN as u16, MAX_PACKET as u16);
        self.rx.reset();
        self.out.clear();
        self.framer = Framer::new();
        self.frame_len = 0;
        self.frame_returned = false;
    }

    fn close(&mut self) {
        self.cid = None;
        self.rx.reset();
        self.out.clear();
        self.framer = Framer::new();
        self.frame_len = 0;
        self.frame_returned = false;
    }

    const fn is_open(&self) -> bool {
        self.cid.is_some()
    }

    fn enqueue(
        &mut self,
        transaction: u8,
        message_type: MessageType,
        payload: &[u8],
    ) -> Result<(), Error> {
        let message = OutMessage::new(transaction, message_type, payload)?;
        self.out.push_back(message).map_err(|_| Error::NoResources)
    }

    /// Feeds one SDU to the reassembler.
    fn push(&mut self, data: &[u8]) -> Result<bool, AvctpError> {
        let frame = avctp::Frame::decode(data)?;
        if frame.header.packet_type.is_first() && frame.header.profile_id != PROFILE_ID {
            return Err(AvctpError::ProfileMismatch);
        }
        self.rx.push(&frame)
    }

    /// Returns the next encoded AVCTP packet, if any.
    fn poll_frame(&mut self) -> Option<(ChannelId, &[u8])> {
        let cid = self.cid?;

        if self.frame_returned {
            self.frame_returned = false;
            self.frame_len = 0;
        }

        if self.frame_len == 0 {
            if !self.framer.is_active() {
                let message = self.out.pop_front()?;
                self.framer
                    .start(
                        message.transaction,
                        message.message_type,
                        PROFILE_ID,
                        false,
                        &message.data[..usize::from(message.len)],
                    )
                    .ok()?;
            }
            let len = self.framer.next(self.mtu, &mut self.frame).ok()??;
            self.frame_len = len;
        }

        self.frame_returned = true;
        Some((cid, &self.frame[..self.frame_len]))
    }
}

#[derive(Clone, Copy, Debug)]
enum PendingKind {
    Vendor {
        pdu: u8,
        notification: Option<NotificationEvent>,
    },
    Passthrough {
        operation: PassthroughOperation,
        pressed: bool,
    },
    UnitInfo,
    SubunitInfo,
}

#[derive(Clone, Copy, Debug)]
struct Pending {
    transaction: u8,
    kind: PendingKind,
    deadline: Option<Instant>,
}

#[derive(Clone, Copy, Debug)]
struct Registration {
    event: NotificationEvent,
    transaction: u8,
}

#[derive(Clone, Copy, Debug)]
enum ControlAction {
    Connect {
        handle: ConnHandle,
        psm: u16,
        params: L2capChannelParams,
    },
    Accept {
        cid: ChannelId,
        params: L2capChannelParams,
    },
    Reject {
        cid: ChannelId,
        result: ConnectionResult,
    },
    Disconnect {
        cid: ChannelId,
    },
}

#[derive(Clone, Copy, Debug)]
enum QueuedEvent {
    Connected {
        handle: ConnHandle,
        role: AvrcpRole,
    },
    BrowsingConnected {
        handle: ConnHandle,
    },
    BrowsingDisconnected {
        handle: ConnHandle,
    },
    Passthrough {
        handle: ConnHandle,
        operation: PassthroughOperation,
        pressed: bool,
    },
    Notification {
        handle: ConnHandle,
        event: NotificationEvent,
    },
    Volume {
        handle: ConnHandle,
        absolute: u8,
    },
    Metadata {
        handle: ConnHandle,
        block: u8,
        len: u16,
    },
    PlayStatus {
        handle: ConnHandle,
        status: PlayStatus,
    },
    Capabilities {
        handle: ConnHandle,
        capability: u8,
        data: [u8; 24],
        len: u8,
    },
    UnitInfo {
        handle: ConnHandle,
        unit_type: u8,
        company_id: u32,
        unit_id: [u8; 8],
    },
    SubunitInfo {
        handle: ConnHandle,
        page: u8,
        data: [u8; 4],
    },
    BrowsingResponse {
        handle: ConnHandle,
        pdu: u8,
        status: AvrcpStatus,
        uid_counter: u16,
        item_count: u32,
    },
    Disconnected {
        handle: ConnHandle,
        reason: Status,
    },
    SecurityRequired {
        handle: ConnHandle,
        requirements: SecurityRequirements,
    },
    DiscoveryFallback {
        handle: ConnHandle,
        error: Error,
    },
    Error(Error),
}

/// The embedded BIP Image Pull transport used for AVRCP 1.6 cover art.
///
/// The OBEX session is role-specific and owns its own bounded packet and body
/// buffers. Image bytes never cross the AVCTP channels.
enum CoverArt {
    Client(BipClient<512, 512, 8, 8, 4>),
    Server(BipServer<512, 512, 8, 8, 4>),
}

impl CoverArt {
    fn handle_core_event(&mut self, now: Instant, input: ObexInput<'_>) -> Result<(), Error> {
        match self {
            Self::Client(client) => client.handle_core_event(now, input).map_err(Into::into),
            Self::Server(server) => server.handle_core_event(now, input).map_err(Into::into),
        }
    }

    fn handle_timeout(&mut self, now: Instant) {
        match self {
            Self::Client(client) => client.handle_timeout(now),
            Self::Server(server) => server.handle_timeout(now),
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        match self {
            Self::Client(client) => client.next_deadline(),
            Self::Server(server) => server.next_deadline(),
        }
    }

    const fn state(&self) -> ObexState {
        match self {
            Self::Client(client) => client.state(),
            Self::Server(server) => server.state(),
        }
    }

    const fn channel(&self) -> Option<ChannelId> {
        match self {
            Self::Client(client) => client.channel(),
            Self::Server(server) => server.channel(),
        }
    }

    const fn is_connected(&self) -> bool {
        match self {
            Self::Client(client) => client.is_connected(),
            Self::Server(server) => server.is_connected(),
        }
    }

    fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        match self {
            Self::Client(client) => client.disconnect(now).map_err(Into::into),
            Self::Server(server) => server.disconnect(now).map_err(Into::into),
        }
    }
}

/// The shared AVRCP engine.
pub(crate) struct Engine {
    role: AvrcpRole,
    config: AvrcpConfig,
    target: TargetConfig,
    discovery: Discovery,
    control: Channel<MAX_CONTROL_OUT>,
    browsing: Channel<MAX_BROWSING_OUT>,
    actions: Deque<ControlAction, MAX_ACTIONS>,
    events: Deque<QueuedEvent, MAX_EVENTS>,
    pending: [Option<Pending>; MAX_TRANSACTIONS],
    registrations: [Option<Registration>; MAX_REGISTRATIONS],
    metadata: [[u8; MAX_METADATA]; MAX_METADATA_BLOCKS],
    metadata_next: usize,
    pending_browsing_psm: Option<u16>,
    peer_cover_art_psm: Option<u16>,
    cover_art: Option<CoverArt>,
    cover_art_psm: Option<u16>,
    now: Instant,
    handle: Option<ConnHandle>,
    addr: Option<BdAddr>,
    state: AvrcpState,
    security: SecurityState,
    awaiting_security: bool,
    connect_requested: bool,
    listening: bool,
    session_active: bool,
    next_transaction: u8,
    peer_features: u32,
    peer_version: u16,
    events_dropped: u32,
    protocol_errors: u32,
}

impl Engine {
    pub(crate) fn new(role: AvrcpRole, config: AvrcpConfig) -> Result<Self, Error> {
        if config.target.volume > 0x7f {
            return Err(Error::InvalidParameter);
        }
        if config.target.default_cover_art.len() > ImageHandle::MAX_LEN {
            return Err(Error::InvalidParameter);
        }
        let cover_art = if config.cover_art.enabled {
            let obex = ObexConfig {
                security: None,
                params: config.cover_art.params,
                target: None,
                discovery_uuid: bt_classic_core::well_known::IMAGING_RESPONDER,
                srm: config.cover_art.srm,
                max_packet: config.cover_art.max_packet,
                sdp_max_bytes: config.cover_art.sdp_max_bytes,
                response_timeout: config.cover_art.response_timeout,
            };
            Some(match role {
                AvrcpRole::Controller => CoverArt::Client(BipClient::new(obex)?),
                AvrcpRole::Target => CoverArt::Server(BipServer::new(obex)?),
            })
        } else {
            None
        };
        Ok(Self {
            role,
            config,
            target: config.target,
            discovery: discovery(),
            control: Channel::new(),
            browsing: Channel::new(),
            actions: Deque::new(),
            events: Deque::new(),
            pending: [None; MAX_TRANSACTIONS],
            registrations: [None; MAX_REGISTRATIONS],
            metadata: [[0; MAX_METADATA]; MAX_METADATA_BLOCKS],
            metadata_next: 0,
            pending_browsing_psm: None,
            peer_cover_art_psm: None,
            cover_art,
            cover_art_psm: None,
            now: Instant::ZERO,
            handle: None,
            addr: None,
            state: AvrcpState::Idle,
            security: SecurityState::NONE,
            awaiting_security: false,
            connect_requested: false,
            listening: false,
            session_active: false,
            next_transaction: 0,
            peer_features: 0,
            peer_version: 0,
            events_dropped: 0,
            protocol_errors: 0,
        })
    }

    pub(crate) const fn config(&self) -> AvrcpConfig {
        self.config
    }

    pub(crate) const fn state(&self) -> AvrcpState {
        self.state
    }

    pub(crate) const fn handle(&self) -> Option<ConnHandle> {
        self.handle
    }

    pub(crate) const fn peer_features(&self) -> u32 {
        self.peer_features
    }

    pub(crate) const fn peer_version(&self) -> u16 {
        self.peer_version
    }

    pub(crate) const fn events_dropped(&self) -> u32 {
        self.events_dropped
    }

    pub(crate) const fn protocol_errors(&self) -> u32 {
        self.protocol_errors
    }

    pub(crate) const fn target(&self) -> TargetConfig {
        self.target
    }

    pub(crate) fn set_target(&mut self, target: TargetConfig) -> Result<(), Error> {
        if target.volume > 0x7f {
            return Err(Error::InvalidParameter);
        }
        if target.default_cover_art.len() > ImageHandle::MAX_LEN {
            return Err(Error::InvalidParameter);
        }
        self.target = target;
        Ok(())
    }

    pub(crate) fn is_connected(&self) -> bool {
        self.control.is_open()
    }

    pub(crate) fn is_browsing(&self) -> bool {
        self.browsing.is_open()
    }

    pub(crate) fn is_cover_art_connected(&self) -> bool {
        self.cover_art.as_ref().is_some_and(CoverArt::is_connected)
    }

    pub(crate) fn cover_art_state(&self) -> Option<ObexState> {
        self.cover_art.as_ref().map(CoverArt::state)
    }

    fn cover_art_channel(&self) -> Option<ChannelId> {
        self.cover_art.as_ref().and_then(CoverArt::channel)
    }

    fn cover_art_discovering(&self) -> bool {
        matches!(self.cover_art_state(), Some(ObexState::Discovering))
    }

    fn is_cover_art_psm(&self, psm: u16) -> bool {
        self.cover_art.is_some()
            && (psm == bt_classic_core::OBEX_PSM || self.cover_art_psm == Some(psm))
    }

    /// Forwards a core event to the embedded cover-art session.
    fn forward_cover_art(&mut self, now: Instant, input: ObexInput<'_>) -> Result<(), Error> {
        match &mut self.cover_art {
            Some(cover_art) => cover_art.handle_core_event(now, input),
            None => Ok(()),
        }
    }

    /// Converts the subset of core events that the cover-art session needs.
    fn cover_art_input<'a>(input: &AvrcpInput<'a>) -> Option<ObexInput<'a>> {
        Some(match *input {
            AvrcpInput::Connected { handle, addr } => ObexInput::Connected { handle, addr },
            AvrcpInput::L2capChannelRequest { handle, cid, psm } => {
                ObexInput::L2capChannelRequest { handle, cid, psm }
            }
            AvrcpInput::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            } => ObexInput::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            },
            AvrcpInput::L2capData { handle, cid, data } => {
                ObexInput::L2capData { handle, cid, data }
            }
            AvrcpInput::L2capChannelClosed {
                handle,
                cid,
                reason,
            } => ObexInput::L2capChannelClosed {
                handle,
                cid,
                reason,
            },
            AvrcpInput::L2capTxReady { cid } => ObexInput::L2capTxReady { cid },
            AvrcpInput::SecurityState { handle, state } => {
                ObexInput::SecurityState { handle, state }
            }
            AvrcpInput::Disconnected { handle, reason } => {
                ObexInput::Disconnected { handle, reason }
            }
            AvrcpInput::SdpServiceRecord {
                handle,
                record_handle,
                attributes,
            } => ObexInput::SdpServiceRecord {
                handle,
                record_handle,
                attributes,
            },
            AvrcpInput::SdpComplete {
                handle,
                total_records,
            } => ObexInput::SdpComplete {
                handle,
                total_records,
            },
            AvrcpInput::SdpMore { handle } => ObexInput::SdpMore { handle },
            AvrcpInput::SdpError { handle, error } => ObexInput::SdpError { handle, error },
            AvrcpInput::SecurityRequired { .. } => return None,
        })
    }

    // ---- Role commands -------------------------------------------------

    pub(crate) fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        self.now = now;
        if self.role != AvrcpRole::Controller {
            return Err(Error::UnexpectedState);
        }
        if !matches!(
            self.state,
            AvrcpState::Idle | AvrcpState::WaitingForLink | AvrcpState::WaitingForSecurity
        ) {
            return Err(Error::UnexpectedState);
        }
        self.addr = Some(addr);
        self.connect_requested = true;
        match self.handle {
            Some(handle) => {
                if !self.security_satisfied() {
                    self.require_security();
                    return Ok(());
                }
                self.connect_requested = false;
                self.begin_discovery(handle)
            }
            None => {
                self.state = AvrcpState::WaitingForLink;
                Ok(())
            }
        }
    }

    pub(crate) fn connect_direct(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error> {
        self.now = now;
        if self.role != AvrcpRole::Controller || self.control.is_open() {
            return Err(Error::UnexpectedState);
        }
        self.handle = Some(handle);
        self.begin_control(handle, CONTROL_PSM, None)
    }

    pub(crate) fn connect_cover_art(
        &mut self,
        now: Instant,
        psm: Option<u16>,
    ) -> Result<(), Error> {
        self.now = now;
        if self.role != AvrcpRole::Controller {
            return Err(Error::UnexpectedState);
        }
        self.require_controller_connected()?;
        if !self.security_satisfied() {
            return Err(Error::InsufficientSecurity);
        }
        let Some(handle) = self.handle else {
            return Err(Error::UnexpectedState);
        };
        let Some(CoverArt::Client(client)) = &mut self.cover_art else {
            return Err(Error::Unsupported);
        };
        // A target that advertises AVRCP 1.6 cover art publishes the OBEX PSM
        // in its AVRCP record's additional protocol descriptor list. Prefer
        // that over a separate BIP service search, which not every peer
        // publishes (Zephyr's AVRCP target, for example, only advertises the
        // additional list).
        match psm.or(self.peer_cover_art_psm) {
            Some(psm) => {
                debug!(
                    "avrcp",
                    "cover art connect",
                    text("using the advertised psm"),
                    u16("psm", psm)
                );
                client.connect_direct(now, handle, psm)
            }
            None => {
                debug!(
                    "avrcp",
                    "cover art connect",
                    text("discovering the imaging responder")
                );
                client.connect(now, handle)
            }
        }
        .map_err(Into::into)
    }

    pub(crate) fn disconnect_cover_art(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        let Some(cover_art) = &mut self.cover_art else {
            return Err(Error::Unsupported);
        };
        cover_art.disconnect(now)
    }

    pub(crate) fn get_cover_art_properties(
        &mut self,
        now: Instant,
        handle: ImageHandle,
    ) -> Result<(), Error> {
        self.now = now;
        let Some(CoverArt::Client(client)) = &mut self.cover_art else {
            return Err(Error::Unsupported);
        };
        debug!("avrcp", "cover art request", text("image properties"));
        client.get_image_properties(now, handle).map_err(Into::into)
    }

    pub(crate) fn get_cover_art_image(
        &mut self,
        now: Instant,
        handle: ImageHandle,
        descriptor: Option<&[u8]>,
    ) -> Result<(), Error> {
        self.now = now;
        let Some(CoverArt::Client(client)) = &mut self.cover_art else {
            return Err(Error::Unsupported);
        };
        debug!(
            "avrcp",
            "cover art request",
            text("image"),
            bool("descriptor", descriptor.is_some())
        );
        client
            .get_image(now, handle, descriptor)
            .map_err(Into::into)
    }

    pub(crate) fn get_cover_art_thumbnail(
        &mut self,
        now: Instant,
        handle: ImageHandle,
    ) -> Result<(), Error> {
        self.now = now;
        let Some(CoverArt::Client(client)) = &mut self.cover_art else {
            return Err(Error::Unsupported);
        };
        debug!("avrcp", "cover art request", text("linked thumbnail"));
        client.get_linked_thumbnail(now, handle).map_err(Into::into)
    }

    pub(crate) fn respond_cover_art(
        &mut self,
        now: Instant,
        kind: CoverArtKind,
        length: u32,
        data: &[u8],
        end_of_body: bool,
    ) -> Result<(), Error> {
        self.now = now;
        let Some(CoverArt::Server(server)) = &mut self.cover_art else {
            return Err(Error::Unsupported);
        };
        debug!("avrcp", "cover art response", |line| {
            line.text(match kind {
                CoverArtKind::Properties => "properties",
                CoverArtKind::Image => "image",
                CoverArtKind::Thumbnail => "thumbnail",
            });
            line.bool("final", end_of_body);
        });
        match kind {
            CoverArtKind::Properties => server
                .respond_properties(now, ResponseCode::Success, length, data, end_of_body)
                .map_err(Into::into),
            CoverArtKind::Image => server
                .respond_image(now, BipObjectType::Image, length, data, end_of_body)
                .map_err(Into::into),
            CoverArtKind::Thumbnail => server
                .respond_image(
                    now,
                    BipObjectType::LinkedThumbnail,
                    length,
                    data,
                    end_of_body,
                )
                .map_err(Into::into),
        }
    }

    pub(crate) fn respond_cover_art_error(
        &mut self,
        now: Instant,
        code: ResponseCode,
    ) -> Result<(), Error> {
        self.now = now;
        let Some(CoverArt::Server(server)) = &mut self.cover_art else {
            return Err(Error::Unsupported);
        };
        server.respond_error(now, code).map_err(Into::into)
    }

    pub(crate) fn listen(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.role != AvrcpRole::Target {
            return Err(Error::UnexpectedState);
        }
        if !matches!(
            self.state,
            AvrcpState::Idle
                | AvrcpState::WaitingForLink
                | AvrcpState::WaitingForSecurity
                | AvrcpState::Listening
        ) {
            return Err(Error::UnexpectedState);
        }
        self.listening = true;
        if let Some(CoverArt::Server(server)) = &mut self.cover_art {
            server.listen(now)?;
        }
        if self.handle.is_some() {
            if !self.security_satisfied() {
                self.require_security();
                return Ok(());
            }
            self.link_ready()?;
        } else {
            self.state = AvrcpState::WaitingForLink;
        }
        Ok(())
    }

    pub(crate) fn connect_browsing(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.role != AvrcpRole::Controller || !self.control.is_open() {
            return Err(Error::UnexpectedState);
        }
        if self.browsing.is_open() {
            return Ok(());
        }
        let Some(handle) = self.handle else {
            return Err(Error::UnexpectedState);
        };
        self.begin_browsing(handle, BROWSING_PSM)
    }

    pub(crate) fn disconnect_browsing(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        let Some(cid) = self.browsing.cid else {
            return Err(Error::NotFound);
        };
        info!(
            "avrcp",
            "browsing channel down",
            u16("cid", cid.raw()),
            text("requested locally")
        );
        self.browsing.close();
        self.push_action(ControlAction::Disconnect { cid })?;
        if let Some(handle) = self.handle {
            self.emit(QueuedEvent::BrowsingDisconnected { handle });
        }
        if self.state == AvrcpState::Browsing {
            self.state = AvrcpState::Connected;
        }
        Ok(())
    }

    pub(crate) fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if let Some(handle) = self.handle {
            self.discovery.abort(handle);
        }
        if let Some(cover_art) = &mut self.cover_art {
            let _ = cover_art.disconnect(now);
        }
        self.cover_art_psm = None;
        if let Some(cid) = self.browsing.cid {
            self.browsing.close();
            let _ = self.push_action(ControlAction::Disconnect { cid });
        }
        if let Some(cid) = self.control.cid {
            self.control.close();
            let _ = self.push_action(ControlAction::Disconnect { cid });
        }
        self.clear_transactions();
        if self.session_active {
            self.session_active = false;
            self.state = AvrcpState::Idle;
            if let Some(handle) = self.handle {
                self.emit(QueuedEvent::Disconnected {
                    handle,
                    reason: Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                });
            }
        } else {
            self.state = AvrcpState::Idle;
        }
        Ok(())
    }

    // ---- Controller requests -------------------------------------------

    pub(crate) fn passthrough(
        &mut self,
        now: Instant,
        operation: PassthroughOperation,
        pressed: bool,
    ) -> Result<(), Error> {
        self.now = now;
        self.require_controller_connected()?;
        let mut encoded = [0u8; 8];
        let len =
            avc::encode_passthrough(Ctype::Control, operation.as_raw(), pressed, &mut encoded)?;
        let transaction =
            self.begin_transaction(PendingKind::Passthrough { operation, pressed })?;
        if let Err(error) = self
            .control
            .enqueue(transaction, MessageType::Command, &encoded[..len])
        {
            self.cancel_transaction(transaction);
            return Err(error);
        }
        Ok(())
    }

    pub(crate) fn unit_info(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        self.require_controller_connected()?;
        let frame = avc::Frame {
            ctype: Ctype::Status,
            subunit_type: SUBUNIT_UNIT,
            subunit_id: 0,
            opcode: OPCODE_UNIT_INFO,
            operands: &[],
        };
        let mut encoded = [0u8; 8];
        let len = frame.encode(&mut encoded)?;
        let transaction = self.begin_transaction(PendingKind::UnitInfo)?;
        if let Err(error) = self
            .control
            .enqueue(transaction, MessageType::Command, &encoded[..len])
        {
            self.cancel_transaction(transaction);
            return Err(error);
        }
        Ok(())
    }

    pub(crate) fn subunit_info(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        self.require_controller_connected()?;
        let frame = avc::Frame {
            ctype: Ctype::Status,
            subunit_type: SUBUNIT_PANEL,
            subunit_id: SUBUNIT_ID_IGNORE,
            opcode: OPCODE_SUBUNIT_INFO,
            operands: &[0x07, 0xff, 0xff],
        };
        let mut encoded = [0u8; 8];
        let len = frame.encode(&mut encoded)?;
        let transaction = self.begin_transaction(PendingKind::SubunitInfo)?;
        if let Err(error) = self
            .control
            .enqueue(transaction, MessageType::Command, &encoded[..len])
        {
            self.cancel_transaction(transaction);
            return Err(error);
        }
        Ok(())
    }

    pub(crate) fn send_command(&mut self, now: Instant, command: Command<'_>) -> Result<(), Error> {
        self.now = now;
        self.require_controller_connected()?;

        let mut params = [0u8; MAX_CONTROL_MESSAGE];
        let params_len = command.encode(&mut params)?;
        let pdu = command.pdu_id();
        let ctype = command_ctype(&command);
        let mut frame = [0u8; MAX_CONTROL_MESSAGE];
        let frame_len =
            avc::encode_vendor_dependent(ctype, pdu, &params[..params_len], &mut frame)?;

        let notification = match &command {
            Command::RegisterNotification { event, .. } => Some(*event),
            _ => None,
        };
        let transaction = self.begin_transaction(PendingKind::Vendor { pdu, notification })?;
        if let Err(error) =
            self.control
                .enqueue(transaction, MessageType::Command, &frame[..frame_len])
        {
            self.cancel_transaction(transaction);
            return Err(error);
        }
        Ok(())
    }

    pub(crate) fn send_browsing_command(
        &mut self,
        now: Instant,
        command: BrowsingCommand<'_>,
    ) -> Result<(), Error> {
        self.now = now;
        if self.role != AvrcpRole::Controller || !self.control.is_open() {
            return Err(Error::UnexpectedState);
        }
        if !self.browsing.is_open() {
            return Err(Error::UnexpectedState);
        }

        let mut params = [0u8; MAX_CONTROL_MESSAGE];
        let params_len = command.encode(&mut params)?;
        let pdu = command.pdu_id();
        let mut frame = [0u8; MAX_CONTROL_MESSAGE];
        let frame_len = pdu::encode_browsing_frame(pdu, &params[..params_len], &mut frame)?;

        let transaction = self.begin_transaction(PendingKind::Vendor {
            pdu,
            notification: None,
        })?;
        if let Err(error) =
            self.browsing
                .enqueue(transaction, MessageType::Command, &frame[..frame_len])
        {
            self.cancel_transaction(transaction);
            return Err(error);
        }
        Ok(())
    }

    // ---- Target notifications ------------------------------------------

    pub(crate) fn notify(
        &mut self,
        now: Instant,
        event: NotificationEvent,
        value: NotificationValue<'_>,
    ) -> Result<(), Error> {
        self.now = now;
        if self.role != AvrcpRole::Target {
            return Err(Error::UnexpectedState);
        }
        if !self.control.is_open() {
            return Err(Error::UnexpectedState);
        }

        let mut params = [0u8; MAX_CONTROL_MESSAGE];
        params[0] = event.as_raw();
        let len = 1 + value.encode(&mut params[1..])?;
        let mut frame = [0u8; MAX_CONTROL_MESSAGE];
        let frame_len = avc::encode_vendor_dependent(
            Ctype::ChangedStable,
            PDU_REGISTER_NOTIFICATION,
            &params[..len],
            &mut frame,
        )?;

        let mut sent = false;
        for slot in self.registrations.iter_mut() {
            let Some(registration) = slot else {
                continue;
            };
            if registration.event == event {
                self.control.enqueue(
                    registration.transaction,
                    MessageType::Response,
                    &frame[..frame_len],
                )?;
                // A CHANGED_STABLE response completes the registration; the
                // controller must register again for the next value.
                *slot = None;
                sent = true;
            }
        }
        if !sent {
            debug!(
                "avrcp",
                "notification not sent",
                u8("event", event.as_raw()),
                text("no controller registration")
            );
            if let NotificationValue::Volume(volume) = value {
                self.target.volume = volume.min(0x7f);
            }
            return Ok(());
        }
        debug!("avrcp", "notification changed", u8("event", event.as_raw()));
        if let NotificationValue::Volume(volume) = value {
            self.target.volume = volume.min(0x7f);
        }
        Ok(())
    }

    pub(crate) fn notify_playback_status(
        &mut self,
        now: Instant,
        status: PlayStatus,
    ) -> Result<(), Error> {
        self.target.play_status = status;
        self.notify(
            now,
            NotificationEvent::PlaybackStatusChanged,
            NotificationValue::PlaybackStatus(status),
        )
    }

    pub(crate) fn notify_volume(&mut self, now: Instant, volume: u8) -> Result<(), Error> {
        if volume > 0x7f {
            return Err(Error::InvalidParameter);
        }
        self.target.volume = volume;
        self.notify(
            now,
            NotificationEvent::VolumeChanged,
            NotificationValue::Volume(volume),
        )
    }

    pub(crate) fn notify_track_changed(&mut self, now: Instant, uid: u64) -> Result<(), Error> {
        self.notify(
            now,
            NotificationEvent::TrackChanged,
            NotificationValue::TrackChanged(uid),
        )
    }

    pub(crate) fn notify_playback_position(
        &mut self,
        now: Instant,
        position_ms: u32,
    ) -> Result<(), Error> {
        self.target.track_position_ms = position_ms;
        self.notify(
            now,
            NotificationEvent::PlaybackPositionChanged,
            NotificationValue::PlaybackPosition(position_ms),
        )
    }

    // ---- Core input ----------------------------------------------------

    pub(crate) fn handle_core_event(
        &mut self,
        now: Instant,
        input: AvrcpInput<'_>,
    ) -> Result<(), Error> {
        self.now = now;
        match input {
            AvrcpInput::Connected { handle, addr } => {
                let result = self.on_connected(handle, addr);
                if let Some(cover_input) = Self::cover_art_input(&input) {
                    self.forward_cover_art(now, cover_input)?;
                }
                result
            }
            AvrcpInput::Disconnected { handle, reason } => {
                let result = self.on_disconnected(handle, reason);
                if let Some(cover_input) = Self::cover_art_input(&input) {
                    self.forward_cover_art(now, cover_input)?;
                }
                result
            }
            AvrcpInput::SecurityState { handle, state } => {
                let result = self.on_security(handle, state);
                if let Some(cover_input) = Self::cover_art_input(&input) {
                    self.forward_cover_art(now, cover_input)?;
                }
                result
            }
            AvrcpInput::SecurityRequired {
                handle,
                requirements,
            } => {
                self.awaiting_security = true;
                self.emit(QueuedEvent::SecurityRequired {
                    handle,
                    requirements,
                });
                Ok(())
            }
            AvrcpInput::L2capChannelRequest { handle, cid, psm } => {
                if self.role == AvrcpRole::Target && self.is_cover_art_psm(psm) {
                    if !self.security_satisfied() {
                        warn!(
                            "avrcp",
                            "cover art channel rejected",
                            text("security requirements not met")
                        );
                        return self.push_action(ControlAction::Reject {
                            cid,
                            result: ConnectionResult::SecurityBlock,
                        });
                    }
                    if let Some(cover_input) = Self::cover_art_input(&input) {
                        return self.forward_cover_art(now, cover_input);
                    }
                }
                self.on_channel_request(handle, cid, psm)
            }
            AvrcpInput::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            } => {
                let cover_art = (psm == SDP_PSM && self.cover_art_discovering())
                    || (psm != SDP_PSM && self.is_cover_art_psm(psm));
                if cover_art {
                    if let Some(cover_input) = Self::cover_art_input(&input) {
                        return self.forward_cover_art(now, cover_input);
                    }
                }
                self.on_channel_opened(handle, cid, psm, mtu, direction)
            }
            AvrcpInput::L2capData { handle, cid, data } => {
                if self.cover_art_channel() == Some(cid) {
                    if let Some(cover_input) = Self::cover_art_input(&input) {
                        return self.forward_cover_art(now, cover_input);
                    }
                }
                self.on_data(handle, cid, data)
            }
            AvrcpInput::L2capChannelClosed {
                handle,
                cid,
                reason,
            } => {
                if self.cover_art_channel() == Some(cid) || self.cover_art_discovering() {
                    if let Some(cover_input) = Self::cover_art_input(&input) {
                        return self.forward_cover_art(now, cover_input);
                    }
                }
                self.on_channel_closed(handle, cid, reason)
            }
            AvrcpInput::L2capTxReady { .. } => Ok(()),
            AvrcpInput::SdpServiceRecord { .. }
            | AvrcpInput::SdpComplete { .. }
            | AvrcpInput::SdpMore { .. }
            | AvrcpInput::SdpError { .. } => {
                if self.role != AvrcpRole::Controller {
                    return Ok(());
                }
                if self.cover_art_discovering() {
                    if let Some(cover_input) = Self::cover_art_input(&input) {
                        return self.forward_cover_art(now, cover_input);
                    }
                }
                match sdp::handle_input(&mut self.discovery, input) {
                    Ok(Some(info)) => {
                        self.peer_features = info.features;
                        self.peer_version = info.profile_version;
                        let Some(handle) = self.handle else {
                            return Err(Error::UnexpectedState);
                        };
                        let psm = info.control_psm.unwrap_or(CONTROL_PSM);
                        debug!("avrcp", "sdp discovery complete", |line| {
                            line.u16("control_psm", psm);
                            line.text(if info.browsing_psm.is_some() {
                                "browsing advertised"
                            } else {
                                "no browsing"
                            });
                        });
                        self.peer_cover_art_psm = info.cover_art_psm;
                        self.begin_control(handle, psm, info.browsing_psm)
                    }
                    Ok(None) => Ok(()),
                    Err(error) => {
                        if self.config.control_psm_fallback
                            && self.state == AvrcpState::Discovering
                            && !self.control.is_open()
                        {
                            if let Some(handle) = self.handle {
                                warn!(
                                    "avrcp",
                                    "sdp discovery failed",
                                    text("falling back to the control psm")
                                );
                                self.emit(QueuedEvent::DiscoveryFallback { handle, error });
                                return match self.begin_control(handle, CONTROL_PSM, None) {
                                    Ok(()) => Ok(()),
                                    Err(error) => {
                                        self.emit(QueuedEvent::Error(error));
                                        Err(error)
                                    }
                                };
                            }
                        }
                        warn!("avrcp", "sdp discovery failed", text("no fallback"));
                        self.emit(QueuedEvent::Error(error));
                        Err(error)
                    }
                }
            }
        }
    }

    pub(crate) fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
        for index in 0..MAX_TRANSACTIONS {
            let expired = match &self.pending[index] {
                Some(pending) => pending
                    .deadline
                    .is_some_and(|deadline| Instant::reached(now, deadline)),
                None => false,
            };
            if expired {
                warn!("avrcp", "transaction timeout", |line| {
                    if let Some(pending) = self.pending[index] {
                        line.u8("transaction", pending.transaction);
                    }
                });
                self.pending[index] = None;
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                self.emit(QueuedEvent::Error(Error::Timeout));
            }
        }
        if let Some(cover_art) = &mut self.cover_art {
            cover_art.handle_timeout(now);
        }
    }

    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        let mut deadline: Option<Instant> = None;
        for pending in self.pending.iter().flatten() {
            let Some(value) = pending.deadline else {
                continue;
            };
            deadline = Some(match deadline {
                Some(current) if current.as_micros() <= value.as_micros() => current,
                _ => value,
            });
        }
        if let Some(value) = self.cover_art.as_ref().and_then(CoverArt::next_deadline) {
            deadline = Some(match deadline {
                Some(current) if current.as_micros() <= value.as_micros() => current,
                _ => value,
            });
        }
        deadline
    }

    pub(crate) fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        if let Some(action) = self.discovery.pop_action() {
            return Some(match action {
                SdpAction::Connect(handle) => L2capAction::SdpConnect { handle },
                SdpAction::Search(handle) => L2capAction::SdpSearch {
                    handle,
                    pattern: self.discovery.pattern(),
                    attributes: self.discovery.attributes(),
                    max_bytes: self.config.sdp_max_bytes,
                },
                SdpAction::Continue(handle) => L2capAction::SdpContinue { handle },
                SdpAction::Disconnect(handle) => L2capAction::SdpDisconnect { handle },
            });
        }

        if let Some(action) = self.actions.pop_front() {
            return Some(match action {
                ControlAction::Connect {
                    handle,
                    psm,
                    params,
                } => L2capAction::Connect {
                    handle,
                    psm,
                    params,
                },
                ControlAction::Accept { cid, params } => L2capAction::Accept { cid, params },
                ControlAction::Reject { cid, result } => L2capAction::Reject { cid, result },
                ControlAction::Disconnect { cid } => L2capAction::Disconnect { cid },
            });
        }

        if let Some((cid, data)) = self.control.poll_frame() {
            return Some(L2capAction::Send { cid, data });
        }
        if let Some((cid, data)) = self.browsing.poll_frame() {
            return Some(L2capAction::Send { cid, data });
        }

        if let Some(cover_art) = &mut self.cover_art {
            let action = match cover_art {
                CoverArt::Client(client) => client.poll_action(),
                CoverArt::Server(server) => server.poll_action(),
            };
            if let Some(action) = action {
                if let L2capAction::Connect { psm, .. } = action {
                    self.cover_art_psm = Some(psm);
                }
                return Some(action);
            }
        }

        None
    }

    pub(crate) fn poll_event(&mut self) -> Option<AvrcpEvent<'_>> {
        let event = self.events.pop_front();
        if let Some(event) = event {
            return Some(match event {
                QueuedEvent::Connected { handle, role } => AvrcpEvent::Connected { handle, role },
                QueuedEvent::BrowsingConnected { handle } => {
                    AvrcpEvent::BrowsingConnected { handle }
                }
                QueuedEvent::BrowsingDisconnected { handle } => {
                    AvrcpEvent::BrowsingDisconnected { handle }
                }
                QueuedEvent::Passthrough {
                    handle,
                    operation,
                    pressed,
                } => AvrcpEvent::Passthrough {
                    handle,
                    operation,
                    pressed,
                },
                QueuedEvent::Notification { handle, event } => {
                    AvrcpEvent::Notification { handle, event }
                }
                QueuedEvent::Volume { handle, absolute } => AvrcpEvent::Volume { handle, absolute },
                QueuedEvent::Metadata { handle, block, len } => AvrcpEvent::Metadata {
                    handle,
                    attributes: &self.metadata[usize::from(block)]
                        [..usize::from(len).min(MAX_METADATA)],
                },
                QueuedEvent::PlayStatus { handle, status } => {
                    AvrcpEvent::PlayStatus { handle, status }
                }
                QueuedEvent::Capabilities {
                    handle,
                    capability,
                    data,
                    len,
                } => AvrcpEvent::Capabilities {
                    handle,
                    capability,
                    data,
                    len,
                },
                QueuedEvent::UnitInfo {
                    handle,
                    unit_type,
                    company_id,
                    unit_id,
                } => AvrcpEvent::UnitInfo {
                    handle,
                    unit_type,
                    company_id,
                    unit_id,
                },
                QueuedEvent::SubunitInfo { handle, page, data } => {
                    AvrcpEvent::SubunitInfo { handle, page, data }
                }
                QueuedEvent::BrowsingResponse {
                    handle,
                    pdu,
                    status,
                    uid_counter,
                    item_count,
                } => AvrcpEvent::BrowsingResponse {
                    handle,
                    pdu,
                    status,
                    uid_counter,
                    item_count,
                },
                QueuedEvent::Disconnected { handle, reason } => {
                    AvrcpEvent::Disconnected { handle, reason }
                }
                QueuedEvent::SecurityRequired {
                    handle,
                    requirements,
                } => AvrcpEvent::SecurityRequired {
                    handle,
                    requirements,
                },
                QueuedEvent::DiscoveryFallback { handle, error } => {
                    AvrcpEvent::DiscoveryFallback { handle, error }
                }
                QueuedEvent::Error(error) => AvrcpEvent::Error(error),
            });
        }

        self.poll_cover_art_event()
    }

    fn poll_cover_art_event(&mut self) -> Option<AvrcpEvent<'_>> {
        match self.cover_art.as_mut()? {
            CoverArt::Client(client) => {
                let event = client.poll_event()?;
                Some(match event {
                    BipClientEvent::Connected { handle, .. } => {
                        info!("avrcp", "cover art channel up", u16("handle", handle.raw()));
                        AvrcpEvent::CoverArtConnected { handle }
                    }
                    BipClientEvent::Response {
                        handle,
                        object,
                        code,
                        length,
                    } => AvrcpEvent::CoverArtResponse {
                        handle,
                        kind: object.map(CoverArtKind::from_object),
                        response: code,
                        length,
                    },
                    BipClientEvent::Data {
                        handle,
                        object,
                        data,
                        end,
                    } => AvrcpEvent::CoverArtData {
                        handle,
                        kind: CoverArtKind::from_object(object),
                        data,
                        end,
                    },
                    BipClientEvent::Complete {
                        handle,
                        object,
                        response,
                    } => {
                        debug!(
                            "avrcp",
                            "cover art complete",
                            u8("response", response.as_raw())
                        );
                        AvrcpEvent::CoverArtComplete {
                            handle,
                            kind: Some(CoverArtKind::from_object(object)),
                            response,
                        }
                    }
                    BipClientEvent::Disconnected { handle, reason } => {
                        info!(
                            "avrcp",
                            "cover art channel down",
                            u16("handle", handle.raw())
                        );
                        AvrcpEvent::CoverArtDisconnected { handle, reason }
                    }
                    BipClientEvent::SecurityRequired {
                        handle,
                        requirements,
                    } => AvrcpEvent::SecurityRequired {
                        handle,
                        requirements,
                    },
                    BipClientEvent::Error(error) => AvrcpEvent::Error(Error::Obex(error)),
                })
            }
            CoverArt::Server(server) => {
                let event = server.poll_event()?;
                Some(match event {
                    BipServerEvent::Connected { handle, .. } => {
                        info!("avrcp", "cover art channel up", u16("handle", handle.raw()));
                        AvrcpEvent::CoverArtConnected { handle }
                    }
                    BipServerEvent::Request { handle, request } => {
                        debug!("avrcp", "cover art request", bool("srm", request.srm));
                        AvrcpEvent::CoverArtRequest {
                            handle,
                            kind: request.object.map(CoverArtKind::from_object),
                            image_handle: request.image_handle,
                            srm: request.srm,
                        }
                    }
                    BipServerEvent::Continue { handle, object } => {
                        debug!("avrcp", "cover art continuation", |line| {
                            line.text(match object {
                                BipObjectType::ImageProperties => "properties",
                                BipObjectType::Image => "image",
                                BipObjectType::LinkedThumbnail => "thumbnail",
                            });
                        });
                        AvrcpEvent::CoverArtContinue {
                            handle,
                            kind: CoverArtKind::from_object(object),
                        }
                    }
                    BipServerEvent::Data { handle, data, end } => AvrcpEvent::CoverArtData {
                        handle,
                        kind: CoverArtKind::Image,
                        data,
                        end,
                    },
                    BipServerEvent::Complete { handle, response } => AvrcpEvent::CoverArtComplete {
                        handle,
                        kind: None,
                        response,
                    },
                    BipServerEvent::Disconnected { handle, reason } => {
                        info!(
                            "avrcp",
                            "cover art channel down",
                            u16("handle", handle.raw())
                        );
                        AvrcpEvent::CoverArtDisconnected { handle, reason }
                    }
                    BipServerEvent::SecurityRequired {
                        handle,
                        requirements,
                    } => AvrcpEvent::SecurityRequired {
                        handle,
                        requirements,
                    },
                    BipServerEvent::Error(error) => AvrcpEvent::Error(Error::Obex(error)),
                })
            }
        }
    }

    // ---- Link handling -------------------------------------------------

    fn on_connected(&mut self, handle: ConnHandle, addr: BdAddr) -> Result<(), Error> {
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        self.handle = Some(handle);
        self.addr = Some(addr);
        self.session_active = false;
        if !self.security_satisfied() {
            self.require_security();
            return Ok(());
        }
        self.link_ready()
    }

    fn on_disconnected(&mut self, handle: ConnHandle, reason: Status) -> Result<(), Error> {
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        let acl = self.handle.unwrap_or(handle);
        let active = self.session_active;
        if active {
            info!(
                "avrcp",
                "session down",
                u16("handle", acl.raw()),
                text("link disconnected")
            );
        }
        self.discovery.reset();
        self.cover_art_psm = None;
        self.control.close();
        self.browsing.close();
        self.actions.clear();
        self.clear_transactions();
        self.reset_registrations();
        if active {
            self.emit(QueuedEvent::Disconnected {
                handle: acl,
                reason,
            });
        }
        self.reset_link();
        Ok(())
    }

    fn on_security(&mut self, handle: ConnHandle, state: SecurityState) -> Result<(), Error> {
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        self.security = state;
        if self.awaiting_security && self.security_satisfied() {
            self.awaiting_security = false;
            self.link_ready()?;
        }
        Ok(())
    }

    fn link_ready(&mut self) -> Result<(), Error> {
        let Some(handle) = self.handle else {
            return Err(Error::UnexpectedState);
        };
        match self.role {
            AvrcpRole::Controller => {
                if self.connect_requested {
                    self.connect_requested = false;
                    self.begin_discovery(handle)?;
                }
            }
            AvrcpRole::Target => {
                if self.listening {
                    self.state = AvrcpState::Listening;
                }
            }
        }
        Ok(())
    }

    fn on_channel_request(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
    ) -> Result<(), Error> {
        if psm != CONTROL_PSM && psm != BROWSING_PSM {
            // Cover art is handled by the embedded OBEX session; other PSMs
            // belong to another profile.
            return Ok(());
        }
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        self.handle = Some(handle);

        if self.role != AvrcpRole::Target || !self.listening {
            warn!(
                "avrcp",
                "channel rejected",
                u16("psm", psm),
                text("not listening")
            );
            return self.push_action(ControlAction::Reject {
                cid,
                result: ConnectionResult::NoResourcesAvailable,
            });
        }
        if psm == BROWSING_PSM && !self.config.browsing {
            warn!(
                "avrcp",
                "channel rejected",
                u16("psm", psm),
                text("browsing disabled")
            );
            return self.push_action(ControlAction::Reject {
                cid,
                result: ConnectionResult::PsmNotSupported,
            });
        }
        let duplicate = if psm == CONTROL_PSM {
            self.control.is_open()
        } else {
            self.browsing.is_open()
        };
        if duplicate {
            warn!(
                "avrcp",
                "channel rejected",
                u16("psm", psm),
                text("channel already open")
            );
            return self.push_action(ControlAction::Reject {
                cid,
                result: ConnectionResult::NoResourcesAvailable,
            });
        }

        debug!("avrcp", "channel accepted", |line| {
            line.u16("psm", psm);
            line.text(if psm == BROWSING_PSM {
                "browsing"
            } else {
                "control"
            });
        });
        self.state = AvrcpState::Connecting;
        let params = if psm == BROWSING_PSM {
            self.config.browsing_params
        } else {
            self.config.control_params
        };
        self.push_action(ControlAction::Accept { cid, params })
    }

    fn on_channel_opened(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        mtu: u16,
        direction: ChannelDirection,
    ) -> Result<(), Error> {
        if psm == SDP_PSM {
            if self.role != AvrcpRole::Controller {
                return Ok(());
            }
            let input = AvrcpInput::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            };
            return match sdp::handle_input(&mut self.discovery, input) {
                Ok(_) => Ok(()),
                Err(error) => {
                    self.emit(QueuedEvent::Error(error));
                    Err(error)
                }
            };
        }

        if psm != CONTROL_PSM && psm != BROWSING_PSM {
            // The embedded OBEX session owns the cover-art channel; other PSMs
            // belong to another profile.
            return Ok(());
        }

        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        self.handle = Some(handle);

        if psm == CONTROL_PSM {
            self.control.open(cid, mtu);
            self.session_active = true;
            self.state = AvrcpState::Connected;
            self.reset_registrations();
            info!(
                "avrcp",
                "control channel up",
                u16("cid", cid.raw()),
                u16("mtu", mtu)
            );
            self.emit(QueuedEvent::Connected {
                handle,
                role: self.role,
            });
            if self.role == AvrcpRole::Controller && self.config.browsing {
                self.state = AvrcpState::BrowsingConnecting;
                let Some(handle) = self.handle else {
                    return Err(Error::UnexpectedState);
                };
                let psm = self.pending_browsing_psm.unwrap_or(BROWSING_PSM);
                self.pending_browsing_psm = None;
                self.begin_browsing(handle, psm)?;
            }
        } else if psm == BROWSING_PSM {
            self.browsing.open(cid, mtu);
            self.state = AvrcpState::Browsing;
            info!(
                "avrcp",
                "browsing channel up",
                u16("cid", cid.raw()),
                u16("mtu", mtu)
            );
            self.emit(QueuedEvent::BrowsingConnected { handle });
        }
        Ok(())
    }

    fn on_data(&mut self, _handle: ConnHandle, cid: ChannelId, data: &[u8]) -> Result<(), Error> {
        if self.control.cid == Some(cid) {
            return self.feed_control(data);
        }
        if self.browsing.cid == Some(cid) {
            return self.feed_browsing(data);
        }
        Ok(())
    }

    fn feed_control(&mut self, data: &[u8]) -> Result<(), Error> {
        match feed_channel(&mut self.control, data) {
            Ok(Some(message)) => self.handle_message(
                false,
                message.transaction,
                message.message_type,
                &message.data[..message.len],
            ),
            Ok(None) => Ok(()),
            Err(error) => {
                warn!(
                    "avrcp",
                    "control message dropped",
                    text("avctp decode or reassembly failed")
                );
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                self.emit(QueuedEvent::Error(Error::Avctp(error)));
                Ok(())
            }
        }
    }

    fn feed_browsing(&mut self, data: &[u8]) -> Result<(), Error> {
        match feed_channel(&mut self.browsing, data) {
            Ok(Some(message)) => self.handle_message(
                true,
                message.transaction,
                message.message_type,
                &message.data[..message.len],
            ),
            Ok(None) => Ok(()),
            Err(error) => {
                warn!(
                    "avrcp",
                    "browsing message dropped",
                    text("avctp decode or reassembly failed")
                );
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                self.emit(QueuedEvent::Error(Error::Avctp(error)));
                Ok(())
            }
        }
    }

    fn on_channel_closed(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        reason: Status,
    ) -> Result<(), Error> {
        if self.control.cid == Some(cid) {
            info!("avrcp", "control channel down", u16("cid", cid.raw()));
            self.control.close();
            self.clear_transactions();
            self.reset_registrations();
            if self.browsing.is_open() {
                let browsing = self.browsing.cid;
                self.browsing.close();
                if let Some(browsing) = browsing {
                    let _ = self.push_action(ControlAction::Disconnect { cid: browsing });
                }
                self.emit(QueuedEvent::BrowsingDisconnected { handle });
            }
            if self.session_active {
                self.session_active = false;
                self.emit(QueuedEvent::Disconnected { handle, reason });
            }
            self.state = AvrcpState::Idle;
        } else if self.browsing.cid == Some(cid) {
            info!("avrcp", "browsing channel down", u16("cid", cid.raw()));
            self.browsing.close();
            self.emit(QueuedEvent::BrowsingDisconnected { handle });
            if self.state == AvrcpState::Browsing {
                self.state = AvrcpState::Connected;
            }
        } else if self.role == AvrcpRole::Controller {
            // The SDP discovery state machine owns its own channel.
            let input = AvrcpInput::L2capChannelClosed {
                handle,
                cid,
                reason,
            };
            let _ = sdp::handle_input(&mut self.discovery, input);
        }
        Ok(())
    }

    fn handle_message(
        &mut self,
        browsing: bool,
        transaction: u8,
        message_type: MessageType,
        payload: &[u8],
    ) -> Result<(), Error> {
        if browsing {
            return match (self.role, message_type) {
                (AvrcpRole::Target, MessageType::Command) => {
                    self.handle_target_browsing(transaction, payload)
                }
                (AvrcpRole::Controller, MessageType::Response) => {
                    self.handle_controller_browsing(transaction, payload)
                }
                _ => Ok(()),
            };
        }

        let frame = match avc::Frame::decode(payload) {
            Ok(frame) => frame,
            Err(error) => {
                warn!("avrcp", "avc frame dropped", text("decode failed"));
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                self.emit(QueuedEvent::Error(Error::Avc(error)));
                return Ok(());
            }
        };
        let message = match AvcMessage::parse(&frame) {
            Ok(message) => message,
            Err(error) => {
                warn!("avrcp", "avc message dropped", text("parse failed"));
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                self.emit(QueuedEvent::Error(Error::Avc(error)));
                return Ok(());
            }
        };

        match (self.role, message_type) {
            (AvrcpRole::Target, MessageType::Command) => {
                self.handle_target_command(transaction, message)
            }
            (AvrcpRole::Controller, MessageType::Response) => {
                self.handle_controller_response(transaction, message)
            }
            _ => Ok(()),
        }
    }

    // ---- Target command handling ---------------------------------------

    fn handle_target_command(
        &mut self,
        transaction: u8,
        message: AvcMessage<'_>,
    ) -> Result<(), Error> {
        match message {
            AvcMessage::UnitInfo { .. } => {
                let mut operands = [0u8; 13];
                operands[0] = 0x07;
                operands[1] = (SUBUNIT_PANEL & 0x1f) << 3;
                operands[2..5].copy_from_slice(&[0x00, 0x19, 0x58]);
                self.respond_unit_info(transaction, &operands)
            }
            AvcMessage::SubunitInfo { .. } => {
                let operands = [0x07, 0x48, 0x00, 0x00, 0x00];
                self.respond_subunit_info(transaction, &operands)
            }
            AvcMessage::Passthrough {
                operation, pressed, ..
            } => {
                let operation = PassthroughOperation::from_raw(operation);
                if let Some(handle) = self.handle {
                    self.emit(QueuedEvent::Passthrough {
                        handle,
                        operation,
                        pressed,
                    });
                }
                let mut encoded = [0u8; 8];
                let len = avc::encode_passthrough(
                    Ctype::Accepted,
                    operation.as_raw(),
                    pressed,
                    &mut encoded,
                )?;
                self.control
                    .enqueue(transaction, MessageType::Response, &encoded[..len])
            }
            AvcMessage::VendorDependent { pdu, params, .. } => {
                self.handle_target_vendor(transaction, pdu, params)
            }
            AvcMessage::Unknown { .. } => {
                self.respond_rejected(transaction, PDU_GENERAL_REJECT, AvrcpStatus::InvalidCommand)
            }
        }
    }

    fn handle_target_vendor(
        &mut self,
        transaction: u8,
        pdu: u8,
        params: &[u8],
    ) -> Result<(), Error> {
        let command = match Command::parse(pdu, params) {
            Ok(command) => command,
            Err(_) => {
                return self.respond_rejected(transaction, pdu, AvrcpStatus::InvalidCommand);
            }
        };

        match command {
            Command::GetCapabilities { capability } => {
                self.respond_capabilities(transaction, capability)
            }
            Command::ListPlayerApplicationSettingAttributes => {
                self.respond_implemented(transaction, pdu, &[0])
            }
            Command::ListPlayerApplicationSettingValues { .. } => {
                self.respond_implemented(transaction, pdu, &[0])
            }
            Command::GetCurrentPlayerApplicationSettingValue { .. } => {
                self.respond_implemented(transaction, pdu, &[0])
            }
            Command::SetPlayerApplicationSettingValue { .. } => {
                self.respond_accepted(transaction, pdu, &[])
            }
            Command::GetPlayerApplicationSettingAttributeText { .. }
            | Command::GetPlayerApplicationSettingValueText { .. } => {
                self.respond_implemented(transaction, pdu, &[0])
            }
            Command::InformDisplayableCharacterSet { .. }
            | Command::InformBatteryStatusOfCt { .. } => {
                self.respond_accepted(transaction, pdu, &[])
            }
            Command::GetElementAttributes {
                identifier,
                attributes,
            } => self.respond_element_attributes(transaction, identifier, attributes),
            Command::GetPlayStatus => self.respond_play_status(transaction),
            Command::RegisterNotification { event, .. } => {
                self.register_notification(transaction, event)
            }
            Command::RequestContinuingResponse { .. } | Command::AbortContinuingResponse { .. } => {
                self.respond_implemented(transaction, pdu, &[])
            }
            Command::SetAbsoluteVolume { volume } => {
                self.respond_absolute_volume(transaction, volume)
            }
            Command::SetAddressedPlayer { player_id } => {
                self.target.player_id = player_id;
                self.respond_accepted(transaction, pdu, &[AvrcpStatus::Success.as_raw()])
            }
            Command::Unknown { .. } => {
                self.respond_rejected(transaction, pdu, AvrcpStatus::InvalidCommand)
            }
        }
    }

    fn respond_capabilities(
        &mut self,
        transaction: u8,
        capability: pdu::CapabilityId,
    ) -> Result<(), Error> {
        let mut data = [0u8; 24];
        let (capability, data_len) = match capability {
            pdu::CapabilityId::CompanyId => {
                data[..3].copy_from_slice(&[0x00, 0x19, 0x58]);
                (capability, 3)
            }
            pdu::CapabilityId::Events => {
                let mut count = 0;
                for event in 1u8..=13 {
                    if self.target.supports(NotificationEvent::from_raw(event)) {
                        if count >= data.len() {
                            break;
                        }
                        data[count] = event;
                        count += 1;
                    }
                }
                (capability, count)
            }
            pdu::CapabilityId::Unknown(_) => {
                return self.respond_rejected(
                    transaction,
                    PDU_GET_CAPABILITIES,
                    AvrcpStatus::InvalidParameter,
                );
            }
        };

        let mut response = [0u8; 32];
        let len = pdu::encode_capabilities_response(capability, &data[..data_len], &mut response)?;
        self.respond_implemented(transaction, PDU_GET_CAPABILITIES, &response[..len])
    }

    fn respond_element_attributes(
        &mut self,
        transaction: u8,
        _identifier: u64,
        requested: AttributeIds<'_>,
    ) -> Result<(), Error> {
        let all = requested.is_empty()
            || AttributeIds::new(requested.as_bytes()).any(|id| id == MEDIA_ATTRIBUTE_ALL);
        let has =
            |id| all || AttributeIds::new(requested.as_bytes()).any(|candidate| candidate == id);

        let metadata = self.target.metadata;
        let track_length_ms = self.target.track_length_ms;
        let mut track_buffer = [0u8; 10];
        let mut total_buffer = [0u8; 10];
        let mut length_buffer = [0u8; 10];
        let mut attributes = [ElementAttribute { id: 0, value: &[] }; 10];
        let mut count = 0;

        if has(MEDIA_ATTRIBUTE_TITLE) {
            attributes[count] = ElementAttribute {
                id: MEDIA_ATTRIBUTE_TITLE,
                value: metadata.title,
            };
            count += 1;
        }
        if has(MEDIA_ATTRIBUTE_ARTIST) {
            attributes[count] = ElementAttribute {
                id: MEDIA_ATTRIBUTE_ARTIST,
                value: metadata.artist,
            };
            count += 1;
        }
        if has(MEDIA_ATTRIBUTE_ALBUM) {
            attributes[count] = ElementAttribute {
                id: MEDIA_ATTRIBUTE_ALBUM,
                value: metadata.album,
            };
            count += 1;
        }
        if has(MEDIA_ATTRIBUTE_GENRE) {
            attributes[count] = ElementAttribute {
                id: MEDIA_ATTRIBUTE_GENRE,
                value: metadata.genre,
            };
            count += 1;
        }
        if has(MEDIA_ATTRIBUTE_TRACK) {
            let len = format_u16(metadata.track_number, &mut track_buffer);
            attributes[count] = ElementAttribute {
                id: MEDIA_ATTRIBUTE_TRACK,
                value: &track_buffer[..len],
            };
            count += 1;
        }
        if has(MEDIA_ATTRIBUTE_TOTAL_TRACKS) {
            let len = format_u16(metadata.total_tracks, &mut total_buffer);
            attributes[count] = ElementAttribute {
                id: MEDIA_ATTRIBUTE_TOTAL_TRACKS,
                value: &total_buffer[..len],
            };
            count += 1;
        }
        if has(MEDIA_ATTRIBUTE_SONG_LENGTH) {
            let len = format_u32(track_length_ms, &mut length_buffer);
            attributes[count] = ElementAttribute {
                id: MEDIA_ATTRIBUTE_SONG_LENGTH,
                value: &length_buffer[..len],
            };
            count += 1;
        }
        if has(MEDIA_ATTRIBUTE_DEFAULT_COVER_ART) && !self.target.default_cover_art.is_empty() {
            attributes[count] = ElementAttribute {
                id: MEDIA_ATTRIBUTE_DEFAULT_COVER_ART,
                value: self.target.default_cover_art,
            };
            count += 1;
        }

        let mut response = [0u8; MAX_CONTROL_MESSAGE];
        let len = pdu::encode_element_attributes_response(&attributes[..count], &mut response)?;
        self.respond_implemented(transaction, PDU_GET_ELEMENT_ATTRIBUTES, &response[..len])
    }

    fn respond_play_status(&mut self, transaction: u8) -> Result<(), Error> {
        let info = PlayStatusInfo {
            duration_ms: self.target.track_length_ms,
            position_ms: self.target.track_position_ms,
            status: self.target.play_status,
        };
        let mut response = [0u8; 16];
        let len = pdu::encode_play_status_response(info, &mut response)?;
        self.respond_implemented(transaction, PDU_GET_PLAY_STATUS, &response[..len])
    }

    fn respond_absolute_volume(&mut self, transaction: u8, volume: u8) -> Result<(), Error> {
        if volume > 0x7f {
            return self.respond_rejected(
                transaction,
                PDU_SET_ABSOLUTE_VOLUME,
                AvrcpStatus::InvalidParameter,
            );
        }
        self.target.volume = volume;
        let mut response = [0u8; 2];
        let len = pdu::encode_absolute_volume_response(volume, &mut response)?;
        self.respond_accepted(transaction, PDU_SET_ABSOLUTE_VOLUME, &response[..len])?;
        if let Some(handle) = self.handle {
            self.emit(QueuedEvent::Volume {
                handle,
                absolute: volume,
            });
        }
        Ok(())
    }

    fn register_notification(
        &mut self,
        transaction: u8,
        event: NotificationEvent,
    ) -> Result<(), Error> {
        if !self.target.supports(event) {
            warn!(
                "avrcp",
                "notification registration rejected",
                u8("event", event.as_raw()),
                text("event not supported")
            );
            return self.respond_rejected(
                transaction,
                PDU_REGISTER_NOTIFICATION,
                AvrcpStatus::InvalidParameter,
            );
        }
        if !self.registrations.iter().any(|r| r.is_some()) {
            // keep the array usable even after a previous controller reset
        }
        let mut stored = false;
        for slot in &mut self.registrations {
            if slot.is_none() {
                *slot = Some(Registration { event, transaction });
                stored = true;
                break;
            }
            if let Some(registration) = slot {
                if registration.event == event && registration.transaction == transaction {
                    stored = true;
                    break;
                }
            }
        }
        if !stored {
            warn!(
                "avrcp",
                "notification registration rejected",
                u8("event", event.as_raw()),
                text("no free registration slot")
            );
            return self.respond_rejected(
                transaction,
                PDU_REGISTER_NOTIFICATION,
                AvrcpStatus::InternalError,
            );
        }
        debug!(
            "avrcp",
            "notification registered",
            u8("event", event.as_raw()),
            u8("transaction", transaction)
        );

        let value = self.notification_value(event);
        let mut params = [0u8; 16];
        params[0] = event.as_raw();
        let len = 1 + value.encode(&mut params[1..])?;
        self.respond_with_ctype(
            transaction,
            Ctype::Interim,
            PDU_REGISTER_NOTIFICATION,
            &params[..len],
        )
    }

    fn notification_value(&self, event: NotificationEvent) -> NotificationValue<'static> {
        match event {
            NotificationEvent::PlaybackStatusChanged => {
                NotificationValue::PlaybackStatus(self.target.play_status)
            }
            NotificationEvent::TrackChanged => NotificationValue::TrackChanged(0),
            NotificationEvent::TrackReachedEnd => NotificationValue::TrackReachedEnd,
            NotificationEvent::TrackReachedStart => NotificationValue::TrackReachedStart,
            NotificationEvent::PlaybackPositionChanged => {
                NotificationValue::PlaybackPosition(self.target.track_position_ms)
            }
            NotificationEvent::BatteryStatusChanged => {
                NotificationValue::Battery(pdu::BatteryStatus::Normal)
            }
            NotificationEvent::SystemStatusChanged => {
                NotificationValue::System(pdu::SystemStatus::PoweredOn)
            }
            NotificationEvent::PlayerApplicationSettingChanged => {
                NotificationValue::PlayerApplicationSettingChanged { pairs: &[0] }
            }
            NotificationEvent::NowPlayingContentChanged => {
                NotificationValue::NowPlayingContentChanged
            }
            NotificationEvent::AvailablePlayersChanged => {
                NotificationValue::AvailablePlayersChanged
            }
            NotificationEvent::AddressedPlayerChanged => {
                NotificationValue::AddressedPlayerChanged {
                    player_id: self.target.player_id,
                    uid_counter: self.target.uid_counter,
                }
            }
            NotificationEvent::UidsChanged => {
                NotificationValue::UidsChanged(self.target.uid_counter)
            }
            NotificationEvent::VolumeChanged => NotificationValue::Volume(self.target.volume),
            NotificationEvent::Unknown(event) => NotificationValue::Unknown { event, params: &[] },
        }
    }

    fn respond_unit_info(&mut self, transaction: u8, operands: &[u8]) -> Result<(), Error> {
        let frame = avc::Frame {
            ctype: Ctype::ImplementedStable,
            subunit_type: SUBUNIT_UNIT,
            subunit_id: 0,
            opcode: OPCODE_UNIT_INFO,
            operands,
        };
        let mut encoded = [0u8; 32];
        let len = frame.encode(&mut encoded)?;
        self.control
            .enqueue(transaction, MessageType::Response, &encoded[..len])
    }

    fn respond_subunit_info(&mut self, transaction: u8, operands: &[u8]) -> Result<(), Error> {
        let frame = avc::Frame {
            ctype: Ctype::ImplementedStable,
            subunit_type: SUBUNIT_PANEL,
            subunit_id: SUBUNIT_ID_IGNORE,
            opcode: OPCODE_SUBUNIT_INFO,
            operands,
        };
        let mut encoded = [0u8; 16];
        let len = frame.encode(&mut encoded)?;
        self.control
            .enqueue(transaction, MessageType::Response, &encoded[..len])
    }

    fn respond_implemented(
        &mut self,
        transaction: u8,
        pdu: u8,
        params: &[u8],
    ) -> Result<(), Error> {
        self.respond_with_ctype(transaction, Ctype::ImplementedStable, pdu, params)
    }

    fn respond_accepted(&mut self, transaction: u8, pdu: u8, params: &[u8]) -> Result<(), Error> {
        self.respond_with_ctype(transaction, Ctype::Accepted, pdu, params)
    }

    fn respond_rejected(
        &mut self,
        transaction: u8,
        pdu: u8,
        status: AvrcpStatus,
    ) -> Result<(), Error> {
        warn!(
            "avrcp",
            "command rejected",
            u8("pdu", pdu),
            u8("status", status.as_raw())
        );
        let mut params = [0u8; 8];
        let len = pdu::encode_status_response(status, &mut params)?;
        self.respond_with_ctype(transaction, Ctype::Rejected, pdu, &params[..len])
    }

    fn respond_with_ctype(
        &mut self,
        transaction: u8,
        ctype: Ctype,
        pdu: u8,
        params: &[u8],
    ) -> Result<(), Error> {
        let mut frame = [0u8; MAX_CONTROL_MESSAGE];
        let len = avc::encode_vendor_dependent(ctype, pdu, params, &mut frame)?;
        self.control
            .enqueue(transaction, MessageType::Response, &frame[..len])
    }

    // ---- Controller response handling ----------------------------------

    fn handle_controller_response(
        &mut self,
        transaction: u8,
        message: AvcMessage<'_>,
    ) -> Result<(), Error> {
        match message {
            AvcMessage::UnitInfo { operands, .. } => {
                let Some(pending) = self.pending_by_transaction(transaction) else {
                    return Ok(());
                };
                if !matches!(pending.kind, PendingKind::UnitInfo) {
                    return Ok(());
                }
                self.cancel_transaction(transaction);
                if operands.len() < 5 {
                    return self.malformed_response(transaction, PduError::Malformed);
                }
                let mut unit_id = [0u8; 8];
                if operands.len() >= 13 {
                    unit_id.copy_from_slice(&operands[5..13]);
                }
                if let Some(handle) = self.handle {
                    self.emit(QueuedEvent::UnitInfo {
                        handle,
                        unit_type: operands[1] >> 3,
                        company_id: u32::from_be_bytes([0, operands[2], operands[3], operands[4]]),
                        unit_id,
                    });
                }
                Ok(())
            }
            AvcMessage::SubunitInfo { operands, .. } => {
                let Some(pending) = self.pending_by_transaction(transaction) else {
                    return Ok(());
                };
                if !matches!(pending.kind, PendingKind::SubunitInfo) {
                    return Ok(());
                }
                self.cancel_transaction(transaction);
                if operands.is_empty() {
                    return self.malformed_response(transaction, PduError::Malformed);
                }
                let mut data = [0u8; 4];
                let count = operands.len().saturating_sub(1).min(4);
                data[..count].copy_from_slice(&operands[1..1 + count]);
                if let Some(handle) = self.handle {
                    self.emit(QueuedEvent::SubunitInfo {
                        handle,
                        page: operands[0] >> 4,
                        data,
                    });
                }
                Ok(())
            }
            AvcMessage::Passthrough {
                ctype,
                operation,
                pressed,
            } => {
                let Some(pending) = self.pending_by_transaction(transaction) else {
                    return Ok(());
                };
                let PendingKind::Passthrough {
                    operation: expected,
                    pressed: expected_pressed,
                } = pending.kind
                else {
                    return Ok(());
                };
                self.cancel_transaction(transaction);
                let operation = PassthroughOperation::from_raw(operation);
                let operation = if expected == operation {
                    expected
                } else {
                    operation
                };
                if ctype.is_response() {
                    if let Some(handle) = self.handle {
                        self.emit(QueuedEvent::Passthrough {
                            handle,
                            operation,
                            pressed: expected_pressed && pressed,
                        });
                    }
                }
                Ok(())
            }
            AvcMessage::VendorDependent { ctype, pdu, params } => {
                self.handle_controller_vendor(transaction, ctype, pdu, params)
            }
            AvcMessage::Unknown { .. } => Ok(()),
        }
    }

    fn handle_controller_vendor(
        &mut self,
        transaction: u8,
        ctype: Ctype,
        pdu: u8,
        params: &[u8],
    ) -> Result<(), Error> {
        let Some(transaction) = self.resolve_response_transaction(transaction, ctype, pdu, params)
        else {
            warn!(
                "avrcp",
                "unknown transaction label",
                u8("transaction", transaction)
            );
            return Ok(());
        };
        let Some(pending) = self.pending_by_transaction(transaction) else {
            return Ok(());
        };
        if let PendingKind::Vendor {
            notification: Some(event),
            ..
        } = pending.kind
        {
            if ctype == Ctype::Rejected || ctype == Ctype::NotImplemented {
                warn!(
                    "avrcp",
                    "notification rejected by peer",
                    u8("event", event.as_raw())
                );
                self.cancel_transaction(transaction);
                return Ok(());
            }
            if ctype == Ctype::Interim || ctype == Ctype::ChangedStable {
                if pending.deadline.is_some() {
                    self.clear_deadline(transaction);
                }
                debug!("avrcp", "notification received", |line| {
                    line.u8("event", event.as_raw());
                    line.text(if ctype == Ctype::Interim {
                        "interim"
                    } else {
                        "changed"
                    });
                });
                let value = pdu::parse_notification(event, params).ok();
                if let Some(handle) = self.handle {
                    self.emit(QueuedEvent::Notification { handle, event });
                    if event == NotificationEvent::VolumeChanged {
                        if let Some(NotificationValue::Volume(volume)) = value {
                            self.emit(QueuedEvent::Volume {
                                handle,
                                absolute: volume,
                            });
                        }
                    }
                }
                if ctype == Ctype::ChangedStable {
                    // The update completes the registration; the application
                    // registers again for the next value.
                    debug!(
                        "avrcp",
                        "notification registration complete",
                        u8("event", event.as_raw())
                    );
                    self.cancel_transaction(transaction);
                }
                return Ok(());
            }
            return Ok(());
        }

        if ctype == Ctype::Rejected || ctype == Ctype::NotImplemented {
            warn!("avrcp", "command rejected by peer", u8("pdu", pdu));
            self.cancel_transaction(transaction);
            return Err(Error::Pdu(PduError::Unsupported));
        }

        if pdu != pending_pdu(pending.kind) {
            return Ok(());
        }

        match pdu {
            PDU_GET_CAPABILITIES => {
                let (capability, data) = match pdu::parse_capabilities(params) {
                    Ok(parsed) => parsed,
                    Err(error) => return self.malformed_response(transaction, error),
                };
                self.cancel_transaction(transaction);
                let mut buffer = [0u8; 24];
                let len = data.len().min(buffer.len());
                buffer[..len].copy_from_slice(&data[..len]);
                if let Some(handle) = self.handle {
                    self.emit(QueuedEvent::Capabilities {
                        handle,
                        capability: capability.as_raw(),
                        data: buffer,
                        len: len as u8,
                    });
                }
            }
            PDU_GET_ELEMENT_ATTRIBUTES => {
                let parsed = match pdu::parse_element_attributes(params) {
                    Ok(parsed) => parsed,
                    Err(error) => return self.malformed_response(transaction, error),
                };
                let _ = parsed.count();
                self.cancel_transaction(transaction);
                self.store_metadata(params);
            }
            PDU_GET_PLAY_STATUS => {
                let info = match pdu::parse_play_status(params) {
                    Ok(info) => info,
                    Err(error) => return self.malformed_response(transaction, error),
                };
                self.cancel_transaction(transaction);
                if let Some(handle) = self.handle {
                    self.emit(QueuedEvent::PlayStatus {
                        handle,
                        status: info.status,
                    });
                }
            }
            PDU_SET_ABSOLUTE_VOLUME => {
                let volume = match pdu::parse_absolute_volume(params) {
                    Ok(volume) => volume,
                    Err(error) => return self.malformed_response(transaction, error),
                };
                self.cancel_transaction(transaction);
                if let Some(handle) = self.handle {
                    self.emit(QueuedEvent::Volume {
                        handle,
                        absolute: volume,
                    });
                }
            }
            _ => {
                self.cancel_transaction(transaction);
            }
        }
        Ok(())
    }

    fn store_metadata(&mut self, params: &[u8]) {
        let block = self.metadata_next;
        self.metadata_next = (self.metadata_next + 1) % MAX_METADATA_BLOCKS;
        let len = params.len().min(MAX_METADATA);
        self.metadata[block][..len].copy_from_slice(&params[..len]);
        if let Some(handle) = self.handle {
            self.emit(QueuedEvent::Metadata {
                handle,
                block: block as u8,
                len: len as u16,
            });
        }
    }

    // ---- Browsing ------------------------------------------------------

    fn handle_target_browsing(&mut self, transaction: u8, payload: &[u8]) -> Result<(), Error> {
        let frame = match pdu::parse_browsing_frame(payload) {
            Ok(frame) => frame,
            Err(_) => {
                return self
                    .respond_browsing_general_reject(transaction, AvrcpStatus::InvalidCommand);
            }
        };
        let command = match BrowsingCommand::parse(frame.pdu, frame.params) {
            Ok(command) => command,
            Err(_) => {
                return self
                    .respond_browsing_general_reject(transaction, AvrcpStatus::InvalidCommand);
            }
        };

        let mut body = [0u8; 32];
        let (pdu, status, body_len) = match command {
            BrowsingCommand::SetBrowsedPlayer { player_id } => {
                if player_id != self.target.browsed_player_id {
                    (PDU_SET_BROWSED_PLAYER, AvrcpStatus::InvalidPlayerId, 0)
                } else {
                    body[..2].copy_from_slice(&self.target.uid_counter.to_be_bytes());
                    body[2..6].copy_from_slice(&self.target.total_items.to_be_bytes());
                    body[6..8].copy_from_slice(&0x006au16.to_be_bytes());
                    body[8] = 0;
                    (PDU_SET_BROWSED_PLAYER, AvrcpStatus::Success, 9)
                }
            }
            BrowsingCommand::GetFolderItems { scope, .. } => {
                if scope > 3 {
                    (PDU_GET_FOLDER_ITEMS, AvrcpStatus::InvalidScope, 0)
                } else {
                    body[..2].copy_from_slice(&self.target.uid_counter.to_be_bytes());
                    body[2..4].copy_from_slice(&0u16.to_be_bytes());
                    (PDU_GET_FOLDER_ITEMS, AvrcpStatus::Success, 4)
                }
            }
            BrowsingCommand::ChangePath { direction, .. } => {
                if direction > 1 {
                    (PDU_CHANGE_PATH, AvrcpStatus::InvalidDirection, 0)
                } else {
                    body[..4].copy_from_slice(&self.target.total_items.to_be_bytes());
                    (PDU_CHANGE_PATH, AvrcpStatus::Success, 4)
                }
            }
            BrowsingCommand::GetItemAttributes { .. } => {
                body[0] = 0;
                (PDU_GET_ITEM_ATTRIBUTES, AvrcpStatus::Success, 1)
            }
            BrowsingCommand::GetTotalNumberOfItems { scope } => {
                if scope > 3 {
                    (PDU_GET_TOTAL_NUMBER_OF_ITEMS, AvrcpStatus::InvalidScope, 0)
                } else {
                    body[..2].copy_from_slice(&self.target.uid_counter.to_be_bytes());
                    body[2..6].copy_from_slice(&self.target.total_items.to_be_bytes());
                    (PDU_GET_TOTAL_NUMBER_OF_ITEMS, AvrcpStatus::Success, 6)
                }
            }
            BrowsingCommand::Search { .. } => {
                body[..2].copy_from_slice(&self.target.uid_counter.to_be_bytes());
                body[2..6].copy_from_slice(&0u32.to_be_bytes());
                (PDU_SEARCH, AvrcpStatus::Success, 6)
            }
            BrowsingCommand::Unknown { pdu, .. } => (pdu, AvrcpStatus::InvalidCommand, 0),
        };

        let mut response = [0u8; 64];
        let len = pdu::encode_browsing_response(pdu, status, &body[..body_len], &mut response)?;
        self.browsing
            .enqueue(transaction, MessageType::Response, &response[..len])
    }

    fn respond_browsing_general_reject(
        &mut self,
        transaction: u8,
        status: AvrcpStatus,
    ) -> Result<(), Error> {
        warn!(
            "avrcp",
            "browsing command rejected",
            u8("status", status.as_raw())
        );
        let mut response = [0u8; 8];
        let len = pdu::encode_browsing_response(PDU_GENERAL_REJECT, status, &[], &mut response)?;
        self.browsing
            .enqueue(transaction, MessageType::Response, &response[..len])
    }

    fn handle_controller_browsing(&mut self, transaction: u8, payload: &[u8]) -> Result<(), Error> {
        let response = match pdu::parse_browsing_response(payload) {
            Ok(response) => response,
            Err(error) => return self.malformed_response(transaction, error),
        };
        let Some(pending) = self.pending_by_transaction(transaction) else {
            return Ok(());
        };
        if pending_pdu(pending.kind) != response.pdu {
            return Ok(());
        }
        self.cancel_transaction(transaction);

        let (uid_counter, item_count) = match response.pdu {
            PDU_SET_BROWSED_PLAYER
            | PDU_GET_FOLDER_ITEMS
            | PDU_GET_TOTAL_NUMBER_OF_ITEMS
            | PDU_SEARCH => {
                if response.body.len() >= 2 {
                    let uid_counter = u16::from_be_bytes([response.body[0], response.body[1]]);
                    let count = match response.pdu {
                        PDU_SET_BROWSED_PLAYER if response.body.len() >= 6 => u32::from_be_bytes([
                            response.body[2],
                            response.body[3],
                            response.body[4],
                            response.body[5],
                        ]),
                        PDU_GET_FOLDER_ITEMS if response.body.len() >= 4 => {
                            u32::from(u16::from_be_bytes([response.body[2], response.body[3]]))
                        }
                        PDU_GET_TOTAL_NUMBER_OF_ITEMS if response.body.len() >= 6 => {
                            u32::from_be_bytes([
                                response.body[2],
                                response.body[3],
                                response.body[4],
                                response.body[5],
                            ])
                        }
                        PDU_SEARCH if response.body.len() >= 6 => u32::from_be_bytes([
                            response.body[2],
                            response.body[3],
                            response.body[4],
                            response.body[5],
                        ]),
                        _ => 0,
                    };
                    (uid_counter, count)
                } else {
                    (0, 0)
                }
            }
            PDU_CHANGE_PATH => {
                let count = if response.body.len() >= 4 {
                    u32::from_be_bytes([
                        response.body[0],
                        response.body[1],
                        response.body[2],
                        response.body[3],
                    ])
                } else {
                    0
                };
                (0, count)
            }
            PDU_GET_ITEM_ATTRIBUTES => {
                let count = response.body.first().copied().unwrap_or(0) as u32;
                (0, count)
            }
            _ => (0, 0),
        };

        if let Some(handle) = self.handle {
            self.emit(QueuedEvent::BrowsingResponse {
                handle,
                pdu: response.pdu,
                status: response.status,
                uid_counter,
                item_count,
            });
        }
        Ok(())
    }

    // ---- Helpers -------------------------------------------------------

    fn begin_discovery(&mut self, handle: ConnHandle) -> Result<(), Error> {
        self.state = AvrcpState::Discovering;
        self.discovery.start(handle)?;
        Ok(())
    }

    fn begin_control(
        &mut self,
        handle: ConnHandle,
        psm: u16,
        browsing_psm: Option<u16>,
    ) -> Result<(), Error> {
        self.state = AvrcpState::Connecting;
        self.push_action(ControlAction::Connect {
            handle,
            psm,
            params: self.config.control_params,
        })?;
        if let Some(browsing_psm) = browsing_psm {
            self.pending_browsing_psm = Some(browsing_psm);
        }
        Ok(())
    }

    fn begin_browsing(&mut self, handle: ConnHandle, psm: u16) -> Result<(), Error> {
        debug!("avrcp", "browsing channel connect", |line| {
            line.u16("psm", psm);
            line.text(if self.config.browsing_params.mode.is_ertm() {
                "ertm"
            } else {
                "basic"
            });
        });
        self.state = AvrcpState::BrowsingConnecting;
        self.push_action(ControlAction::Connect {
            handle,
            psm,
            params: self.config.browsing_params,
        })
    }

    fn require_controller_connected(&self) -> Result<(), Error> {
        if self.role != AvrcpRole::Controller || !self.control.is_open() {
            return Err(Error::UnexpectedState);
        }
        Ok(())
    }

    fn security_satisfied(&self) -> bool {
        match self.config.security {
            Some(requirements) => requirements.is_satisfied_by(self.security),
            None => true,
        }
    }

    fn require_security(&mut self) {
        self.state = AvrcpState::WaitingForSecurity;
        if self.awaiting_security {
            return;
        }
        self.awaiting_security = true;
        if let (Some(handle), Some(requirements)) = (self.handle, self.config.security) {
            warn!("avrcp", "security required", u16("handle", handle.raw()));
            self.emit(QueuedEvent::SecurityRequired {
                handle,
                requirements,
            });
        }
    }

    fn reset_link(&mut self) {
        self.discovery.reset();
        self.handle = None;
        self.addr = None;
        self.state = AvrcpState::Idle;
        self.security = SecurityState::NONE;
        self.awaiting_security = false;
        self.connect_requested = false;
        self.session_active = false;
        self.peer_features = 0;
        self.peer_version = 0;
        self.pending_browsing_psm = None;
        self.peer_cover_art_psm = None;
    }

    fn push_action(&mut self, action: ControlAction) -> Result<(), Error> {
        self.actions
            .push_back(action)
            .map_err(|_| Error::NoResources)
    }

    fn begin_transaction(&mut self, kind: PendingKind) -> Result<u8, Error> {
        let slot = match self.pending.iter().position(Option::is_none) {
            Some(slot) => slot,
            None => {
                warn!(
                    "avrcp",
                    "transaction rejected",
                    text("no free transaction slot")
                );
                return Err(Error::NoResources);
            }
        };

        let mut transaction = None;
        for _ in 0..16 {
            let candidate = self.next_transaction & 0x0f;
            self.next_transaction = (self.next_transaction + 1) & 0x0f;
            if self
                .pending
                .iter()
                .flatten()
                .all(|pending| pending.transaction != candidate)
            {
                transaction = Some(candidate);
                break;
            }
        }
        let Some(transaction) = transaction else {
            warn!(
                "avrcp",
                "transaction rejected",
                text("all transaction labels are in use")
            );
            return Err(Error::NoResources);
        };
        self.pending[slot] = Some(Pending {
            transaction,
            kind,
            deadline: Some(self.now.wrapping_add(self.config.transaction_timeout)),
        });
        debug!(
            "avrcp",
            "transaction allocated",
            u8("transaction", transaction)
        );
        Ok(transaction)
    }

    fn pending_by_transaction(&self, transaction: u8) -> Option<&Pending> {
        self.pending
            .iter()
            .flatten()
            .find(|pending| pending.transaction == transaction)
    }

    fn cancel_transaction(&mut self, transaction: u8) {
        if let Some(slot) = self.pending.iter_mut().find(|slot| {
            slot.as_ref()
                .is_some_and(|pending| pending.transaction == transaction)
        }) {
            *slot = None;
        }
    }

    /// Returns the transaction that owns a controller response.
    ///
    /// Normally this is the label carried by the packet. A few targets send a
    /// notification update under a fresh label, so an outstanding registration
    /// for the same event is accepted as well. Rejections are not remapped: the
    /// status octet would otherwise be mistaken for an event identifier.
    fn resolve_response_transaction(
        &self,
        transaction: u8,
        ctype: Ctype,
        pdu: u8,
        params: &[u8],
    ) -> Option<u8> {
        if pdu == PDU_REGISTER_NOTIFICATION
            && matches!(ctype, Ctype::Interim | Ctype::ChangedStable)
        {
            // Prefer the registration that owns this label, if any.
            if let Some(pending) = self.pending_by_transaction(transaction) {
                if matches!(
                    pending.kind,
                    PendingKind::Vendor {
                        notification: Some(_),
                        ..
                    }
                ) {
                    return Some(transaction);
                }
            }
            if let Some(&raw) = params.first() {
                let event = NotificationEvent::from_raw(raw);
                if let Some(pending) = self.pending.iter().flatten().find(|pending| {
                    matches!(
                        pending.kind,
                        PendingKind::Vendor {
                            notification: Some(registered),
                            ..
                        } if registered == event
                    )
                }) {
                    return Some(pending.transaction);
                }
            }
        }
        self.pending_by_transaction(transaction)
            .map(|_| transaction)
    }

    /// Reports a malformed peer response and releases its transaction.
    ///
    /// Untrusted peers can send short or inconsistent parameters. Completing
    /// the transaction here keeps the profile from waiting for a response that
    /// has already arrived in a form we cannot decode.
    fn malformed_response(&mut self, transaction: u8, error: PduError) -> Result<(), Error> {
        warn!(
            "avrcp",
            "malformed response",
            u8("transaction", transaction),
            text("pending transaction cancelled")
        );
        self.cancel_transaction(transaction);
        self.protocol_errors = self.protocol_errors.saturating_add(1);
        self.emit(QueuedEvent::Error(Error::Pdu(error)));
        Ok(())
    }

    fn clear_deadline(&mut self, transaction: u8) {
        if let Some(pending) = self
            .pending
            .iter_mut()
            .flatten()
            .find(|pending| pending.transaction == transaction)
        {
            pending.deadline = None;
        }
    }

    fn clear_transactions(&mut self) {
        self.pending = [None; MAX_TRANSACTIONS];
    }

    fn reset_registrations(&mut self) {
        self.registrations = [None; MAX_REGISTRATIONS];
    }

    fn emit(&mut self, event: QueuedEvent) {
        if self.events.push_back(event).is_err() {
            self.events_dropped = self.events_dropped.saturating_add(1);
        }
    }
}

fn command_ctype(command: &Command<'_>) -> Ctype {
    match command {
        Command::GetCapabilities { .. }
        | Command::ListPlayerApplicationSettingAttributes
        | Command::ListPlayerApplicationSettingValues { .. }
        | Command::GetCurrentPlayerApplicationSettingValue { .. }
        | Command::GetPlayerApplicationSettingAttributeText { .. }
        | Command::GetPlayerApplicationSettingValueText { .. }
        | Command::GetElementAttributes { .. }
        | Command::GetPlayStatus => Ctype::Status,
        Command::RegisterNotification { .. } => Ctype::Notify,
        _ => Ctype::Control,
    }
}

fn pending_pdu(kind: PendingKind) -> u8 {
    match kind {
        PendingKind::Vendor { pdu, .. } => pdu,
        PendingKind::Passthrough { .. } => 0xff,
        PendingKind::UnitInfo => 0xfe,
        PendingKind::SubunitInfo => 0xfd,
    }
}

fn feed_channel<const OUT: usize>(
    channel: &mut Channel<OUT>,
    data: &[u8],
) -> Result<Option<IncomingMessage>, AvctpError> {
    if !channel.push(data)? {
        return Ok(None);
    }

    let transaction = channel.rx.transaction();
    let message_type = channel.rx.message_type();
    let mut data = [0u8; MAX_CONTROL_MESSAGE];
    let len = channel.rx.payload().len().min(MAX_CONTROL_MESSAGE);
    data[..len].copy_from_slice(&channel.rx.payload()[..len]);
    channel.rx.reset();
    Ok(Some(IncomingMessage {
        transaction,
        message_type,
        data,
        len,
    }))
}

struct IncomingMessage {
    transaction: u8,
    message_type: MessageType,
    data: [u8; MAX_CONTROL_MESSAGE],
    len: usize,
}

fn format_u16(mut value: u16, out: &mut [u8; 10]) -> usize {
    if value == 0 {
        out[0] = b'0';
        return 1;
    }
    let mut buffer = [0u8; 5];
    let mut len = 0;
    while value > 0 {
        buffer[len] = b'0' + (value % 10) as u8;
        value /= 10;
        len += 1;
    }
    for index in 0..len {
        out[index] = buffer[len - 1 - index];
    }
    len
}

fn format_u32(mut value: u32, out: &mut [u8; 10]) -> usize {
    if value == 0 {
        out[0] = b'0';
        return 1;
    }
    let mut buffer = [0u8; 10];
    let mut len = 0;
    while value > 0 {
        buffer[len] = b'0' + (value % 10) as u8;
        value /= 10;
        len += 1;
    }
    for index in 0..len {
        out[index] = buffer[len - 1 - index];
    }
    len
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_classic_core::SdpError;

    #[test]
    fn failed_discovery_falls_back_to_the_control_psm() {
        let mut engine = Engine::new(AvrcpRole::Controller, AvrcpConfig::default()).unwrap();
        let addr = BdAddr::new([0x06, 0x05, 0x04, 0x03, 0x02, 0x01]);
        let handle = ConnHandle::new(0x0001).unwrap();
        let now = Instant::ZERO;

        engine.connect(now, addr).unwrap();
        engine
            .handle_core_event(now, AvrcpInput::Connected { handle, addr })
            .unwrap();
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::SdpConnect { .. })
        ));

        engine
            .handle_core_event(
                now,
                AvrcpInput::SdpError {
                    handle,
                    error: SdpError::Malformed,
                },
            )
            .unwrap();

        assert!(matches!(
            engine.poll_event(),
            Some(AvrcpEvent::DiscoveryFallback { handle: event_handle, .. })
                if event_handle == handle
        ));
        // The failed discovery releases its channel before the fallback connect.
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::SdpDisconnect { handle: action_handle })
                if action_handle == handle
        ));
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::Connect {
                psm: CONTROL_PSM,
                ..
            })
        ));
    }
}
