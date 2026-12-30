//! The role-neutral AVCTP/AVRCP state machine shared by both facades.

use bt_core::wire::Reader;
use bt_core::{debug, info, warn};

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
    AvrcpConfig, AvrcpEvent, AvrcpRole, AvrcpState, MAX_DEFAULT_COVER_ART, PassthroughOperation,
    TargetConfig,
};
use crate::sdp::{RecordInfo, discovery};
use bt_classic_core::{
    ChannelDirection, ChannelId, ConnectionResult, DEFAULT_MTU, Event, L2capAction,
    L2capChannelParams, L2capEvent, LinkEvent, SecurityRequirements, SecurityState, sdp::SDP_PSM,
    sdp::SdpProbe, sdp::SdpProbeOutcome,
};
use bt_core::collections::Deque;
use bt_core::{BdAddr, ConnHandle, Instant, Status};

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

/// Number of metadata blocks kept for borrowed `Metadata` events.
const MAX_METADATA_BLOCKS: usize = 2;

#[derive(Clone, Copy, Debug)]
struct OutMessage<const MSG: usize> {
    transaction: u8,
    message_type: MessageType,
    len: u16,
    data: [u8; MSG],
}

impl<const MSG: usize> OutMessage<MSG> {
    fn new(transaction: u8, message_type: MessageType, payload: &[u8]) -> Result<Self, Error> {
        if payload.len() > MSG {
            return Err(Error::NoResources);
        }
        let mut data = [0u8; MSG];
        data[..payload.len()].copy_from_slice(payload);
        Ok(Self {
            transaction,
            message_type,
            len: payload.len() as u16,
            data,
        })
    }
}

struct Channel<const OUT: usize, const MSG: usize, const PKT: usize> {
    cid: Option<ChannelId>,
    mtu: u16,
    rx: Reassembler<MSG>,
    out: Deque<OutMessage<MSG>, OUT>,
    framer: Framer<MSG>,
    frame: [u8; PKT],
    frame_len: usize,
    frame_returned: bool,
    /// Whether the core still holds the last frame.
    in_flight: bool,
}

impl<const OUT: usize, const MSG: usize, const PKT: usize> Channel<OUT, MSG, PKT> {
    const fn new() -> Self {
        Self {
            cid: None,
            mtu: DEFAULT_MTU,
            rx: Reassembler::new(),
            out: Deque::new(),
            framer: Framer::new(),
            frame: [0; PKT],
            frame_len: 0,
            frame_returned: false,
            in_flight: false,
        }
    }

    fn open(&mut self, cid: ChannelId, mtu: u16) {
        self.cid = Some(cid);
        self.mtu = mtu.clamp(
            avctp::START_HEADER_LEN as u16,
            PKT.min(u16::MAX as usize) as u16,
        );
        self.rx.reset();
        self.out.clear();
        self.framer = Framer::new();
        self.frame_len = 0;
        self.frame_returned = false;
        self.in_flight = false;
    }

    fn close(&mut self) {
        self.cid = None;
        self.rx.reset();
        self.out.clear();
        self.framer = Framer::new();
        self.frame_len = 0;
        self.frame_returned = false;
        self.in_flight = false;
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
    ///
    /// A frame that the core cannot take yet would hold back every action of
    /// this facade, so a channel hands out one frame at a time.
    fn poll_frame(&mut self) -> Option<(ChannelId, &[u8])> {
        let cid = self.cid?;
        if self.in_flight {
            return None;
        }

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

/// The shared AVRCP engine.
///
/// `CONTROL_MESSAGE`, `BROWSING_MESSAGE`, `PACKET`, `METADATA`, and `EVENTS`
/// bound the AVCTP reassembly/framing buffers, the metadata blocks kept for
/// borrowed events, and the application event queue.
pub(crate) struct Engine<
    const CONTROL_MESSAGE: usize,
    const BROWSING_MESSAGE: usize,
    const PACKET: usize,
    const METADATA: usize,
    const EVENTS: usize,
    const BROWSING_PACKET: usize = PACKET,
> {
    role: AvrcpRole,
    config: AvrcpConfig,
    target: TargetConfig,
    discovery: SdpProbe<RecordInfo>,
    control: Channel<MAX_CONTROL_OUT, CONTROL_MESSAGE, PACKET>,
    browsing: Channel<MAX_BROWSING_OUT, BROWSING_MESSAGE, BROWSING_PACKET>,
    actions: Deque<ControlAction, MAX_ACTIONS>,
    /// The channel of the frame that was handed out as the last action.
    sending: Option<ChannelId>,
    events: Deque<QueuedEvent, EVENTS>,
    pending: [Option<Pending>; MAX_TRANSACTIONS],
    registrations: [Option<Registration>; MAX_REGISTRATIONS],
    metadata: [[u8; METADATA]; MAX_METADATA_BLOCKS],
    metadata_next: usize,
    pending_browsing_psm: Option<u16>,
    peer_cover_art_psm: Option<u16>,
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

mod api;
mod browsing;
mod controller;
mod core_input;
mod helpers;
mod link;
mod notifications;
mod responses;
mod roles;
mod target;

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

fn feed_channel<const OUT: usize, const MSG: usize, const PKT: usize>(
    channel: &mut Channel<OUT, MSG, PKT>,
    data: &[u8],
) -> Result<Option<IncomingMessage<MSG>>, AvctpError> {
    if !channel.push(data)? {
        return Ok(None);
    }

    let transaction = channel.rx.transaction();
    let message_type = channel.rx.message_type();
    let mut data = [0u8; MSG];
    let len = channel.rx.payload().len().min(MSG);
    data[..len].copy_from_slice(&channel.rx.payload()[..len]);
    channel.rx.reset();
    Ok(Some(IncomingMessage {
        transaction,
        message_type,
        data,
        len,
    }))
}

struct IncomingMessage<const MSG: usize> {
    transaction: u8,
    message_type: MessageType,
    data: [u8; MSG],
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
        let mut engine =
            Engine::<512, 512, 672, 512, 16>::new(AvrcpRole::Controller, AvrcpConfig::default())
                .unwrap();
        let addr = BdAddr::new([0x06, 0x05, 0x04, 0x03, 0x02, 0x01]);
        let handle = ConnHandle::new(0x0001).unwrap();
        let now = Instant::ZERO;

        engine.connect(now, addr).unwrap();
        engine
            .handle_core_event(
                now,
                &Event::Connected {
                    handle,
                    addr,
                    role: bt_core::Role::Central,
                    encryption: bt_classic_core::EncryptionEnabled::Off,
                },
            )
            .unwrap();
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::SdpConnect { .. })
        ));
        engine
            .handle_core_event(
                now,
                &Event::L2capChannelOpened {
                    handle,
                    cid: ChannelId::new(0x40).unwrap(),
                    psm: SDP_PSM,
                    mtu: 672,
                    direction: ChannelDirection::Outbound,
                },
            )
            .unwrap();
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::SdpSearch { .. })
        ));

        engine
            .handle_core_event(
                now,
                &Event::SdpError {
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
