//! The role-neutral HFP state machine shared by both facades.

use bt_core::{debug, info, warn};

use bt_classic_core::{
    ChannelDirection, EscoParams, Event, L2capEvent, LinkEvent, PacketStatusFlag, ScoLinkType,
    ScoParams, SecurityState, sdp::SDP_PSM, sdp::SdpProbe, sdp::SdpProbeOutcome,
};
use bt_classic_rfcomm::{MAX_DATA_EVENT, RfcommEvent, RfcommSession, ServerChannel};
use bt_classic_sbc::msbc::{MSBC_PACKET_LEN, MSBC_PCM_SAMPLES, MsbcDecoder, MsbcEncoder};
use bt_core::collections::Deque;
use bt_core::{BdAddr, ConnHandle, Duration, HostRejectReason, Instant, Status};

use super::at::{
    AtCommand, AtParser, IndicatorLayout, IndicatorValues, LineBuilder, PhoneNumber, push_line,
    push_response_line,
};
use super::sdp::{self, RecordInfo, discovery};
use super::{
    AT_TX_CAPACITY, AudioCodec, CONTROL_ACTIONS, CallState, HfpAction, HfpConfig, HfpEvent,
    HfpRole, HfpState, Indicators,
};
use crate::error::Error;
use bt_classic_core::{pcm::PcmBuffers, pcm::PcmRing};
use bt_core::collections::ByteQueue;

/// The shared RFCOMM session type owned by the standalone HFP facades.
///
/// It matches [`bt_classic_rfcomm::DefaultRfcommSession`] so an application can
/// hand the same session to SPP and the OBEX profiles. The session-less
/// [`crate::HfpCore`] accepts any [`RfcommSession`] capacities, so a
/// composed application can shrink it for a constrained target.
pub(crate) use crate::Rfcomm;

const HF_FEATURE_CODEC_NEGOTIATION: u32 = 1 << 7;
const AG_FEATURE_THREE_WAY: u32 = 1 << 0;
const AG_FEATURE_CODEC_NEGOTIATION: u32 = 1 << 9;

const CIND_TEST: &[u8] = b"+CIND: (\"service\",(0-1)),(\"call\",(0-1)),(\"callsetup\",(0-3)),(\"callheld\",(0-2)),(\"signal\",(0-5)),(\"roam\",(0-1)),(\"battchg\",(0-5))";
const CHLD_TEST: &[u8] = b"+CHLD: (0,1,2,3)";

#[derive(Clone, Copy, Debug)]
enum ControlAction {
    Setup {
        handle: ConnHandle,
        params: ScoParams,
    },
    Accept {
        handle: ConnHandle,
        params: ScoParams,
    },
    Reject {
        handle: ConnHandle,
        reason: HostRejectReason,
    },
    Disconnect {
        handle: ConnHandle,
    },
}

/// The source that [`Engine::poll_action`] would take next.
///
/// `poll_action` and `has_action` share this classification, so the probe can
/// never disagree with the action `poll_action` will consume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActionKind {
    Control,
    Discovery,
    Audio,
    Rfcomm,
}

#[derive(Clone, Copy, Debug)]
enum RfcommStep {
    None,
    Incoming(u8),
    Opened(ConnHandle, u8),
    Data(usize),
    Closed(ConnHandle, u8, Status),
    Error(bt_classic_rfcomm::Error),
}

/// The command the Hands-Free unit is waiting for a result on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HfPending {
    None,
    Brsf,
    Bac,
    CindTest,
    CindRead,
    Cmer,
    ChldTest,
    Clip,
    Ccwa,
    Nrec,
    Cmee,
    User,
}

/// The Audio Gateway command awaiting a result from the Hands-Free unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AgAwait {
    None,
    Bcs(AudioCodec),
}

/// The shared HFP implementation.
pub(crate) struct Engine<'a, const SCO_PACKET: usize, const EVENTS: usize> {
    role: HfpRole,
    config: HfpConfig,
    discovery: SdpProbe<RecordInfo>,
    at: AtParser,
    at_tx: ByteQueue<AT_TX_CAPACITY>,
    now: Instant,
    handle: Option<ConnHandle>,
    addr: Option<BdAddr>,
    dlci: Option<u8>,
    sco_handle: Option<ConnHandle>,
    state: HfpState,
    connect_requested: bool,
    listening: bool,
    awaiting_security: bool,
    security: SecurityState,
    session_active: bool,
    slc_established: bool,
    peer_features: u32,
    peer_profile_version: u16,
    peer_chld: u8,
    peer_codecs: u16,
    indicator_layout: IndicatorLayout,
    indicator_mode: bool,
    peer_cli: bool,
    indicators: Indicators,
    call_state: CallState,
    hf_pending: HfPending,
    hf_optional_clip: bool,
    hf_optional_ccwa: bool,
    hf_optional_nrec: bool,
    hf_optional_cmee: bool,
    ag_await: AgAwait,
    local_speaker_gain: u8,
    local_microphone_gain: u8,
    peer_speaker_gain: u8,
    peer_microphone_gain: u8,
    selected_codec: AudioCodec,
    tx_pcm: PcmRing<'a, i16>,
    rx_pcm: PcmRing<'a, i16>,
    encoder: MsbcEncoder,
    decoder: MsbcDecoder,
    tx_pcm_scratch: [i16; MSBC_PCM_SAMPLES],
    rx_pcm_scratch: [i16; MSBC_PCM_SAMPLES],
    tx_scratch: [u8; SCO_PACKET],
    next_audio: Option<Instant>,
    tx_underrun_reported: bool,
    rx_underrun_reported: bool,
    sco_pending: bool,
    /// Octets of one PCM sample on the requested link.
    sco_sample_octets: usize,
    sco_setup_fallback: bool,
    control: Deque<ControlAction, CONTROL_ACTIONS>,
    events: Deque<HfpEvent, EVENTS>,
    events_dropped: u32,
    protocol_errors: u32,
}

mod api;
mod at;
mod audio;
mod codec;
mod events;
mod indicators;
mod link;
mod output;
mod pcm;
mod polling;
mod roles;
mod slc;

#[derive(Clone, Copy, Debug)]
enum IndicatorField {
    Service,
    Signal,
    Battery,
    Roam,
}
