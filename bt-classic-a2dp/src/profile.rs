//! Shared A2DP profile types and SDP discovery state.
//!
//! The source and sink facades are sans-IO: they consume normalized core events
//! through [`A2dpInput`] and emit [`A2dpAction`] values that the application
//! applies to the core `Stack`.

use bt_classic_core::{
    AttributeList, AttributeRange, ChannelDirection, ChannelId, ConnHandle, ConnectionResult,
    L2capChannelParams, SdpError, SecurityRequirements, SecurityState, Status, Uuid,
    sdp::{SDP_PSM, well_known},
};
use heapless::Deque;

use crate::avdtp::{self, signal::category};
use crate::error::Error;
use crate::sdp::{self, RecordInfo};

/// Maximum number of queued application events.
pub const MAX_EVENTS: usize = 16;

/// Maximum number of pending SDP actions.
const MAX_SDP_ACTIONS: usize = 4;

/// The audio codec used by a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Codec {
    /// Subband Coding, the A2DP mandatory codec.
    Sbc,
}

/// The negotiated codec configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct CodecConfig {
    /// The negotiated codec.
    pub codec: Codec,
    /// The SBC configuration. Always present in this revision.
    pub sbc: bt_classic_sbc::Config,
}

impl CodecConfig {
    /// Creates an SBC configuration.
    pub const fn sbc(config: bt_classic_sbc::Config) -> Self {
        Self {
            codec: Codec::Sbc,
            sbc: config,
        }
    }

    /// Returns the negotiated sampling rate in hertz.
    pub const fn sample_rate(&self) -> u32 {
        self.sbc.frequency.hertz()
    }

    /// Returns the number of interleaved PCM channels.
    pub const fn channels(&self) -> usize {
        self.sbc.channels()
    }

    /// Returns the number of interleaved PCM samples in one SBC frame.
    pub const fn pcm_samples(&self) -> usize {
        self.sbc.pcm_samples()
    }
}

/// An action the application must apply to the core stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum A2dpAction<'a> {
    /// Open an SDP channel to the peer.
    SdpConnect {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// Issue a combined service search and attribute request.
    SdpSearch {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Service search pattern.
        pattern: &'a [Uuid],
        /// Attribute ranges to request.
        attributes: &'a [AttributeRange],
        /// Maximum response size.
        max_bytes: u16,
    },
    /// Continue an SDP transaction after a partial response.
    SdpContinue {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// Close the SDP channel.
    SdpDisconnect {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// Open an outbound L2CAP channel.
    L2capConnect {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Destination PSM.
        psm: u16,
        /// Channel parameters.
        params: L2capChannelParams,
    },
    /// Accept an inbound L2CAP channel.
    L2capAccept {
        /// Local channel identifier.
        cid: ChannelId,
        /// Channel parameters.
        params: L2capChannelParams,
    },
    /// Reject an inbound L2CAP channel.
    L2capReject {
        /// Local channel identifier.
        cid: ChannelId,
        /// Rejection result.
        result: ConnectionResult,
    },
    /// Send one complete L2CAP SDU on a channel.
    L2capSend {
        /// Local channel identifier.
        cid: ChannelId,
        /// SDU bytes.
        data: &'a [u8],
    },
    /// Close an L2CAP channel.
    L2capDisconnect {
        /// Local channel identifier.
        cid: ChannelId,
    },
}

/// One RTP media packet ready to be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MediaTx<'a> {
    /// The media transport channel.
    pub cid: ChannelId,
    /// The complete RTP packet.
    pub data: &'a [u8],
    /// The number of SBC frames carried by the packet.
    pub frames: u8,
}

/// An application-visible A2DP event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum A2dpEvent {
    /// The peer is connected and discovery may start.
    Connected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Peer address.
        addr: bt_classic_core::BdAddr,
    },
    /// A codec configuration was negotiated.
    Configured {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Negotiated codec configuration.
        codec: CodecConfig,
    },
    /// Audio is streaming.
    Streaming {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// Streaming was suspended.
    Suspended {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// The peer reported its audio delay.
    DelayReported {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Reported delay in tenths of a millisecond.
        delay: u16,
    },
    /// The ACL link disconnected.
    Disconnected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// HCI disconnect reason.
        reason: Status,
    },
    /// The link does not satisfy the configured security policy.
    SecurityRequired {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Missing requirements.
        requirements: SecurityRequirements,
    },
    /// The source did not have enough PCM to produce a packet.
    PcmUnderrun {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Missing interleaved PCM frames.
        frames: usize,
    },
    /// PCM was dropped because a buffer was full.
    PcmOverrun {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Dropped interleaved PCM frames.
        frames: usize,
    },
    /// One or more RTP packets or SBC frames were lost.
    RtpLoss {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Number of lost SBC frames.
        lost: u16,
    },
    /// A recoverable or terminal profile error.
    Error(Error),
}

/// A normalized core event the application forwards to the profile.
#[derive(Clone, Copy, Debug)]
pub enum A2dpInput<'a> {
    /// An ACL link was established.
    Connected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Peer address.
        addr: bt_classic_core::BdAddr,
    },
    /// The peer requested an inbound L2CAP channel.
    L2capChannelRequest {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// Requested PSM.
        psm: u16,
    },
    /// An L2CAP channel completed configuration.
    L2capChannelOpened {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// Channel PSM.
        psm: u16,
        /// Peer receive MTU.
        mtu: u16,
        /// Whether the local stack opened the channel or accepted it from the
        /// peer.
        direction: ChannelDirection,
    },
    /// A complete L2CAP SDU was received.
    L2capData {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// SDU bytes.
        data: &'a [u8],
    },
    /// An L2CAP channel closed.
    L2capChannelClosed {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// Closure reason.
        reason: Status,
    },
    /// An L2CAP channel's transmit buffer is free again.
    L2capTxReady {
        /// Local channel identifier.
        cid: ChannelId,
    },
    /// The core reported the current link security state.
    SecurityState {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Current security properties.
        state: SecurityState,
    },
    /// The core reported that security is insufficient.
    SecurityRequired {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Missing requirements.
        requirements: SecurityRequirements,
    },
    /// The ACL link disconnected.
    Disconnected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// HCI disconnect reason.
        reason: Status,
    },
    /// A service record returned by SDP.
    SdpServiceRecord {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Service record handle.
        record_handle: u32,
        /// Attribute pairs.
        attributes: AttributeList<'a>,
    },
    /// An SDP transaction completed.
    SdpComplete {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Total number of records reported.
        total_records: u16,
    },
    /// An SDP response is partial.
    SdpMore {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// An SDP transaction failed.
    SdpError {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Failure reason.
        error: SdpError,
    },
}

impl<'a> A2dpInput<'a> {
    /// Converts the input into an AVDTP session input, if it applies.
    pub(crate) fn avdtp(self) -> Option<avdtp::Input<'a>> {
        Some(match self {
            Self::L2capChannelRequest { handle, cid, psm } => {
                avdtp::Input::L2capChannelRequest { handle, cid, psm }
            }
            Self::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                ..
            } => avdtp::Input::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
            },
            Self::L2capData { handle, cid, data } => avdtp::Input::L2capData { handle, cid, data },
            Self::L2capChannelClosed {
                handle,
                cid,
                reason,
            } => avdtp::Input::L2capChannelClosed {
                handle,
                cid,
                reason,
            },
            Self::L2capTxReady { cid } => avdtp::Input::L2capTxReady { cid },
            Self::SecurityState { handle, state } => avdtp::Input::SecurityState { handle, state },
            Self::SecurityRequired {
                handle,
                requirements,
            } => avdtp::Input::SecurityRequired {
                handle,
                requirements,
            },
            Self::Disconnected { handle, reason } => avdtp::Input::Disconnected { handle, reason },
            Self::Connected { .. }
            | Self::SdpServiceRecord { .. }
            | Self::SdpComplete { .. }
            | Self::SdpMore { .. }
            | Self::SdpError { .. } => return None,
        })
    }
}

/// The pattern used by a source looking for a sink.
pub(crate) static SINK_PATTERN: [Uuid; 1] = [well_known::A2DP_SINK];

/// The pattern used by a sink looking for a source.
pub(crate) static SOURCE_PATTERN: [Uuid; 1] = [well_known::A2DP_SOURCE];

/// The attributes needed to validate an A2DP record.
pub(crate) static A2DP_ATTRIBUTES: [AttributeRange; 5] = [
    AttributeRange::single(bt_classic_core::sdp::SERVICE_CLASS_ID_LIST),
    AttributeRange::single(bt_classic_core::sdp::PROTOCOL_DESCRIPTOR_LIST),
    AttributeRange::single(bt_classic_core::sdp::BLUETOOTH_PROFILE_DESCRIPTOR_LIST),
    AttributeRange::single(sdp::SERVICE_NAME),
    AttributeRange::single(sdp::SUPPORTED_FEATURES),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SdpPhase {
    Idle,
    Connecting,
    Searching,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SdpAction {
    Connect(ConnHandle),
    Search(ConnHandle),
    Continue(ConnHandle),
    Disconnect(ConnHandle),
}

/// The SDP discovery state machine shared by the source and sink facades.
pub(crate) struct SdpDiscovery {
    expects_sink: bool,
    phase: SdpPhase,
    cid: Option<ChannelId>,
    info: Option<RecordInfo>,
    error: Option<Error>,
    pending: Deque<SdpAction, MAX_SDP_ACTIONS>,
}

impl SdpDiscovery {
    /// Creates a discovery state machine.
    pub(crate) const fn new(expects_sink: bool) -> Self {
        Self {
            expects_sink,
            phase: SdpPhase::Idle,
            cid: None,
            info: None,
            error: None,
            pending: Deque::new(),
        }
    }

    /// Starts discovery on `handle`.
    pub(crate) fn start(&mut self, handle: ConnHandle) -> Result<(), Error> {
        if self.phase != SdpPhase::Idle {
            return Err(Error::UnexpectedState);
        }
        self.phase = SdpPhase::Connecting;
        self.cid = None;
        self.info = None;
        self.error = None;
        self.pending.clear();
        self.pending
            .push_back(SdpAction::Connect(handle))
            .map_err(|_| Error::NoResources)
    }

    /// Returns whether discovery is in progress.
    pub(crate) const fn is_active(&self) -> bool {
        !matches!(self.phase, SdpPhase::Idle)
    }

    /// Returns the SDP channel, once open.
    pub(crate) const fn cid(&self) -> Option<ChannelId> {
        self.cid
    }

    /// Aborts discovery and queues a channel close.
    pub(crate) fn abort(&mut self, handle: ConnHandle) {
        if self.is_active() {
            self.phase = SdpPhase::Idle;
            self.cid = None;
            let _ = self.pending.push_back(SdpAction::Disconnect(handle));
        }
    }

    /// Resets discovery without emitting an action.
    pub(crate) fn reset(&mut self) {
        self.phase = SdpPhase::Idle;
        self.cid = None;
        self.info = None;
        self.error = None;
        self.pending.clear();
    }

    /// Consumes one core input.
    ///
    /// Only locally initiated SDP channels are adopted; an inbound channel
    /// belongs to the core SDP server and can complete concurrently with
    /// discovery on the same link.
    ///
    /// Returns `Some(info)` exactly once, when discovery completes with a
    /// usable record.
    pub(crate) fn handle_input(
        &mut self,
        input: A2dpInput<'_>,
    ) -> Result<Option<RecordInfo>, Error> {
        match input {
            A2dpInput::L2capChannelOpened {
                handle,
                cid,
                psm,
                direction: ChannelDirection::Outbound,
                ..
            } if psm == SDP_PSM => {
                if self.is_active() {
                    self.cid = Some(cid);
                    if self.phase == SdpPhase::Connecting {
                        self.phase = SdpPhase::Searching;
                        let _ = self.pending.push_back(SdpAction::Search(handle));
                    }
                }
                Ok(None)
            }
            A2dpInput::L2capChannelClosed { cid, .. } if self.cid == Some(cid) => {
                self.cid = None;
                if self.is_active() {
                    self.phase = SdpPhase::Idle;
                    return Err(Error::NotFound);
                }
                Ok(None)
            }
            A2dpInput::SdpServiceRecord { attributes, .. } => {
                if !self.is_active() {
                    return Ok(None);
                }
                match sdp::parse_record(attributes) {
                    Ok(info) if info.usable_for(self.expects_sink) => {
                        self.info = Some(info);
                    }
                    Ok(_) => {}
                    Err(error) => {
                        self.error = Some(error);
                    }
                }
                Ok(None)
            }
            A2dpInput::SdpComplete { handle, .. } => {
                if !self.is_active() {
                    return Ok(None);
                }
                self.phase = SdpPhase::Idle;
                self.cid = None;
                let _ = self.pending.push_back(SdpAction::Disconnect(handle));
                match self.info.take() {
                    Some(info) => Ok(Some(info)),
                    None => Err(self.error.take().unwrap_or(Error::NotFound)),
                }
            }
            A2dpInput::SdpMore { handle } => {
                if self.is_active() {
                    let _ = self.pending.push_back(SdpAction::Continue(handle));
                }
                Ok(None)
            }
            A2dpInput::SdpError { handle, error } => {
                if !self.is_active() {
                    return Ok(None);
                }
                // Release the SDP channel so a later discovery on the same
                // link can start; the core keeps the SDP client registered
                // until the channel closes.
                self.abort(handle);
                Err(Error::Sdp(error))
            }
            _ => Ok(None),
        }
    }

    /// Returns the next pending SDP action.
    pub(crate) fn pop_action(&mut self) -> Option<A2dpAction<'_>> {
        match self.pending.pop_front()? {
            SdpAction::Connect(handle) => Some(A2dpAction::SdpConnect { handle }),
            SdpAction::Search(handle) => {
                let (pattern, attributes) = if self.expects_sink {
                    (&SINK_PATTERN[..], &A2DP_ATTRIBUTES[..])
                } else {
                    (&SOURCE_PATTERN[..], &A2DP_ATTRIBUTES[..])
                };
                Some(A2dpAction::SdpSearch {
                    handle,
                    pattern,
                    attributes,
                    max_bytes: 672,
                })
            }
            SdpAction::Continue(handle) => Some(A2dpAction::SdpContinue { handle }),
            SdpAction::Disconnect(handle) => Some(A2dpAction::SdpDisconnect { handle }),
        }
    }
}

/// Maximum encoded length of an SBC capability list, including Delay Reporting.
pub const MAX_SBC_CAPABILITIES_LEN: usize = 12;

/// Encodes an SBC capability list in AVDTP form.
///
/// The result contains the Media Transport and SBC Media Codec service
/// categories, plus the Delay Reporting category when `delay_reporting` is set.
/// It is ready to pass to `Session::add_audio_sep` or `Session::set_configuration`.
/// Delay Reporting belongs in a configuration only when the peer advertised it;
/// local endpoints can advertise it unconditionally.
pub fn encode_sbc_capabilities(
    capabilities: &bt_classic_sbc::Capabilities,
    delay_reporting: bool,
    out: &mut [u8],
) -> Result<usize, Error> {
    let len = if delay_reporting { 12 } else { 10 };
    if out.len() < len {
        return Err(Error::InvalidParameter);
    }
    capabilities.encode(&mut out[4..10])?;
    out[0] = category::MEDIA_TRANSPORT;
    out[1] = 0;
    out[2] = category::MEDIA_CODEC;
    out[3] = bt_classic_sbc::CAPABILITY_LEN as u8;
    if delay_reporting {
        out[10] = category::DELAY_REPORTING;
        out[11] = 0;
    }
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HANDLE: ConnHandle = ConnHandle::new(0x0001).unwrap();

    #[test]
    fn failed_discovery_releases_the_sdp_channel() {
        let mut discovery = SdpDiscovery::new(true);
        discovery.start(HANDLE).unwrap();
        assert!(matches!(
            discovery.pop_action(),
            Some(A2dpAction::SdpConnect { .. })
        ));

        let error = discovery
            .handle_input(A2dpInput::SdpError {
                handle: HANDLE,
                error: SdpError::Malformed,
            })
            .unwrap_err();
        assert!(matches!(error, Error::Sdp(SdpError::Malformed)));
        assert!(!discovery.is_active());
        assert!(
            matches!(
                discovery.pop_action(),
                Some(A2dpAction::SdpDisconnect { handle }) if handle == HANDLE
            ),
            "a failed discovery must release the SDP channel"
        );
    }

    #[test]
    fn local_capabilities_are_avdtp_shaped() {
        let mut bytes = [0u8; MAX_SBC_CAPABILITIES_LEN];
        let len = encode_sbc_capabilities(
            &bt_classic_sbc::Capabilities::a2dp_mandatory(),
            true,
            &mut bytes,
        )
        .unwrap();
        assert_eq!(len, MAX_SBC_CAPABILITIES_LEN);
        assert_eq!(&bytes[..2], &[category::MEDIA_TRANSPORT, 0]);
        assert_eq!(&bytes[2..4], &[category::MEDIA_CODEC, 6]);
        assert_eq!(&bytes[4..10], &[0x00, 0x00, 0x3f, 0xff, 0x02, 0x35]);
        assert_eq!(&bytes[10..12], &[category::DELAY_REPORTING, 0]);

        let len = encode_sbc_capabilities(
            &bt_classic_sbc::Capabilities::a2dp_mandatory(),
            false,
            &mut bytes,
        )
        .unwrap();
        assert_eq!(len, 10);
    }
}
