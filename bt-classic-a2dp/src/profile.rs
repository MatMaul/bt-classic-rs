//! Shared A2DP profile types and SDP discovery state.
//!
//! The source and sink facades are sans-IO: they consume core
//! [`Event`] values and emit [`L2capAction`] values that
//! the application applies to the core `Host`.

use bt_classic_core::{
    ChannelId, Event, L2capAction, L2capEvent, OwnerId, SdpEvent, SecurityRequirements,
    sdp::Discovery as CoreDiscovery, sdp::DiscoveryAction, sdp::DiscoveryError,
};
use bt_core::{ConnHandle, Instant, Status, well_known};

use crate::avdtp::signal::{self, category};
use crate::avdtp::{CapabilityRejection, ProtocolError};
use crate::error::Error;
use crate::sdp::{self, RecordInfo};

/// Maximum number of queued application events.
pub const MAX_EVENTS: usize = 16;

/// A deferred operation retried after an initial busy result.
///
/// `retry_at` is the next wake-up instant and `deadline` bounds how long the
/// operation may remain deferred before it fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Deferred<A: Copy> {
    pub(crate) action: A,
    pub(crate) retry_at: Instant,
    pub(crate) deadline: Instant,
}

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
    #[must_use]
    pub const fn sbc(config: bt_classic_sbc::Config) -> Self {
        Self {
            codec: Codec::Sbc,
            sbc: config,
        }
    }

    /// Returns the negotiated sampling rate in hertz.
    #[must_use]
    pub const fn sample_rate(&self) -> u32 {
        self.sbc.frequency.hertz()
    }

    /// Returns the number of interleaved PCM channels.
    #[must_use]
    pub const fn channels(&self) -> usize {
        self.sbc.channels()
    }

    /// Returns the number of interleaved PCM samples in one SBC frame.
    #[must_use]
    pub const fn pcm_samples(&self) -> usize {
        self.sbc.pcm_samples()
    }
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

impl MediaTx<'_> {
    /// Sends this packet with [`bt_classic_core::HostOps::l2cap_send`].
    ///
    /// A busy media channel is reported as [`bt_core::Error::WouldBlock`]
    /// and the packet is dropped. Unlike [`L2capAction::Send`], it is not queued
    /// for a retry: a late media packet is worse than a lost one, and the sink
    /// conceals the gap. Convert with `L2capAction::from(media)` when the retry
    /// queue is wanted instead.
    pub fn apply(&self, stack: &mut impl bt_classic_core::HostOps) -> Result<(), bt_core::Error> {
        self.apply_for(OwnerId::UNOWNED, stack)
    }

    /// Sends this packet on behalf of `owner`.
    ///
    /// The media channel must belong to `owner`; a channel owned by another
    /// facade is rejected with [`bt_core::Error::NotOwner`].
    pub fn apply_for(
        &self,
        owner: OwnerId,
        stack: &mut impl bt_classic_core::HostOps,
    ) -> Result<(), bt_core::Error> {
        match stack.l2cap_owner(self.cid) {
            Some(channel_owner) if channel_owner == owner => stack.l2cap_send(self.cid, self.data),
            Some(_) => Err(bt_core::Error::NotOwner),
            None => Err(bt_core::Error::NotFound),
        }
    }
}

impl<'a> From<MediaTx<'a>> for L2capAction<'a> {
    fn from(media: MediaTx<'a>) -> Self {
        Self::Send {
            cid: media.cid,
            data: media.data,
        }
    }
}

/// An application-visible A2DP event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum A2dpEvent {
    /// The peer is connected and discovery may start.
    Connected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Peer address.
        addr: bt_core::BdAddr,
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
    /// A stream release completed, whether locally or peer initiated.
    Closed {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// A stream was aborted, whether locally or by the peer.
    Aborted {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// The AVDTP signaling channel closed.
    SignalingClosed {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Closure reason.
        reason: Status,
    },
    /// The media transport channel was lost.
    MediaClosed {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Closure reason.
        reason: Status,
    },
    /// A Get Configuration response arrived from the peer.
    ConfigurationReceived {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Peer codec configuration.
        codec: CodecConfig,
    },
    /// The sink reported its audio delay to this source.
    DelayReported {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Reported delay in tenths of a millisecond.
        delay: u16,
    },
    /// The source accepted a delay report sent by this sink.
    DelayReportAccepted {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Accepted delay in tenths of a millisecond.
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
    /// PCM ran short of the frames needed for a packet.
    PcmUnderrun {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Missing PCM frames (samples per channel).
        frames: usize,
    },
    /// PCM was dropped because a buffer was full.
    PcmOverrun {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Dropped PCM frames (samples per channel).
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

/// The attributes needed to validate an A2DP record.
pub(crate) static A2DP_ATTRIBUTES: &[bt_classic_core::sdp::AttributeRange] =
    bt_classic_core::sdp_discovery_attributes![];
/// The SDP discovery state machine shared by the source and sink facades.
pub(crate) struct SdpDiscovery {
    expects_sink: bool,
    inner: CoreDiscovery<RecordInfo>,
}

impl SdpDiscovery {
    /// Creates a discovery state machine.
    #[must_use]
    pub(crate) const fn new(expects_sink: bool) -> Self {
        let pattern = if expects_sink {
            well_known::A2DP_SINK
        } else {
            well_known::A2DP_SOURCE
        };
        Self {
            expects_sink,
            inner: CoreDiscovery::new(pattern, A2DP_ATTRIBUTES),
        }
    }

    /// Starts discovery on `handle`.
    pub(crate) fn start(&mut self, handle: ConnHandle) -> Result<(), Error> {
        self.inner.start(handle)?;
        Ok(())
    }

    /// Returns whether discovery is in progress.
    #[must_use]
    pub(crate) const fn is_active(&self) -> bool {
        self.inner.is_active()
    }

    /// Aborts discovery and queues a channel close.
    pub(crate) fn abort(&mut self, handle: ConnHandle) {
        self.inner.abort(handle);
    }

    /// Resets discovery without emitting an action.
    pub(crate) fn reset(&mut self) {
        self.inner.reset();
    }

    /// Consumes one core input.
    ///
    /// Only locally initiated SDP channels are adopted; an inbound channel
    /// belongs to the core SDP server and can complete concurrently with
    /// discovery on the same link.
    ///
    /// Returns `Some(info)` exactly once, when discovery completes with a
    /// usable record.
    pub(crate) fn handle_input(&mut self, event: &Event<'_>) -> Result<Option<RecordInfo>, Error> {
        if let Some(l2cap) = event.l2cap() {
            return match l2cap {
                L2capEvent::Opened {
                    handle,
                    cid,
                    psm,
                    direction,
                    ..
                } => {
                    self.inner.on_channel_opened(handle, cid, psm, direction);
                    Ok(None)
                }
                L2capEvent::Closed {
                    handle,
                    cid,
                    psm,
                    direction,
                    ..
                } => {
                    self.inner.on_channel_closed(handle, cid, psm, direction)?;
                    Ok(None)
                }
                _ => Ok(None),
            };
        }
        let Some(sdp) = event.sdp() else {
            return Ok(None);
        };
        let handle = match sdp {
            SdpEvent::ServiceRecord { handle, .. }
            | SdpEvent::Complete { handle, .. }
            | SdpEvent::More { handle }
            | SdpEvent::Error { handle, .. } => handle,
        };
        if !self.inner.owns_transaction(handle) {
            return Ok(None);
        }
        match sdp {
            SdpEvent::ServiceRecord { attributes, .. } => {
                let expects_sink = self.expects_sink;
                self.inner.on_record(
                    sdp::parse_record(attributes)
                        .map(|info| info.usable_for(expects_sink).then_some(info))
                        .map_err(|error| match error {
                            Error::Sdp(error) => DiscoveryError::Sdp(error),
                            Error::Malformed(_) => DiscoveryError::Malformed,
                            _ => DiscoveryError::NotFound,
                        }),
                );
                Ok(None)
            }
            SdpEvent::Complete { handle, .. } => self
                .inner
                .on_complete(handle)
                .map(Some)
                .map_err(Error::from),
            SdpEvent::More { handle } => {
                self.inner.on_more(handle);
                Ok(None)
            }
            SdpEvent::Error { handle, error } => {
                Err(Error::from(self.inner.on_error(handle, error)))
            }
        }
    }

    /// Returns the next pending SDP action.
    pub(crate) fn pop_action(&mut self) -> Option<L2capAction<'_>> {
        match self.inner.pop_action()? {
            DiscoveryAction::Connect(handle) => Some(L2capAction::SdpConnect { handle }),
            DiscoveryAction::Search(handle) => Some(L2capAction::SdpSearch {
                handle,
                pattern: self.inner.pattern(),
                attributes: self.inner.attributes(),
                max_bytes: 672,
            }),
            DiscoveryAction::Continue(handle) => Some(L2capAction::SdpContinue { handle }),
            DiscoveryAction::Disconnect(handle) => Some(L2capAction::SdpDisconnect { handle }),
        }
    }
}

/// A2DP codec-specific error codes from GAVDP/A2DP Table 5.5.
mod error_code {
    pub const INVALID_CODEC_TYPE: u8 = 0xC1;
    pub const NOT_SUPPORTED_CODEC_TYPE: u8 = 0xC2;
    pub const INVALID_SAMPLING_FREQUENCY: u8 = 0xC3;
    pub const NOT_SUPPORTED_SAMPLING_FREQUENCY: u8 = 0xC4;
    pub const INVALID_CHANNEL_MODE: u8 = 0xC5;
    pub const NOT_SUPPORTED_CHANNEL_MODE: u8 = 0xC6;
    pub const INVALID_SUBBANDS: u8 = 0xC7;
    pub const NOT_SUPPORTED_SUBBANDS: u8 = 0xC8;
    pub const INVALID_ALLOCATION_METHOD: u8 = 0xC9;
    pub const NOT_SUPPORTED_ALLOCATION_METHOD: u8 = 0xCA;
    pub const INVALID_MINIMUM_BITPOOL: u8 = 0xCB;
    pub const NOT_SUPPORTED_MINIMUM_BITPOOL: u8 = 0xCC;
    pub const INVALID_MAXIMUM_BITPOOL: u8 = 0xCD;
    pub const NOT_SUPPORTED_MAXIMUM_BITPOOL: u8 = 0xCE;
    pub const INVALID_BLOCK_LENGTH: u8 = 0xDD;
    pub const INVALID_CP_TYPE: u8 = 0xE0;
    pub const INVALID_CP_FORMAT: u8 = 0xE1;
    pub const NOT_SUPPORTED_CODEC_PARAMETER: u8 = 0xE3;
}

fn configuration_error(error: bt_classic_sbc::ConfigurationError) -> ProtocolError {
    use bt_classic_sbc::ConfigurationError as E;
    let code = match error {
        E::InvalidLength => return ProtocolError::BadPayloadFormat,
        E::InvalidSamplingFrequency => error_code::INVALID_SAMPLING_FREQUENCY,
        E::UnsupportedSamplingFrequency => error_code::NOT_SUPPORTED_SAMPLING_FREQUENCY,
        E::InvalidChannelMode => error_code::INVALID_CHANNEL_MODE,
        E::UnsupportedChannelMode => error_code::NOT_SUPPORTED_CHANNEL_MODE,
        E::InvalidBlockLength => error_code::INVALID_BLOCK_LENGTH,
        E::UnsupportedBlockLength => error_code::NOT_SUPPORTED_CODEC_PARAMETER,
        E::InvalidSubbands => error_code::INVALID_SUBBANDS,
        E::UnsupportedSubbands => error_code::NOT_SUPPORTED_SUBBANDS,
        E::InvalidAllocationMethod => error_code::INVALID_ALLOCATION_METHOD,
        E::UnsupportedAllocationMethod => error_code::NOT_SUPPORTED_ALLOCATION_METHOD,
        E::InvalidMinimumBitpool => error_code::INVALID_MINIMUM_BITPOOL,
        E::UnsupportedMinimumBitpool => error_code::NOT_SUPPORTED_MINIMUM_BITPOOL,
        E::InvalidMaximumBitpool => error_code::INVALID_MAXIMUM_BITPOOL,
        E::UnsupportedMaximumBitpool => error_code::NOT_SUPPORTED_MAXIMUM_BITPOOL,
    };
    ProtocolError::CodecSpecific(code)
}

fn validate_sbc_media_codec(
    local: &bt_classic_sbc::Capabilities,
    data: &[u8],
) -> Result<(), CapabilityRejection> {
    let reject = |error| CapabilityRejection::new(category::MEDIA_CODEC, error);
    if data.len() < 2 || data[0] != bt_classic_sbc::capabilities::MEDIA_TYPE_AUDIO {
        return Err(reject(ProtocolError::BadPayloadFormat));
    }
    let codec_type = data[1];
    if codec_type != bt_classic_sbc::capabilities::CODEC_TYPE_SBC {
        let code = if (0x05..0xFF).contains(&codec_type) {
            error_code::INVALID_CODEC_TYPE
        } else {
            error_code::NOT_SUPPORTED_CODEC_TYPE
        };
        return Err(reject(ProtocolError::CodecSpecific(code)));
    }
    if data.len() != bt_classic_sbc::CAPABILITY_LEN {
        return Err(reject(ProtocolError::BadPayloadFormat));
    }
    bt_classic_sbc::Configuration::decode_against(&data[2..], local)
        .map_err(|error| reject(configuration_error(error)))?;
    Ok(())
}

/// A2DP capability validator registered with the AVDTP session.
///
/// It validates SBC codec parameters, content protection (unsupported), and
/// the capability categories that the A2DP profile implements before the ACP
/// accepts a Set Configuration or Reconfigure request.
pub(crate) fn validate_a2dp_capabilities(
    local_capabilities: &[u8],
    requested: &[u8],
    reconfigure: bool,
) -> Result<(), CapabilityRejection> {
    let local_codec = signal::find_capability(local_capabilities, category::MEDIA_CODEC).ok_or(
        CapabilityRejection::new(
            category::MEDIA_CODEC,
            ProtocolError::UnsupportedConfiguration,
        ),
    )?;
    let local_sbc = bt_classic_sbc::Capabilities::decode(local_codec).map_err(|_| {
        CapabilityRejection::new(
            category::MEDIA_CODEC,
            ProtocolError::UnsupportedConfiguration,
        )
    })?;
    let mut has_codec = false;
    for capability in signal::capabilities(requested) {
        let capability = capability.map_err(|error| CapabilityRejection::new(0, error))?;
        let reject = |error| CapabilityRejection::new(capability.category, error);
        if reconfigure
            && !matches!(
                capability.category,
                category::MEDIA_CODEC | category::CONTENT_PROTECTION
            )
        {
            return Err(reject(ProtocolError::InvalidCapabilities));
        }
        match capability.category {
            category::MEDIA_CODEC => {
                has_codec = true;
                validate_sbc_media_codec(&local_sbc, capability.data)?;
            }
            category::CONTENT_PROTECTION => {
                if capability.data.len() < 2 {
                    return Err(reject(ProtocolError::CodecSpecific(
                        error_code::INVALID_CP_FORMAT,
                    )));
                }
                return Err(reject(ProtocolError::CodecSpecific(
                    error_code::INVALID_CP_TYPE,
                )));
            }
            category::MEDIA_TRANSPORT => {
                if !capability.data.is_empty() {
                    return Err(reject(ProtocolError::BadMediaTransportFormat));
                }
            }
            category::DELAY_REPORTING => {
                if !capability.data.is_empty() {
                    return Err(reject(ProtocolError::BadLength));
                }
                if signal::find_capability(local_capabilities, category::DELAY_REPORTING).is_none()
                {
                    return Err(reject(ProtocolError::UnsupportedConfiguration));
                }
            }
            category::REPORTING
            | category::RECOVERY
            | category::HEADER_COMPRESSION
            | category::MULTIPLEXING => {
                return Err(reject(ProtocolError::UnsupportedConfiguration));
            }
            _ => return Err(reject(ProtocolError::BadServiceCategory)),
        }
    }
    if !has_codec {
        return Err(CapabilityRejection::new(
            0,
            ProtocolError::UnsupportedConfiguration,
        ));
    }
    Ok(())
}

/// Resolves the accepted stream configuration into an exact SBC codec
/// configuration.
///
/// The accepted capability list must already have passed
/// [`validate_a2dp_capabilities`]. The bitpool is selected from the negotiated
/// range with `policy`, falling back to the minimum when the policy cannot
/// apply.
pub(crate) fn resolve_sbc_configuration(
    local_capabilities: &bt_classic_sbc::Capabilities,
    capabilities: &[u8],
    policy: bt_classic_sbc::BitpoolPolicy,
) -> Result<bt_classic_sbc::Config, Error> {
    let data = crate::sdp::sbc_capability(capabilities)?;
    let configuration =
        bt_classic_sbc::Configuration::decode_against(&data[2..], local_capabilities)?;
    match configuration.resolve(policy) {
        Ok(config) => Ok(config),
        Err(_) => configuration
            .to_config(configuration.min_bitpool)
            .map_err(Error::from),
    }
}

/// Maximum encoded length of an SBC capability list, including Delay Reporting.
pub const MAX_SBC_CAPABILITIES_LEN: usize = 12;

/// Encodes an SBC capability list in AVDTP form.
///
/// The result contains the Media Transport, SBC Media Codec, and (when
/// `delay_reporting` is set) Delay Reporting service categories. Delay
/// Reporting is emitted before Media Codec because some peers commit the
/// stream configuration as soon as they parse the Media Codec capability and
/// only record Delay Reporting when it appears later; BTstack behaves this way,
/// so the capability would be dropped from its `SetConfiguration`.
///
/// It is ready to pass to `Session::add_audio_sep` or `Session::set_configuration`.
/// Delay Reporting belongs in a configuration only when both endpoints support
/// it; a sink advertises it unconditionally and a source offers it only when
/// configured to.
pub fn encode_sbc_capabilities(
    capabilities: &bt_classic_sbc::Capabilities,
    delay_reporting: bool,
    out: &mut [u8],
) -> Result<usize, Error> {
    let len = if delay_reporting { 12 } else { 10 };
    if out.len() < len {
        return Err(Error::InvalidParameter);
    }
    out[0] = category::MEDIA_TRANSPORT;
    out[1] = 0;
    let codec = if delay_reporting {
        out[2] = category::DELAY_REPORTING;
        out[3] = 0;
        4
    } else {
        2
    };
    out[codec] = category::MEDIA_CODEC;
    out[codec + 1] = bt_classic_sbc::CAPABILITY_LEN as u8;
    capabilities.encode(&mut out[codec + 2..codec + 2 + bt_classic_sbc::CAPABILITY_LEN])?;
    Ok(len)
}

/// Encodes an SBC capability list for a Reconfigure command.
///
/// AVDTP Reconfigure carries only Media Codec and Content Protection
/// capabilities; Media Transport is not part of the request (§6.15).
pub(crate) fn encode_reconfigure_sbc_capabilities(
    capabilities: &bt_classic_sbc::Capabilities,
    out: &mut [u8],
) -> Result<usize, Error> {
    let len = 2 + bt_classic_sbc::CAPABILITY_LEN;
    if out.len() < len {
        return Err(Error::InvalidParameter);
    }
    out[0] = category::MEDIA_CODEC;
    out[1] = bt_classic_sbc::CAPABILITY_LEN as u8;
    capabilities.encode(&mut out[2..len])?;
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_classic_core::{EncryptionEnabled, LinkEvent, SdpError, SecurityState};

    const HANDLE: ConnHandle = ConnHandle::new(0x0001).unwrap();

    #[test]
    fn security_events_expose_the_link_security_state() {
        // The core reports link security through authentication and encryption
        // events; both must expose the state the facade checks against the
        // AVDTP session requirements.
        let security = SecurityState {
            authenticated: true,
            ..SecurityState::NONE
        };
        let authenticated = Event::AuthenticationComplete {
            handle: Some(HANDLE),
            addr: bt_core::BdAddr::NULL,
            status: Status::SUCCESS,
            security,
        };
        assert!(matches!(
            authenticated.link(),
            Some(LinkEvent::SecurityState { handle, state })
                if handle == HANDLE && state == security
        ));

        let encrypted = SecurityState {
            authenticated: true,
            encryption: EncryptionEnabled::OnAesCcm,
            key_size: 16,
            ..SecurityState::NONE
        };
        let changed = Event::EncryptionChanged {
            handle: HANDLE,
            status: Status::SUCCESS,
            encryption: EncryptionEnabled::OnAesCcm,
            key_size: Some(16),
            security: encrypted,
        };
        assert!(matches!(
            changed.link(),
            Some(LinkEvent::SecurityState { handle, state })
                if handle == HANDLE && state == encrypted
        ));
    }

    #[test]
    fn failed_discovery_releases_the_sdp_channel() {
        let mut discovery = SdpDiscovery::new(true);
        discovery.start(HANDLE).unwrap();
        assert!(matches!(
            discovery.pop_action(),
            Some(L2capAction::SdpConnect { .. })
        ));
        discovery
            .handle_input(&Event::L2capChannelOpened {
                handle: HANDLE,
                cid: bt_classic_core::ChannelId::new(0x40).unwrap(),
                psm: bt_classic_core::sdp::SDP_PSM,
                mtu: 672,
                direction: bt_classic_core::ChannelDirection::Outbound,
            })
            .unwrap();
        assert!(matches!(
            discovery.pop_action(),
            Some(L2capAction::SdpSearch { .. })
        ));

        let error = discovery
            .handle_input(&Event::SdpError {
                handle: HANDLE,
                error: SdpError::Malformed,
            })
            .unwrap_err();
        assert!(matches!(error, Error::Sdp(SdpError::Malformed)));
        assert!(!discovery.is_active());
        assert!(
            matches!(
                discovery.pop_action(),
                Some(L2capAction::SdpDisconnect { handle }) if handle == HANDLE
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
        assert_eq!(&bytes[2..4], &[category::DELAY_REPORTING, 0]);
        assert_eq!(&bytes[4..6], &[category::MEDIA_CODEC, 6]);
        assert_eq!(&bytes[6..12], &[0x00, 0x00, 0x3f, 0xff, 0x02, 0x35]);

        let len = encode_sbc_capabilities(
            &bt_classic_sbc::Capabilities::a2dp_mandatory(),
            false,
            &mut bytes,
        )
        .unwrap();
        assert_eq!(len, 10);
        assert_eq!(&bytes[..2], &[category::MEDIA_TRANSPORT, 0]);
        assert_eq!(&bytes[2..4], &[category::MEDIA_CODEC, 6]);
        assert_eq!(&bytes[4..10], &[0x00, 0x00, 0x3f, 0xff, 0x02, 0x35]);
    }

    fn encoded_capabilities(
        capabilities: &bt_classic_sbc::Capabilities,
    ) -> ([u8; MAX_SBC_CAPABILITIES_LEN], usize) {
        let mut buffer = [0u8; MAX_SBC_CAPABILITIES_LEN];
        let len = encode_sbc_capabilities(capabilities, true, &mut buffer).unwrap();
        (buffer, len)
    }

    fn sbc_params(
        frequency: bt_classic_sbc::SamplingFrequency,
        channel_mode: bt_classic_sbc::ChannelMode,
        blocks: bt_classic_sbc::Blocks,
        subbands: bt_classic_sbc::Subbands,
        allocation: bt_classic_sbc::AllocationMethod,
        min_bitpool: u8,
        max_bitpool: u8,
    ) -> [u8; 4] {
        [
            frequency.mask() | channel_mode.mask(),
            blocks.mask() | subbands.mask() | allocation.mask(),
            min_bitpool,
            max_bitpool,
        ]
    }

    fn request_with_codec(codec: &[u8], delay_reporting: bool) -> ([u8; 32], usize) {
        let mut buffer = [0u8; 32];
        buffer[0] = category::MEDIA_TRANSPORT;
        let mut pos = 2usize;
        if delay_reporting {
            buffer[pos] = category::DELAY_REPORTING;
            pos += 2;
        }
        buffer[pos] = category::MEDIA_CODEC;
        buffer[pos + 1] = codec.len() as u8;
        buffer[pos + 2..pos + 2 + codec.len()].copy_from_slice(codec);
        pos += 2 + codec.len();
        (buffer, pos)
    }

    fn sbc_codec(codec_type: u8, params: [u8; 4]) -> [u8; 6] {
        [0x00, codec_type, params[0], params[1], params[2], params[3]]
    }

    fn default_sbc_params() -> [u8; 4] {
        sbc_params(
            bt_classic_sbc::SamplingFrequency::Hz44100,
            bt_classic_sbc::ChannelMode::JointStereo,
            bt_classic_sbc::Blocks::Sixteen,
            bt_classic_sbc::Subbands::Eight,
            bt_classic_sbc::AllocationMethod::Loudness,
            2,
            53,
        )
    }

    fn rejection(local: &[u8], requested: &[u8], reconfigure: bool) -> CapabilityRejection {
        validate_a2dp_capabilities(local, requested, reconfigure).unwrap_err()
    }

    #[test]
    fn accepts_valid_a2dp_configurations() {
        let (local, local_len) =
            encoded_capabilities(&bt_classic_sbc::Capabilities::a2dp_mandatory());
        let local = &local[..local_len];
        let codec = sbc_codec(0, default_sbc_params());
        let (requested, requested_len) = request_with_codec(&codec, true);
        assert_eq!(
            validate_a2dp_capabilities(local, &requested[..requested_len], false),
            Ok(())
        );
        // Reconfigure carries only application capabilities.
        let (reconfigure, reconfigure_len) = {
            let mut buffer = [0u8; 16];
            buffer[0] = category::MEDIA_CODEC;
            buffer[1] = codec.len() as u8;
            buffer[2..2 + codec.len()].copy_from_slice(&codec);
            (buffer, 2 + codec.len())
        };
        assert_eq!(
            validate_a2dp_capabilities(local, &reconfigure[..reconfigure_len], true),
            Ok(())
        );
    }

    #[test]
    fn rejects_codec_type_and_content_protection_errors() {
        let (local, local_len) =
            encoded_capabilities(&bt_classic_sbc::Capabilities::a2dp_mandatory());
        let local = &local[..local_len];

        let not_supported = sbc_codec(0x01, default_sbc_params());
        let (requested, len) = request_with_codec(&not_supported, true);
        assert_eq!(
            rejection(local, &requested[..len], false),
            CapabilityRejection::new(
                category::MEDIA_CODEC,
                ProtocolError::CodecSpecific(error_code::NOT_SUPPORTED_CODEC_TYPE)
            )
        );

        let invalid = sbc_codec(0x05, default_sbc_params());
        let (requested, len) = request_with_codec(&invalid, true);
        assert_eq!(
            rejection(local, &requested[..len], false),
            CapabilityRejection::new(
                category::MEDIA_CODEC,
                ProtocolError::CodecSpecific(error_code::INVALID_CODEC_TYPE)
            )
        );

        // Content Protection is not implemented.
        let codec = sbc_codec(0, default_sbc_params());
        let mut requested = [0u8; 32];
        requested[0] = category::MEDIA_TRANSPORT;
        requested[2] = category::CONTENT_PROTECTION;
        requested[3] = 2;
        requested[4] = 0x00;
        requested[5] = 0x01;
        requested[6] = category::MEDIA_CODEC;
        requested[7] = codec.len() as u8;
        requested[8..8 + codec.len()].copy_from_slice(&codec);
        assert_eq!(
            rejection(local, &requested[..8 + codec.len()], false),
            CapabilityRejection::new(
                category::CONTENT_PROTECTION,
                ProtocolError::CodecSpecific(error_code::INVALID_CP_TYPE)
            )
        );
        // A Content Protection payload shorter than its two-octet CP_TYPE.
        requested[3] = 1;
        requested[4] = 0x00;
        requested[5] = category::MEDIA_CODEC;
        requested[6] = codec.len() as u8;
        requested[7..7 + codec.len()].copy_from_slice(&codec);
        assert_eq!(
            rejection(local, &requested[..7 + codec.len()], false),
            CapabilityRejection::new(
                category::CONTENT_PROTECTION,
                ProtocolError::CodecSpecific(error_code::INVALID_CP_FORMAT)
            )
        );
    }

    #[test]
    fn maps_sbc_parameter_errors_to_table_5_5_codes() {
        use bt_classic_sbc::{
            AllocationMethod, Blocks, Capabilities, ChannelMode, SamplingFrequency, Subbands,
        };
        let (local, local_len) = encoded_capabilities(&Capabilities::a2dp_mandatory());
        let local = &local[..local_len];

        let cases: [([u8; 4], u8); 8] = [
            (
                [
                    SamplingFrequency::Hz44100.mask()
                        | SamplingFrequency::Hz48000.mask()
                        | ChannelMode::Mono.mask(),
                    0x10 | Subbands::Eight.mask() | AllocationMethod::Loudness.mask(),
                    2,
                    53,
                ],
                error_code::INVALID_SAMPLING_FREQUENCY,
            ),
            (
                [
                    SamplingFrequency::Hz44100.mask()
                        | ChannelMode::Mono.mask()
                        | ChannelMode::JointStereo.mask(),
                    0x10 | Subbands::Eight.mask() | AllocationMethod::Loudness.mask(),
                    2,
                    53,
                ],
                error_code::INVALID_CHANNEL_MODE,
            ),
            (
                [
                    SamplingFrequency::Hz44100.mask() | ChannelMode::JointStereo.mask(),
                    Blocks::Sixteen.mask()
                        | Blocks::Eight.mask()
                        | Subbands::Eight.mask()
                        | AllocationMethod::Loudness.mask(),
                    2,
                    53,
                ],
                error_code::INVALID_BLOCK_LENGTH,
            ),
            (
                [
                    SamplingFrequency::Hz44100.mask() | ChannelMode::JointStereo.mask(),
                    0x10 | Subbands::Eight.mask()
                        | Subbands::Four.mask()
                        | AllocationMethod::Loudness.mask(),
                    2,
                    53,
                ],
                error_code::INVALID_SUBBANDS,
            ),
            (
                [
                    SamplingFrequency::Hz44100.mask() | ChannelMode::JointStereo.mask(),
                    0x10 | Subbands::Eight.mask()
                        | AllocationMethod::Loudness.mask()
                        | AllocationMethod::Snr.mask(),
                    2,
                    53,
                ],
                error_code::INVALID_ALLOCATION_METHOD,
            ),
            (
                sbc_params(
                    SamplingFrequency::Hz44100,
                    ChannelMode::JointStereo,
                    Blocks::Sixteen,
                    Subbands::Eight,
                    AllocationMethod::Loudness,
                    1,
                    53,
                ),
                error_code::INVALID_MINIMUM_BITPOOL,
            ),
            (
                sbc_params(
                    SamplingFrequency::Hz44100,
                    ChannelMode::JointStereo,
                    Blocks::Sixteen,
                    Subbands::Eight,
                    AllocationMethod::Loudness,
                    2,
                    251,
                ),
                error_code::INVALID_MAXIMUM_BITPOOL,
            ),
            (
                sbc_params(
                    SamplingFrequency::Hz44100,
                    ChannelMode::Mono,
                    Blocks::Sixteen,
                    Subbands::Four,
                    AllocationMethod::Loudness,
                    2,
                    65,
                ),
                error_code::INVALID_MAXIMUM_BITPOOL,
            ),
        ];
        for (params, code) in cases {
            let codec = sbc_codec(0, params);
            let (requested, len) = request_with_codec(&codec, true);
            assert_eq!(
                rejection(local, &requested[..len], false),
                CapabilityRejection::new(category::MEDIA_CODEC, ProtocolError::CodecSpecific(code)),
                "params {params:?}"
            );
        }

        let narrow_local = Capabilities {
            sampling_frequencies: SamplingFrequency::Hz44100.mask(),
            channel_modes: ChannelMode::Mono.mask(),
            blocks: Blocks::Sixteen.mask(),
            subbands: Subbands::Eight.mask(),
            allocation_methods: AllocationMethod::Loudness.mask(),
            min_bitpool: 10,
            max_bitpool: 30,
        };
        let (narrow, narrow_len) = encoded_capabilities(&narrow_local);
        let narrow = &narrow[..narrow_len];
        let unsupported: [([u8; 4], u8); 7] = [
            (
                sbc_params(
                    SamplingFrequency::Hz48000,
                    ChannelMode::Mono,
                    Blocks::Sixteen,
                    Subbands::Eight,
                    AllocationMethod::Loudness,
                    10,
                    30,
                ),
                error_code::NOT_SUPPORTED_SAMPLING_FREQUENCY,
            ),
            (
                sbc_params(
                    SamplingFrequency::Hz44100,
                    ChannelMode::JointStereo,
                    Blocks::Sixteen,
                    Subbands::Eight,
                    AllocationMethod::Loudness,
                    10,
                    30,
                ),
                error_code::NOT_SUPPORTED_CHANNEL_MODE,
            ),
            (
                sbc_params(
                    SamplingFrequency::Hz44100,
                    ChannelMode::Mono,
                    Blocks::Eight,
                    Subbands::Eight,
                    AllocationMethod::Loudness,
                    10,
                    30,
                ),
                error_code::NOT_SUPPORTED_CODEC_PARAMETER,
            ),
            (
                sbc_params(
                    SamplingFrequency::Hz44100,
                    ChannelMode::Mono,
                    Blocks::Sixteen,
                    Subbands::Four,
                    AllocationMethod::Loudness,
                    10,
                    30,
                ),
                error_code::NOT_SUPPORTED_SUBBANDS,
            ),
            (
                sbc_params(
                    SamplingFrequency::Hz44100,
                    ChannelMode::Mono,
                    Blocks::Sixteen,
                    Subbands::Eight,
                    AllocationMethod::Snr,
                    10,
                    30,
                ),
                error_code::NOT_SUPPORTED_ALLOCATION_METHOD,
            ),
            (
                sbc_params(
                    SamplingFrequency::Hz44100,
                    ChannelMode::Mono,
                    Blocks::Sixteen,
                    Subbands::Eight,
                    AllocationMethod::Loudness,
                    5,
                    30,
                ),
                error_code::NOT_SUPPORTED_MINIMUM_BITPOOL,
            ),
            (
                sbc_params(
                    SamplingFrequency::Hz44100,
                    ChannelMode::Mono,
                    Blocks::Sixteen,
                    Subbands::Eight,
                    AllocationMethod::Loudness,
                    10,
                    40,
                ),
                error_code::NOT_SUPPORTED_MAXIMUM_BITPOOL,
            ),
        ];
        for (params, code) in unsupported {
            let codec = sbc_codec(0, params);
            let (requested, len) = request_with_codec(&codec, true);
            assert_eq!(
                rejection(narrow, &requested[..len], false),
                CapabilityRejection::new(category::MEDIA_CODEC, ProtocolError::CodecSpecific(code)),
                "params {params:?}"
            );
        }
    }

    #[test]
    fn rejects_unsupported_categories_and_missing_codec() {
        let (local, local_len) =
            encoded_capabilities(&bt_classic_sbc::Capabilities::a2dp_mandatory());
        let local = &local[..local_len];
        let codec = sbc_codec(0, default_sbc_params());

        // Reporting is an optional transport service the stack does not run.
        let mut requested = [0u8; 32];
        requested[0] = category::MEDIA_TRANSPORT;
        requested[2] = category::REPORTING;
        requested[4] = category::MEDIA_CODEC;
        requested[5] = codec.len() as u8;
        requested[6..6 + codec.len()].copy_from_slice(&codec);
        assert_eq!(
            rejection(local, &requested[..6 + codec.len()], false),
            CapabilityRejection::new(category::REPORTING, ProtocolError::UnsupportedConfiguration)
        );

        // A Set Configuration without Media Codec cannot configure A2DP.
        let requested = [category::MEDIA_TRANSPORT, 0];
        assert_eq!(
            rejection(local, &requested, false),
            CapabilityRejection::new(0, ProtocolError::UnsupportedConfiguration)
        );

        // Reconfigure may only carry application capabilities.
        let requested = [category::MEDIA_TRANSPORT, 0];
        assert_eq!(
            rejection(local, &requested, true),
            CapabilityRejection::new(
                category::MEDIA_TRANSPORT,
                ProtocolError::InvalidCapabilities
            )
        );
    }

    #[test]
    fn resolves_the_exact_requested_configuration() {
        let expected = bt_classic_sbc::Config {
            frequency: bt_classic_sbc::SamplingFrequency::Hz48000,
            channel_mode: bt_classic_sbc::ChannelMode::Mono,
            blocks: bt_classic_sbc::Blocks::Eight,
            subbands: bt_classic_sbc::Subbands::Four,
            allocation: bt_classic_sbc::AllocationMethod::Snr,
            bitpool: 17,
        };
        let mut encoded = [0u8; MAX_SBC_CAPABILITIES_LEN];
        let len = encode_sbc_capabilities(
            &bt_classic_sbc::Capabilities::from_config(expected),
            false,
            &mut encoded,
        )
        .unwrap();
        let resolved = resolve_sbc_configuration(
            &bt_classic_sbc::Capabilities::a2dp_mandatory(),
            &encoded[..len],
            bt_classic_sbc::Preferences::default().bitpool,
        )
        .unwrap();
        assert_eq!(resolved, expected);

        // A peer-proposed bitpool range is resolved exactly in every other
        // field, and a policy outside the range falls back to the minimum.
        let params = sbc_params(
            bt_classic_sbc::SamplingFrequency::Hz48000,
            bt_classic_sbc::ChannelMode::Mono,
            bt_classic_sbc::Blocks::Eight,
            bt_classic_sbc::Subbands::Four,
            bt_classic_sbc::AllocationMethod::Snr,
            10,
            40,
        );
        let codec = sbc_codec(0, params);
        let (requested, len) = request_with_codec(&codec, false);
        let allowed = resolve_sbc_configuration(
            &bt_classic_sbc::Capabilities::a2dp_mandatory(),
            &requested[..len],
            bt_classic_sbc::BitpoolPolicy::Fixed(20),
        )
        .unwrap();
        assert_eq!(allowed.bitpool, 20);
        assert_eq!(allowed.frequency, expected.frequency);
        assert_eq!(allowed.channel_mode, expected.channel_mode);
        assert_eq!(allowed.blocks, expected.blocks);
        assert_eq!(allowed.subbands, expected.subbands);
        assert_eq!(allowed.allocation, expected.allocation);
        let fallback = resolve_sbc_configuration(
            &bt_classic_sbc::Capabilities::a2dp_mandatory(),
            &requested[..len],
            bt_classic_sbc::BitpoolPolicy::Fixed(50),
        )
        .unwrap();
        assert_eq!(fallback.bitpool, 10);
    }
}
