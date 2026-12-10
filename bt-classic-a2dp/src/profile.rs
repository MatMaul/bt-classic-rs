//! Shared A2DP profile types and SDP discovery state.
//!
//! The source and sink facades are sans-IO: they consume core
//! [`Event`] values and emit [`L2capAction`] values that
//! the application applies to the core `Host`.

use bt_classic_core::{
    ChannelId, ConnHandle, Event, L2capAction, L2capEvent, OwnerId, SdpEvent, SecurityRequirements,
    Status,
    sdp::{Discovery as CoreDiscovery, DiscoveryAction, DiscoveryError, well_known},
};

use crate::avdtp::signal::category;
use crate::error::Error;
use crate::sdp::{self, RecordInfo};

/// Maximum number of queued application events.
pub const MAX_EVENTS: usize = 16;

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
    /// A busy media channel is reported as [`bt_classic_core::Error::WouldBlock`]
    /// and the packet is dropped. Unlike [`L2capAction::Send`], it is not queued
    /// for a retry: a late media packet is worse than a lost one, and the sink
    /// conceals the gap. Convert with `L2capAction::from(media)` when the retry
    /// queue is wanted instead.
    pub fn apply(
        &self,
        stack: &mut impl bt_classic_core::HostOps,
    ) -> Result<(), bt_classic_core::Error> {
        self.apply_for(OwnerId::UNOWNED, stack)
    }

    /// Sends this packet on behalf of `owner`.
    ///
    /// The media channel must belong to `owner`; a channel owned by another
    /// facade is rejected with [`bt_classic_core::Error::NotOwner`].
    pub fn apply_for(
        &self,
        owner: OwnerId,
        stack: &mut impl bt_classic_core::HostOps,
    ) -> Result<(), bt_classic_core::Error> {
        match stack.l2cap_owner(self.cid) {
            Some(channel_owner) if channel_owner == owner => stack.l2cap_send(self.cid, self.data),
            Some(_) => Err(bt_classic_core::Error::NotOwner),
            None => Err(bt_classic_core::Error::NotFound),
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

    /// Returns the SDP channel, once open.
    pub(crate) const fn cid(&self) -> Option<ChannelId> {
        self.inner.cid()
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
                L2capEvent::Closed { cid, .. } => {
                    self.inner.on_channel_closed(cid)?;
                    Ok(None)
                }
                _ => Ok(None),
            };
        }
        let Some(sdp) = event.sdp() else {
            return Ok(None);
        };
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
            SdpEvent::Complete { handle, .. } => {
                if !self.is_active() {
                    return Ok(None);
                }
                self.inner
                    .on_complete(handle)
                    .map(Some)
                    .map_err(Error::from)
            }
            SdpEvent::More { handle } => {
                self.inner.on_more(handle);
                Ok(None)
            }
            SdpEvent::Error { handle, error } => {
                if !self.is_active() {
                    return Ok(None);
                }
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
            addr: bt_classic_core::BdAddr::NULL,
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
            encrypted: true,
            encryption: EncryptionEnabled::OnAesCcm,
            key_size: 16,
            ..SecurityState::NONE
        };
        let changed = Event::EncryptionChanged {
            handle: HANDLE,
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
}
