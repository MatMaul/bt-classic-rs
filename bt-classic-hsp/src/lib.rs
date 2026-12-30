//! Headset Profile 1.2.
//!
//! HSP uses RFCOMM for a small AT-command channel and SCO for mono speech
//! audio. It has two roles:
//!
//! - a **Headset** connects to the Audio Gateway's RFCOMM server channel found
//!   through SDP, sends `AT+CKPD` and `AT+VGS`/`AT+VGM`, and accepts the
//!   gateway's `RING`, `+VGS`, and `+VGM`;
//! - an **Audio Gateway** listens on an RFCOMM server channel, sends `RING`
//!   and `+VGS`/`+VGM`, responds to headset commands, and owns the SCO setup
//!   for an active call.
//!
//! # Driving the profile
//!
//! The application forwards core events with
//! [`HspFacade::handle_core_event`] and applies the returned [`HspAction`]
//! values to the core. The profile queues SDP, RFCOMM, and SCO operations in
//! the order they must be applied.
//!
//! Role-specific methods (`connect`, `listen`, `ring`, `answer`, `hang_up`, and
//! the gain setters) are inherent on [`HspHeadset`] and [`HspAudioGateway`].
//! Shared methods (`poll_action`, `poll_event`, `handle_core_event`,
//! `handle_timeout`, `next_deadline`, PCM access, and `disconnect`) live on the
//! [`HspFacade`] trait, which the application must import.
//!
//! PCM is 8 kHz, 8-bit mono. A Headset or Audio Gateway consumes captured
//! samples with [`HspFacade::write_pcm`] and reads received samples with
//! [`HspFacade::read_pcm`]. The controller performs CVSD coding; the profile
//! only buffers and paces the HCI payload.
//!
//! # Related crates
//!
//! HSP lives separately from HFP in its own crate. The two profiles are
//! independent and are composed by `bt-classic-stack` when an application wants
//! both.

#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]

#[cfg(test)]
extern crate std;

use bt_classic_core::{
    Event, HostOps, L2capAction, Listening, OwnerId, PendingActions, ProfileAction, Registrar,
    ScoParams, SecurityRequirements, Timeline,
};
pub use bt_classic_rfcomm::ServerChannel;
use bt_classic_rfcomm::{RfcommConfig, RfcommSession};
use bt_core::{ConnHandle, Error as CoreError, HostRejectReason, Instant, Status};

mod at;
mod audio_gateway;
mod core;
mod error;
mod headset;
pub mod sdp;
pub(crate) mod session;

pub use audio_gateway::{DefaultHspAudioGateway, HspAudioGateway};
pub use bt_classic_core::pcm::PcmBuffers;
#[doc(hidden)]
pub use bt_classic_core::sdp::ServiceRecord;
pub use bt_classic_core::{sdp_record, sdp_record_value};
pub use core::HspCore;
pub use error::Error;
pub use headset::{DefaultHspHeadset, HspHeadset};
pub use sdp::RecordInfo;

/// The bounded RFCOMM session used by the standalone HSP facades.
pub type Rfcomm = RfcommSession<8, 1024, 1024, 16>;

/// Recommended capacity of the caller-provided PCM rings, in samples.
///
/// The rings are bounded by the slices passed to the facade, so this is only a
/// suggested length: 1024 samples is 128 ms of 8 kHz audio.
pub const DEFAULT_PCM_SAMPLES: usize = 1024;

/// Default number of samples carried by one SCO packet.
///
/// Sixty samples are 7.5 ms at 8 kHz, which matches the common HV3 payload
/// size. The profile clamps this to the PCM ring and to the
/// `SCO_PACKET` capacity of the facade.
pub const DEFAULT_SCO_PACKET: usize = 60;

/// Default application event queue capacity.
pub const DEFAULT_MAX_EVENTS: usize = 16;

/// Capacity of the pending AT-response buffer.
pub const AT_TX_CAPACITY: usize = 128;

/// Number of pending SCO control actions.
pub(crate) const CONTROL_ACTIONS: usize = 4;

/// The local HSP role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum HspRole {
    /// Headset role.
    Headset,
    /// Audio Gateway role.
    AudioGateway,
}

/// The profile state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum HspState {
    /// No link or service connection is active.
    Idle,
    /// `connect` or `listen` was requested and the ACL handle is unknown.
    WaitingForLink,
    /// The link must satisfy the configured security policy first.
    WaitingForSecurity,
    /// SDP discovery is in progress.
    Discovering,
    /// The RFCOMM multiplexer and DLC are opening.
    Connecting,
    /// The Audio Gateway is waiting for an inbound RFCOMM connection.
    Listening,
    /// The RFCOMM AT channel is open.
    Connected,
    /// The RFCOMM AT channel and the SCO audio link are open.
    Audio,
    /// The profile is tearing down.
    Disconnecting,
}

/// HSP configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct HspConfig {
    /// RFCOMM multiplexer, frame, credit, and timer configuration.
    pub rfcomm: RfcommConfig,
    /// SCO/eSCO parameters used for outbound and accepted audio links.
    pub sco: ScoParams,
    /// Link security required before SDP or RFCOMM starts, and before an incoming
    /// audio link is accepted.
    pub security: Option<SecurityRequirements>,
    /// RFCOMM server channel advertised by an Audio Gateway.
    pub server_channel: ServerChannel,
    /// Initial local speaker gain (0 through 15).
    pub speaker_gain: u8,
    /// Initial local microphone gain (0 through 15).
    pub microphone_gain: u8,
    /// Accept inbound SCO/eSCO requests automatically.
    pub accept_sco: bool,
    /// Samples carried by one SCO packet. The profile clamps this to the
    /// facade's `SCO_PACKET` capacity.
    pub sco_packet_len: u16,
    /// Maximum SDP response size requested during discovery.
    pub sdp_max_bytes: u16,
}

impl Default for HspConfig {
    fn default() -> Self {
        Self {
            rfcomm: RfcommConfig::default(),
            sco: ScoParams::cvsd(),
            security: None,
            server_channel: ServerChannel::new(3).unwrap(),
            speaker_gain: 8,
            microphone_gain: 8,
            accept_sco: true,
            sco_packet_len: DEFAULT_SCO_PACKET as u16,
            sdp_max_bytes: 672,
        }
    }
}

impl HspConfig {
    /// Creates a Headset configuration.
    #[must_use]
    pub fn headset() -> Self {
        Self {
            rfcomm: RfcommConfig {
                auto_accept: false,
                ..RfcommConfig::default()
            },
            ..Self::default()
        }
    }

    /// Creates an Audio Gateway configuration on `server_channel`.
    #[must_use]
    pub fn audio_gateway(server_channel: ServerChannel) -> Self {
        Self {
            rfcomm: RfcommConfig {
                auto_accept: true,
                ..RfcommConfig::default()
            },
            server_channel,
            ..Self::default()
        }
    }

    /// Validates the configuration.
    pub fn validate(&self) -> Result<(), Error> {
        self.rfcomm.validate()?;
        if self.speaker_gain > 15
            || self.microphone_gain > 15
            || self.sco_packet_len == 0
            || self.sdp_max_bytes < 32
        {
            return Err(Error::InvalidParameter);
        }
        Ok(())
    }
}

/// An action the application must apply to the core stack.
///
/// [`L2cap`](Self::L2cap) carries the SDP and L2CAP operations, including the
/// RFCOMM multiplexer's frames.
///
/// [`SetupSco`](Self::SetupSco), [`AcceptSco`](Self::AcceptSco), and
/// [`RejectSco`](Self::RejectSco) carry the ACL connection handle.
/// [`SendSco`](Self::SendSco) and [`DisconnectSco`](Self::DisconnectSco) carry
/// the SCO/eSCO connection handle reported by [`bt_classic_core::Event::ScoConnected`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HspAction<'a> {
    /// Apply an SDP or L2CAP operation.
    L2cap(L2capAction<'a>),
    /// Set up a synchronous audio link on the ACL connection.
    SetupSco {
        /// ACL connection handle.
        handle: ConnHandle,
        /// SCO/eSCO parameters.
        params: ScoParams,
    },
    /// Accept an inbound synchronous connection request.
    AcceptSco {
        /// ACL connection handle.
        handle: ConnHandle,
        /// SCO/eSCO parameters.
        params: ScoParams,
    },
    /// Reject an inbound synchronous connection request.
    RejectSco {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Rejection status.
        reason: HostRejectReason,
    },
    /// Send one synchronous audio packet.
    ///
    /// The payload is removed from the transmit PCM ring when the action is
    /// produced. If the core rejects it (for example because the SCO transmit
    /// queue is full), the samples are lost; the application should drain
    /// `poll_sco` before asking the profile for another packet.
    SendSco {
        /// SCO/eSCO connection handle.
        handle: ConnHandle,
        /// Audio payload.
        data: &'a [u8],
    },
    /// Disconnect the synchronous audio link.
    DisconnectSco {
        /// SCO/eSCO connection handle.
        handle: ConnHandle,
    },
}

impl<'a> HspAction<'a> {
    /// Applies this action to the core stack.
    ///
    /// Operations that return `WouldBlock` are queued in `pending` and retried
    /// with [`PendingActions::retry`] on a later service pass. This covers SCO
    /// control (setup, accept, reject, disconnect) as well as L2CAP/SDP work and
    /// SCO sends. A `NotFound` from an SCO control operation means the peer's
    /// link is already gone and is treated as done; every other error is
    /// returned to the caller.
    pub fn apply<S: HostOps>(
        self,
        stack: &mut S,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), CoreError> {
        match self {
            Self::L2cap(action) => action.apply(stack, now, pending),
            Self::SetupSco { handle, params } => pending.sco.setup(stack, now, handle, params),
            Self::AcceptSco { handle, params } => pending.sco.accept(stack, now, handle, params),
            Self::RejectSco { handle, reason } => pending.sco.reject(stack, handle, reason),
            Self::SendSco { handle, data } => pending.sco.send(stack, handle, data),
            Self::DisconnectSco { handle } => pending.sco.disconnect(stack, handle),
        }
    }

    /// Applies this action on behalf of `owner`.
    pub fn apply_for<S: HostOps>(
        self,
        owner: OwnerId,
        stack: &mut S,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), CoreError> {
        match self {
            Self::L2cap(action) => action.apply_for(owner, stack, now, pending),
            other => other.apply(stack, now, pending),
        }
    }
}

impl ProfileAction for HspAction<'_> {
    fn apply<S: HostOps>(
        self,
        stack: &mut S,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), CoreError> {
        HspAction::apply(self, stack, now, pending)
    }

    fn apply_for<S: HostOps>(
        self,
        owner: OwnerId,
        stack: &mut S,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), CoreError> {
        HspAction::apply_for(self, owner, stack, now, pending)
    }
}

/// An application-visible HSP event.
///
/// Unless noted otherwise, `handle` is the ACL connection handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HspEvent {
    /// The RFCOMM AT channel is open.
    ServiceLevelConnection {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// The Audio Gateway sent `RING`.
    Ring {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// The Audio Gateway received `AT+CKPD`.
    ButtonPressed {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Key-press duration in milliseconds.
        duration: u8,
    },
    /// The peer requested a local gain change.
    Volume {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Requested speaker gain (0 through 15).
        speaker: u8,
        /// Requested microphone gain (0 through 15).
        microphone: u8,
    },
    /// The SCO/eSCO audio link is up.
    AudioConnected {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// The SCO/eSCO audio link is down.
    AudioDisconnected {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// The transmit PCM ring was empty when an audio packet was due.
    PcmUnderrun {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Missing samples.
        frames: usize,
    },
    /// PCM was dropped because a ring was full.
    PcmOverrun {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Dropped samples.
        frames: usize,
    },
    /// The link does not satisfy the configured security policy.
    SecurityRequired {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Missing requirements.
        requirements: SecurityRequirements,
    },
    /// The profile session ended.
    Disconnected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// HCI disconnect reason.
        reason: Status,
    },
    /// A recoverable or terminal profile error.
    Error(Error),
}

/// Common interface implemented by [`HspHeadset`] and [`HspAudioGateway`].
pub trait HspFacade {
    /// Returns the local role.
    fn role(&self) -> HspRole;

    /// Returns the configuration.
    fn config(&self) -> HspConfig;

    /// Returns the current state.
    fn state(&self) -> HspState;

    /// Returns the bound ACL connection handle.
    fn handle(&self) -> Option<ConnHandle>;

    /// Returns the open RFCOMM DLCI.
    fn dlci(&self) -> Option<u8>;

    /// Returns whether the RFCOMM AT channel is open.
    fn is_connected(&self) -> bool;

    /// Returns whether the SCO audio link is up.
    fn is_audio_active(&self) -> bool;

    /// Returns the local speaker gain.
    fn speaker_gain(&self) -> u8;

    /// Returns the local microphone gain.
    fn microphone_gain(&self) -> u8;

    /// Returns the most recent gain requested by the peer.
    fn peer_gains(&self) -> (u8, u8);

    /// Copies 8 kHz, 8-bit mono PCM samples into the transmit ring.
    ///
    /// Returns the number of samples accepted. The remainder is dropped and
    /// reported as [`HspEvent::PcmOverrun`].
    fn write_pcm(&mut self, samples: &[i8]) -> Result<usize, Error>;

    /// Reads received 8 kHz, 8-bit mono PCM samples.
    ///
    /// Returns the number of samples read. A short read while audio is active
    /// is reported as [`HspEvent::PcmUnderrun`].
    fn read_pcm(&mut self, out: &mut [i8]) -> usize;

    /// Returns the number of samples buffered for transmission.
    fn buffered_samples(&self) -> usize;

    /// Returns the next queued action.
    fn poll_action(&mut self) -> Option<HspAction<'_>>;

    /// Returns the next application event.
    fn poll_event(&mut self) -> Option<HspEvent>;

    /// Returns the number of events dropped because the queue was full.
    fn events_dropped(&self) -> u32;

    /// Returns the number of malformed AT lines observed.
    fn protocol_errors(&self) -> u32;

    /// Consumes one core event.
    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error>;

    /// Expires timers and retries deferred operations.
    fn handle_timeout(&mut self, now: Instant);

    /// Returns the next profile deadline.
    fn next_deadline(&self) -> Option<Instant>;

    /// Tears down the profile session.
    fn disconnect(&mut self, now: Instant) -> Result<(), Error>;

    /// Registers the RFCOMM PSM with the session's policy.
    ///
    /// This is not part of the object-safe surface: call it on the concrete
    /// facade before erasing it behind `dyn HspFacade`.
    fn register_psms(&self, stack: &mut impl HostOps, owner: OwnerId) -> Result<(), CoreError>
    where
        Self: Sized;
}

macro_rules! impl_hsp_facade {
    ($type:ident) => {
        impl<'a, const SCO_PACKET: usize, const EVENTS: usize> HspFacade
            for $type<'a, SCO_PACKET, EVENTS>
        {
            fn role(&self) -> HspRole {
                self.engine.role()
            }

            fn config(&self) -> HspConfig {
                self.engine.config()
            }

            fn state(&self) -> HspState {
                self.engine.state()
            }

            fn handle(&self) -> Option<ConnHandle> {
                self.engine.handle()
            }

            fn dlci(&self) -> Option<u8> {
                self.engine.dlci()
            }

            fn is_connected(&self) -> bool {
                self.engine.is_connected()
            }

            fn is_audio_active(&self) -> bool {
                self.engine.is_audio_active()
            }

            fn speaker_gain(&self) -> u8 {
                self.engine.speaker_gain()
            }

            fn microphone_gain(&self) -> u8 {
                self.engine.microphone_gain()
            }

            fn peer_gains(&self) -> (u8, u8) {
                self.engine.peer_gains()
            }

            fn write_pcm(&mut self, samples: &[i8]) -> Result<usize, Error> {
                self.engine.write_pcm(samples)
            }

            fn read_pcm(&mut self, out: &mut [i8]) -> usize {
                self.engine.read_pcm(out)
            }

            fn buffered_samples(&self) -> usize {
                self.engine.buffered_samples()
            }

            fn poll_action(&mut self) -> Option<HspAction<'_>> {
                self.engine.poll_action(&mut self.rfcomm)
            }

            fn poll_event(&mut self) -> Option<HspEvent> {
                self.engine.poll_event()
            }

            fn events_dropped(&self) -> u32 {
                self.engine.events_dropped()
            }

            fn protocol_errors(&self) -> u32 {
                self.engine.protocol_errors()
            }

            fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
                // The session is bound to one ACL link, so it needs the link
                // events as well.
                let result = self.rfcomm.handle_core_event(now, event);
                self.engine.drain_rfcomm(now, &mut self.rfcomm);
                if let Err(error) = result {
                    self.engine.emit_rfcomm_error(error);
                    return Err(Error::Rfcomm(error));
                }
                self.engine
                    .handle_core_event(now, event, &mut self.rfcomm)?;
                self.engine.flush_at(&mut self.rfcomm);
                Ok(())
            }

            fn handle_timeout(&mut self, now: Instant) {
                self.rfcomm.handle_timeout(now);
                self.engine.drain_rfcomm(now, &mut self.rfcomm);
                self.engine.flush_at(&mut self.rfcomm);
                self.engine.handle_timeout(now);
            }

            fn next_deadline(&self) -> Option<Instant> {
                let mut deadline = self.rfcomm.next_deadline();
                if let Some(profile) = self.engine.next_deadline() {
                    deadline = Some(match deadline {
                        Some(current) if Instant::reached(profile, current) => current,
                        _ => profile,
                    });
                }
                deadline
            }

            fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
                self.engine.disconnect(now, &mut self.rfcomm)
            }

            fn register_psms(
                &self,
                stack: &mut impl HostOps,
                owner: OwnerId,
            ) -> Result<(), CoreError> {
                self.rfcomm.register_psms(stack, owner)
            }
        }

        impl<'a, const SCO_PACKET: usize, const EVENTS: usize> bt_classic_core::ActionSource
            for $type<'a, SCO_PACKET, EVENTS>
        {
            type Action<'b>
                = HspAction<'b>
            where
                Self: 'b;

            fn poll_action(&mut self) -> Option<HspAction<'_>> {
                <Self as HspFacade>::poll_action(self)
            }
        }

        impl<'a, const SCO_PACKET: usize, const EVENTS: usize> bt_classic_core::CoreEventHandler
            for $type<'a, SCO_PACKET, EVENTS>
        {
            type Error = Error;

            fn handle_core_event(
                &mut self,
                now: Instant,
                event: &Event<'_>,
            ) -> Result<(), Self::Error> {
                <Self as HspFacade>::handle_core_event(self, now, event)
            }
        }

        impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Registrar
            for $type<'a, SCO_PACKET, EVENTS>
        {
            fn register<S: HostOps>(&self, stack: &mut S, owner: OwnerId) -> Result<(), Error> {
                self.rfcomm.register_psms(stack, owner).map_err(Error::Core)
            }
        }

        impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Timeline
            for $type<'a, SCO_PACKET, EVENTS>
        {
            fn handle_timeout(&mut self, now: Instant) {
                <Self as HspFacade>::handle_timeout(self, now);
            }

            fn next_deadline(&self) -> Option<Instant> {
                <Self as HspFacade>::next_deadline(self)
            }
        }

        impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Listening
            for $type<'a, SCO_PACKET, EVENTS>
        {
            fn listen(&mut self, now: Instant) -> Result<(), Error> {
                $type::listen(self, now)
            }

            fn is_listening(&self) -> bool {
                self.engine.is_listening()
            }
        }
    };
}

impl_hsp_facade!(HspHeadset);
impl_hsp_facade!(HspAudioGateway);
