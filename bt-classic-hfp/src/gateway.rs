//! A combined HFP and HSP Audio Gateway.
//!
//! Both Audio Gateway profiles normally share one RFCOMM multiplexer: RFCOMM
//! has a single L2CAP PSM (`0x0003`) and demultiplexes services by server
//! channel. [`AudioGateway`] therefore owns one
//! [`bt_classic_rfcomm::RfcommSession`] plus an HFP
//! engine and an HSP engine, registers one server channel per profile, and
//! routes each inbound DLC to the engine that advertised it.
//!
//! The two profiles must use different server channels; the SDP records must
//! advertise those same channels. A device that supports both profiles picks
//! the channel from the record it uses, so no RFCOMM payload inspection is
//! needed.
//!
//! [`GatewayCore`] is the same state machine without an owned session. A
//! composed application (such as `bt-classic-stack`) owns one
//! [`bt_classic_rfcomm::RfcommSession`] and passes it to `GatewayCore` so HFP,
//! HSP, SPP, and the OBEX profiles share one multiplexer.

use bt_classic_core::{debug, info, warn};

use bt_classic_core::Error as CoreError;
use bt_classic_core::collections::Deque;
use bt_classic_core::{
    BdAddr, ConnHandle, CoreEventHandler, Event, Instant, OwnerId, PendingActions, Profile,
    ProfileAction, StackOps, Status,
};
use bt_classic_rfcomm::{MAX_DATA_EVENT, RfcommEvent};

use crate::error::Error;
use crate::hfp::PhoneNumber;
use crate::hfp::session::{Engine as HfpEngine, Rfcomm};
use crate::hfp::{
    AudioCodec, CallState, HfpAction, HfpConfig, HfpEvent, HfpRole, HfpState, Indicators,
};
use crate::hsp::session::Engine as HspEngine;
use crate::hsp::{HspAction, HspConfig, HspEvent, HspRole, HspState};
use bt_classic_core::pcm::PcmBuffers;

/// The profile that owns an RFCOMM service or an active session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum AudioProfile {
    /// Hands-Free Profile (Audio Gateway role).
    Hfp,
    /// Headset Profile (Audio Gateway role).
    Hsp,
}

/// An application-visible event from the combined Audio Gateway.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AudioGatewayEvent {
    /// The HFP engine produced an event.
    Hfp(HfpEvent),
    /// The HSP engine produced an event.
    Hsp(HspEvent),
    /// The shared RFCOMM session rejected an operation.
    Error(Error),
}

/// An action produced by the combined Audio Gateway.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AudioGatewayAction<'a> {
    /// An HFP action.
    Hfp(HfpAction<'a>),
    /// An HSP action.
    Hsp(HspAction<'a>),
}

impl AudioGatewayAction<'_> {
    /// Applies this action to the core stack.
    ///
    /// Operations that return `WouldBlock` are queued in `pending` and retried
    /// with [`PendingActions::retry`] on a later service pass. This covers SCO
    /// control (setup, accept, reject, disconnect) as well as L2CAP/SDP work and
    /// SCO sends. A `NotFound` from an SCO control operation means the peer's
    /// link is already gone and is treated as done; every other error is
    /// returned to the caller.
    pub fn apply<S: StackOps>(
        self,
        stack: &mut S,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), CoreError> {
        match self {
            Self::Hfp(action) => action.apply(stack, now, pending),
            Self::Hsp(action) => action.apply(stack, now, pending),
        }
    }

    /// Applies this action on behalf of `owner`.
    pub fn apply_for<S: StackOps>(
        self,
        owner: OwnerId,
        stack: &mut S,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), CoreError> {
        match self {
            Self::Hfp(action) => action.apply_for(owner, stack, now, pending),
            Self::Hsp(action) => action.apply_for(owner, stack, now, pending),
        }
    }
}

impl ProfileAction for AudioGatewayAction<'_> {
    fn apply<S: StackOps>(
        self,
        stack: &mut S,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), CoreError> {
        AudioGatewayAction::apply(self, stack, now, pending)
    }

    fn apply_for<S: StackOps>(
        self,
        owner: OwnerId,
        stack: &mut S,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), CoreError> {
        AudioGatewayAction::apply_for(self, owner, stack, now, pending)
    }
}

/// A combined HFP and HSP Audio Gateway over one RFCOMM multiplexer.
///
/// This type always contains both engines and one shared session, so use the
/// standalone [`HfpAudioGateway`](crate::HfpAudioGateway) or
/// [`HspAudioGateway`](crate::HspAudioGateway) when only one profile is needed.
/// [`AudioGateway::listen_for`] selects a profile at runtime; it does not remove
/// the other engine's state.
///
/// Use [`Self::hfp`] and [`Self::hsp`] for profile-specific state, control, and
/// PCM. The gateway itself keeps the shared session, event loop, action loop,
/// and timers.
///
/// Both profiles borrow their PCM rings from the caller: HFP takes
/// `PcmBuffers<'_, i16>` and HSP takes `PcmBuffers<'_, u8>`. `SCO_PACKET` bounds
/// the largest audio packet a profile can return, and `EVENT_COUNT` bounds each
/// profile's event queue and the gateway's own pushed events.
/// The session-less HFP and HSP Audio Gateway core.
///
/// [`AudioGateway`] wraps this type with an owned RFCOMM session for the
/// common single-profile-per-stack case. Composed applications (such as
/// `bt-classic-stack`) own one shared
/// [`bt_classic_rfcomm::RfcommSession`] and pass it to every method that needs
/// it, so the same multiplexer serves HFP, HSP, SPP, and the OBEX profiles.
///
/// Both profiles borrow their PCM rings from the caller: HFP takes
/// `PcmBuffers<'_, i16>` and HSP takes `PcmBuffers<'_, u8>`. `SCO_PACKET` bounds
/// the largest audio packet a profile can return, and `EVENT_COUNT` bounds each
/// profile's event queue and the gateway's own pushed events.
pub struct GatewayCore<
    'a,
    const SCO_PACKET: usize = { crate::hsp::DEFAULT_SCO_PACKET },
    const EVENT_COUNT: usize = { crate::hsp::DEFAULT_MAX_EVENTS },
> {
    hfp: HfpEngine<'a, SCO_PACKET, EVENT_COUNT>,
    hsp: HspEngine<'a, SCO_PACKET, EVENT_COUNT>,
    hfp_channel: u8,
    hsp_channel: u8,
    hfp_enabled: bool,
    hsp_enabled: bool,
    hfp_dlci: Option<u8>,
    hsp_dlci: Option<u8>,
    active: Option<AudioProfile>,
    events: Deque<AudioGatewayEvent, EVENT_COUNT>,
}

/// A typed view into the HFP engine of a combined [`AudioGateway`].
///
/// The view exposes the engine's profile-specific state, control, and PCM
/// without an [`AudioProfile`] argument, so calls cannot be made on the wrong
/// profile. Session operations (`poll_action`, `poll_event`,
/// `handle_core_event`, `handle_timeout`, `disconnect`) stay on
/// [`AudioGateway`] because they use the shared RFCOMM session.
pub struct HfpView<'g, 'a, const SCO_PACKET: usize, const EVENT_COUNT: usize> {
    engine: &'g mut HfpEngine<'a, SCO_PACKET, EVENT_COUNT>,
}

/// A typed view into the HSP engine of a combined [`AudioGateway`].
///
/// HSP is narrowband, so its view has only the 8-bit PCM accessors. Session
/// operations stay on [`AudioGateway`].
pub struct HspView<'g, 'a, const SCO_PACKET: usize, const EVENT_COUNT: usize> {
    engine: &'g mut HspEngine<'a, SCO_PACKET, EVENT_COUNT>,
}

/// The default HFP view capacities.
pub type DefaultHfpView<'g, 'a> =
    HfpView<'g, 'a, { crate::hsp::DEFAULT_SCO_PACKET }, { crate::hsp::DEFAULT_MAX_EVENTS }>;

/// The default HSP view capacities.
pub type DefaultHspView<'g, 'a> =
    HspView<'g, 'a, { crate::hsp::DEFAULT_SCO_PACKET }, { crate::hsp::DEFAULT_MAX_EVENTS }>;

impl<'a, const SCO_PACKET: usize, const EVENT_COUNT: usize>
    GatewayCore<'a, SCO_PACKET, EVENT_COUNT>
{
    /// Creates an Audio Gateway core sharing no RFCOMM session.
    ///
    /// `hfp` and `hsp` must advertise different RFCOMM server channels. Each
    /// profile borrows its own PCM buffers, so the caller can place the HFP and
    /// HSP rings in different memory regions. Use [`AudioGateway::new`] when
    /// the facade should own its own multiplexer.
    pub fn new(
        hfp: HfpConfig,
        hsp: HspConfig,
        hfp_pcm: PcmBuffers<'a, i16>,
        hsp_pcm: PcmBuffers<'a, u8>,
    ) -> Result<Self, Error> {
        if hfp.server_channel == hsp.server_channel {
            return Err(Error::InvalidParameter);
        }
        let hfp_channel = hfp.server_channel;
        let hsp_channel = hsp.server_channel;
        Ok(Self {
            hfp: HfpEngine::new(HfpRole::AudioGateway, hfp, hfp_pcm)?,
            hsp: HspEngine::new(HspRole::AudioGateway, hsp, hsp_pcm)?,
            hfp_channel,
            hsp_channel,
            hfp_enabled: false,
            hsp_enabled: false,
            hfp_dlci: None,
            hsp_dlci: None,
            active: None,
            events: Deque::new(),
        })
    }

    /// Enables both profiles and registers their server channels.
    pub fn listen(&mut self, now: Instant, rfcomm: &mut Rfcomm) -> Result<(), Error> {
        self.hfp.listen(now, rfcomm)?;
        self.hsp.listen(now, rfcomm)?;
        self.hfp_enabled = true;
        self.hsp_enabled = true;
        Ok(())
    }

    /// Enables one profile and registers its server channel.
    ///
    /// The other engine remains constructed (and keeps receiving link events);
    /// this selects the runtime role, it does not save memory. Use the
    /// standalone facade for a one-profile build.
    pub fn listen_for(
        &mut self,
        now: Instant,
        profile: AudioProfile,
        rfcomm: &mut Rfcomm,
    ) -> Result<(), Error> {
        match profile {
            AudioProfile::Hfp => {
                self.hfp.listen(now, rfcomm)?;
                self.hfp_enabled = true;
                Ok(())
            }
            AudioProfile::Hsp => {
                self.hsp.listen(now, rfcomm)?;
                self.hsp_enabled = true;
                Ok(())
            }
        }
    }

    /// Initiates the HFP service-level connection to the Hands-Free at `addr`.
    ///
    /// The peer's Hands-Free record is discovered through SDP and its RFCOMM
    /// server channel is opened from our side. A headset that opens the SLC
    /// itself is still served through [`Self::listen`] or
    /// [`Self::listen_for`]. Requires HFP to be enabled.
    pub fn connect_hfp(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        if !self.hfp_enabled {
            return Err(Error::UnexpectedState);
        }
        self.hfp.connect(now, addr)
    }

    /// Initiates the HSP service-level connection to the headset at `addr`.
    ///
    /// Requires HSP to be enabled.
    pub fn connect_hsp(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        if !self.hsp_enabled {
            return Err(Error::UnexpectedState);
        }
        self.hsp.connect(now, addr)
    }

    /// Returns the profile currently serving the ACL link, if any.
    pub const fn active_profile(&self) -> Option<AudioProfile> {
        self.active
    }

    /// Returns the RFCOMM server channel advertised for `profile`.
    #[must_use]
    pub const fn server_channel(&self, profile: AudioProfile) -> u8 {
        match profile {
            AudioProfile::Hfp => self.hfp_channel,
            AudioProfile::Hsp => self.hsp_channel,
        }
    }

    /// Returns the open DLCI for each profile, when one is open.
    #[must_use]
    pub const fn dlci_mapping(&self) -> (Option<u8>, Option<u8>) {
        (self.hfp_dlci, self.hsp_dlci)
    }

    /// Returns whether `profile` is enabled for inbound sessions.
    #[must_use]
    pub const fn is_enabled(&self, profile: AudioProfile) -> bool {
        match profile {
            AudioProfile::Hfp => self.hfp_enabled,
            AudioProfile::Hsp => self.hsp_enabled,
        }
    }

    /// Clears both per-profile DLCI mappings without touching the session.
    pub fn clear_dlcis(&mut self) {
        self.hfp_dlci = None;
        self.hsp_dlci = None;
        self.active = None;
    }

    /// Returns whether either profile is enabled.
    #[must_use]
    pub const fn is_listening(&self) -> bool {
        self.hfp_enabled || self.hsp_enabled
    }

    /// Consumes one core event.
    ///
    /// The caller owns the shared RFCOMM session and forwards the core events
    /// that the session needs to it directly. This method delivers the link,
    /// SCO, and SDP events to the engines. SCO events go only to the active
    /// profile because the core has a single synchronous link per ACL
    /// connection.
    pub fn handle_core_event(
        &mut self,
        now: Instant,
        event: &Event<'_>,
        rfcomm: &mut Rfcomm,
    ) -> Result<(), Error> {
        if is_sco_event(event) {
            return match self.active {
                Some(AudioProfile::Hfp) => self.hfp.handle_core_event(now, event, rfcomm),
                Some(AudioProfile::Hsp) => self.hsp.handle_core_event(now, event, rfcomm),
                None => {
                    debug!("hfp", "sco event dropped", text("no active profile"));
                    Ok(())
                }
            };
        }

        // Forward every link event to both engines. Besides the connection
        // lifecycle, this carries `AuthenticationComplete` and
        // `EncryptionChanged`, whose security state is what the profiles gate
        // their service connections on. Dropping those leaves an engine with
        // `SecurityState::NONE` forever, so a profile configured to require an
        // authenticated link waits in `WaitingForSecurity` and never starts
        // SDP.
        let profile_event =
            event.link().is_some() || event.l2cap().is_some() || event.sdp().is_some();
        if profile_event {
            self.hfp.handle_core_event(now, event, rfcomm)?;
            self.hsp.handle_core_event(now, event, rfcomm)?;
            self.hfp.flush_at(rfcomm);
            self.hsp.flush_at(rfcomm);
        }
        Ok(())
    }

    /// Routes one RFCOMM event from the shared session to the owning profile.
    ///
    /// The caller must drain the shared session and pass every
    /// [`RfcommEvent`] here. Events for channels this gateway did not advertise
    /// are ignored, so an enclosing stack can also broadcast them. Inbound DLCs
    /// are resolved with [`Self::claim_incoming`] and accepted or rejected by
    /// the caller, which avoids a conflicting mutable borrow of the session.
    pub fn handle_rfcomm_event(&mut self, now: Instant, event: &RfcommEvent<'_>) {
        let mut data = [0u8; MAX_DATA_EVENT];
        match RfcommStep::from_event(*event, &mut data) {
            RfcommStep::None => {}
            RfcommStep::Incoming => {}
            RfcommStep::Opened { handle, dlci } => self.on_opened(now, handle, dlci),
            RfcommStep::Data { handle, dlci, len } => self.on_data(now, handle, dlci, &data[..len]),
            RfcommStep::Closed {
                handle,
                dlci,
                reason,
            } => self.on_closed(now, handle, dlci, reason),
            RfcommStep::Error(error) => self.on_rfcomm_error(error),
        }
    }

    /// Returns the next queued action from either profile.
    ///
    /// HFP is asked first, then HSP, so the profile that produced the action is
    /// already identified by the returned variant.
    pub fn poll_action<'b>(&'b mut self, rfcomm: &'b mut Rfcomm) -> Option<AudioGatewayAction<'b>> {
        // Pick one engine first, then borrow the shared session exactly once.
        // Polling HFP and falling back to HSP in the same expression would
        // require two overlapping mutable borrows of `rfcomm`.
        if self.hfp.has_action(rfcomm) {
            return self.hfp.poll_action(rfcomm).map(AudioGatewayAction::Hfp);
        }
        if self.hsp.has_action(rfcomm) {
            return self.hsp.poll_action(rfcomm).map(AudioGatewayAction::Hsp);
        }
        None
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<AudioGatewayEvent> {
        if let Some(event) = self.events.pop_front() {
            return Some(event);
        }
        if let Some(event) = self.hfp.poll_event() {
            return Some(AudioGatewayEvent::Hfp(event));
        }
        self.hsp.poll_event().map(AudioGatewayEvent::Hsp)
    }

    /// Flushes queued AT lines into `rfcomm` without advancing the session.
    ///
    /// Profile control methods queue lines; a composed application calls this
    /// before polling the shared session so new output reaches the DLC.
    pub fn flush(&mut self, rfcomm: &mut Rfcomm) {
        self.hfp.flush_at(rfcomm);
        self.hsp.flush_at(rfcomm);
    }

    /// Expires the profile timers and flushes pending AT lines into `rfcomm`.
    ///
    /// The caller advances the shared session itself.
    pub fn handle_timeout(&mut self, now: Instant, rfcomm: &mut Rfcomm) {
        self.hfp.flush_at(rfcomm);
        self.hsp.flush_at(rfcomm);
        self.hfp.handle_timeout(now);
        self.hsp.handle_timeout(now);
    }

    /// Returns the earliest deadline of either profile.
    ///
    /// The shared session's deadline is owned by the caller.
    pub fn next_deadline(&self) -> Option<Instant> {
        let mut deadline = None;
        for candidate in [self.hfp.next_deadline(), self.hsp.next_deadline()]
            .into_iter()
            .flatten()
        {
            deadline = Some(match deadline {
                Some(current) if Instant::reached(candidate, current) => current,
                _ => candidate,
            });
        }
        deadline
    }

    /// Tears down the shared multiplexer and clears the per-profile DLCI map.
    ///
    /// The caller drains the resulting session events and routes them back
    /// through [`Self::handle_rfcomm_event`].
    pub fn disconnect(&mut self, now: Instant, rfcomm: &mut Rfcomm) -> Result<(), Error> {
        let result = rfcomm.disconnect(now);
        self.hfp_dlci = None;
        self.hsp_dlci = None;
        self.active = None;
        match result {
            Ok(()) => Ok(()),
            Err(bt_classic_rfcomm::Error::UnexpectedState)
            | Err(bt_classic_rfcomm::Error::NotFound) => Ok(()),
            Err(error) => Err(Error::Rfcomm(error)),
        }
    }

    // ---- typed profile access -------------------------------------------

    /// Returns a typed view of the HFP engine.
    ///
    /// The view borrows the gateway for its lifetime, so drop it before calling
    /// a session operation or [`Self::hsp`].
    #[must_use]
    pub fn hfp(&mut self) -> HfpView<'_, 'a, SCO_PACKET, EVENT_COUNT> {
        HfpView {
            engine: &mut self.hfp,
        }
    }

    /// Returns a typed view of the HSP engine.
    ///
    /// The view borrows the gateway for its lifetime, so drop it before calling
    /// a session operation or [`Self::hfp`].
    #[must_use]
    pub fn hsp(&mut self) -> HspView<'_, 'a, SCO_PACKET, EVENT_COUNT> {
        HspView {
            engine: &mut self.hsp,
        }
    }

    /// Returns typed views of both engines.
    ///
    /// Use this when one service pass needs both profiles: the separate
    /// [`Self::hfp`] and [`Self::hsp`] accessors borrow the gateway for the
    /// whole view lifetime and cannot be held together.
    #[must_use]
    pub fn split(
        &mut self,
    ) -> (
        HfpView<'_, 'a, SCO_PACKET, EVENT_COUNT>,
        HspView<'_, 'a, SCO_PACKET, EVENT_COUNT>,
    ) {
        (
            HfpView {
                engine: &mut self.hfp,
            },
            HspView {
                engine: &mut self.hsp,
            },
        )
    }

    // ---- internals ------------------------------------------------------

    fn push_error(&mut self, error: Error) {
        let _ = self.events.push_back(AudioGatewayEvent::Error(error));
    }

    /// Claims an inbound DLC for the profile that advertised `server_channel`.
    ///
    /// Returns `true` and records the DLCI when the channel belongs to an
    /// enabled profile. The caller accepts the DLC through the shared session;
    /// a `false` result means the DLC must be rejected.
    pub fn claim_incoming(&mut self, dlci: u8, server_channel: u8) -> bool {
        let profile = if server_channel == self.hfp_channel && self.hfp_enabled {
            Some(AudioProfile::Hfp)
        } else if server_channel == self.hsp_channel && self.hsp_enabled {
            Some(AudioProfile::Hsp)
        } else {
            None
        };

        match profile {
            Some(AudioProfile::Hfp) => {
                debug!(
                    "hfp",
                    "dlc routed",
                    u8("server_channel", server_channel),
                    u8("dlci", dlci),
                    text("hfp")
                );
            }
            Some(AudioProfile::Hsp) => {
                debug!(
                    "hsp",
                    "dlc routed",
                    u8("server_channel", server_channel),
                    u8("dlci", dlci),
                    text("hsp")
                );
            }
            None => {
                warn!(
                    "hfp",
                    "dlc rejected",
                    u8("server_channel", server_channel),
                    u8("dlci", dlci),
                    text("no enabled profile")
                );
            }
        }

        match profile {
            Some(AudioProfile::Hfp) => {
                self.hfp_dlci = Some(dlci);
                true
            }
            Some(AudioProfile::Hsp) => {
                self.hsp_dlci = Some(dlci);
                true
            }
            None => false,
        }
    }

    fn on_opened(&mut self, now: Instant, handle: ConnHandle, dlci: u8) {
        debug!("hfp", "dlc opened", |line| {
            line.u8("dlci", dlci);
            line.text(if self.hfp_dlci == Some(dlci) {
                "hfp"
            } else if self.hsp_dlci == Some(dlci) {
                "hsp"
            } else {
                "locally initiated"
            });
        });
        if self.hfp_dlci == Some(dlci) {
            if self.active.is_none() {
                self.active = Some(AudioProfile::Hfp);
            }
            self.hfp
                .handle_rfcomm_event(now, RfcommEvent::ChannelOpened { handle, dlci });
        } else if self.hsp_dlci == Some(dlci) {
            if self.active.is_none() {
                self.active = Some(AudioProfile::Hsp);
            }
            self.hsp
                .handle_rfcomm_event(now, RfcommEvent::ChannelOpened { handle, dlci });
        } else if self.hfp_dlci.is_none() && self.hfp.state() == HfpState::Connecting {
            // An Audio-Gateway-initiated DLC has no `Incoming` event, so route
            // it to the engine that opened it.
            self.hfp_dlci = Some(dlci);
            if self.active.is_none() {
                self.active = Some(AudioProfile::Hfp);
            }
            self.hfp
                .handle_rfcomm_event(now, RfcommEvent::ChannelOpened { handle, dlci });
        } else if self.hsp_dlci.is_none() && self.hsp.state() == HspState::Connecting {
            self.hsp_dlci = Some(dlci);
            if self.active.is_none() {
                self.active = Some(AudioProfile::Hsp);
            }
            self.hsp
                .handle_rfcomm_event(now, RfcommEvent::ChannelOpened { handle, dlci });
        }
    }

    fn on_data(&mut self, now: Instant, handle: ConnHandle, dlci: u8, data: &[u8]) {
        if self.hfp_dlci == Some(dlci) {
            self.hfp
                .handle_rfcomm_event(now, RfcommEvent::Data { handle, dlci, data });
        } else if self.hsp_dlci == Some(dlci) {
            self.hsp
                .handle_rfcomm_event(now, RfcommEvent::Data { handle, dlci, data });
        }
    }

    fn on_closed(&mut self, now: Instant, handle: ConnHandle, dlci: u8, reason: Status) {
        if dlci == 0 {
            info!(
                "hfp",
                "link teardown",
                u16("handle", handle.raw()),
                u8("reason", reason.raw())
            );
            self.hfp.handle_rfcomm_event(
                now,
                RfcommEvent::Closed {
                    handle,
                    dlci,
                    reason,
                },
            );
            self.hsp.handle_rfcomm_event(
                now,
                RfcommEvent::Closed {
                    handle,
                    dlci,
                    reason,
                },
            );
            self.hfp_dlci = None;
            self.hsp_dlci = None;
            self.active = None;
            return;
        }

        if self.hfp_dlci == Some(dlci) {
            self.hfp.handle_rfcomm_event(
                now,
                RfcommEvent::Closed {
                    handle,
                    dlci,
                    reason,
                },
            );
            self.hfp_dlci = None;
            if self.active == Some(AudioProfile::Hfp) {
                self.active = self.hsp_dlci.map(|_| AudioProfile::Hsp);
            }
        } else if self.hsp_dlci == Some(dlci) {
            self.hsp.handle_rfcomm_event(
                now,
                RfcommEvent::Closed {
                    handle,
                    dlci,
                    reason,
                },
            );
            self.hsp_dlci = None;
            if self.active == Some(AudioProfile::Hsp) {
                self.active = self.hfp_dlci.map(|_| AudioProfile::Hfp);
            }
        }
    }

    fn on_rfcomm_error(&mut self, error: bt_classic_rfcomm::Error) {
        warn!("hfp", "rfcomm error", |line| {
            line.text(match self.active {
                Some(AudioProfile::Hfp) => "routing to hfp",
                Some(AudioProfile::Hsp) => "routing to hsp",
                None => "no active profile",
            });
        });
        match self.active {
            Some(AudioProfile::Hfp) => self.hfp.emit_rfcomm_error(error),
            Some(AudioProfile::Hsp) => self.hsp.emit_rfcomm_error(error),
            None => self.push_error(Error::Rfcomm(error)),
        }
    }
}

/// A combined HFP and HSP Audio Gateway that owns one RFCOMM multiplexer.
///
/// This is [`GatewayCore`] plus a session for the common case where one facade
/// owns the whole RFCOMM link. Composed applications (such as
/// `bt-classic-stack`) use [`GatewayCore`] and supply the shared session
/// themselves.
pub struct AudioGateway<
    'a,
    const SCO_PACKET: usize = { crate::hsp::DEFAULT_SCO_PACKET },
    const EVENT_COUNT: usize = { crate::hsp::DEFAULT_MAX_EVENTS },
> {
    core: GatewayCore<'a, SCO_PACKET, EVENT_COUNT>,
    rfcomm: Rfcomm,
}

impl<'a, const SCO_PACKET: usize, const EVENT_COUNT: usize>
    AudioGateway<'a, SCO_PACKET, EVENT_COUNT>
{
    /// Creates an Audio Gateway that owns one RFCOMM session.
    ///
    /// `hfp` and `hsp` must advertise different RFCOMM server channels. Each
    /// profile borrows its own PCM buffers, so the caller can place the HFP and
    /// HSP rings in different memory regions.
    pub fn new(
        hfp: HfpConfig,
        hsp: HspConfig,
        hfp_pcm: PcmBuffers<'a, i16>,
        hsp_pcm: PcmBuffers<'a, u8>,
    ) -> Result<Self, Error> {
        if hfp.server_channel == hsp.server_channel {
            return Err(Error::InvalidParameter);
        }
        // The shared session uses the HFP RFCOMM configuration: it has the
        // larger frame size, which also carries HSP's shorter AT lines. The
        // gateway accepts inbound DLCs itself so it can route them by server
        // channel, so the session must not auto-accept.
        let mut hfp = hfp;
        hfp.rfcomm.auto_accept = false;
        let rfcomm = Rfcomm::new(hfp.rfcomm)?;
        let core = GatewayCore::new(hfp, hsp, hfp_pcm, hsp_pcm)?;
        Ok(Self { core, rfcomm })
    }

    /// Registers the RFCOMM PSM with the shared session's policy.
    pub fn register_psms(&self, stack: &mut impl StackOps) -> Result<(), CoreError> {
        self.rfcomm.register_psms(stack)
    }

    /// Enables both profiles and registers their server channels.
    pub fn listen(&mut self, now: Instant) -> Result<(), Error> {
        self.core.listen(now, &mut self.rfcomm)
    }

    /// Enables one profile and registers its server channel.
    pub fn listen_for(&mut self, now: Instant, profile: AudioProfile) -> Result<(), Error> {
        self.core.listen_for(now, profile, &mut self.rfcomm)
    }

    /// Initiates the HFP service-level connection to the Hands-Free at `addr`.
    pub fn connect_hfp(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        self.core.connect_hfp(now, addr)
    }

    /// Initiates the HSP service-level connection to the headset at `addr`.
    pub fn connect_hsp(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        self.core.connect_hsp(now, addr)
    }

    /// Returns the profile currently serving the ACL link, if any.
    #[must_use]
    pub const fn active_profile(&self) -> Option<AudioProfile> {
        self.core.active_profile()
    }

    /// Returns the RFCOMM server channel advertised for `profile`.
    #[must_use]
    pub const fn server_channel(&self, profile: AudioProfile) -> u8 {
        self.core.server_channel(profile)
    }

    /// Returns the open DLCI for each profile, when one is open.
    #[must_use]
    pub const fn dlci_mapping(&self) -> (Option<u8>, Option<u8>) {
        self.core.dlci_mapping()
    }

    /// Returns whether `profile` is enabled for inbound sessions.
    #[must_use]
    pub const fn is_enabled(&self, profile: AudioProfile) -> bool {
        self.core.is_enabled(profile)
    }

    /// Consumes one core event, routing RFCOMM traffic to the right profile.
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        let rfcomm = matches!(event, Event::Connected { .. } | Event::Disconnected { .. })
            || event.l2cap().is_some();
        if rfcomm {
            let disconnected = matches!(event, Event::Disconnected { .. });
            if let Err(error) = self.rfcomm.handle_core_event(now, event) {
                self.core.push_error(Error::Rfcomm(error));
            }
            if disconnected {
                while self.rfcomm.poll_event().is_some() {}
                self.core.clear_dlcis();
            } else {
                self.drain_rfcomm(now);
            }
        }
        self.core.handle_core_event(now, event, &mut self.rfcomm)
    }

    /// Returns the next queued action from either profile.
    pub fn poll_action(&mut self) -> Option<AudioGatewayAction<'_>> {
        self.core.poll_action(&mut self.rfcomm)
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<AudioGatewayEvent> {
        self.core.poll_event()
    }

    /// Expires timers and drains the shared session.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.rfcomm.handle_timeout(now);
        self.drain_rfcomm(now);
        self.core.handle_timeout(now, &mut self.rfcomm);
    }

    /// Returns the earliest deadline of the session or either profile.
    pub fn next_deadline(&self) -> Option<Instant> {
        let session = self.rfcomm.next_deadline();
        let core = self.core.next_deadline();
        match (session, core) {
            (Some(a), Some(b)) => Some(if Instant::reached(b, a) { a } else { b }),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Tears down the shared multiplexer.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        let result = self.core.disconnect(now, &mut self.rfcomm);
        self.drain_rfcomm(now);
        result
    }

    /// Returns a typed view of the HFP engine.
    #[must_use]
    pub fn hfp(&mut self) -> HfpView<'_, 'a, SCO_PACKET, EVENT_COUNT> {
        self.core.hfp()
    }

    /// Returns a typed view of the HSP engine.
    #[must_use]
    pub fn hsp(&mut self) -> HspView<'_, 'a, SCO_PACKET, EVENT_COUNT> {
        self.core.hsp()
    }

    /// Returns typed views of both engines.
    #[must_use]
    pub fn split(
        &mut self,
    ) -> (
        HfpView<'_, 'a, SCO_PACKET, EVENT_COUNT>,
        HspView<'_, 'a, SCO_PACKET, EVENT_COUNT>,
    ) {
        self.core.split()
    }

    #[allow(clippy::while_let_loop)]
    fn drain_rfcomm(&mut self, now: Instant) {
        loop {
            let Some(event) = self.rfcomm.poll_event() else {
                break;
            };
            let incoming = match &event {
                RfcommEvent::Incoming {
                    dlci,
                    server_channel,
                    ..
                } => Some((*dlci, *server_channel)),
                _ => None,
            };
            self.core.handle_rfcomm_event(now, &event);
            if let Some((dlci, server_channel)) = incoming {
                let result = if self.core.claim_incoming(dlci, server_channel) {
                    self.rfcomm.accept(now, dlci)
                } else {
                    self.rfcomm.reject(now, dlci)
                };
                if let Err(error) = result {
                    self.core.push_error(Error::Rfcomm(error));
                }
            }
        }
    }
}

impl<'g, 'a, const SCO_PACKET: usize, const EVENT_COUNT: usize>
    HfpView<'g, 'a, SCO_PACKET, EVENT_COUNT>
{
    /// Returns the local role.
    #[must_use]
    pub fn role(&self) -> HfpRole {
        self.engine.role()
    }

    /// Returns the configuration.
    #[must_use]
    pub fn config(&self) -> HfpConfig {
        self.engine.config()
    }

    /// Returns the current state.
    #[must_use]
    pub fn state(&self) -> HfpState {
        self.engine.state()
    }

    /// Returns the bound ACL connection handle.
    pub fn handle(&self) -> Option<ConnHandle> {
        self.engine.handle()
    }

    /// Returns the open RFCOMM DLCI.
    pub fn dlci(&self) -> Option<u8> {
        self.engine.dlci()
    }

    /// Returns whether the Service Level Connection is open.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.engine.is_connected()
    }

    /// Returns whether the SCO audio link is up.
    #[must_use]
    pub fn is_audio_active(&self) -> bool {
        self.engine.is_audio_active()
    }

    /// Returns the negotiated speech codec.
    #[must_use]
    pub fn codec(&self) -> AudioCodec {
        self.engine.codec()
    }

    /// Returns the local speaker gain.
    #[must_use]
    pub fn speaker_gain(&self) -> u8 {
        self.engine.speaker_gain()
    }

    /// Returns the local microphone gain.
    #[must_use]
    pub fn microphone_gain(&self) -> u8 {
        self.engine.microphone_gain()
    }

    /// Returns the most recent gains requested by the peer.
    #[must_use]
    pub fn peer_gains(&self) -> (u8, u8) {
        self.engine.peer_gains()
    }

    /// Returns the peer feature mask from `AT+BRSF` or `+BRSF`.
    #[must_use]
    pub fn peer_features(&self) -> u32 {
        self.engine.peer_features()
    }

    /// Returns the current call state.
    #[must_use]
    pub fn call_state(&self) -> CallState {
        self.engine.call_state()
    }

    /// Returns the current indicator values.
    #[must_use]
    pub fn indicators(&self) -> Indicators {
        self.engine.indicators()
    }

    /// Returns the number of events dropped because the queue was full.
    #[must_use]
    pub fn events_dropped(&self) -> u32 {
        self.engine.events_dropped()
    }

    /// Returns the number of malformed AT lines observed.
    #[must_use]
    pub fn protocol_errors(&self) -> u32 {
        self.engine.protocol_errors()
    }

    /// Returns the number of samples buffered for transmission.
    #[must_use]
    pub fn buffered_samples(&self) -> usize {
        self.engine.buffered_samples()
    }

    /// Sends `RING`.
    pub fn ring(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.ring(now)
    }

    /// Reports an incoming call and sends `RING` (plus `+CLIP`).
    pub fn incoming_call(
        &mut self,
        now: Instant,
        number: Option<PhoneNumber>,
    ) -> Result<(), Error> {
        self.engine.incoming_call(now, number)
    }

    /// Sends a `+CLIP` result.
    pub fn clip(&mut self, now: Instant, number: PhoneNumber) -> Result<(), Error> {
        self.engine.clip(now, number)
    }

    /// Publishes a new call state through the indicators.
    pub fn set_call_state(&mut self, now: Instant, state: CallState) -> Result<(), Error> {
        self.engine.set_call_state(now, state)
    }

    /// Publishes the network service indicator.
    pub fn set_service(&mut self, now: Instant, value: u8) -> Result<(), Error> {
        self.engine.set_service(now, value)
    }

    /// Publishes the signal-strength indicator.
    pub fn set_signal(&mut self, now: Instant, value: u8) -> Result<(), Error> {
        self.engine.set_signal(now, value)
    }

    /// Publishes the battery-charge indicator.
    pub fn set_battery(&mut self, now: Instant, value: u8) -> Result<(), Error> {
        self.engine.set_battery(now, value)
    }

    /// Publishes the roaming indicator.
    pub fn set_roam(&mut self, now: Instant, value: u8) -> Result<(), Error> {
        self.engine.set_roam(now, value)
    }

    /// Answers a call by marking it active and setting up audio.
    pub fn answer(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.answer(now)
    }

    /// Hangs up by marking the call idle and tearing down audio.
    pub fn hang_up(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.hang_up(now)
    }

    /// Starts SCO/eSCO setup, negotiating the codec first when possible.
    pub fn start_audio(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.start_audio(now)
    }

    /// Sends `+VGS: <gain>`.
    pub fn set_speaker_gain(&mut self, now: Instant, gain: u8) -> Result<(), Error> {
        self.engine.set_speaker_gain(now, gain)
    }

    /// Sends `+VGM: <gain>`.
    pub fn set_microphone_gain(&mut self, now: Instant, gain: u8) -> Result<(), Error> {
        self.engine.set_microphone_gain(now, gain)
    }

    /// Copies 8-bit PCM into the transmit ring.
    pub fn write_pcm(&mut self, samples: &[i8]) -> Result<usize, Error> {
        self.engine.write_pcm(samples)
    }

    /// Copies 16-bit PCM into the transmit ring.
    pub fn write_pcm_i16(&mut self, samples: &[i16]) -> Result<usize, Error> {
        self.engine.write_pcm_i16(samples)
    }

    /// Reads 8-bit PCM from the receive ring.
    #[must_use]
    pub fn read_pcm(&mut self, out: &mut [i8]) -> usize {
        self.engine.read_pcm(out)
    }

    /// Reads 16-bit PCM from the receive ring.
    #[must_use]
    pub fn read_pcm_i16(&mut self, out: &mut [i16]) -> usize {
        self.engine.read_pcm_i16(out)
    }
}

impl<'g, 'a, const SCO_PACKET: usize, const EVENT_COUNT: usize>
    HspView<'g, 'a, SCO_PACKET, EVENT_COUNT>
{
    /// Returns the local role.
    #[must_use]
    pub fn role(&self) -> HspRole {
        self.engine.role()
    }

    /// Returns the configuration.
    #[must_use]
    pub fn config(&self) -> HspConfig {
        self.engine.config()
    }

    /// Returns the current state.
    #[must_use]
    pub fn state(&self) -> HspState {
        self.engine.state()
    }

    /// Returns the bound ACL connection handle.
    pub fn handle(&self) -> Option<ConnHandle> {
        self.engine.handle()
    }

    /// Returns the open RFCOMM DLCI.
    pub fn dlci(&self) -> Option<u8> {
        self.engine.dlci()
    }

    /// Returns whether the RFCOMM AT channel is open.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.engine.is_connected()
    }

    /// Returns whether the SCO audio link is up.
    #[must_use]
    pub fn is_audio_active(&self) -> bool {
        self.engine.is_audio_active()
    }

    /// Returns the local speaker gain.
    #[must_use]
    pub fn speaker_gain(&self) -> u8 {
        self.engine.speaker_gain()
    }

    /// Returns the local microphone gain.
    #[must_use]
    pub fn microphone_gain(&self) -> u8 {
        self.engine.microphone_gain()
    }

    /// Returns the most recent gains requested by the peer.
    #[must_use]
    pub fn peer_gains(&self) -> (u8, u8) {
        self.engine.peer_gains()
    }

    /// Returns the number of events dropped because the queue was full.
    #[must_use]
    pub fn events_dropped(&self) -> u32 {
        self.engine.events_dropped()
    }

    /// Returns the number of malformed AT lines observed.
    #[must_use]
    pub fn protocol_errors(&self) -> u32 {
        self.engine.protocol_errors()
    }

    /// Returns the number of samples buffered for transmission.
    #[must_use]
    pub fn buffered_samples(&self) -> usize {
        self.engine.buffered_samples()
    }

    /// Sends `RING` to the headset.
    pub fn ring(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.ring(now)
    }

    /// Answers a call by setting up SCO audio.
    pub fn answer(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.answer(now)
    }

    /// Hangs up by tearing down SCO audio.
    pub fn hang_up(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.hang_up(now)
    }

    /// Sends `+VGS=<gain>`.
    pub fn set_speaker_gain(&mut self, now: Instant, gain: u8) -> Result<(), Error> {
        self.engine.set_speaker_gain(now, gain)
    }

    /// Sends `+VGM=<gain>`.
    pub fn set_microphone_gain(&mut self, now: Instant, gain: u8) -> Result<(), Error> {
        self.engine.set_microphone_gain(now, gain)
    }

    /// Copies 8 kHz, 8-bit mono PCM into the transmit ring.
    pub fn write_pcm(&mut self, samples: &[i8]) -> Result<usize, Error> {
        self.engine.write_pcm(samples)
    }

    /// Reads received 8 kHz, 8-bit mono PCM from the receive ring.
    #[must_use]
    pub fn read_pcm(&mut self, out: &mut [i8]) -> usize {
        self.engine.read_pcm(out)
    }
}

impl<'a, const SCO_PACKET: usize, const EVENT_COUNT: usize> bt_classic_core::ActionSource
    for AudioGateway<'a, SCO_PACKET, EVENT_COUNT>
{
    type Action<'b>
        = AudioGatewayAction<'b>
    where
        Self: 'b;

    fn poll_action(&mut self) -> Option<AudioGatewayAction<'_>> {
        AudioGateway::poll_action(self)
    }
}

impl<'a, const SCO_PACKET: usize, const EVENT_COUNT: usize> Profile
    for AudioGateway<'a, SCO_PACKET, EVENT_COUNT>
{
    type Error = Error;

    fn register(&self, stack: &mut impl StackOps) -> Result<(), CoreError> {
        self.register_psms(stack)
    }

    fn listen(&mut self, now: Instant) -> Result<(), Error> {
        AudioGateway::listen(self, now)
    }

    /// The gateway is listening when either profile is enabled.
    fn is_listening(&self) -> bool {
        self.core.is_listening()
    }

    fn next_deadline(&self) -> Option<Instant> {
        AudioGateway::next_deadline(self)
    }
}

fn is_sco_event(event: &Event<'_>) -> bool {
    matches!(
        event,
        Event::ScoConnectionRequest { .. }
            | Event::ScoConnected { .. }
            | Event::ScoConnectionFailed { .. }
            | Event::ScoDisconnected { .. }
            | Event::ScoData { .. }
            | Event::ScoTxReady { .. }
    )
}

#[derive(Clone, Copy)]
enum RfcommStep {
    None,
    Incoming,
    Opened {
        handle: ConnHandle,
        dlci: u8,
    },
    Data {
        handle: ConnHandle,
        dlci: u8,
        len: usize,
    },
    Closed {
        handle: ConnHandle,
        dlci: u8,
        reason: Status,
    },
    Error(bt_classic_rfcomm::Error),
}

impl RfcommStep {
    fn from_event(event: RfcommEvent<'_>, data: &mut [u8; MAX_DATA_EVENT]) -> Self {
        match event {
            RfcommEvent::Connected { .. } | RfcommEvent::Credit { .. } => Self::None,
            RfcommEvent::Incoming { .. } => Self::Incoming,
            RfcommEvent::ChannelOpened { handle, dlci } => Self::Opened { handle, dlci },
            RfcommEvent::Data {
                handle,
                dlci,
                data: bytes,
            } => {
                let len = bytes.len().min(MAX_DATA_EVENT);
                data[..len].copy_from_slice(&bytes[..len]);
                Self::Data { handle, dlci, len }
            }
            RfcommEvent::Closed {
                handle,
                dlci,
                reason,
            } => Self::Closed {
                handle,
                dlci,
                reason,
            },
            RfcommEvent::Error(error) => Self::Error(error),
        }
    }
}

impl<'a, const SCO_PACKET: usize, const EVENT_COUNT: usize> CoreEventHandler
    for AudioGateway<'a, SCO_PACKET, EVENT_COUNT>
{
    type Error = Error;

    fn owned_psms(&self) -> &[u16] {
        &[bt_classic_rfcomm::PSM]
    }

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
        AudioGateway::handle_core_event(self, now, event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_classic_core::{BdAddr, Role};

    fn i16_pcm() -> PcmBuffers<'static, i16> {
        let tx = std::boxed::Box::leak(std::boxed::Box::new([0i16; 64]));
        let rx = std::boxed::Box::leak(std::boxed::Box::new([0i16; 64]));
        PcmBuffers::new(tx, rx)
    }

    fn u8_pcm() -> PcmBuffers<'static, u8> {
        let tx = std::boxed::Box::leak(std::boxed::Box::new([0u8; 64]));
        let rx = std::boxed::Box::leak(std::boxed::Box::new([0u8; 64]));
        PcmBuffers::new(tx, rx)
    }

    fn gateway() -> AudioGateway<'static> {
        AudioGateway::new(
            HfpConfig::audio_gateway(3),
            HspConfig::audio_gateway(4),
            i16_pcm(),
            u8_pcm(),
        )
        .unwrap()
    }

    #[test]
    fn profiles_must_use_different_channels() {
        let gateway: Result<AudioGateway<'static>, Error> = AudioGateway::new(
            HfpConfig::audio_gateway(3),
            HspConfig::audio_gateway(3),
            i16_pcm(),
            u8_pcm(),
        );
        assert_eq!(gateway.err(), Some(Error::InvalidParameter));
    }

    #[test]
    fn opened_dlcis_select_the_profile_and_clear_in_order() {
        let now = Instant::from_micros(0);
        let handle = ConnHandle::new(1).unwrap();
        let mut gateway = gateway();
        gateway.core.hfp_dlci = Some(2);
        gateway.core.hsp_dlci = Some(6);

        gateway.core.on_opened(now, handle, 2);
        assert_eq!(gateway.active_profile(), Some(AudioProfile::Hfp));
        assert_eq!(gateway.core.hfp.dlci(), Some(2));
        assert_eq!(gateway.core.hsp.dlci(), None);

        gateway.core.on_opened(now, handle, 6);
        assert_eq!(
            gateway.active_profile(),
            Some(AudioProfile::Hfp),
            "the first open session stays active for the single SCO link"
        );
        assert_eq!(gateway.core.hsp.dlci(), Some(6));

        gateway.core.on_closed(now, handle, 2, Status::SUCCESS);
        assert_eq!(gateway.active_profile(), Some(AudioProfile::Hsp));
        gateway.core.on_closed(now, handle, 6, Status::SUCCESS);
        assert_eq!(gateway.active_profile(), None);
    }

    #[test]
    fn connected_reaches_the_session_and_both_engines() {
        let now = Instant::from_micros(0);
        let handle = ConnHandle::new(1).unwrap();
        let mut gateway = gateway();

        gateway
            .handle_core_event(
                now,
                &Event::Connected {
                    handle,
                    addr: BdAddr::NULL,
                    role: Role::Central,
                },
            )
            .unwrap();

        assert_eq!(gateway.rfcomm.handle(), Some(handle));
        assert_eq!(gateway.core.hfp.handle(), Some(handle));
        assert_eq!(gateway.core.hsp.handle(), Some(handle));
    }

    #[test]
    fn core_disconnect_resets_the_dlci_mapping() {
        let now = Instant::from_micros(0);
        let handle = ConnHandle::new(1).unwrap();
        let mut gateway = gateway();
        gateway.core.hfp_dlci = Some(2);
        gateway.core.hsp_dlci = Some(6);
        gateway.core.active = Some(AudioProfile::Hfp);

        gateway
            .handle_core_event(
                now,
                &Event::Disconnected {
                    handle,
                    addr: BdAddr::NULL,
                    reason: Status::SUCCESS,
                },
            )
            .unwrap();

        assert_eq!(gateway.dlci_mapping(), (None, None));
        assert_eq!(gateway.active_profile(), None);
    }

    #[test]
    fn sco_events_reach_only_the_active_profile() {
        let now = Instant::from_micros(0);
        let handle = ConnHandle::new(1).unwrap();
        let sco_handle = ConnHandle::new(2).unwrap();
        let mut gateway = gateway();

        gateway
            .handle_core_event(
                now,
                &Event::Connected {
                    handle,
                    addr: BdAddr::NULL,
                    role: Role::Central,
                },
            )
            .unwrap();
        gateway.core.active = Some(AudioProfile::Hfp);

        gateway
            .handle_core_event(
                now,
                &Event::ScoConnected {
                    handle: sco_handle,
                    acl_handle: handle,
                    addr: BdAddr::NULL,
                    link_type: bt_classic_core::ScoLinkType::Sco,
                },
            )
            .unwrap();

        assert!(gateway.core.hfp.is_audio_active());
        assert!(!gateway.core.hsp.is_audio_active());
        assert_eq!(
            gateway.poll_event(),
            Some(AudioGatewayEvent::Hfp(HfpEvent::AudioConnected {
                handle,
                codec: crate::hfp::AudioCodec::Cvsd,
            }))
        );
    }
}
