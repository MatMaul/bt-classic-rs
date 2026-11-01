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

use bt_classic_core::{debug, info, warn};

use bt_classic_core::Error as CoreError;
use bt_classic_core::collections::Deque;
use bt_classic_core::{BdAddr, ConnHandle, DefaultStack, Event, Instant, PendingActions, Status};
use bt_classic_rfcomm::{MAX_DATA_EVENT, RfcommEvent, RfcommInput};

use crate::error::Error;
use crate::hfp::at::PhoneNumber;
use crate::hfp::session::{Engine as HfpEngine, Rfcomm};
use crate::hfp::{
    CallState, HfpAction, HfpConfig, HfpEvent, HfpInput, HfpRole, HfpState, Indicators,
};
use crate::hsp::session::Engine as HspEngine;
use crate::hsp::{HspAction, HspConfig, HspEvent, HspInput, HspRole, HspState};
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
    /// Operations that return `WouldBlock` are queued in `pending` and must be
    /// retried with [`PendingActions::retry`] on a later service pass.
    pub fn apply(
        self,
        stack: &mut DefaultStack,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), CoreError> {
        match self {
            Self::Hfp(action) => action.apply(stack, now, pending),
            Self::Hsp(action) => action.apply(stack, now, pending),
        }
    }
}

/// A normalized core event for the combined gateway.
///
/// Build it with [`Self::from_event`], or construct it directly from an owned
/// event record in a test harness.
#[derive(Clone, Copy, Debug)]
pub struct AudioGatewayInput<'a> {
    /// The RFCOMM session input, when the event affects the multiplexer.
    pub rfcomm: Option<RfcommInput<'a>>,
    /// The HFP input, when the event maps to one.
    pub hfp: Option<HfpInput<'a>>,
    /// The HSP input, when the event maps to one.
    pub hsp: Option<HspInput<'a>>,
}

impl<'a> AudioGatewayInput<'a> {
    /// Maps a core event to the inputs consumed by the combined gateway.
    pub fn from_event(event: &Event<'a>) -> Option<Self> {
        let rfcomm = RfcommInput::from_event(event);
        let hfp = HfpInput::from_event(event);
        let hsp = HspInput::from_event(event);
        if rfcomm.is_none() && hfp.is_none() && hsp.is_none() {
            return None;
        }
        Some(Self { rfcomm, hfp, hsp })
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
/// Both profiles borrow their PCM rings from the caller: HFP takes
/// `PcmBuffers<'_, i16>` and HSP takes `PcmBuffers<'_, u8>`. `SCO_PACKET` bounds
/// the largest audio packet a profile can return, and `EVENT_COUNT` bounds each
/// profile's event queue and the gateway's own pushed events.
pub struct AudioGateway<
    'a,
    const SCO_PACKET: usize = { crate::hsp::DEFAULT_SCO_PACKET },
    const EVENT_COUNT: usize = { crate::hsp::DEFAULT_MAX_EVENTS },
> {
    rfcomm: Rfcomm,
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

/// The default combined Audio Gateway capacities.
pub type DefaultAudioGateway<'a> = AudioGateway<'a>;

impl<'a, const SCO_PACKET: usize, const EVENT_COUNT: usize>
    AudioGateway<'a, SCO_PACKET, EVENT_COUNT>
{
    /// Creates an Audio Gateway sharing one RFCOMM session.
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
        let hfp_channel = hfp.server_channel;
        let hsp_channel = hsp.server_channel;
        // The shared session uses the HFP RFCOMM configuration: it has the
        // larger frame size, which also carries HSP's shorter AT lines. The
        // gateway accepts inbound DLCs itself so it can route them by server
        // channel, so the session must not auto-accept.
        let mut hfp = hfp;
        hfp.rfcomm.auto_accept = false;
        let rfcomm = Rfcomm::new(hfp.rfcomm)?;
        Ok(Self {
            rfcomm,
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
    pub fn listen(&mut self, now: Instant) -> Result<(), Error> {
        self.hfp.listen(now, &mut self.rfcomm)?;
        self.hsp.listen(now, &mut self.rfcomm)?;
        self.hfp_enabled = true;
        self.hsp_enabled = true;
        Ok(())
    }

    /// Enables one profile and registers its server channel.
    ///
    /// The other engine remains constructed (and keeps receiving link events);
    /// this selects the runtime role, it does not save memory. Use the
    /// standalone facade for a one-profile build.
    pub fn listen_for(&mut self, now: Instant, profile: AudioProfile) -> Result<(), Error> {
        match profile {
            AudioProfile::Hfp => {
                self.hfp.listen(now, &mut self.rfcomm)?;
                self.hfp_enabled = true;
                Ok(())
            }
            AudioProfile::Hsp => {
                self.hsp.listen(now, &mut self.rfcomm)?;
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
    /// The peer's Headset record is discovered through SDP and its RFCOMM
    /// server channel is opened from our side. A headset that opens the SLC
    /// itself is still served through [`Self::listen`] or
    /// [`Self::listen_for`]. Requires HSP to be enabled.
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
    pub const fn server_channel(&self, profile: AudioProfile) -> u8 {
        match profile {
            AudioProfile::Hfp => self.hfp_channel,
            AudioProfile::Hsp => self.hsp_channel,
        }
    }

    /// Returns the open DLCI for each profile, when one is open.
    pub const fn dlci_mapping(&self) -> (Option<u8>, Option<u8>) {
        (self.hfp_dlci, self.hsp_dlci)
    }

    /// Returns whether `profile` is enabled for inbound sessions.
    pub const fn is_enabled(&self, profile: AudioProfile) -> bool {
        match profile {
            AudioProfile::Hfp => self.hfp_enabled,
            AudioProfile::Hsp => self.hsp_enabled,
        }
    }

    /// Consumes one core event, routing RFCOMM traffic to the right profile.
    ///
    /// The shared session is fed once. SCO events are delivered only to the
    /// active profile because the core has a single synchronous link per ACL
    /// connection.
    pub fn handle_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        match AudioGatewayInput::from_event(event) {
            Some(input) => self.handle_input(now, input),
            None => Ok(()),
        }
    }

    /// Consumes one normalized input, routing RFCOMM traffic to the right
    /// profile.
    pub fn handle_input(
        &mut self,
        now: Instant,
        input: AudioGatewayInput<'_>,
    ) -> Result<(), Error> {
        if let Some(rfcomm_input) = input.rfcomm {
            let disconnected = matches!(input.hfp, Some(HfpInput::Disconnected { .. }));
            if let Err(error) = self.rfcomm.handle_core_event(now, rfcomm_input) {
                self.push_error(Error::Rfcomm(error));
            }
            if disconnected {
                while self.rfcomm.poll_event().is_some() {}
                self.hfp_dlci = None;
                self.hsp_dlci = None;
                self.active = None;
            } else {
                self.drain_rfcomm(now);
            }
        }

        let sco = input.hfp.is_some_and(|input| is_sco_input(&input));

        if sco {
            return match self.active {
                Some(AudioProfile::Hfp) => match input.hfp {
                    Some(input) => self.hfp.handle_core_event(now, input, &mut self.rfcomm),
                    None => Ok(()),
                },
                Some(AudioProfile::Hsp) => match input.hsp {
                    Some(input) => self.hsp.handle_core_event(now, input, &mut self.rfcomm),
                    None => Ok(()),
                },
                None => {
                    debug!("hfp", "sco event dropped", text("no active profile"));
                    Ok(())
                }
            };
        }

        if let Some(input) = input.hfp {
            self.hfp.handle_core_event(now, input, &mut self.rfcomm)?;
        }
        if let Some(input) = input.hsp {
            self.hsp.handle_core_event(now, input, &mut self.rfcomm)?;
        }
        self.hfp.flush_at(&mut self.rfcomm);
        self.hsp.flush_at(&mut self.rfcomm);
        Ok(())
    }

    /// Returns the next queued action for `profile`.
    ///
    /// Poll each enabled profile separately: an action borrows the shared
    /// session and the profile that produced it, so the two profiles cannot be
    /// drained in one call.
    pub fn poll_action(&mut self, profile: AudioProfile) -> Option<AudioGatewayAction<'_>> {
        match profile {
            AudioProfile::Hfp => self
                .hfp
                .poll_action(&mut self.rfcomm)
                .map(AudioGatewayAction::Hfp),
            AudioProfile::Hsp => self
                .hsp
                .poll_action(&mut self.rfcomm)
                .map(AudioGatewayAction::Hsp),
        }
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

    /// Expires timers and drains the shared session.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.rfcomm.handle_timeout(now);
        self.drain_rfcomm(now);
        self.hfp.flush_at(&mut self.rfcomm);
        self.hsp.flush_at(&mut self.rfcomm);
        self.hfp.handle_timeout(now);
        self.hsp.handle_timeout(now);
    }

    /// Returns the earliest deadline of the session or either profile.
    pub fn next_deadline(&self) -> Option<Instant> {
        let mut deadline = self.rfcomm.next_deadline();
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

    /// Tears down the shared multiplexer.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        let result = self.rfcomm.disconnect(now);
        self.drain_rfcomm(now);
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

    // ---- profile control ------------------------------------------------

    /// Sends `RING` for `profile`.
    pub fn ring(&mut self, now: Instant, profile: AudioProfile) -> Result<(), Error> {
        match profile {
            AudioProfile::Hfp => self.hfp.ring(now),
            AudioProfile::Hsp => self.hsp.ring(now),
        }
    }

    /// Answers a call for `profile`.
    pub fn answer(&mut self, now: Instant, profile: AudioProfile) -> Result<(), Error> {
        match profile {
            AudioProfile::Hfp => self.hfp.answer(now),
            AudioProfile::Hsp => self.hsp.answer(now),
        }
    }

    /// Hangs up a call for `profile`.
    pub fn hang_up(&mut self, now: Instant, profile: AudioProfile) -> Result<(), Error> {
        match profile {
            AudioProfile::Hfp => self.hfp.hang_up(now),
            AudioProfile::Hsp => self.hsp.hang_up(now),
        }
    }

    /// Sends `+VGS: <gain>` for `profile`.
    pub fn set_speaker_gain(
        &mut self,
        now: Instant,
        profile: AudioProfile,
        gain: u8,
    ) -> Result<(), Error> {
        match profile {
            AudioProfile::Hfp => self.hfp.set_speaker_gain(now, gain),
            AudioProfile::Hsp => self.hsp.set_speaker_gain(now, gain),
        }
    }

    /// Sends `+VGM: <gain>` for `profile`.
    pub fn set_microphone_gain(
        &mut self,
        now: Instant,
        profile: AudioProfile,
        gain: u8,
    ) -> Result<(), Error> {
        match profile {
            AudioProfile::Hfp => self.hfp.set_microphone_gain(now, gain),
            AudioProfile::Hsp => self.hsp.set_microphone_gain(now, gain),
        }
    }

    /// Copies 8-bit PCM into `profile`'s transmit ring.
    pub fn write_pcm(&mut self, profile: AudioProfile, samples: &[i8]) -> Result<usize, Error> {
        match profile {
            AudioProfile::Hfp => self.hfp.write_pcm(samples),
            AudioProfile::Hsp => self.hsp.write_pcm(samples),
        }
    }

    /// Copies 16-bit PCM into the HFP transmit ring.
    pub fn write_pcm_i16(&mut self, samples: &[i16]) -> Result<usize, Error> {
        self.hfp.write_pcm_i16(samples)
    }

    /// Reads 8-bit PCM from `profile`'s receive ring.
    pub fn read_pcm(&mut self, profile: AudioProfile, out: &mut [i8]) -> usize {
        match profile {
            AudioProfile::Hfp => self.hfp.read_pcm(out),
            AudioProfile::Hsp => self.hsp.read_pcm(out),
        }
    }

    /// Reads 16-bit PCM from the HFP receive ring.
    pub fn read_pcm_i16(&mut self, out: &mut [i16]) -> usize {
        self.hfp.read_pcm_i16(out)
    }

    /// Returns the samples buffered for `profile`.
    pub fn buffered_samples(&self, profile: AudioProfile) -> usize {
        match profile {
            AudioProfile::Hfp => self.hfp.buffered_samples(),
            AudioProfile::Hsp => self.hsp.buffered_samples(),
        }
    }

    /// Returns whether `profile` has an open Service Level Connection.
    pub fn is_connected(&self, profile: AudioProfile) -> bool {
        match profile {
            AudioProfile::Hfp => self.hfp.is_connected(),
            AudioProfile::Hsp => self.hsp.is_connected(),
        }
    }

    /// Returns whether `profile` has an active SCO/eSCO link.
    pub fn is_audio_active(&self, profile: AudioProfile) -> bool {
        match profile {
            AudioProfile::Hfp => self.hfp.is_audio_active(),
            AudioProfile::Hsp => self.hsp.is_audio_active(),
        }
    }

    /// Returns the HFP state.
    pub const fn hfp_state(&self) -> HfpState {
        self.hfp.state()
    }

    /// Returns the HSP state.
    pub const fn hsp_state(&self) -> HspState {
        self.hsp.state()
    }

    /// Returns the HFP call state.
    pub const fn call_state(&self) -> CallState {
        self.hfp.call_state()
    }

    /// Returns the HFP indicator values.
    pub const fn indicators(&self) -> Indicators {
        self.hfp.indicators()
    }

    // ---- HFP-only control ----------------------------------------------

    /// Reports an incoming HFP call and sends `RING` (plus `+CLIP`).
    pub fn incoming_call(
        &mut self,
        now: Instant,
        number: Option<PhoneNumber>,
    ) -> Result<(), Error> {
        self.hfp.incoming_call(now, number)
    }

    /// Sends a `+CLIP` result on the HFP session.
    pub fn clip(&mut self, now: Instant, number: PhoneNumber) -> Result<(), Error> {
        self.hfp.clip(now, number)
    }

    /// Publishes the HFP call state.
    pub fn set_call_state(&mut self, now: Instant, state: CallState) -> Result<(), Error> {
        self.hfp.set_call_state(now, state)
    }

    /// Publishes the HFP network-service indicator.
    pub fn set_service(&mut self, now: Instant, value: u8) -> Result<(), Error> {
        self.hfp.set_service(now, value)
    }

    /// Publishes the HFP signal-strength indicator.
    pub fn set_signal(&mut self, now: Instant, value: u8) -> Result<(), Error> {
        self.hfp.set_signal(now, value)
    }

    /// Publishes the HFP battery indicator.
    pub fn set_battery(&mut self, now: Instant, value: u8) -> Result<(), Error> {
        self.hfp.set_battery(now, value)
    }

    /// Publishes the HFP roaming indicator.
    pub fn set_roam(&mut self, now: Instant, value: u8) -> Result<(), Error> {
        self.hfp.set_roam(now, value)
    }

    /// Starts HFP audio setup.
    pub fn start_audio(&mut self, now: Instant) -> Result<(), Error> {
        self.hfp.start_audio(now)
    }

    // ---- internals ------------------------------------------------------

    fn push_error(&mut self, error: Error) {
        let _ = self.events.push_back(AudioGatewayEvent::Error(error));
    }

    #[allow(clippy::while_let_loop)]
    fn drain_rfcomm(&mut self, now: Instant) {
        loop {
            let Some(event) = self.rfcomm.poll_event() else {
                break;
            };
            let mut data = [0u8; MAX_DATA_EVENT];
            let step = RfcommStep::from_event(event, &mut data);
            match step {
                RfcommStep::None => {}
                RfcommStep::Incoming {
                    dlci,
                    server_channel,
                } => self.on_incoming(now, dlci, server_channel),
                RfcommStep::Opened { handle, dlci } => self.on_opened(now, handle, dlci),
                RfcommStep::Data { handle, dlci, len } => {
                    self.on_data(now, handle, dlci, &data[..len])
                }
                RfcommStep::Closed {
                    handle,
                    dlci,
                    reason,
                } => self.on_closed(now, handle, dlci, reason),
                RfcommStep::Error(error) => self.on_rfcomm_error(error),
            }
        }
    }

    fn on_incoming(&mut self, now: Instant, dlci: u8, server_channel: u8) {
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

        let result = match profile {
            Some(AudioProfile::Hfp) => {
                self.hfp_dlci = Some(dlci);
                self.rfcomm.accept(now, dlci)
            }
            Some(AudioProfile::Hsp) => {
                self.hsp_dlci = Some(dlci);
                self.rfcomm.accept(now, dlci)
            }
            None => self.rfcomm.reject(now, dlci),
        };
        if let Err(error) = result {
            self.push_error(Error::Rfcomm(error));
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

fn is_sco_input(input: &HfpInput<'_>) -> bool {
    matches!(
        input,
        HfpInput::ScoConnectionRequest { .. }
            | HfpInput::ScoConnected { .. }
            | HfpInput::ScoConnectionFailed { .. }
            | HfpInput::ScoDisconnected { .. }
            | HfpInput::ScoData { .. }
            | HfpInput::ScoTxReady { .. }
    )
}

#[derive(Clone, Copy)]
enum RfcommStep {
    None,
    Incoming {
        dlci: u8,
        server_channel: u8,
    },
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
            RfcommEvent::Incoming {
                dlci,
                server_channel,
                ..
            } => Self::Incoming {
                dlci,
                server_channel,
            },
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

    fn gateway() -> DefaultAudioGateway<'static> {
        DefaultAudioGateway::new(
            HfpConfig::audio_gateway(3),
            HspConfig::audio_gateway(4),
            i16_pcm(),
            u8_pcm(),
        )
        .unwrap()
    }

    #[test]
    fn profiles_must_use_different_channels() {
        assert_eq!(
            DefaultAudioGateway::new(
                HfpConfig::audio_gateway(3),
                HspConfig::audio_gateway(3),
                i16_pcm(),
                u8_pcm(),
            )
            .err(),
            Some(Error::InvalidParameter)
        );
    }

    #[test]
    fn opened_dlcis_select_the_profile_and_clear_in_order() {
        let now = Instant::from_micros(0);
        let handle = ConnHandle::new(1).unwrap();
        let mut gateway = gateway();
        gateway.hfp_dlci = Some(2);
        gateway.hsp_dlci = Some(6);

        gateway.on_opened(now, handle, 2);
        assert_eq!(gateway.active_profile(), Some(AudioProfile::Hfp));
        assert_eq!(gateway.hfp.dlci(), Some(2));
        assert_eq!(gateway.hsp.dlci(), None);

        gateway.on_opened(now, handle, 6);
        assert_eq!(
            gateway.active_profile(),
            Some(AudioProfile::Hfp),
            "the first open session stays active for the single SCO link"
        );
        assert_eq!(gateway.hsp.dlci(), Some(6));

        gateway.on_closed(now, handle, 2, Status::SUCCESS);
        assert_eq!(gateway.active_profile(), Some(AudioProfile::Hsp));
        gateway.on_closed(now, handle, 6, Status::SUCCESS);
        assert_eq!(gateway.active_profile(), None);
    }

    #[test]
    fn audio_gateway_input_maps_core_events() {
        let event = Event::Connected {
            handle: ConnHandle::new(1).unwrap(),
            addr: BdAddr::NULL,
            role: Role::Central,
        };
        let input = AudioGatewayInput::from_event(&event).expect("connected maps");
        assert!(input.rfcomm.is_some());
        assert!(input.hfp.is_some());
        assert!(input.hsp.is_some());
    }

    #[test]
    fn core_disconnect_resets_the_dlci_mapping() {
        let now = Instant::from_micros(0);
        let handle = ConnHandle::new(1).unwrap();
        let mut gateway = gateway();
        gateway.hfp_dlci = Some(2);
        gateway.hsp_dlci = Some(6);
        gateway.active = Some(AudioProfile::Hfp);

        gateway
            .handle_input(
                now,
                AudioGatewayInput {
                    rfcomm: Some(RfcommInput::Disconnected {
                        handle,
                        reason: Status::SUCCESS,
                    }),
                    hfp: Some(HfpInput::Disconnected {
                        handle,
                        reason: Status::SUCCESS,
                    }),
                    hsp: Some(HspInput::Disconnected {
                        handle,
                        reason: Status::SUCCESS,
                    }),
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
            .handle_input(
                now,
                AudioGatewayInput {
                    rfcomm: Some(RfcommInput::Connected { handle }),
                    hfp: Some(HfpInput::Connected {
                        handle,
                        addr: BdAddr::NULL,
                    }),
                    hsp: Some(HspInput::Connected {
                        handle,
                        addr: BdAddr::NULL,
                    }),
                },
            )
            .unwrap();
        gateway.active = Some(AudioProfile::Hfp);

        gateway
            .handle_input(
                now,
                AudioGatewayInput {
                    rfcomm: None,
                    hfp: Some(HfpInput::ScoConnected {
                        handle: sco_handle,
                        acl_handle: handle,
                        addr: BdAddr::NULL,
                        link_type: bt_classic_core::ScoLinkType::Sco,
                    }),
                    hsp: Some(HspInput::ScoConnected {
                        handle: sco_handle,
                        acl_handle: handle,
                        addr: BdAddr::NULL,
                        link_type: bt_classic_core::ScoLinkType::Sco,
                    }),
                },
            )
            .unwrap();

        assert!(gateway.hfp.is_audio_active());
        assert!(!gateway.hsp.is_audio_active());
        assert_eq!(
            gateway.poll_event(),
            Some(AudioGatewayEvent::Hfp(HfpEvent::AudioConnected {
                handle,
                codec: crate::hfp::AudioCodec::Cvsd,
            }))
        );
    }
}
