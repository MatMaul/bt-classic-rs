//! The composed Bluetooth Classic stack.

use bt_classic_core::{Event, Instant, OwnerId, PendingActions, RoutedEvent, StackOps};
use bt_classic_rfcomm::{DefaultRfcommSession, MAX_DATA_EVENT, RfcommEvent};

#[cfg(feature = "a2dp")]
use bt_classic_a2dp::{AVDTP_PSM, DefaultSource};
#[cfg(feature = "avrcp")]
use bt_classic_avrcp::{BROWSING_PSM, CONTROL_PSM, DefaultAvrcpTarget};
#[cfg(feature = "hsp")]
use bt_classic_hfp::HspState;
#[cfg(feature = "hfp")]
use bt_classic_hfp::{AudioProfile, GatewayCore, HfpState};
#[cfg(feature = "spp")]
use bt_classic_spp::{DefaultSppCore, SppEvent, SppState};

use crate::config::{Config, Media};
use crate::error::Error;

/// The owner assigned to the one shared RFCOMM multiplexer.
pub const RFCOMM_OWNER: OwnerId = OwnerId::new(1);
/// The owner assigned to the A2DP source.
#[cfg(feature = "a2dp")]
pub const A2DP_OWNER: OwnerId = OwnerId::new(2);
/// The owner assigned to the AVRCP target.
#[cfg(feature = "avrcp")]
pub const AVRCP_OWNER: OwnerId = OwnerId::new(3);
/// The owner assigned to the HFP/HSP Audio Gateway.
#[cfg(feature = "hfp")]
pub const AUDIO_GATEWAY_OWNER: OwnerId = OwnerId::new(4);
/// The owner assigned to the SPP serial port.
#[cfg(feature = "spp")]
pub const SPP_OWNER: OwnerId = OwnerId::new(5);

/// The number of RFCOMM DLCs tracked for event routing.
const ROUTED_DLCS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    #[cfg(feature = "hfp")]
    Hfp,
    #[cfg(feature = "hsp")]
    Hsp,
    #[cfg(feature = "spp")]
    Spp,
}

#[derive(Clone, Copy)]
struct DlciTable {
    entries: [Option<(u8, Slot)>; ROUTED_DLCS],
}

impl DlciTable {
    const fn new() -> Self {
        Self {
            entries: [None; ROUTED_DLCS],
        }
    }

    fn get(&self, dlci: u8) -> Option<Slot> {
        self.entries
            .iter()
            .flatten()
            .find(|(candidate, _)| *candidate == dlci)
            .map(|(_, slot)| *slot)
    }

    fn set(&mut self, dlci: u8, slot: Slot) {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .flatten()
            .find(|(candidate, _)| *candidate == dlci)
        {
            entry.1 = slot;
            return;
        }
        if let Some(free) = self.entries.iter_mut().find(|entry| entry.is_none()) {
            *free = Some((dlci, slot));
        }
    }

    fn clear(&mut self, dlci: u8) {
        for entry in self.entries.iter_mut() {
            if matches!(entry, Some((candidate, _)) if *candidate == dlci) {
                *entry = None;
            }
        }
    }

    fn clear_all(&mut self) {
        self.entries = [None; ROUTED_DLCS];
    }
}

/// A composed stack that owns one RFCOMM multiplexer and a configurable set of
/// profile facades.
///
/// The generic profile features select which facades exist. `Config` selects
/// which compiled profiles are actually constructed. One `BluetoothStack`
/// represents one controller and one active ACL link at a time, matching the
/// single-session model of the profile crates.
pub struct BluetoothStack<'a> {
    rfcomm: DefaultRfcommSession,
    pending: PendingActions,
    dlcis: DlciTable,
    #[cfg(feature = "a2dp")]
    a2dp: Option<DefaultSource<'a>>,
    #[cfg(feature = "avrcp")]
    avrcp: Option<DefaultAvrcpTarget>,
    #[cfg(feature = "hfp")]
    audio_gateway: Option<GatewayCore<'a>>,
    #[cfg(feature = "spp")]
    spp: Option<DefaultSppCore>,
    marker: core::marker::PhantomData<&'a ()>,
}

/// The default composed stack type.
pub type DefaultBluetoothStack<'a> = BluetoothStack<'a>;

impl<'a> BluetoothStack<'a> {
    /// Creates a stack from a profile configuration and the caller's PCM
    /// buffers.
    ///
    /// Every enabled media profile must be given its buffers through `media`;
    /// a missing ring returns [`Error::MissingMedia`]. The shared RFCOMM
    /// session always disables auto-accept so the stack can route inbound DLCs
    /// by server channel.
    pub fn new(config: Config, mut media: Media<'a>) -> Result<Self, Error> {
        let _ = &mut media;
        let mut rfcomm_config = config.rfcomm;
        rfcomm_config.auto_accept = false;
        let rfcomm = DefaultRfcommSession::new(rfcomm_config)?;

        #[cfg(feature = "a2dp")]
        let a2dp = match config.a2dp {
            Some(source) => {
                let ring = media.take_a2dp().ok_or(Error::MissingMedia("a2dp"))?;
                Some(DefaultSource::new(source, ring)?)
            }
            None => None,
        };

        #[cfg(feature = "avrcp")]
        let avrcp = config.avrcp.map(DefaultAvrcpTarget::new).transpose()?;

        #[cfg(feature = "hfp")]
        let audio_gateway = match config.audio_gateway {
            Some(gateway) => {
                let (hfp, hsp) = media
                    .take_audio_gateway()
                    .ok_or(Error::MissingMedia("audio gateway"))?;
                Some(GatewayCore::new(gateway.hfp, gateway.hsp, hfp, hsp)?)
            }
            None => None,
        };

        #[cfg(feature = "spp")]
        let spp = config.spp.map(DefaultSppCore::new).transpose()?;

        Ok(Self {
            rfcomm,
            pending: PendingActions::new(),
            dlcis: DlciTable::new(),
            #[cfg(feature = "a2dp")]
            a2dp,
            #[cfg(feature = "avrcp")]
            avrcp,
            #[cfg(feature = "hfp")]
            audio_gateway,
            #[cfg(feature = "spp")]
            spp,
            marker: core::marker::PhantomData,
        })
    }

    /// Registers every enabled profile's PSMs and assigns each facade an owner.
    ///
    /// Call this after `Event::Ready` and before [`Self::listen`]. The shared
    /// RFCOMM PSM is registered once, with auto-accept disabled.
    pub fn register(&self, core: &mut impl StackOps) -> Result<(), Error> {
        if self.uses_rfcomm() {
            self.rfcomm.register_psms(core)?;
            assign(core, bt_classic_rfcomm::PSM, RFCOMM_OWNER)?;
        }

        #[cfg(feature = "a2dp")]
        if let Some(source) = &self.a2dp {
            source.register_psms(core)?;
            assign(core, AVDTP_PSM, A2DP_OWNER)?;
        }

        #[cfg(feature = "avrcp")]
        if let Some(target) = &self.avrcp {
            target.register_psms(core)?;
            assign(core, CONTROL_PSM, AVRCP_OWNER)?;
            assign(core, BROWSING_PSM, AVRCP_OWNER)?;
        }

        Ok(())
    }

    /// Starts listening and accepting for every enabled profile.
    #[allow(unused_variables)]
    pub fn listen(&mut self, now: Instant) -> Result<(), Error> {
        #[cfg(feature = "avrcp")]
        if let Some(target) = self.avrcp.as_mut() {
            target.listen(now)?;
        }

        #[cfg(feature = "hfp")]
        if let Some(gateway) = self.audio_gateway.as_mut() {
            #[cfg(feature = "hsp")]
            {
                gateway.listen(now, &mut self.rfcomm)?;
            }
            #[cfg(not(feature = "hsp"))]
            {
                gateway.listen_for(now, AudioProfile::Hfp, &mut self.rfcomm)?;
            }
        }

        #[cfg(feature = "spp")]
        if let Some(spp) = self.spp.as_mut() {
            spp.listen(now, &mut self.rfcomm)?;
        }

        Ok(())
    }

    /// Routes one core event to the facades that own it.
    ///
    /// The shared RFCOMM session consumes link and L2CAP events, then every
    /// resulting [`RfcommEvent`] is delivered to the profile that owns the
    /// server channel or DLCI. Other facades receive the event when
    /// [`RoutedEvent::is_for`] matches their owner.
    pub fn handle_event(&mut self, now: Instant, routed: RoutedEvent<'_>) {
        if is_rfcomm_event(&routed.event) {
            let _ = self.rfcomm.handle_core_event(now, &routed.event);
            self.drain_rfcomm(now);
        }
        if matches!(routed.event, Event::Disconnected { .. }) {
            // The session usually closes every DLC and emits `Closed` events
            // before this point; clear the routing table anyway so a session
            // that reset without events cannot leave a stale DLCI owner.
            self.dlcis.clear_all();
            #[cfg(feature = "hfp")]
            if let Some(gateway) = self.audio_gateway.as_mut() {
                gateway.clear_dlcis();
            }
        }

        #[cfg(feature = "a2dp")]
        if routed.is_for(A2DP_OWNER)
            && let Some(source) = self.a2dp.as_mut()
        {
            let _ = source.handle_core_event(now, &routed.event);
        }

        #[cfg(feature = "avrcp")]
        if routed.is_for(AVRCP_OWNER)
            && let Some(target) = self.avrcp.as_mut()
        {
            let _ = target.handle_core_event(now, &routed.event);
        }

        #[cfg(feature = "hfp")]
        if routed.is_for(AUDIO_GATEWAY_OWNER)
            && let Some(gateway) = self.audio_gateway.as_mut()
        {
            let _ = gateway.handle_core_event(now, &routed.event, &mut self.rfcomm);
        }

        #[cfg(feature = "spp")]
        if routed.is_for(SPP_OWNER)
            && let Some(spp) = self.spp.as_mut()
        {
            let _ = spp.handle_core_event(now, &routed.event, &mut self.rfcomm);
        }
    }

    /// Polls every facade, applies the queued actions with the correct owner,
    /// retries deferred actions, and routes new RFCOMM events.
    pub fn service(&mut self, now: Instant, core: &mut impl StackOps) -> Result<(), Error> {
        self.pending.retry(core, now)?;

        #[cfg(feature = "a2dp")]
        if let Some(source) = self.a2dp.as_mut() {
            bt_classic_core::drive_for(source, A2DP_OWNER, core, now, &mut self.pending)?;
        }

        #[cfg(feature = "avrcp")]
        if let Some(target) = self.avrcp.as_mut() {
            bt_classic_core::drive_for(target, AVRCP_OWNER, core, now, &mut self.pending)?;
        }

        #[cfg(feature = "hfp")]
        if let Some(gateway) = self.audio_gateway.as_mut() {
            gateway.flush(&mut self.rfcomm);
            while let Some(action) = gateway.poll_action(&mut self.rfcomm) {
                action.apply_for(AUDIO_GATEWAY_OWNER, core, now, &mut self.pending)?;
            }
        }

        #[cfg(feature = "spp")]
        if let Some(spp) = self.spp.as_mut() {
            while let Some(action) = spp.poll_action() {
                action.apply_for(SPP_OWNER, core, now, &mut self.pending)?;
            }
        }

        while let Some(action) = self.rfcomm.poll_action() {
            action.apply_for(RFCOMM_OWNER, core, now, &mut self.pending)?;
        }

        self.pending.retry(core, now)?;
        self.drain_rfcomm(now);
        Ok(())
    }

    /// Expires every profile timer and the shared session.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.rfcomm.handle_timeout(now);
        self.drain_rfcomm(now);

        #[cfg(feature = "a2dp")]
        if let Some(source) = self.a2dp.as_mut() {
            source.handle_timeout(now);
        }

        #[cfg(feature = "avrcp")]
        if let Some(target) = self.avrcp.as_mut() {
            target.handle_timeout(now);
        }

        #[cfg(feature = "hfp")]
        if let Some(gateway) = self.audio_gateway.as_mut() {
            gateway.handle_timeout(now, &mut self.rfcomm);
        }

        #[cfg(feature = "spp")]
        if let Some(spp) = self.spp.as_mut() {
            spp.handle_timeout(now);
        }

        self.drain_rfcomm(now);
    }

    /// Returns the earliest deadline across the shared session and every
    /// enabled profile.
    pub fn next_deadline(&self) -> Option<Instant> {
        #[allow(unused_mut)]
        let mut deadline = self.rfcomm.next_deadline();

        #[cfg(feature = "a2dp")]
        if let Some(source) = &self.a2dp {
            deadline = earliest(deadline, source.next_deadline());
        }

        #[cfg(feature = "avrcp")]
        if let Some(target) = &self.avrcp {
            deadline = earliest(deadline, target.next_deadline());
        }

        #[cfg(feature = "hfp")]
        if let Some(gateway) = &self.audio_gateway {
            deadline = earliest(deadline, gateway.next_deadline());
        }

        #[cfg(feature = "spp")]
        if let Some(spp) = &self.spp {
            deadline = earliest(deadline, spp.next_deadline());
        }

        deadline
    }

    /// Returns whether any enabled profile uses the shared RFCOMM session.
    #[must_use]
    pub fn uses_rfcomm(&self) -> bool {
        #[allow(unused_mut)]
        let mut used = false;
        #[cfg(feature = "hfp")]
        {
            used |= self.audio_gateway.is_some();
        }
        #[cfg(feature = "spp")]
        {
            used |= self.spp.is_some();
        }
        used
    }

    /// Returns the A2DP Audio Source, when enabled.
    #[cfg(feature = "a2dp")]
    #[must_use]
    pub fn a2dp(&mut self) -> Option<&mut DefaultSource<'a>> {
        self.a2dp.as_mut()
    }

    /// Returns the AVRCP Target, when enabled.
    #[cfg(feature = "avrcp")]
    #[must_use]
    pub fn avrcp(&mut self) -> Option<&mut DefaultAvrcpTarget> {
        self.avrcp.as_mut()
    }

    /// Returns the combined HFP/HSP Audio Gateway core, when enabled.
    ///
    /// The caller still drives session operations (`poll_action`, `listen`,
    /// `connect`, `handle_core_event`) through [`BluetoothStack`] so the shared
    /// multiplexer keeps its routing state.
    #[cfg(feature = "hfp")]
    #[must_use]
    pub fn audio_gateway(&mut self) -> Option<&mut GatewayCore<'a>> {
        self.audio_gateway.as_mut()
    }

    /// Returns the SPP serial port view, when enabled.
    #[cfg(feature = "spp")]
    #[must_use]
    pub fn spp(&mut self) -> Option<SppView<'_>> {
        let core = self.spp.as_mut()?;
        Some(SppView {
            core,
            rfcomm: &mut self.rfcomm,
        })
    }

    /// Returns the shared RFCOMM multiplexer's bound ACL handle, when open.
    #[must_use]
    pub fn rfcomm_handle(&self) -> Option<bt_classic_core::ConnHandle> {
        self.rfcomm.handle()
    }

    fn drain_rfcomm(&mut self, now: Instant) {
        loop {
            let step = match self.rfcomm.poll_event() {
                None => break,
                Some(RfcommEvent::Connected { .. }) => continue,
                Some(RfcommEvent::Incoming {
                    handle,
                    dlci,
                    server_channel,
                }) => Step::Incoming {
                    handle,
                    dlci,
                    server_channel,
                },
                Some(RfcommEvent::ChannelOpened { handle, dlci }) => Step::Opened { handle, dlci },
                Some(RfcommEvent::Data { handle, dlci, data }) => {
                    let len = data.len().min(MAX_DATA_EVENT);
                    let mut buffer = [0u8; MAX_DATA_EVENT];
                    buffer[..len].copy_from_slice(&data[..len]);
                    Step::Data {
                        handle,
                        dlci,
                        len,
                        buffer,
                    }
                }
                Some(RfcommEvent::Closed {
                    handle,
                    dlci,
                    reason,
                }) => Step::Closed {
                    handle,
                    dlci,
                    reason,
                },
                Some(RfcommEvent::Credit {
                    handle,
                    dlci,
                    credits,
                }) => Step::Credit {
                    handle,
                    dlci,
                    credits,
                },
                Some(RfcommEvent::Error(error)) => Step::Error(error),
            };
            self.dispatch_step(now, step);
        }
    }

    fn dispatch_step(&mut self, now: Instant, step: Step) {
        match step {
            Step::Incoming {
                handle,
                dlci,
                server_channel,
            } => self.on_incoming(now, handle, dlci, server_channel),
            Step::Opened { handle, dlci } => {
                let slot = self.dlcis.get(dlci).or_else(|| self.infer_slot());
                if let Some(slot) = slot {
                    self.dlcis.set(dlci, slot);
                }
                let event = RfcommEvent::ChannelOpened { handle, dlci };
                self.deliver(slot, now, &event);
            }
            Step::Data {
                handle,
                dlci,
                len,
                buffer,
            } => {
                let event = RfcommEvent::Data {
                    handle,
                    dlci,
                    data: &buffer[..len],
                };
                let slot = self.dlcis.get(dlci);
                match slot {
                    Some(slot) => self.deliver(Some(slot), now, &event),
                    None => self.broadcast(now, &event),
                }
            }
            Step::Closed {
                handle,
                dlci,
                reason,
            } => {
                let event = RfcommEvent::Closed {
                    handle,
                    dlci,
                    reason,
                };
                if dlci == 0 {
                    self.dlcis.clear_all();
                    self.broadcast(now, &event);
                } else {
                    let slot = self.dlcis.get(dlci);
                    match slot {
                        Some(slot) => self.deliver(Some(slot), now, &event),
                        None => self.broadcast(now, &event),
                    }
                    self.dlcis.clear(dlci);
                }
            }
            Step::Credit {
                handle,
                dlci,
                credits,
            } => {
                let event = RfcommEvent::Credit {
                    handle,
                    dlci,
                    credits,
                };
                match self.dlcis.get(dlci) {
                    Some(slot) => self.deliver(Some(slot), now, &event),
                    None => self.broadcast(now, &event),
                }
            }
            Step::Error(error) => {
                let event = RfcommEvent::Error(error);
                self.broadcast(now, &event);
            }
        }
    }

    fn on_incoming(
        &mut self,
        now: Instant,
        handle: bt_classic_core::ConnHandle,
        dlci: u8,
        server_channel: u8,
    ) {
        let _ = (handle, dlci, server_channel);
        let Some(slot) = self.slot_for_channel(server_channel) else {
            let _ = self.rfcomm.reject(now, dlci);
            return;
        };

        #[cfg(all(feature = "hfp", feature = "hsp"))]
        if matches!(slot, Slot::Hfp | Slot::Hsp)
            && let Some(gateway) = self.audio_gateway.as_mut()
        {
            gateway.claim_incoming(dlci, server_channel);
        }
        #[cfg(all(feature = "hfp", not(feature = "hsp")))]
        if matches!(slot, Slot::Hfp)
            && let Some(gateway) = self.audio_gateway.as_mut()
        {
            gateway.claim_incoming(dlci, server_channel);
        }

        #[cfg(feature = "spp")]
        if slot == Slot::Spp {
            self.dlcis.set(dlci, slot);
            if let Some(spp) = self.spp.as_mut() {
                if spp.config().rfcomm.auto_accept {
                    let _ = self.rfcomm.accept(now, dlci);
                } else {
                    spp.handle_incoming(now, handle, dlci, server_channel);
                }
            }
            return;
        }

        let _ = self.rfcomm.accept(now, dlci);
        self.dlcis.set(dlci, slot);
    }

    fn slot_for_channel(&self, server_channel: u8) -> Option<Slot> {
        let _ = server_channel;
        #[cfg(feature = "hfp")]
        if let Some(gateway) = &self.audio_gateway {
            #[cfg(feature = "hsp")]
            if gateway.is_enabled(AudioProfile::Hsp)
                && server_channel == gateway.server_channel(AudioProfile::Hsp)
            {
                return Some(Slot::Hsp);
            }
            if gateway.is_enabled(AudioProfile::Hfp)
                && server_channel == gateway.server_channel(AudioProfile::Hfp)
            {
                return Some(Slot::Hfp);
            }
        }
        #[cfg(feature = "spp")]
        if let Some(spp) = &self.spp
            && spp.owns_server_channel(server_channel)
        {
            return Some(Slot::Spp);
        }
        None
    }

    fn infer_slot(&mut self) -> Option<Slot> {
        #[cfg(feature = "hfp")]
        if let Some(gateway) = self.audio_gateway.as_mut() {
            #[cfg(feature = "hsp")]
            if gateway.hsp().state() == HspState::Connecting {
                return Some(Slot::Hsp);
            }
            if gateway.hfp().state() == HfpState::Connecting {
                return Some(Slot::Hfp);
            }
        }
        #[cfg(feature = "spp")]
        if let Some(spp) = &self.spp
            && spp.state() == SppState::Connecting
        {
            return Some(Slot::Spp);
        }
        None
    }

    fn deliver(&mut self, slot: Option<Slot>, now: Instant, event: &RfcommEvent<'_>) {
        let _ = (now, event);
        match slot {
            #[cfg(feature = "hfp")]
            Some(Slot::Hfp) => {
                if let Some(gateway) = self.audio_gateway.as_mut() {
                    gateway.handle_rfcomm_event(now, event);
                }
            }
            #[cfg(feature = "hsp")]
            Some(Slot::Hsp) => {
                if let Some(gateway) = self.audio_gateway.as_mut() {
                    gateway.handle_rfcomm_event(now, event);
                }
            }
            #[cfg(feature = "spp")]
            Some(Slot::Spp) => {
                if let Some(spp) = self.spp.as_mut() {
                    let _ = spp.handle_rfcomm_event(now, event);
                }
            }
            _ => {}
        }
    }

    fn broadcast(&mut self, now: Instant, event: &RfcommEvent<'_>) {
        let _ = (now, event);
        #[cfg(feature = "hfp")]
        if let Some(gateway) = self.audio_gateway.as_mut() {
            gateway.handle_rfcomm_event(now, event);
        }
        #[cfg(feature = "spp")]
        if let Some(spp) = self.spp.as_mut() {
            let _ = spp.handle_rfcomm_event(now, event);
        }
    }
}

impl BluetoothStack<'_> {
    /// Returns whether the shared session is listening on `server_channel`.
    #[must_use]
    pub fn is_listening_on(&self, server_channel: u8) -> bool {
        self.rfcomm.is_listening(server_channel)
    }
}

fn assign(core: &mut impl StackOps, psm: u16, owner: OwnerId) -> Result<(), Error> {
    match core.set_psm_owner(psm, owner) {
        Ok(()) | Err(bt_classic_core::Error::NotFound) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[allow(dead_code)]
fn earliest(current: Option<Instant>, candidate: Option<Instant>) -> Option<Instant> {
    match (current, candidate) {
        (Some(a), Some(b)) => Some(if Instant::reached(b, a) { a } else { b }),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn is_rfcomm_event(event: &Event<'_>) -> bool {
    matches!(event, Event::Connected { .. } | Event::Disconnected { .. }) || event.l2cap().is_some()
}

enum Step {
    Incoming {
        handle: bt_classic_core::ConnHandle,
        dlci: u8,
        server_channel: u8,
    },
    Opened {
        handle: bt_classic_core::ConnHandle,
        dlci: u8,
    },
    Data {
        handle: bt_classic_core::ConnHandle,
        dlci: u8,
        len: usize,
        buffer: [u8; MAX_DATA_EVENT],
    },
    Closed {
        handle: bt_classic_core::ConnHandle,
        dlci: u8,
        reason: bt_classic_core::Status,
    },
    Credit {
        handle: bt_classic_core::ConnHandle,
        dlci: u8,
        credits: u8,
    },
    Error(bt_classic_rfcomm::Error),
}

/// A view of the SPP serial port sharing the stack's RFCOMM session.
///
/// The view borrows the facade and the session together, so the application
/// can drive SPP control and data transfer without touching the multiplexer.
#[cfg(feature = "spp")]
pub struct SppView<'s> {
    core: &'s mut DefaultSppCore,
    rfcomm: &'s mut DefaultRfcommSession,
}

#[cfg(feature = "spp")]
impl SppView<'_> {
    /// Returns the current SPP state.
    #[must_use]
    pub fn state(&self) -> SppState {
        self.core.state()
    }

    /// Returns the open RFCOMM DLCI.
    #[must_use]
    pub fn dlci(&self) -> Option<u8> {
        self.core.dlci()
    }

    /// Returns whether the serial-port data channel is open.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.core.is_connected()
    }

    /// Returns whether the server is listening.
    #[must_use]
    pub fn is_listening(&self) -> bool {
        self.core.is_listening()
    }

    /// Returns whether the transmit buffer has no queued bytes.
    #[must_use]
    pub fn tx_is_empty(&self) -> bool {
        self.core.tx_is_empty(self.rfcomm)
    }

    /// Returns the next SPP application event.
    pub fn poll_event(&mut self) -> Option<SppEvent<'_>> {
        self.core.poll_event()
    }

    /// Connects to the Serial Port service at `addr`.
    pub fn connect(&mut self, now: Instant, addr: bt_classic_core::BdAddr) -> Result<(), Error> {
        self.core.connect(now, addr, self.rfcomm)?;
        Ok(())
    }

    /// Connects to `server_channel` at `addr` without SDP discovery.
    pub fn connect_channel(
        &mut self,
        now: Instant,
        addr: bt_classic_core::BdAddr,
        server_channel: u8,
    ) -> Result<(), Error> {
        self.core
            .connect_channel(now, addr, server_channel, self.rfcomm)?;
        Ok(())
    }

    /// Listens for an inbound Serial Port connection.
    pub fn listen(&mut self, now: Instant) -> Result<(), Error> {
        self.core.listen(now, self.rfcomm)?;
        Ok(())
    }

    /// Accepts an inbound data channel.
    pub fn accept(&mut self, now: Instant, dlci: u8) -> Result<(), Error> {
        self.core.accept(now, dlci, self.rfcomm)?;
        Ok(())
    }

    /// Rejects an inbound data channel.
    pub fn reject(&mut self, now: Instant, dlci: u8) -> Result<(), Error> {
        self.core.reject(now, dlci, self.rfcomm)?;
        Ok(())
    }

    /// Queues bytes for transmission.
    pub fn send(&mut self, data: &[u8]) -> Result<usize, Error> {
        self.core.send(data, self.rfcomm).map_err(Into::into)
    }

    /// Closes the data channel.
    pub fn close(&mut self, now: Instant) -> Result<(), Error> {
        self.core.close(now, self.rfcomm)?;
        Ok(())
    }

    /// Closes the data channel and the multiplexer.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.core.disconnect(now, self.rfcomm)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn earliest_selects_the_soonest_deadline() {
        let now = Instant::from_micros(1_000);
        let later = Instant::from_micros(5_000);
        assert_eq!(earliest(None, None), None);
        assert_eq!(earliest(Some(now), None), Some(now));
        assert_eq!(earliest(None, Some(later)), Some(later));
        assert_eq!(earliest(Some(later), Some(now)), Some(now));
        assert_eq!(earliest(Some(now), Some(later)), Some(now));
    }
}
