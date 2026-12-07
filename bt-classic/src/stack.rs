//! The composed Bluetooth Classic stack.

use bt_classic_core::{Event, Instant, OwnerId, PendingActions, RoutedEvent, StackOps};
use bt_classic_rfcomm::{MuxEvent, RfcommEvent, RfcommMux, RoutedRfcommEvent};

#[cfg(feature = "a2dp")]
use bt_classic_a2dp::{AVDTP_PSM, DefaultSource};
#[cfg(feature = "avrcp")]
use bt_classic_avrcp::{BROWSING_PSM, CONTROL_PSM, DefaultAvrcpTarget};
#[cfg(feature = "hsp")]
use bt_classic_hfp::HspState;
#[cfg(feature = "hfp")]
use bt_classic_hfp::{AudioProfile, GatewayCore, HfpState};
#[cfg(feature = "spp")]
use bt_classic_spp::{SppCore, SppState, SppView};

#[cfg(feature = "hfp")]
use crate::config::AgConfig;
use crate::config::{
    Config, DEFAULT_AUDIO_EVENTS, DEFAULT_AUDIO_SCO_PACKET, DEFAULT_RFCOMM_DLCS,
    DEFAULT_RFCOMM_EVENTS, DEFAULT_RFCOMM_RX_BACKLOG, DEFAULT_RFCOMM_TX_CAPACITY,
    DEFAULT_SPP_EVENTS, Media,
};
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

/// The number of RFCOMM server channels tracked for inbound routing.
const ROUTED_PROFILES: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    #[cfg(feature = "hfp")]
    Hfp,
    #[cfg(feature = "hsp")]
    Hsp,
    #[cfg(feature = "spp")]
    Spp,
}

/// The HFP/HSP roles enabled at listen time.
#[cfg(feature = "hfp")]
#[derive(Clone, Copy, Debug)]
struct AudioRoles {
    hfp: bool,
    hsp: bool,
}

#[cfg(feature = "hfp")]
impl AudioRoles {
    const NONE: Self = Self {
        hfp: false,
        hsp: false,
    };

    fn from_config(config: Option<AgConfig>) -> Self {
        match config {
            Some(config) => Self {
                hfp: config.hfp_enabled,
                hsp: config.hsp_enabled,
            },
            None => Self::NONE,
        }
    }

    const fn only(profile: AudioProfile) -> Self {
        match profile {
            AudioProfile::Hfp => Self {
                hfp: true,
                hsp: false,
            },
            AudioProfile::Hsp => Self {
                hfp: false,
                hsp: true,
            },
        }
    }
}

/// A composed stack that owns one RFCOMM multiplexer and a configurable set of
/// profile facades.
///
/// The generic profile features select which facades exist. `Config` selects
/// which compiled profiles are actually constructed. One `BluetoothStack`
/// represents one controller and one active ACL link at a time, matching the
/// single-session model of the profile crates.
///
/// The const parameters bound the shared session and the profile queues so a
/// constrained target can shrink them. Use [`DefaultBluetoothStack`] for the
/// profile crates' default capacities.
pub struct BluetoothStack<
    'a,
    const RFCOMM_DLCS: usize = DEFAULT_RFCOMM_DLCS,
    const RFCOMM_TX_CAPACITY: usize = DEFAULT_RFCOMM_TX_CAPACITY,
    const RFCOMM_RX_BACKLOG: usize = DEFAULT_RFCOMM_RX_BACKLOG,
    const RFCOMM_EVENTS: usize = DEFAULT_RFCOMM_EVENTS,
    const AUDIO_SCO_PACKET: usize = DEFAULT_AUDIO_SCO_PACKET,
    const AUDIO_EVENTS: usize = DEFAULT_AUDIO_EVENTS,
    const SPP_EVENTS: usize = DEFAULT_SPP_EVENTS,
> {
    mux: RfcommMux<
        Slot,
        RFCOMM_DLCS,
        RFCOMM_TX_CAPACITY,
        RFCOMM_RX_BACKLOG,
        RFCOMM_EVENTS,
        ROUTED_PROFILES,
    >,
    pending: PendingActions,
    #[cfg(feature = "a2dp")]
    a2dp: Option<DefaultSource<'a>>,
    #[cfg(feature = "avrcp")]
    avrcp: Option<DefaultAvrcpTarget>,
    #[cfg(feature = "hfp")]
    audio_gateway: Option<GatewayCore<'a, AUDIO_SCO_PACKET, AUDIO_EVENTS>>,
    #[cfg(feature = "hfp")]
    audio_roles: AudioRoles,
    #[cfg(feature = "spp")]
    spp: Option<SppCore<SPP_EVENTS>>,
    marker: core::marker::PhantomData<&'a ()>,
}

/// The composed stack with the profile crates' default capacities.
pub type DefaultBluetoothStack<'a> = BluetoothStack<
    'a,
    DEFAULT_RFCOMM_DLCS,
    DEFAULT_RFCOMM_TX_CAPACITY,
    DEFAULT_RFCOMM_RX_BACKLOG,
    DEFAULT_RFCOMM_EVENTS,
    DEFAULT_AUDIO_SCO_PACKET,
    DEFAULT_AUDIO_EVENTS,
    DEFAULT_SPP_EVENTS,
>;

impl<
    'a,
    const RFCOMM_DLCS: usize,
    const RFCOMM_TX_CAPACITY: usize,
    const RFCOMM_RX_BACKLOG: usize,
    const RFCOMM_EVENTS: usize,
    const AUDIO_SCO_PACKET: usize,
    const AUDIO_EVENTS: usize,
    const SPP_EVENTS: usize,
>
    BluetoothStack<
        'a,
        RFCOMM_DLCS,
        RFCOMM_TX_CAPACITY,
        RFCOMM_RX_BACKLOG,
        RFCOMM_EVENTS,
        AUDIO_SCO_PACKET,
        AUDIO_EVENTS,
        SPP_EVENTS,
    >
{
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
        let mut mux = RfcommMux::new(rfcomm_config)?;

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
                Some(GatewayCore::<AUDIO_SCO_PACKET, AUDIO_EVENTS>::new(
                    gateway.hfp,
                    gateway.hsp,
                    hfp,
                    hsp,
                )?)
            }
            None => None,
        };

        #[cfg(feature = "spp")]
        let spp = config.spp.map(SppCore::<SPP_EVENTS>::new).transpose()?;

        #[cfg(feature = "hfp")]
        if let Some(gateway) = &audio_gateway {
            let _ = mux.register(Slot::Hfp, gateway.server_channel(AudioProfile::Hfp));
            #[cfg(feature = "hsp")]
            let _ = mux.register(Slot::Hsp, gateway.server_channel(AudioProfile::Hsp));
        }
        #[cfg(feature = "spp")]
        if let Some(spp) = &spp {
            let _ = mux.register(Slot::Spp, spp.config().server_channel);
        }

        Ok(Self {
            mux,
            pending: PendingActions::new(),
            #[cfg(feature = "a2dp")]
            a2dp,
            #[cfg(feature = "avrcp")]
            avrcp,
            #[cfg(feature = "hfp")]
            audio_gateway,
            #[cfg(feature = "hfp")]
            audio_roles: AudioRoles::from_config(config.audio_gateway),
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
            self.mux.register_psms(core)?;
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
    ///
    /// The HFP/HSP roles come from [`AgConfig::hfp_enabled`] and
    /// [`AgConfig::hsp_enabled`]. Use [`Self::listen_for`] to select one audio
    /// profile at runtime instead.
    #[allow(unused_variables)]
    pub fn listen(&mut self, now: Instant) -> Result<(), Error> {
        #[cfg(feature = "avrcp")]
        if let Some(target) = self.avrcp.as_mut() {
            target.listen(now)?;
        }

        #[cfg(feature = "hfp")]
        if let Some(gateway) = self.audio_gateway.as_mut() {
            let roles = self.audio_roles;
            if roles.hfp {
                gateway.listen_for(now, AudioProfile::Hfp, &mut self.mux)?;
            }
            #[cfg(feature = "hsp")]
            if roles.hsp {
                gateway.listen_for(now, AudioProfile::Hsp, &mut self.mux)?;
            }
            #[cfg(not(feature = "hsp"))]
            let _ = roles.hsp;
        }

        #[cfg(feature = "spp")]
        if let Some(spp) = self.spp.as_mut() {
            spp.listen(now, &mut self.mux)?;
        }

        Ok(())
    }

    /// Starts listening with only one HFP/HSP Audio Gateway profile enabled.
    ///
    /// This is the runtime counterpart to the [`AgConfig`] role flags. Call it
    /// instead of [`Self::listen`] to select one audio profile at listen time;
    /// it then starts the non-audio profiles exactly as [`Self::listen`] does.
    /// The other audio engine stays constructed but is not enabled, so its
    /// server channel is not registered. Roles already enabled by an earlier
    /// [`Self::listen`] call are not disabled; to suppress a role from the
    /// start, set its [`AgConfig`] flag before listening.
    ///
    /// Returns [`Error::Unsupported`] when no Audio Gateway is configured, or
    /// when `profile` is HSP in a build without the `hsp` feature.
    #[cfg(feature = "hfp")]
    pub fn listen_for(&mut self, now: Instant, profile: AudioProfile) -> Result<(), Error> {
        if self.audio_gateway.is_none() {
            return Err(Error::Unsupported("audio gateway"));
        }
        #[cfg(not(feature = "hsp"))]
        if profile == AudioProfile::Hsp {
            return Err(Error::Unsupported("HSP"));
        }
        self.audio_roles = AudioRoles::only(profile);
        self.listen(now)
    }

    /// Routes one core event to the facades that own it.
    ///
    /// The shared RFCOMM session consumes link and L2CAP events, then every
    /// resulting [`RfcommEvent`] is delivered to the profile that owns the
    /// server channel or DLCI. Other facades receive the event when
    /// [`RoutedEvent::is_for`] matches their owner.
    pub fn handle_event(&mut self, now: Instant, routed: RoutedEvent<'_>) {
        if is_rfcomm_event(&routed.event) {
            let _ = self.mux.handle_core_event(now, &routed.event);
            self.drain_rfcomm(now);
        }
        if matches!(routed.event, Event::Disconnected { .. }) {
            // The session usually closes every DLC and emits `Closed` events
            // before this point; clear the routing table anyway so a session
            // that reset without events cannot leave a stale DLCI owner.
            self.mux.clear_dlcis();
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
            let _ = gateway.handle_core_event(now, &routed.event, &mut self.mux);
        }

        #[cfg(feature = "spp")]
        if routed.is_for(SPP_OWNER)
            && let Some(spp) = self.spp.as_mut()
        {
            let _ = spp.handle_core_event(now, &routed.event, &mut self.mux);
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
            gateway.flush(&mut self.mux);
            while let Some(action) = gateway.poll_action(&mut self.mux) {
                action.apply_for(AUDIO_GATEWAY_OWNER, core, now, &mut self.pending)?;
            }
        }

        #[cfg(feature = "spp")]
        if let Some(spp) = self.spp.as_mut() {
            while let Some(action) = spp.poll_action() {
                action.apply_for(SPP_OWNER, core, now, &mut self.pending)?;
            }
        }

        while let Some(action) = self.mux.poll_action() {
            action.apply_for(RFCOMM_OWNER, core, now, &mut self.pending)?;
        }

        self.pending.retry(core, now)?;
        self.drain_rfcomm(now);
        Ok(())
    }

    /// Expires every profile timer and the shared session.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.mux.handle_timeout(now);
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
            gateway.handle_timeout(now, &mut self.mux);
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
        let mut deadline = self.mux.next_deadline();

        #[cfg(feature = "a2dp")]
        if let Some(source) = &self.a2dp {
            deadline = bt_classic_core::earliest([deadline, source.next_deadline()]);
        }

        #[cfg(feature = "avrcp")]
        if let Some(target) = &self.avrcp {
            deadline = bt_classic_core::earliest([deadline, target.next_deadline()]);
        }

        #[cfg(feature = "hfp")]
        if let Some(gateway) = &self.audio_gateway {
            deadline = bt_classic_core::earliest([deadline, gateway.next_deadline()]);
        }

        #[cfg(feature = "spp")]
        if let Some(spp) = &self.spp {
            deadline = bt_classic_core::earliest([deadline, spp.next_deadline()]);
        }

        deadline
    }

    /// Tears down the shared RFCOMM multiplexer and every RFCOMM profile.
    ///
    /// This closes every DLC on the one shared session (the HFP/HSP service
    /// links and any SPP channel) and disconnects its L2CAP channel. It affects
    /// every RFCOMM profile sharing the session, not just one. The A2DP and
    /// AVRCP L2CAP channels are independent and stay open.
    ///
    /// The resulting [`RfcommEvent`]s are drained and delivered to the facades,
    /// and the per-DLC routing table is cleared. The session may queue an L2CAP
    /// disconnect action; run [`Self::service`] afterwards to apply it.
    ///
    /// A session with no open multiplexer is treated as already torn down.
    pub fn disconnect_rfcomm(&mut self, now: Instant) -> Result<(), Error> {
        let result = self.mux.disconnect(now);
        self.mux.clear_dlcis();
        #[cfg(feature = "hfp")]
        if let Some(gateway) = self.audio_gateway.as_mut() {
            gateway.clear_dlcis();
        }
        self.drain_rfcomm(now);
        match result {
            Ok(()) => Ok(()),
            Err(bt_classic_rfcomm::Error::UnexpectedState)
            | Err(bt_classic_rfcomm::Error::NotFound) => Ok(()),
            Err(error) => Err(Error::Rfcomm(error)),
        }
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
    /// The caller can drive profile-specific state and control through the
    /// returned core. Session operations (`listen`, `poll_action`, `connect`,
    /// `handle_core_event`, `disconnect`) still go through [`BluetoothStack`] so
    /// the shared multiplexer keeps its routing state.
    #[cfg(feature = "hfp")]
    #[must_use]
    pub fn audio_gateway(
        &mut self,
    ) -> Option<&mut GatewayCore<'a, AUDIO_SCO_PACKET, AUDIO_EVENTS>> {
        self.audio_gateway.as_mut()
    }

    /// Returns the SPP serial port view, when enabled.
    #[cfg(feature = "spp")]
    #[must_use]
    pub fn spp<'s>(
        &'s mut self,
    ) -> Option<
        SppView<'s, RFCOMM_DLCS, RFCOMM_TX_CAPACITY, RFCOMM_RX_BACKLOG, RFCOMM_EVENTS, SPP_EVENTS>,
    > {
        let core = self.spp.as_mut()?;
        Some(SppView::new(core, &mut self.mux))
    }

    /// Returns the shared RFCOMM multiplexer's bound ACL handle, when open.
    #[must_use]
    pub fn rfcomm_handle(&self) -> Option<bt_classic_core::ConnHandle> {
        self.mux.handle()
    }

    fn drain_rfcomm(&mut self, now: Instant) {
        while let Some(step) = self.mux.poll_step(now) {
            match step {
                MuxEvent::Routed { key, event } => match event {
                    RoutedRfcommEvent::Incoming {
                        handle,
                        dlci,
                        server_channel,
                    } => self.on_incoming(now, key, handle, dlci, server_channel),
                    event => {
                        let borrowed = event.as_event();
                        self.deliver(Some(key), now, &borrowed);
                    }
                },
                MuxEvent::Unrouted(event) => {
                    let borrowed = event.as_event();
                    let slot = match event {
                        RoutedRfcommEvent::Opened { dlci, .. } => {
                            let slot = self.infer_slot();
                            if let Some(slot) = slot {
                                self.mux.bind(dlci, slot);
                            }
                            slot
                        }
                        _ => None,
                    };
                    match slot {
                        Some(slot) => self.deliver(Some(slot), now, &borrowed),
                        None => self.broadcast(now, &borrowed),
                    }
                }
            }
        }
    }

    fn on_incoming(
        &mut self,
        now: Instant,
        slot: Slot,
        handle: bt_classic_core::ConnHandle,
        dlci: u8,
        server_channel: u8,
    ) {
        let _ = handle;

        #[cfg(feature = "hfp")]
        if slot == Slot::Hfp {
            let claimed = self
                .audio_gateway
                .as_mut()
                .is_some_and(|gateway| gateway.claim_incoming(dlci, server_channel));
            if claimed {
                let _ = self.mux.accept(now, dlci);
            } else {
                self.mux.unbind(dlci);
                let _ = self.mux.reject(now, dlci);
            }
            return;
        }

        #[cfg(feature = "hsp")]
        if slot == Slot::Hsp {
            let claimed = self
                .audio_gateway
                .as_mut()
                .is_some_and(|gateway| gateway.claim_incoming(dlci, server_channel));
            if claimed {
                let _ = self.mux.accept(now, dlci);
            } else {
                self.mux.unbind(dlci);
                let _ = self.mux.reject(now, dlci);
            }
            return;
        }

        #[cfg(feature = "spp")]
        if slot == Slot::Spp {
            let owns = self
                .spp
                .as_ref()
                .is_some_and(|spp| spp.owns_server_channel(server_channel));
            if !owns {
                self.mux.unbind(dlci);
                let _ = self.mux.reject(now, dlci);
                return;
            }
            if let Some(spp) = self.spp.as_mut() {
                if spp.config().rfcomm.auto_accept {
                    let _ = self.mux.accept(now, dlci);
                } else {
                    spp.handle_incoming(now, handle, dlci, server_channel);
                }
            }
            return;
        }

        let _ = slot;
        self.mux.unbind(dlci);
        let _ = self.mux.reject(now, dlci);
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

impl<
    'a,
    const RFCOMM_DLCS: usize,
    const RFCOMM_TX_CAPACITY: usize,
    const RFCOMM_RX_BACKLOG: usize,
    const RFCOMM_EVENTS: usize,
    const AUDIO_SCO_PACKET: usize,
    const AUDIO_EVENTS: usize,
    const SPP_EVENTS: usize,
>
    BluetoothStack<
        'a,
        RFCOMM_DLCS,
        RFCOMM_TX_CAPACITY,
        RFCOMM_RX_BACKLOG,
        RFCOMM_EVENTS,
        AUDIO_SCO_PACKET,
        AUDIO_EVENTS,
        SPP_EVENTS,
    >
{
    /// Returns whether the shared session is listening on `server_channel`.
    #[must_use]
    pub fn is_listening_on(&self, server_channel: u8) -> bool {
        self.mux.is_listening(server_channel)
    }
}

fn assign(core: &mut impl StackOps, psm: u16, owner: OwnerId) -> Result<(), Error> {
    match core.set_psm_owner(psm, owner) {
        Ok(()) | Err(bt_classic_core::Error::NotFound) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn is_rfcomm_event(event: &Event<'_>) -> bool {
    matches!(event, Event::Connected { .. } | Event::Disconnected { .. }) || event.l2cap().is_some()
}
