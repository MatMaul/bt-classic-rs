//! The composed Bluetooth Classic stack.

#[cfg(any(
    feature = "a2dp-source",
    feature = "a2dp-sink",
    feature = "avrcp-target",
    feature = "avrcp-controller",
    feature = "pbap-server",
    feature = "map-server"
))]
use bt_classic_core::Registrar;
#[cfg(any(feature = "pbap-server", feature = "map-server"))]
use bt_classic_core::{CoreEventHandler, Listening, Timeline};
use bt_classic_core::{Event, HostOps, L2capAction, OwnerId, PendingActions, RoutedEvent};
use bt_classic_rfcomm::{MuxEvent, RfcommEvent, RfcommMux, RoutedRfcommEvent, ServerChannel};
use bt_core::Instant;

#[cfg(feature = "a2dp-sink")]
use bt_classic_a2dp::A2dpSink;
#[cfg(feature = "a2dp-source")]
use bt_classic_a2dp::DefaultSource;
#[cfg(feature = "avrcp-controller")]
use bt_classic_avrcp::DefaultAvrcpController;
#[cfg(feature = "avrcp-target")]
use bt_classic_avrcp::DefaultAvrcpTarget;
#[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
use bt_classic_hfp::{HfpAction, HfpCore, HfpRole, HfpState};
#[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
use bt_classic_hsp::{HspAction, HspCore, HspRole, HspState};
#[cfg(feature = "map-server")]
use bt_classic_map::{DefaultMapNotificationServer, DefaultMapServer};
#[cfg(any(feature = "pbap-server", feature = "map-server"))]
use bt_classic_obex::ObexActionSource;
#[cfg(feature = "pbap-server")]
use bt_classic_pbap::DefaultPbapServer;
#[cfg(feature = "spp")]
use bt_classic_spp::{SppCore, SppState, SppView};

#[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
use crate::config::A2dpRoleConfig;
#[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
use crate::config::AvrcpRoleConfig;
#[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
use crate::config::HfpRoleConfig;
#[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
use crate::config::HspRoleConfig;
#[cfg(any(feature = "pbap-server", feature = "map-server"))]
use crate::config::ObexServerConfig;
use crate::config::{
    Config, DEFAULT_AUDIO_EVENTS, DEFAULT_AUDIO_SCO_PACKET, DEFAULT_RFCOMM_DLCS,
    DEFAULT_RFCOMM_EVENTS, DEFAULT_RFCOMM_RX_BACKLOG, DEFAULT_RFCOMM_TX_CAPACITY,
    DEFAULT_SPP_EVENTS, Media,
};
use crate::error::Error;
use crate::plan::{PlanError, ServicePlan, Slot};

/// The owner assigned to the one shared RFCOMM multiplexer.
pub const RFCOMM_OWNER: OwnerId = OwnerId::new(1);
/// The owner assigned to the A2DP profile.
#[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
pub const A2DP_OWNER: OwnerId = OwnerId::new(2);
/// The owner assigned to the AVRCP profile.
#[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
pub const AVRCP_OWNER: OwnerId = OwnerId::new(3);
/// The owner assigned to the HFP and HSP profiles when only one audio
/// profile is compiled.
///
/// When both HFP and HSP are compiled each profile gets its own owner so their
/// SDP transactions cannot be routed to the other profile.
#[cfg(any(
    feature = "hfp-ag",
    feature = "hfp-hf",
    feature = "hsp-ag",
    feature = "hsp-hs"
))]
pub const AUDIO_OWNER: OwnerId = OwnerId::new(4);
/// The owner assigned to the HFP profile.
#[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
pub const HFP_OWNER: OwnerId = AUDIO_OWNER;
/// The owner assigned to the HSP profile.
///
/// It shares [`AUDIO_OWNER`] when HFP is not compiled, and is distinct when
/// both audio profiles can coexist on one link.
#[cfg(all(
    any(feature = "hsp-ag", feature = "hsp-hs"),
    not(any(feature = "hfp-ag", feature = "hfp-hf"))
))]
pub const HSP_OWNER: OwnerId = AUDIO_OWNER;
/// The owner assigned to the HSP profile when HFP is also compiled.
#[cfg(all(
    any(feature = "hsp-ag", feature = "hsp-hs"),
    any(feature = "hfp-ag", feature = "hfp-hf")
))]
pub const HSP_OWNER: OwnerId = OwnerId::new(8);
/// The owner assigned to the SPP serial port.
#[cfg(feature = "spp")]
pub const SPP_OWNER: OwnerId = OwnerId::new(5);
/// The owner assigned to the PBAP or MAP MAS server.
#[cfg(any(feature = "pbap-server", feature = "map-server"))]
pub const OBEX_OWNER: OwnerId = OwnerId::new(6);
/// The owner assigned to the MAP notification server.
#[cfg(feature = "map-server")]
pub const MAP_NOTIFICATION_OWNER: OwnerId = OwnerId::new(7);

/// The number of RFCOMM server channels tracked for inbound routing.
const ROUTED_PROFILES: usize = 8;

/// The PBAP PSE or MAP MAS facade, chosen by [`ObexServerConfig`].
#[cfg(any(feature = "pbap-server", feature = "map-server"))]
enum ObexFacade {
    #[cfg(feature = "pbap-server")]
    Pbap(DefaultPbapServer),
    #[cfg(feature = "map-server")]
    Map(DefaultMapServer),
}

#[cfg(any(feature = "pbap-server", feature = "map-server"))]
impl ObexFacade {
    fn register_psms(&self, core: &mut impl HostOps, owner: OwnerId) -> Result<(), Error> {
        match self {
            #[cfg(feature = "pbap-server")]
            Self::Pbap(pbap) => pbap.register_psms(core, owner).map_err(Error::Core),
            #[cfg(feature = "map-server")]
            Self::Map(map) => map.register_psms(core, owner).map_err(Error::Core),
        }
    }

    fn listen(&mut self, now: Instant) -> Result<(), Error> {
        match self {
            #[cfg(feature = "pbap-server")]
            Self::Pbap(pbap) => pbap.listen(now).map_err(Error::Pbap),
            #[cfg(feature = "map-server")]
            Self::Map(map) => map.listen(now).map_err(Error::Map),
        }
    }

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        match self {
            #[cfg(feature = "pbap-server")]
            Self::Pbap(pbap) => pbap.handle_core_event(now, event).map_err(Error::Pbap),
            #[cfg(feature = "map-server")]
            Self::Map(map) => map.handle_core_event(now, event).map_err(Error::Map),
        }
    }

    fn handle_rfcomm_event(&mut self, now: Instant, event: &RfcommEvent<'_>) -> Result<(), Error> {
        match self {
            #[cfg(feature = "pbap-server")]
            Self::Pbap(pbap) => pbap.handle_rfcomm_event(now, event).map_err(Error::Pbap),
            #[cfg(feature = "map-server")]
            Self::Map(map) => map.handle_rfcomm_event(now, event).map_err(Error::Map),
        }
    }

    fn handle_timeout(&mut self, now: Instant) {
        match self {
            #[cfg(feature = "pbap-server")]
            Self::Pbap(pbap) => pbap.handle_timeout(now),
            #[cfg(feature = "map-server")]
            Self::Map(map) => map.handle_timeout(now),
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        match self {
            #[cfg(feature = "pbap-server")]
            Self::Pbap(pbap) => pbap.next_deadline(),
            #[cfg(feature = "map-server")]
            Self::Map(map) => map.next_deadline(),
        }
    }
}

#[cfg(any(feature = "pbap-server", feature = "map-server"))]
impl ObexActionSource for ObexFacade {
    fn poll_obex_action(&mut self) -> Option<bt_classic_obex::ObexAction<'_>> {
        match self {
            #[cfg(feature = "pbap-server")]
            Self::Pbap(pbap) => pbap.poll_action(),
            #[cfg(feature = "map-server")]
            Self::Map(map) => map.poll_action(),
        }
    }

    fn obex_send_complete(&mut self, result: Result<(), bt_classic_rfcomm::Error>) {
        match self {
            #[cfg(feature = "pbap-server")]
            Self::Pbap(pbap) => pbap.send_complete(result),
            #[cfg(feature = "map-server")]
            Self::Map(map) => map.send_complete(result),
        }
    }
}

#[cfg(any(feature = "pbap-server", feature = "map-server"))]
impl CoreEventHandler for ObexFacade {
    type Error = Error;

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
        ObexFacade::handle_core_event(self, now, event)
    }
}

#[cfg(any(feature = "pbap-server", feature = "map-server"))]
impl Registrar for ObexFacade {
    fn register<S: HostOps>(&self, stack: &mut S, owner: OwnerId) -> Result<(), Self::Error> {
        self.register_psms(stack, owner)
    }
}

#[cfg(any(feature = "pbap-server", feature = "map-server"))]
impl Timeline for ObexFacade {
    fn handle_timeout(&mut self, now: Instant) {
        ObexFacade::handle_timeout(self, now);
    }

    fn next_deadline(&self) -> Option<Instant> {
        ObexFacade::next_deadline(self)
    }
}

#[cfg(any(feature = "pbap-server", feature = "map-server"))]
impl Listening for ObexFacade {
    fn listen(&mut self, now: Instant) -> Result<(), Self::Error> {
        ObexFacade::listen(self, now)
    }

    fn is_listening(&self) -> bool {
        match self {
            #[cfg(feature = "pbap-server")]
            Self::Pbap(pbap) => Listening::is_listening(pbap),
            #[cfg(feature = "map-server")]
            Self::Map(map) => Listening::is_listening(map),
        }
    }
}

/// The selected A2DP role.
// Both variants are only compiled together under `--all-features` or another
// dual-role build. Boxing would require an allocator, and the two roles are
// mutually exclusive at runtime, so the extra enum padding is acceptable.
#[allow(clippy::large_enum_variant)]
#[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
enum A2dpFacade<'a> {
    #[cfg(feature = "a2dp-source")]
    Source(DefaultSource<'a>),
    #[cfg(feature = "a2dp-sink")]
    Sink(A2dpSink<'a>),
}

#[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
impl<'a> A2dpFacade<'a> {
    fn register(&self, core: &mut impl HostOps, owner: OwnerId) -> Result<(), Error> {
        match self {
            #[cfg(feature = "a2dp-source")]
            Self::Source(source) => Registrar::register(source, core, owner)?,
            #[cfg(feature = "a2dp-sink")]
            Self::Sink(sink) => Registrar::register(sink, core, owner)?,
        }
        Ok(())
    }

    fn listen(&mut self, now: Instant) -> Result<(), Error> {
        let _ = now;
        match self {
            #[cfg(feature = "a2dp-source")]
            Self::Source(_) => Ok(()),
            #[cfg(feature = "a2dp-sink")]
            Self::Sink(sink) => sink.listen(now).map_err(Error::A2dp),
        }
    }

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        match self {
            #[cfg(feature = "a2dp-source")]
            Self::Source(source) => source.handle_core_event(now, event).map_err(Error::A2dp),
            #[cfg(feature = "a2dp-sink")]
            Self::Sink(sink) => sink.handle_core_event(now, event).map_err(Error::A2dp),
        }
    }

    fn drive(
        &mut self,
        owner: OwnerId,
        core: &mut impl HostOps,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), Error> {
        match self {
            #[cfg(feature = "a2dp-source")]
            Self::Source(source) => {
                bt_classic_core::drive_for(source, owner, core, now, pending)?;
            }
            #[cfg(feature = "a2dp-sink")]
            Self::Sink(sink) => {
                bt_classic_core::drive_for(sink, owner, core, now, pending)?;
            }
        }
        Ok(())
    }

    fn handle_timeout(&mut self, now: Instant) {
        match self {
            #[cfg(feature = "a2dp-source")]
            Self::Source(source) => source.handle_timeout(now),
            #[cfg(feature = "a2dp-sink")]
            Self::Sink(sink) => sink.handle_timeout(now),
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        match self {
            #[cfg(feature = "a2dp-source")]
            Self::Source(source) => source.next_deadline(),
            #[cfg(feature = "a2dp-sink")]
            Self::Sink(sink) => sink.next_deadline(),
        }
    }

    #[cfg(feature = "a2dp-source")]
    fn as_source(&mut self) -> Option<&mut DefaultSource<'a>> {
        match self {
            Self::Source(source) => Some(source),
            #[cfg(feature = "a2dp-sink")]
            Self::Sink(_) => None,
        }
    }

    #[cfg(feature = "a2dp-sink")]
    fn as_sink(&mut self) -> Option<&mut A2dpSink<'a>> {
        match self {
            #[cfg(feature = "a2dp-source")]
            Self::Source(_) => None,
            Self::Sink(sink) => Some(sink),
        }
    }
}

/// The selected AVRCP role.
#[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
enum AvrcpFacade {
    #[cfg(feature = "avrcp-target")]
    Target(DefaultAvrcpTarget),
    #[cfg(feature = "avrcp-controller")]
    Controller(DefaultAvrcpController),
}

#[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
impl AvrcpFacade {
    fn register(&self, core: &mut impl HostOps, owner: OwnerId) -> Result<(), Error> {
        match self {
            #[cfg(feature = "avrcp-target")]
            Self::Target(target) => Registrar::register(target, core, owner)?,
            #[cfg(feature = "avrcp-controller")]
            Self::Controller(controller) => Registrar::register(controller, core, owner)?,
        }
        Ok(())
    }

    fn listen(&mut self, now: Instant) -> Result<(), Error> {
        let _ = now;
        match self {
            #[cfg(feature = "avrcp-target")]
            Self::Target(target) => target.listen(now).map_err(Error::Avrcp),
            #[cfg(feature = "avrcp-controller")]
            Self::Controller(_) => Ok(()),
        }
    }

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        match self {
            #[cfg(feature = "avrcp-target")]
            Self::Target(target) => target.handle_core_event(now, event).map_err(Error::Avrcp),
            #[cfg(feature = "avrcp-controller")]
            Self::Controller(controller) => controller
                .handle_core_event(now, event)
                .map_err(Error::Avrcp),
        }
    }

    fn drive(
        &mut self,
        owner: OwnerId,
        core: &mut impl HostOps,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), Error> {
        match self {
            #[cfg(feature = "avrcp-target")]
            Self::Target(target) => {
                bt_classic_core::drive_for(target, owner, core, now, pending)?;
            }
            #[cfg(feature = "avrcp-controller")]
            Self::Controller(controller) => {
                bt_classic_core::drive_for(controller, owner, core, now, pending)?;
            }
        }
        Ok(())
    }

    fn handle_timeout(&mut self, now: Instant) {
        match self {
            #[cfg(feature = "avrcp-target")]
            Self::Target(target) => target.handle_timeout(now),
            #[cfg(feature = "avrcp-controller")]
            Self::Controller(controller) => controller.handle_timeout(now),
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        match self {
            #[cfg(feature = "avrcp-target")]
            Self::Target(target) => target.next_deadline(),
            #[cfg(feature = "avrcp-controller")]
            Self::Controller(controller) => controller.next_deadline(),
        }
    }

    #[cfg(feature = "avrcp-target")]
    fn as_target(&mut self) -> Option<&mut DefaultAvrcpTarget> {
        match self {
            Self::Target(target) => Some(target),
            #[cfg(feature = "avrcp-controller")]
            Self::Controller(_) => None,
        }
    }

    #[cfg(feature = "avrcp-controller")]
    fn as_controller(&mut self) -> Option<&mut DefaultAvrcpController> {
        match self {
            #[cfg(feature = "avrcp-target")]
            Self::Target(_) => None,
            Self::Controller(controller) => Some(controller),
        }
    }
}

/// A composed stack that owns one RFCOMM multiplexer and a configurable set of
/// profile facades.
///
/// The generic profile features select which facades exist. `Config` selects
/// which compiled profiles are actually constructed. One `ComposedStack`
/// represents one controller and one active ACL link at a time, matching the
/// single-session model of the profile crates.
///
/// The const parameters bound the shared session and the profile queues so a
/// constrained target can shrink them. Use [`DefaultComposedStack`] for the
/// profile crates' default capacities.
pub struct ComposedStack<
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
    #[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
    a2dp: Option<A2dpFacade<'a>>,
    #[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
    avrcp: Option<AvrcpFacade>,
    #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
    hfp: Option<HfpCore<'a, AUDIO_SCO_PACKET, AUDIO_EVENTS>>,
    #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
    hsp: Option<HspCore<'a, AUDIO_SCO_PACKET, AUDIO_EVENTS>>,
    #[cfg(any(
        feature = "hfp-ag",
        feature = "hfp-hf",
        feature = "hsp-ag",
        feature = "hsp-hs"
    ))]
    active_audio: Option<Slot>,
    #[cfg(feature = "spp")]
    spp: Option<SppCore<SPP_EVENTS>>,
    #[cfg(any(feature = "pbap-server", feature = "map-server"))]
    obex: Option<ObexFacade>,
    #[cfg(feature = "map-server")]
    map_notification: Option<DefaultMapNotificationServer>,
    services: bt_classic_core::ServiceSet,
    plan: ServicePlan,
    marker: core::marker::PhantomData<&'a ()>,
}

/// The composed stack with the profile crates' default capacities.
pub type DefaultComposedStack<'a> = ComposedStack<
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
    ComposedStack<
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
    ///
    /// Every enabled profile's RFCOMM server channel and L2CAP PSM are
    /// validated before any facade is built. Two profiles that claim the same
    /// value are rejected with [`Error::Plan`], so a conflicting configuration
    /// cannot silently overwrite a route.
    pub fn new(config: Config, mut media: Media<'a>) -> Result<Self, Error> {
        let plan = ServicePlan::from_config(&config)?;
        if !config.services.is_empty() {
            plan.validate_services(config.services.as_slice())?;
        }
        let services = config.services;
        let _ = &mut media;
        let mut rfcomm_config = config.rfcomm;
        rfcomm_config.auto_accept = false;
        #[allow(unused_mut)]
        let mut mux = RfcommMux::new(rfcomm_config)?;

        #[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
        let a2dp = match config.a2dp {
            #[cfg(feature = "a2dp-source")]
            Some(A2dpRoleConfig::Source(config)) => {
                let ring = media.take_a2dp().ok_or(Error::MissingMedia("a2dp"))?;
                Some(A2dpFacade::Source(DefaultSource::new(config, ring)?))
            }
            #[cfg(feature = "a2dp-sink")]
            Some(A2dpRoleConfig::Sink(config)) => {
                let ring = media.take_a2dp().ok_or(Error::MissingMedia("a2dp"))?;
                Some(A2dpFacade::Sink(A2dpSink::new(config, ring)?))
            }
            None => None,
        };

        #[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
        let avrcp = match config.avrcp {
            #[cfg(feature = "avrcp-target")]
            Some(AvrcpRoleConfig::Target(config)) => {
                Some(AvrcpFacade::Target(DefaultAvrcpTarget::new(config)?))
            }
            #[cfg(feature = "avrcp-controller")]
            Some(AvrcpRoleConfig::Controller(config)) => Some(AvrcpFacade::Controller(
                DefaultAvrcpController::new(config)?,
            )),
            None => None,
        };

        #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
        let hfp = match config.hfp {
            #[cfg(feature = "hfp-ag")]
            Some(HfpRoleConfig::AudioGateway(config)) => {
                let pcm = media.take_hfp().ok_or(Error::MissingMedia("hfp"))?;
                Some(HfpCore::new(HfpRole::AudioGateway, config, pcm)?)
            }
            #[cfg(feature = "hfp-hf")]
            Some(HfpRoleConfig::HandsFree(config)) => {
                let pcm = media.take_hfp().ok_or(Error::MissingMedia("hfp"))?;
                Some(HfpCore::new(HfpRole::HandsFree, config, pcm)?)
            }
            None => None,
        };

        #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
        let hsp = match config.hsp {
            #[cfg(feature = "hsp-ag")]
            Some(HspRoleConfig::AudioGateway(config)) => {
                let pcm = media.take_hsp().ok_or(Error::MissingMedia("hsp"))?;
                Some(HspCore::new(HspRole::AudioGateway, config, pcm)?)
            }
            #[cfg(feature = "hsp-hs")]
            Some(HspRoleConfig::Headset(config)) => {
                let pcm = media.take_hsp().ok_or(Error::MissingMedia("hsp"))?;
                Some(HspCore::new(HspRole::Headset, config, pcm)?)
            }
            None => None,
        };

        #[cfg(feature = "spp")]
        let spp = config.spp.map(SppCore::<SPP_EVENTS>::new).transpose()?;

        #[cfg(any(feature = "pbap-server", feature = "map-server"))]
        let obex = match config.obex_server {
            #[cfg(feature = "pbap-server")]
            Some(ObexServerConfig::Pbap(pbap)) => {
                Some(ObexFacade::Pbap(DefaultPbapServer::new(pbap)?))
            }
            #[cfg(feature = "map-server")]
            Some(ObexServerConfig::Map(map)) => Some(ObexFacade::Map(DefaultMapServer::new(map)?)),
            _ => None,
        };

        #[cfg(feature = "map-server")]
        let map_notification = config
            .map_notification
            .map(DefaultMapNotificationServer::new)
            .transpose()?;

        for (slot, channel) in plan.rfcomm_bindings() {
            mux.register(slot, channel)?;
        }

        Ok(Self {
            mux,
            pending: PendingActions::new(),
            #[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
            a2dp,
            #[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
            avrcp,
            #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
            hfp,
            #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
            hsp,
            #[cfg(any(
                feature = "hfp-ag",
                feature = "hfp-hf",
                feature = "hsp-ag",
                feature = "hsp-hs"
            ))]
            active_audio: None,
            #[cfg(feature = "spp")]
            spp,
            #[cfg(any(feature = "pbap-server", feature = "map-server"))]
            obex,
            #[cfg(feature = "map-server")]
            map_notification,
            services,
            plan,
            marker: core::marker::PhantomData,
        })
    }

    /// Registers every enabled profile's PSMs and assigns each facade an owner.
    ///
    /// Call this after `Event::Ready` and before [`Self::listen`]. The shared
    /// RFCOMM PSM is registered once, with auto-accept disabled.
    pub fn register(&self, core: &mut impl HostOps) -> Result<(), Error> {
        if self.uses_rfcomm() {
            bt_classic_core::Registrar::register(&*self.mux, core, RFCOMM_OWNER)?;
        }

        #[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
        if let Some(a2dp) = &self.a2dp {
            a2dp.register(core, A2DP_OWNER)?;
        }

        #[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
        if let Some(avrcp) = &self.avrcp {
            avrcp.register(core, AVRCP_OWNER)?;
        }

        #[cfg(any(feature = "pbap-server", feature = "map-server"))]
        if let Some(obex) = &self.obex {
            Registrar::register(obex, core, OBEX_OWNER)?;
        }

        #[cfg(feature = "map-server")]
        if let Some(mns) = &self.map_notification {
            Registrar::register(mns, core, MAP_NOTIFICATION_OWNER)?;
        }

        for (slot, psm) in self.plan.psm_bindings() {
            let Some(owner) = owner_for_slot(slot) else {
                continue;
            };
            if core.psm_owner(psm) != Some(owner) {
                return Err(Error::Plan(PlanError::PsmNotRegistered { psm, slot }));
            }
        }

        Ok(())
    }

    /// Returns the validated plan used to construct this stack.
    #[must_use]
    pub const fn service_plan(&self) -> &ServicePlan {
        &self.plan
    }

    /// Returns the service registry used to construct this stack.
    ///
    /// Pass the same set to [`bt_classic_core::SdpConfig::services`] when
    /// constructing the [`Host`](bt_classic_core::Host); the stack has already
    /// verified that every bearer it registers is advertised by this set.
    #[must_use]
    pub const fn services(&self) -> bt_classic_core::ServiceSet {
        self.services
    }

    /// Starts listening and accepting for every enabled profile.
    ///
    /// The A2DP source and AVRCP controller roles initiate connections instead
    /// of listening, so this is a no-op for them. Use their accessors to call
    /// `connect`.
    #[allow(unused_variables)]
    pub fn listen(&mut self, now: Instant) -> Result<(), Error> {
        #[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
        if let Some(a2dp) = self.a2dp.as_mut() {
            a2dp.listen(now)?;
        }

        #[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
        if let Some(avrcp) = self.avrcp.as_mut() {
            avrcp.listen(now)?;
        }

        #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
        if let Some(hfp) = self.hfp.as_mut() {
            hfp.listen(now, &mut self.mux)?;
        }

        #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
        if let Some(hsp) = self.hsp.as_mut() {
            hsp.listen(now, &mut self.mux)?;
        }

        #[cfg(feature = "spp")]
        if let Some(spp) = self.spp.as_mut() {
            spp.listen(now, &mut self.mux)?;
        }

        #[cfg(any(feature = "pbap-server", feature = "map-server"))]
        if let Some(obex) = self.obex.as_mut() {
            Listening::listen(obex, now)?;
        }

        #[cfg(feature = "map-server")]
        if let Some(mns) = self.map_notification.as_mut() {
            Listening::listen(mns, now)?;
        }

        Ok(())
    }

    /// Routes one core event to the facades that own it.
    ///
    /// The shared RFCOMM session consumes link and L2CAP events, then every
    /// resulting [`RfcommEvent`] is delivered to the profile that owns the
    /// server channel or DLCI. Other facades receive the event when
    /// [`RoutedEvent::is_for`] matches their owner.
    ///
    /// Every facade still receives the event when an earlier one fails. The
    /// first failure is logged and returned so the caller can react to it.
    pub fn handle_event(&mut self, now: Instant, routed: RoutedEvent<'_>) -> Result<(), Error> {
        let mut error = None;

        if is_rfcomm_event(&routed.event) {
            note_error(&mut error, self.mux.handle_core_event(now, &routed.event));
            note_error(&mut error, self.drain_rfcomm(now));
        }
        // The session drops its handle when its own link goes down. Another
        // link's teardown must not touch the open DLCs or the active call.
        if matches!(routed.event, Event::Disconnected { .. }) && self.mux.handle().is_none() {
            // The session usually closes every DLC and emits `Closed` events
            // before this point; clear the routing table anyway so a session
            // that reset without events cannot leave a stale DLCI owner.
            self.mux.clear_dlcis();
            #[cfg(any(
                feature = "hfp-ag",
                feature = "hfp-hf",
                feature = "hsp-ag",
                feature = "hsp-hs"
            ))]
            {
                self.active_audio = None;
            }
        }

        #[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
        if routed.is_for(A2DP_OWNER)
            && let Some(a2dp) = self.a2dp.as_mut()
        {
            note_error(&mut error, a2dp.handle_core_event(now, &routed.event));
        }

        #[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
        if routed.is_for(AVRCP_OWNER)
            && let Some(avrcp) = self.avrcp.as_mut()
        {
            note_error(&mut error, avrcp.handle_core_event(now, &routed.event));
        }

        #[cfg(any(
            feature = "hfp-ag",
            feature = "hfp-hf",
            feature = "hsp-ag",
            feature = "hsp-hs"
        ))]
        {
            let sco = is_sco_event(&routed.event);
            #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
            if routed.is_for(HFP_OWNER)
                && (!sco || matches!(self.active_audio, Some(Slot::Hfp)))
                && let Some(hfp) = self.hfp.as_mut()
            {
                note_error(
                    &mut error,
                    hfp.handle_core_event(now, &routed.event, &mut self.mux),
                );
            }
            #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
            if routed.is_for(HSP_OWNER)
                && (!sco || matches!(self.active_audio, Some(Slot::Hsp)))
                && let Some(hsp) = self.hsp.as_mut()
            {
                note_error(
                    &mut error,
                    hsp.handle_core_event(now, &routed.event, &mut self.mux),
                );
            }
        }

        #[cfg(feature = "spp")]
        if routed.is_for(SPP_OWNER)
            && let Some(spp) = self.spp.as_mut()
        {
            note_error(
                &mut error,
                spp.handle_core_event(now, &routed.event, &mut self.mux),
            );
        }

        #[cfg(any(feature = "pbap-server", feature = "map-server"))]
        if routed.is_for(OBEX_OWNER)
            && let Some(obex) = self.obex.as_mut()
        {
            note_error(&mut error, obex.handle_core_event(now, &routed.event));
        }

        #[cfg(feature = "map-server")]
        if routed.is_for(MAP_NOTIFICATION_OWNER)
            && let Some(mns) = self.map_notification.as_mut()
        {
            note_error(&mut error, mns.handle_core_event(now, &routed.event));
        }

        error.map_or(Ok(()), Err)
    }

    /// Polls every facade, applies the queued actions with the correct owner,
    /// retries deferred actions, and routes new RFCOMM events.
    pub fn service(&mut self, now: Instant, core: &mut impl HostOps) -> Result<(), Error> {
        self.pending.retry(core, now)?;

        #[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
        if let Some(a2dp) = self.a2dp.as_mut() {
            a2dp.drive(A2DP_OWNER, core, now, &mut self.pending)?;
        }

        #[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
        if let Some(avrcp) = self.avrcp.as_mut() {
            avrcp.drive(AVRCP_OWNER, core, now, &mut self.pending)?;
        }

        #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
        if let Some(hfp) = self.hfp.as_mut() {
            hfp.flush(&mut self.mux);
            while let Some(action) = hfp.poll_action(&mut self.mux) {
                let owner = match &action {
                    HfpAction::L2cap(
                        L2capAction::SdpConnect { .. }
                        | L2capAction::SdpSearch { .. }
                        | L2capAction::SdpContinue { .. }
                        | L2capAction::SdpDisconnect { .. },
                    ) => HFP_OWNER,
                    _ => RFCOMM_OWNER,
                };
                action.apply_for(owner, core, now, &mut self.pending)?;
            }
        }

        #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
        if let Some(hsp) = self.hsp.as_mut() {
            hsp.flush(&mut self.mux);
            while let Some(action) = hsp.poll_action(&mut self.mux) {
                let owner = match &action {
                    HspAction::L2cap(
                        L2capAction::SdpConnect { .. }
                        | L2capAction::SdpSearch { .. }
                        | L2capAction::SdpContinue { .. }
                        | L2capAction::SdpDisconnect { .. },
                    ) => HSP_OWNER,
                    _ => RFCOMM_OWNER,
                };
                action.apply_for(owner, core, now, &mut self.pending)?;
            }
        }

        #[cfg(feature = "spp")]
        if let Some(spp) = self.spp.as_mut() {
            while let Some(action) = spp.poll_action() {
                action.apply_for(SPP_OWNER, core, now, &mut self.pending)?;
            }
        }

        #[cfg(any(feature = "pbap-server", feature = "map-server"))]
        if let Some(obex) = self.obex.as_mut() {
            bt_classic_obex::drive_obex_for(
                obex,
                OBEX_OWNER,
                &mut self.mux,
                now,
                core,
                &mut self.pending,
            )?;
        }

        #[cfg(feature = "map-server")]
        if let Some(mns) = self.map_notification.as_mut() {
            bt_classic_obex::drive_obex_for(
                mns,
                MAP_NOTIFICATION_OWNER,
                &mut self.mux,
                now,
                core,
                &mut self.pending,
            )?;
        }

        while let Some(action) = self.mux.poll_action() {
            action.apply_for(RFCOMM_OWNER, core, now, &mut self.pending)?;
        }

        self.pending.retry(core, now)?;
        self.drain_rfcomm(now)?;
        Ok(())
    }

    /// Expires every profile timer and the shared session.
    ///
    /// Returns the first facade error produced while draining the resulting
    /// RFCOMM events, after every timer has still been serviced.
    pub fn handle_timeout(&mut self, now: Instant) -> Result<(), Error> {
        let mut error = None;
        self.mux.handle_timeout(now);
        note_error(&mut error, self.drain_rfcomm(now));

        #[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
        if let Some(a2dp) = self.a2dp.as_mut() {
            a2dp.handle_timeout(now);
        }

        #[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
        if let Some(avrcp) = self.avrcp.as_mut() {
            avrcp.handle_timeout(now);
        }

        #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
        if let Some(hfp) = self.hfp.as_mut() {
            hfp.handle_timeout(now, &mut self.mux);
        }

        #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
        if let Some(hsp) = self.hsp.as_mut() {
            hsp.handle_timeout(now, &mut self.mux);
        }

        #[cfg(feature = "spp")]
        if let Some(spp) = self.spp.as_mut() {
            spp.handle_timeout(now);
        }

        #[cfg(any(feature = "pbap-server", feature = "map-server"))]
        if let Some(obex) = self.obex.as_mut() {
            obex.handle_timeout(now);
        }

        #[cfg(feature = "map-server")]
        if let Some(mns) = self.map_notification.as_mut() {
            mns.handle_timeout(now);
        }

        note_error(&mut error, self.drain_rfcomm(now));
        error.map_or(Ok(()), Err)
    }

    /// Returns the earliest deadline across the shared session and every
    /// enabled profile.
    pub fn next_deadline(&self) -> Option<Instant> {
        #[allow(unused_mut)]
        let mut deadline = self.mux.next_deadline();

        #[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
        if let Some(a2dp) = &self.a2dp {
            deadline = bt_core::earliest([deadline, a2dp.next_deadline()]);
        }

        #[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
        if let Some(avrcp) = &self.avrcp {
            deadline = bt_core::earliest([deadline, avrcp.next_deadline()]);
        }

        #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
        if let Some(hfp) = &self.hfp {
            deadline = bt_core::earliest([deadline, hfp.next_deadline()]);
        }

        #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
        if let Some(hsp) = &self.hsp {
            deadline = bt_core::earliest([deadline, hsp.next_deadline()]);
        }

        #[cfg(feature = "spp")]
        if let Some(spp) = &self.spp {
            deadline = bt_core::earliest([deadline, spp.next_deadline()]);
        }

        #[cfg(any(feature = "pbap-server", feature = "map-server"))]
        if let Some(obex) = &self.obex {
            deadline = bt_core::earliest([deadline, obex.next_deadline()]);
        }

        #[cfg(feature = "map-server")]
        if let Some(mns) = &self.map_notification {
            deadline = bt_core::earliest([deadline, mns.next_deadline()]);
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
        #[cfg(any(
            feature = "hfp-ag",
            feature = "hfp-hf",
            feature = "hsp-ag",
            feature = "hsp-hs"
        ))]
        {
            self.active_audio = None;
        }
        let mut error = None;
        note_error(
            &mut error,
            match result {
                Ok(())
                | Err(bt_classic_rfcomm::Error::UnexpectedState)
                | Err(bt_classic_rfcomm::Error::NotFound) => Ok(()),
                Err(error) => Err(Error::Rfcomm(error)),
            },
        );
        note_error(&mut error, self.drain_rfcomm(now));
        error.map_or(Ok(()), Err)
    }

    /// Returns whether any enabled profile uses the shared RFCOMM session.
    #[must_use]
    pub fn uses_rfcomm(&self) -> bool {
        #[allow(unused_mut)]
        let mut used = false;
        #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
        {
            used |= self.hfp.is_some();
        }
        #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
        {
            used |= self.hsp.is_some();
        }
        #[cfg(feature = "spp")]
        {
            used |= self.spp.is_some();
        }
        #[cfg(any(feature = "pbap-server", feature = "map-server"))]
        {
            used |= self.obex.is_some();
        }
        #[cfg(feature = "map-server")]
        {
            used |= self.map_notification.is_some();
        }
        used
    }

    /// Returns the A2DP Audio Source, when it is the configured A2DP role.
    #[cfg(feature = "a2dp-source")]
    #[must_use]
    pub fn a2dp_source(&mut self) -> Option<&mut DefaultSource<'a>> {
        self.a2dp.as_mut()?.as_source()
    }

    /// Returns the A2DP Audio Sink, when it is the configured A2DP role.
    #[cfg(feature = "a2dp-sink")]
    #[must_use]
    pub fn a2dp_sink(&mut self) -> Option<&mut A2dpSink<'a>> {
        self.a2dp.as_mut()?.as_sink()
    }

    /// Returns the AVRCP Target, when it is the configured AVRCP role.
    #[cfg(feature = "avrcp-target")]
    #[must_use]
    pub fn avrcp_target(&mut self) -> Option<&mut DefaultAvrcpTarget> {
        self.avrcp.as_mut()?.as_target()
    }

    /// Returns the AVRCP Controller, when it is the configured AVRCP role.
    #[cfg(feature = "avrcp-controller")]
    #[must_use]
    pub fn avrcp_controller(&mut self) -> Option<&mut DefaultAvrcpController> {
        self.avrcp.as_mut()?.as_controller()
    }

    /// Returns the HFP core, when enabled.
    ///
    /// The role (Audio Gateway or Hands-Free) is the one selected in
    /// [`Config`]. The caller can drive profile-specific state and control
    /// through the returned core. Session operations (`listen`, `poll_action`,
    /// `connect`, `handle_core_event`, `disconnect`) still go through
    /// [`ComposedStack`] so the shared multiplexer keeps its routing state.
    #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
    #[must_use]
    pub fn hfp(&mut self) -> Option<&mut HfpCore<'a, AUDIO_SCO_PACKET, AUDIO_EVENTS>> {
        self.hfp.as_mut()
    }

    /// Returns the HSP core, when enabled.
    ///
    /// The role (Audio Gateway or Headset) is the one selected in [`Config`].
    /// The caller can drive profile-specific state and control through the
    /// returned core. Session operations (`listen`, `poll_action`, `connect`,
    /// `handle_core_event`, `disconnect`) still go through [`ComposedStack`] so
    /// the shared multiplexer keeps its routing state.
    #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
    #[must_use]
    pub fn hsp(&mut self) -> Option<&mut HspCore<'a, AUDIO_SCO_PACKET, AUDIO_EVENTS>> {
        self.hsp.as_mut()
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

    /// Returns the PBAP server, when it is the configured OBEX server.
    #[cfg(feature = "pbap-server")]
    #[must_use]
    pub fn pbap(&mut self) -> Option<&mut DefaultPbapServer> {
        match self.obex.as_mut()? {
            #[cfg(feature = "pbap-server")]
            ObexFacade::Pbap(pbap) => Some(pbap),
            #[cfg(feature = "map-server")]
            ObexFacade::Map(_) => None,
        }
    }

    /// Returns the MAP MAS server, when it is the configured OBEX server.
    #[cfg(feature = "map-server")]
    #[must_use]
    pub fn map(&mut self) -> Option<&mut DefaultMapServer> {
        match self.obex.as_mut()? {
            #[cfg(feature = "pbap-server")]
            ObexFacade::Pbap(_) => None,
            #[cfg(feature = "map-server")]
            ObexFacade::Map(map) => Some(map),
        }
    }

    /// Returns the MAP notification server, when enabled.
    #[cfg(feature = "map-server")]
    #[must_use]
    pub fn map_notification(&mut self) -> Option<&mut DefaultMapNotificationServer> {
        self.map_notification.as_mut()
    }

    /// Returns the shared RFCOMM multiplexer's bound ACL handle, when open.
    #[must_use]
    pub fn rfcomm_handle(&self) -> Option<bt_core::ConnHandle> {
        self.mux.handle()
    }

    fn drain_rfcomm(&mut self, now: Instant) -> Result<(), Error> {
        let mut error = None;
        while let Some(step) = self.mux.poll_step(now) {
            match step {
                MuxEvent::Routed { key, event } => match event {
                    RoutedRfcommEvent::Incoming {
                        handle,
                        dlci,
                        server_channel,
                    } => note_error(
                        &mut error,
                        self.on_incoming(now, key, handle, dlci, server_channel),
                    ),
                    event => {
                        let borrowed = event.as_event();
                        note_error(&mut error, self.deliver(Some(key), now, &borrowed));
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
                        Some(slot) => {
                            note_error(&mut error, self.deliver(Some(slot), now, &borrowed));
                        }
                        None => note_error(&mut error, self.broadcast(now, &borrowed)),
                    }
                }
            }
        }
        error.map_or(Ok(()), Err)
    }

    fn on_incoming(
        &mut self,
        now: Instant,
        slot: Slot,
        handle: bt_core::ConnHandle,
        dlci: u8,
        server_channel: ServerChannel,
    ) -> Result<(), Error> {
        let _ = handle;
        let _ = server_channel;
        let mut error = None;

        #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
        if slot == Slot::Hfp {
            let claimed = self
                .hfp
                .as_ref()
                .is_some_and(|hfp| hfp.owns_channel(server_channel));
            if claimed {
                note_error(&mut error, self.mux.accept(now, dlci));
            } else {
                self.mux.unbind(dlci);
                note_error(&mut error, self.mux.reject(now, dlci));
            }
            return error.map_or(Ok(()), Err);
        }

        #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
        if slot == Slot::Hsp {
            let claimed = self
                .hsp
                .as_ref()
                .is_some_and(|hsp| hsp.owns_channel(server_channel));
            if claimed {
                note_error(&mut error, self.mux.accept(now, dlci));
            } else {
                self.mux.unbind(dlci);
                note_error(&mut error, self.mux.reject(now, dlci));
            }
            return error.map_or(Ok(()), Err);
        }

        #[cfg(feature = "spp")]
        if slot == Slot::Spp {
            let owns = self
                .spp
                .as_ref()
                .is_some_and(|spp| spp.owns_server_channel(server_channel));
            if !owns {
                self.mux.unbind(dlci);
                note_error(&mut error, self.mux.reject(now, dlci));
                return error.map_or(Ok(()), Err);
            }
            if let Some(spp) = self.spp.as_mut() {
                if spp.config().rfcomm.auto_accept {
                    note_error(&mut error, self.mux.accept(now, dlci));
                } else {
                    spp.handle_incoming(now, handle, dlci, server_channel);
                }
            }
            return error.map_or(Ok(()), Err);
        }

        #[cfg(any(feature = "pbap-server", feature = "map-server"))]
        if slot == Slot::Obex {
            if let Some(obex) = self.obex.as_mut() {
                let event = RfcommEvent::Incoming {
                    handle,
                    dlci,
                    server_channel,
                };
                note_error(&mut error, obex.handle_rfcomm_event(now, &event));
            } else {
                self.mux.unbind(dlci);
                note_error(&mut error, self.mux.reject(now, dlci));
            }
            return error.map_or(Ok(()), Err);
        }

        #[cfg(feature = "map-server")]
        if slot == Slot::MapNotification {
            if let Some(mns) = self.map_notification.as_mut() {
                let event = RfcommEvent::Incoming {
                    handle,
                    dlci,
                    server_channel,
                };
                note_error(&mut error, mns.handle_rfcomm_event(now, &event));
            } else {
                self.mux.unbind(dlci);
                note_error(&mut error, self.mux.reject(now, dlci));
            }
            return error.map_or(Ok(()), Err);
        }

        let _ = slot;
        self.mux.unbind(dlci);
        note_error(&mut error, self.mux.reject(now, dlci));
        error.map_or(Ok(()), Err)
    }

    fn infer_slot(&mut self) -> Option<Slot> {
        #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
        if let Some(hsp) = self.hsp.as_ref()
            && hsp.state() == HspState::Connecting
        {
            return Some(Slot::Hsp);
        }
        #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
        if let Some(hfp) = self.hfp.as_ref()
            && hfp.state() == HfpState::Connecting
        {
            return Some(Slot::Hfp);
        }
        #[cfg(feature = "spp")]
        if let Some(spp) = &self.spp
            && spp.state() == SppState::Connecting
        {
            return Some(Slot::Spp);
        }
        None
    }

    fn deliver(
        &mut self,
        slot: Option<Slot>,
        now: Instant,
        event: &RfcommEvent<'_>,
    ) -> Result<(), Error> {
        let _ = (now, event);
        #[allow(unused_mut)]
        let mut error = None;
        #[cfg(any(
            feature = "hfp-ag",
            feature = "hfp-hf",
            feature = "hsp-ag",
            feature = "hsp-hs"
        ))]
        if matches!(event, RfcommEvent::ChannelOpened { .. }) && self.active_audio.is_none() {
            match slot {
                #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
                Some(Slot::Hfp) => self.active_audio = Some(Slot::Hfp),
                #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
                Some(Slot::Hsp) => self.active_audio = Some(Slot::Hsp),
                _ => {}
            }
        }
        match slot {
            #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
            Some(Slot::Hfp) => {
                if let Some(hfp) = self.hfp.as_mut() {
                    hfp.handle_rfcomm_event(now, event);
                }
            }
            #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
            Some(Slot::Hsp) => {
                if let Some(hsp) = self.hsp.as_mut() {
                    hsp.handle_rfcomm_event(now, event);
                }
            }
            #[cfg(feature = "spp")]
            Some(Slot::Spp) => {
                if let Some(spp) = self.spp.as_mut() {
                    note_error(&mut error, spp.handle_rfcomm_event(now, event));
                }
            }
            #[cfg(any(feature = "pbap-server", feature = "map-server"))]
            Some(Slot::Obex) => {
                if let Some(obex) = self.obex.as_mut() {
                    note_error(&mut error, obex.handle_rfcomm_event(now, event));
                }
            }
            #[cfg(feature = "map-server")]
            Some(Slot::MapNotification) => {
                if let Some(mns) = self.map_notification.as_mut() {
                    note_error(&mut error, mns.handle_rfcomm_event(now, event));
                }
            }
            _ => {}
        }
        #[cfg(any(
            feature = "hfp-ag",
            feature = "hfp-hf",
            feature = "hsp-ag",
            feature = "hsp-hs"
        ))]
        if matches!(event, RfcommEvent::Closed { .. }) {
            self.recompute_active_audio();
        }
        error.map_or(Ok(()), Err)
    }

    fn broadcast(&mut self, now: Instant, event: &RfcommEvent<'_>) -> Result<(), Error> {
        let _ = (now, event);
        #[allow(unused_mut)]
        let mut error = None;
        // An unrouted `ChannelOpened` has no valid audio slot; `infer_slot`
        // already failed above. Do not let both audio cores race to claim it.
        #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
        if !matches!(event, RfcommEvent::ChannelOpened { .. })
            && let Some(hfp) = self.hfp.as_mut()
        {
            hfp.handle_rfcomm_event(now, event);
        }
        #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
        if !matches!(event, RfcommEvent::ChannelOpened { .. })
            && let Some(hsp) = self.hsp.as_mut()
        {
            hsp.handle_rfcomm_event(now, event);
        }
        #[cfg(feature = "spp")]
        if let Some(spp) = self.spp.as_mut() {
            note_error(&mut error, spp.handle_rfcomm_event(now, event));
        }
        #[cfg(any(feature = "pbap-server", feature = "map-server"))]
        if let Some(obex) = self.obex.as_mut() {
            note_error(&mut error, obex.handle_rfcomm_event(now, event));
        }
        #[cfg(feature = "map-server")]
        if let Some(mns) = self.map_notification.as_mut() {
            note_error(&mut error, mns.handle_rfcomm_event(now, event));
        }
        #[cfg(any(
            feature = "hfp-ag",
            feature = "hfp-hf",
            feature = "hsp-ag",
            feature = "hsp-hs"
        ))]
        if matches!(event, RfcommEvent::Closed { .. }) {
            self.recompute_active_audio();
        }
        error.map_or(Ok(()), Err)
    }

    #[cfg(any(
        feature = "hfp-ag",
        feature = "hfp-hf",
        feature = "hsp-ag",
        feature = "hsp-hs"
    ))]
    fn recompute_active_audio(&mut self) {
        #[allow(unused_mut)]
        let mut active = None;
        #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
        if self.hfp.as_ref().is_some_and(|hfp| hfp.dlci().is_some()) {
            active = Some(Slot::Hfp);
        }
        #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
        if active.is_none() && self.hsp.as_ref().is_some_and(|hsp| hsp.dlci().is_some()) {
            active = Some(Slot::Hsp);
        }
        self.active_audio = active;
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
    ComposedStack<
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
    pub fn is_listening_on(&self, server_channel: ServerChannel) -> bool {
        self.mux.is_listening(server_channel)
    }
}

fn owner_for_slot(slot: Slot) -> Option<OwnerId> {
    match slot {
        // SDP is registered by the core itself, not by a composed facade.
        Slot::Sdp => None,
        Slot::Rfcomm => Some(RFCOMM_OWNER),
        #[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
        Slot::A2dp => Some(A2DP_OWNER),
        #[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
        Slot::AvrcpControl | Slot::AvrcpBrowsing => Some(AVRCP_OWNER),
        #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
        Slot::Hfp => Some(HFP_OWNER),
        #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
        Slot::Hsp => Some(HSP_OWNER),
        #[cfg(feature = "spp")]
        Slot::Spp => Some(SPP_OWNER),
        #[cfg(any(feature = "pbap-server", feature = "map-server"))]
        Slot::Obex => Some(OBEX_OWNER),
        #[cfg(feature = "map-server")]
        Slot::MapNotification => Some(MAP_NOTIFICATION_OWNER),
    }
}

#[cfg(any(
    feature = "hfp-ag",
    feature = "hfp-hf",
    feature = "hsp-ag",
    feature = "hsp-hs"
))]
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

fn is_rfcomm_event(event: &Event<'_>) -> bool {
    matches!(event, Event::Connected { .. } | Event::Disconnected { .. }) || event.l2cap().is_some()
}

/// Records a facade failure, logging it and keeping the first one for the
/// caller.
///
/// Delivery to the remaining facades continues after a failure, so a single
/// event cannot starve the profiles that follow it in the routing order. The
/// caller receives the first error, while every error is still logged when a
/// logging backend is enabled.
fn note_error<E: Into<Error>>(first: &mut Option<Error>, result: Result<(), E>) {
    let Err(failure) = result else {
        return;
    };
    let failure = failure.into();
    bt_core::warn!("stack", "profile event delivery failed", |line| {
        use core::fmt::Write as _;
        let _ = core::write!(line, " {failure}");
    });
    if first.is_none() {
        *first = Some(failure);
    }
}
