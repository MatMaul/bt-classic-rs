//! Configuration and application-owned media buffers.

use bt_classic_core::ServiceSet;
use bt_classic_rfcomm::RfcommConfig;
#[cfg(any(
    feature = "hfp-ag",
    feature = "hfp-hf",
    feature = "hsp-ag",
    feature = "hsp-hs"
))]
use bt_classic_rfcomm::ServerChannel;
use core::marker::PhantomData;

#[cfg(any(
    feature = "hfp-ag",
    feature = "hfp-hf",
    feature = "hsp-ag",
    feature = "hsp-hs"
))]
use bt_classic_core::pcm::PcmBuffers;
#[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
use bt_classic_core::pcm::PcmRing;

#[cfg(feature = "a2dp-sink")]
use bt_classic_a2dp::SinkConfig;
#[cfg(feature = "a2dp-source")]
use bt_classic_a2dp::SourceConfig;
#[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
use bt_classic_avrcp::AvrcpConfig;
#[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
use bt_classic_hfp::HfpConfig;
#[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
use bt_classic_hsp::HspConfig;
#[cfg(feature = "map-server")]
use bt_classic_map::MapConfig;
#[cfg(feature = "pbap-server")]
use bt_classic_pbap::PbapConfig;
#[cfg(feature = "spp")]
use bt_classic_spp::SppConfig;

/// The default shared RFCOMM frame size.
///
/// The Hands-Free Profile needs at least 290 bytes and its default is 512. The
/// generic RFCOMM default of 127 cannot carry the `+CIND` indicator list, so
/// the composed stack raises the shared session's information-field size.
pub const DEFAULT_RFCOMM_FRAME_SIZE: u16 = 512;

/// The default number of RFCOMM DLCs tracked by the shared session.
pub const DEFAULT_RFCOMM_DLCS: usize = 8;
/// The default per-DLC RFCOMM transmit capacity.
pub const DEFAULT_RFCOMM_TX_CAPACITY: usize = 1024;
/// The default RFCOMM receive backlog.
pub const DEFAULT_RFCOMM_RX_BACKLOG: usize = 1024;
/// The default shared RFCOMM event-queue capacity.
pub const DEFAULT_RFCOMM_EVENTS: usize = 16;
/// The default largest SCO packet the audio profiles can return.
pub const DEFAULT_AUDIO_SCO_PACKET: usize = 60;
/// The default HFP/HSP application event-queue capacity.
pub const DEFAULT_AUDIO_EVENTS: usize = 16;
/// The default SPP application event-queue capacity.
pub const DEFAULT_SPP_EVENTS: usize = 16;

#[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
const _: () = assert!(DEFAULT_AUDIO_SCO_PACKET == bt_classic_hfp::DEFAULT_SCO_PACKET);
#[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
const _: () = assert!(DEFAULT_AUDIO_EVENTS == bt_classic_hfp::DEFAULT_MAX_EVENTS);
#[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
const _: () = assert!(DEFAULT_AUDIO_SCO_PACKET == bt_classic_hsp::DEFAULT_SCO_PACKET);
#[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
const _: () = assert!(DEFAULT_AUDIO_EVENTS == bt_classic_hsp::DEFAULT_MAX_EVENTS);
#[cfg(feature = "spp")]
const _: () = assert!(DEFAULT_SPP_EVENTS == 16);

/// The A2DP role selected in a [`Config`].
///
/// Enable `a2dp-source` or `a2dp-sink` (or both) to make the matching variant
/// available. A running stack uses exactly one A2DP role because source and
/// sink share the AVDTP PSM.
#[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum A2dpRoleConfig {
    /// A2DP Audio Source.
    #[cfg(feature = "a2dp-source")]
    Source(SourceConfig),
    /// A2DP Audio Sink.
    #[cfg(feature = "a2dp-sink")]
    Sink(SinkConfig),
}

/// The AVRCP role selected in a [`Config`].
///
/// Enable `avrcp-target` or `avrcp-controller` (or both) to make the matching
/// variant available. A running stack uses exactly one AVRCP role because both
/// roles share the AVCTP PSMs.
#[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum AvrcpRoleConfig {
    /// AVRCP Target.
    #[cfg(feature = "avrcp-target")]
    Target(AvrcpConfig),
    /// AVRCP Controller.
    #[cfg(feature = "avrcp-controller")]
    Controller(AvrcpConfig),
}

/// The HFP role selected in a [`Config`].
///
/// Enable `hfp-ag` or `hfp-hf` (or both) to make the matching variant
/// available.
#[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum HfpRoleConfig {
    /// HFP Audio Gateway.
    #[cfg(feature = "hfp-ag")]
    AudioGateway(HfpConfig),
    /// HFP Hands-Free unit.
    #[cfg(feature = "hfp-hf")]
    HandsFree(HfpConfig),
}

/// The HSP role selected in a [`Config`].
///
/// Enable `hsp-ag` or `hsp-hs` (or both) to make the matching variant
/// available.
#[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum HspRoleConfig {
    /// HSP Audio Gateway.
    #[cfg(feature = "hsp-ag")]
    AudioGateway(HspConfig),
    /// HSP Headset.
    #[cfg(feature = "hsp-hs")]
    Headset(HspConfig),
}

/// The OBEX server composed into a [`ComposedStack`](crate::ComposedStack).
///
/// PBAP and MAP MAS both use the OBEX L2CAP PSM `0x1001`. A stack can run one of
/// them on L2CAP, so the composed stack exposes a single choice instead of two
/// independent config fields. Both can still share the RFCOMM multiplexer by
/// disabling the other profile.
///
/// The RFCOMM server channel in the selected profile configuration is
/// validated against every other enabled RFCOMM profile at construction.
#[cfg(any(feature = "pbap-server", feature = "map-server"))]
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum ObexServerConfig {
    /// PBAP Phonebook Server Equipment (PSE).
    #[cfg(feature = "pbap-server")]
    Pbap(PbapConfig),
    /// MAP Message Access Server (MAS).
    #[cfg(feature = "map-server")]
    Map(MapConfig),
}

/// Configuration for the profiles enabled in a [`crate::ComposedStack`].
///
/// Every field is optional so an application can build a feature-enabled crate
/// but run a smaller subset. The defaults enable every compiled profile and,
/// when both directions of a profile are compiled, select the source-side role
/// (source, target, Audio Gateway).
///
/// [`ComposedStack`](crate::ComposedStack) validates the resulting RFCOMM
/// server channels and L2CAP PSMs before construction. Two enabled profiles
/// that claim the same value are rejected with [`Error::Plan`](crate::Error::Plan).
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Config {
    /// Local services advertised through SDP.
    ///
    /// This is the single source of truth for the SDP database and for the
    /// bearers the enabled profiles must register. [`ComposedStack::new`](crate::ComposedStack::new)
    /// rejects a configuration whose RFCOMM channels or PSMs are not advertised
    /// by one of these services. When empty, SDP is disabled and the
    /// cross-check is skipped.
    pub services: ServiceSet,
    /// RFCOMM configuration for the one shared multiplexer.
    ///
    /// The composed stack forces `auto_accept = false` so it can route each
    /// inbound DLC by server channel. The profile crates' own RFCOMM
    /// configurations are ignored by the stack; use this field to tune frame
    /// size, credits, timers, and L2CAP parameters.
    pub rfcomm: RfcommConfig,
    /// The A2DP role and its configuration, or `None` to leave it out.
    #[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
    pub a2dp: Option<A2dpRoleConfig>,
    /// The AVRCP role and its configuration, or `None` to leave it out.
    #[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
    pub avrcp: Option<AvrcpRoleConfig>,
    /// The HFP role and its configuration, or `None` to leave it out.
    #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
    pub hfp: Option<HfpRoleConfig>,
    /// The HSP role and its configuration, or `None` to leave it out.
    #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
    pub hsp: Option<HspRoleConfig>,
    /// SPP serial port, or `None` to leave it out.
    #[cfg(feature = "spp")]
    pub spp: Option<SppConfig>,
    /// The OBEX server (PBAP PSE or MAP MAS), or `None` to leave it out.
    ///
    /// PBAP and MAP MAS share the OBEX L2CAP PSM, so this is a single choice.
    #[cfg(any(feature = "pbap-server", feature = "map-server"))]
    pub obex_server: Option<ObexServerConfig>,
    /// The MAP notification server (MNS), or `None` to leave it out.
    ///
    /// MNS uses its own L2CAP PSM, so it can run alongside PBAP. Its RFCOMM
    /// server channel is validated against every other enabled profile at
    /// construction.
    #[cfg(feature = "map-server")]
    pub map_notification: Option<MapConfig>,
}

#[cfg(any(feature = "pbap-server", feature = "map-server"))]
fn default_obex_server() -> Option<ObexServerConfig> {
    #[cfg(feature = "pbap-server")]
    {
        Some(ObexServerConfig::Pbap(PbapConfig::DEFAULT))
    }
    #[cfg(all(feature = "map-server", not(feature = "pbap-server")))]
    {
        Some(ObexServerConfig::Map(MapConfig::DEFAULT))
    }
}

#[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
fn default_hfp_role() -> HfpRoleConfig {
    #[cfg(feature = "hfp-ag")]
    {
        HfpRoleConfig::AudioGateway(HfpConfig::audio_gateway(ServerChannel::new(3).unwrap()))
    }
    #[cfg(all(feature = "hfp-hf", not(feature = "hfp-ag")))]
    {
        HfpRoleConfig::HandsFree(HfpConfig::hands_free())
    }
}

#[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
fn default_hsp_role() -> HspRoleConfig {
    #[cfg(feature = "hsp-ag")]
    {
        HspRoleConfig::AudioGateway(HspConfig::audio_gateway(ServerChannel::new(4).unwrap()))
    }
    #[cfg(all(feature = "hsp-hs", not(feature = "hsp-ag")))]
    {
        let mut config = HspConfig::headset();
        config.server_channel = ServerChannel::new(4).unwrap();
        HspRoleConfig::Headset(config)
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            services: ServiceSet::empty(),
            rfcomm: RfcommConfig {
                auto_accept: false,
                max_frame_size: DEFAULT_RFCOMM_FRAME_SIZE,
                ..RfcommConfig::default()
            },
            #[cfg(feature = "a2dp-source")]
            a2dp: Some(A2dpRoleConfig::Source(SourceConfig::default())),
            #[cfg(all(feature = "a2dp-sink", not(feature = "a2dp-source")))]
            a2dp: Some(A2dpRoleConfig::Sink(SinkConfig::default())),
            #[cfg(feature = "avrcp-target")]
            avrcp: Some(AvrcpRoleConfig::Target(AvrcpConfig::default())),
            #[cfg(all(feature = "avrcp-controller", not(feature = "avrcp-target")))]
            avrcp: Some(AvrcpRoleConfig::Controller(AvrcpConfig::default())),
            #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
            hfp: Some(default_hfp_role()),
            #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
            hsp: Some(default_hsp_role()),
            #[cfg(feature = "spp")]
            spp: Some(SppConfig::default()),
            #[cfg(any(feature = "pbap-server", feature = "map-server"))]
            obex_server: default_obex_server(),
            #[cfg(feature = "map-server")]
            map_notification: Some(MapConfig::DEFAULT),
        }
    }
}

impl Config {
    /// Creates a configuration with no profiles enabled.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            services: ServiceSet::empty(),
            rfcomm: RfcommConfig {
                auto_accept: false,
                max_frame_size: DEFAULT_RFCOMM_FRAME_SIZE,
                ..RfcommConfig::default()
            },
            #[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
            a2dp: None,
            #[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
            avrcp: None,
            #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
            hfp: None,
            #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
            hsp: None,
            #[cfg(feature = "spp")]
            spp: None,
            #[cfg(any(feature = "pbap-server", feature = "map-server"))]
            obex_server: None,
            #[cfg(feature = "map-server")]
            map_notification: None,
        }
    }

    /// Validates every local RFCOMM channel and L2CAP PSM binding.
    ///
    /// This is the cheap check [`ComposedStack`](crate::ComposedStack) runs
    /// before constructing any facade. It reports the two conflicting slots, and
    /// when [`Self::services`] is non-empty it also verifies that every planned
    /// bearer is advertised.
    pub fn validate(&self) -> Result<(), crate::PlanError> {
        let plan = crate::ServicePlan::from_config(self)?;
        if self.services.is_empty() {
            return Ok(());
        }
        plan.validate_services(self.services.as_slice())
    }

    /// Returns an [`SdpConfig`](bt_classic_core::SdpConfig) carrying this
    /// configuration's services.
    ///
    /// Use the returned value for the [`Host`](bt_classic_core::Host) that the
    /// composed stack registers with, so the SDP database and the stack plan
    /// come from the same registry.
    #[must_use]
    pub fn sdp(&self) -> bt_classic_core::SdpConfig {
        bt_classic_core::SdpConfig {
            services: self.services,
            ..bt_classic_core::SdpConfig::default()
        }
    }

    /// Returns whether any enabled profile uses the shared RFCOMM session.
    #[must_use]
    #[allow(unused_mut)]
    pub const fn uses_rfcomm(&self) -> bool {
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
            used |= self.obex_server.is_some();
        }
        #[cfg(feature = "map-server")]
        {
            used |= self.map_notification.is_some();
        }
        used
    }
}

/// Caller-owned PCM storage for the media profiles.
///
/// A2DP borrows an interleaved 16-bit ring. HFP and HSP borrow their own PCM
/// pairs, so the two profiles can live in different memory regions. The
/// buffers are identical for either role of each profile.
#[derive(Default)]
pub struct Media<'a> {
    #[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
    a2dp: Option<PcmRing<'a, i16>>,
    #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
    hfp: Option<PcmBuffers<'a, i16>>,
    #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
    hsp: Option<PcmBuffers<'a, u8>>,
    marker: PhantomData<&'a ()>,
}

impl<'a> Media<'a> {
    /// Creates an empty media bundle.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            #[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
            a2dp: None,
            #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
            hfp: None,
            #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
            hsp: None,
            marker: PhantomData,
        }
    }

    /// Supplies the A2DP PCM ring for whichever A2DP role is configured.
    #[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
    #[must_use]
    pub const fn with_a2dp(mut self, ring: PcmRing<'a, i16>) -> Self {
        self.a2dp = Some(ring);
        self
    }

    /// Supplies the HFP PCM pair for whichever HFP role is configured.
    #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
    #[must_use]
    pub const fn with_hfp(mut self, pcm: PcmBuffers<'a, i16>) -> Self {
        self.hfp = Some(pcm);
        self
    }

    /// Supplies the HSP PCM pair for whichever HSP role is configured.
    #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
    #[must_use]
    pub const fn with_hsp(mut self, pcm: PcmBuffers<'a, u8>) -> Self {
        self.hsp = Some(pcm);
        self
    }

    /// Supplies both HFP and HSP PCM pairs.
    #[cfg(all(
        any(feature = "hfp-ag", feature = "hfp-hf"),
        any(feature = "hsp-ag", feature = "hsp-hs")
    ))]
    #[must_use]
    pub const fn with_audio(self, hfp: PcmBuffers<'a, i16>, hsp: PcmBuffers<'a, u8>) -> Self {
        self.with_hfp(hfp).with_hsp(hsp)
    }

    #[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
    pub(crate) fn take_a2dp(&mut self) -> Option<PcmRing<'a, i16>> {
        self.a2dp.take()
    }

    #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
    pub(crate) fn take_hfp(&mut self) -> Option<PcmBuffers<'a, i16>> {
        self.hfp.take()
    }

    #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
    pub(crate) fn take_hsp(&mut self) -> Option<PcmBuffers<'a, u8>> {
        self.hsp.take()
    }
}
