//! Configuration and application-owned media buffers.

use bt_classic_rfcomm::RfcommConfig;
use core::marker::PhantomData;

#[cfg(any(feature = "hfp", feature = "hsp"))]
use bt_classic_core::pcm::PcmBuffers;
#[cfg(feature = "a2dp")]
use bt_classic_core::pcm::PcmRing;

#[cfg(feature = "a2dp")]
use bt_classic_a2dp::SourceConfig;
#[cfg(feature = "avrcp")]
use bt_classic_avrcp::AvrcpConfig;
#[cfg(feature = "hfp")]
use bt_classic_hfp::HfpConfig;
#[cfg(feature = "hsp")]
use bt_classic_hsp::HspConfig;
#[cfg(feature = "map")]
use bt_classic_map::MapConfig;
#[cfg(feature = "pbap")]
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

#[cfg(feature = "hfp")]
const _: () = assert!(DEFAULT_AUDIO_SCO_PACKET == bt_classic_hfp::DEFAULT_SCO_PACKET);
#[cfg(feature = "hfp")]
const _: () = assert!(DEFAULT_AUDIO_EVENTS == bt_classic_hfp::DEFAULT_MAX_EVENTS);
#[cfg(feature = "hsp")]
const _: () = assert!(DEFAULT_AUDIO_SCO_PACKET == bt_classic_hsp::DEFAULT_SCO_PACKET);
#[cfg(feature = "hsp")]
const _: () = assert!(DEFAULT_AUDIO_EVENTS == bt_classic_hsp::DEFAULT_MAX_EVENTS);
#[cfg(feature = "spp")]
const _: () = assert!(DEFAULT_SPP_EVENTS == 16);

/// The OBEX server composed into a [`BluetoothStack`](crate::BluetoothStack).
///
/// PBAP and MAP MAS both use the OBEX L2CAP PSM `0x1001`. A stack can run one of
/// them on L2CAP, so the composed stack exposes a single choice instead of two
/// independent config fields. Both can still share the RFCOMM multiplexer by
/// disabling the other profile.
///
/// The RFCOMM server channel in the selected profile configuration must not
/// collide with another enabled RFCOMM profile's channel.
#[cfg(any(feature = "pbap", feature = "map"))]
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum ObexServerConfig {
    /// PBAP Phonebook Server Equipment (PSE).
    #[cfg(feature = "pbap")]
    Pbap(PbapConfig),
    /// MAP Message Access Server (MAS).
    #[cfg(feature = "map")]
    Map(MapConfig),
}

/// Configuration for the profiles enabled in a [`crate::BluetoothStack`].
///
/// Every field is optional so an application can build a feature-enabled crate
/// but run a smaller subset. The defaults enable every compiled profile.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Config {
    /// RFCOMM configuration for the one shared multiplexer.
    ///
    /// The composed stack forces `auto_accept = false` so it can route each
    /// inbound DLC by server channel. The profile crates' own RFCOMM
    /// configurations are ignored by the stack; use this field to tune frame
    /// size, credits, timers, and L2CAP parameters.
    pub rfcomm: RfcommConfig,
    /// A2DP Audio Source, or `None` to leave it out.
    #[cfg(feature = "a2dp")]
    pub a2dp: Option<SourceConfig>,
    /// AVRCP Target, or `None` to leave it out.
    #[cfg(feature = "avrcp")]
    pub avrcp: Option<AvrcpConfig>,
    /// HFP Audio Gateway, or `None` to leave it out.
    #[cfg(feature = "hfp")]
    pub hfp: Option<HfpConfig>,
    /// HSP Audio Gateway, or `None` to leave it out.
    #[cfg(feature = "hsp")]
    pub hsp: Option<HspConfig>,
    /// SPP serial port, or `None` to leave it out.
    #[cfg(feature = "spp")]
    pub spp: Option<SppConfig>,
    /// The OBEX server (PBAP PSE or MAP MAS), or `None` to leave it out.
    ///
    /// PBAP and MAP MAS share the OBEX L2CAP PSM, so this is a single choice.
    #[cfg(any(feature = "pbap", feature = "map"))]
    pub obex_server: Option<ObexServerConfig>,
    /// The MAP notification server (MNS), or `None` to leave it out.
    ///
    /// MNS uses its own L2CAP PSM, so it can run alongside PBAP. Its RFCOMM
    /// server channel must not collide with another enabled profile's channel.
    #[cfg(feature = "map")]
    pub map_notification: Option<MapConfig>,
}

#[cfg(feature = "pbap")]
fn default_pbap_config() -> PbapConfig {
    PbapConfig {
        rfcomm_server_channel: 6,
        ..PbapConfig::DEFAULT
    }
}

#[cfg(feature = "map")]
fn default_map_config() -> MapConfig {
    MapConfig {
        mas_rfcomm_server_channel: 7,
        mns_rfcomm_server_channel: 8,
        ..MapConfig::DEFAULT
    }
}

#[cfg(any(feature = "pbap", feature = "map"))]
fn default_obex_server() -> Option<ObexServerConfig> {
    #[cfg(feature = "pbap")]
    {
        Some(ObexServerConfig::Pbap(default_pbap_config()))
    }
    #[cfg(all(feature = "map", not(feature = "pbap")))]
    {
        Some(ObexServerConfig::Map(default_map_config()))
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            rfcomm: RfcommConfig {
                auto_accept: false,
                max_frame_size: DEFAULT_RFCOMM_FRAME_SIZE,
                ..RfcommConfig::default()
            },
            #[cfg(feature = "a2dp")]
            a2dp: Some(SourceConfig::default()),
            #[cfg(feature = "avrcp")]
            avrcp: Some(AvrcpConfig::default()),
            #[cfg(feature = "hfp")]
            hfp: Some(HfpConfig::audio_gateway(3)),
            #[cfg(feature = "hsp")]
            hsp: Some(HspConfig::audio_gateway(4)),
            #[cfg(feature = "spp")]
            spp: Some(SppConfig::default()),
            #[cfg(any(feature = "pbap", feature = "map"))]
            obex_server: default_obex_server(),
            #[cfg(feature = "map")]
            map_notification: Some(default_map_config()),
        }
    }
}

impl Config {
    /// Creates a configuration with no profiles enabled.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            rfcomm: RfcommConfig {
                auto_accept: false,
                max_frame_size: DEFAULT_RFCOMM_FRAME_SIZE,
                ..RfcommConfig::default()
            },
            #[cfg(feature = "a2dp")]
            a2dp: None,
            #[cfg(feature = "avrcp")]
            avrcp: None,
            #[cfg(feature = "hfp")]
            hfp: None,
            #[cfg(feature = "hsp")]
            hsp: None,
            #[cfg(feature = "spp")]
            spp: None,
            #[cfg(any(feature = "pbap", feature = "map"))]
            obex_server: None,
            #[cfg(feature = "map")]
            map_notification: None,
        }
    }

    /// Returns whether any enabled profile uses the shared RFCOMM session.
    #[must_use]
    #[allow(unused_mut)]
    pub const fn uses_rfcomm(&self) -> bool {
        let mut used = false;
        #[cfg(feature = "hfp")]
        {
            used |= self.hfp.is_some();
        }
        #[cfg(feature = "hsp")]
        {
            used |= self.hsp.is_some();
        }
        #[cfg(feature = "spp")]
        {
            used |= self.spp.is_some();
        }
        #[cfg(any(feature = "pbap", feature = "map"))]
        {
            used |= self.obex_server.is_some();
        }
        #[cfg(feature = "map")]
        {
            used |= self.map_notification.is_some();
        }
        used
    }
}

/// Caller-owned PCM storage for the media profiles.
///
/// A2DP borrows an interleaved 16-bit ring. HFP and HSP borrow their own PCM
/// pairs, so the two profiles can live in different memory regions.
#[derive(Default)]
pub struct Media<'a> {
    #[cfg(feature = "a2dp")]
    a2dp: Option<PcmRing<'a, i16>>,
    #[cfg(feature = "hfp")]
    hfp: Option<PcmBuffers<'a, i16>>,
    #[cfg(feature = "hsp")]
    hsp: Option<PcmBuffers<'a, u8>>,
    marker: PhantomData<&'a ()>,
}

impl<'a> Media<'a> {
    /// Creates an empty media bundle.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            #[cfg(feature = "a2dp")]
            a2dp: None,
            #[cfg(feature = "hfp")]
            hfp: None,
            #[cfg(feature = "hsp")]
            hsp: None,
            marker: PhantomData,
        }
    }

    /// Supplies the A2DP PCM ring.
    #[cfg(feature = "a2dp")]
    #[must_use]
    pub const fn with_a2dp(mut self, ring: PcmRing<'a, i16>) -> Self {
        self.a2dp = Some(ring);
        self
    }

    /// Supplies the HFP PCM pair.
    #[cfg(feature = "hfp")]
    #[must_use]
    pub const fn with_hfp(mut self, pcm: PcmBuffers<'a, i16>) -> Self {
        self.hfp = Some(pcm);
        self
    }

    /// Supplies the HSP PCM pair.
    #[cfg(feature = "hsp")]
    #[must_use]
    pub const fn with_hsp(mut self, pcm: PcmBuffers<'a, u8>) -> Self {
        self.hsp = Some(pcm);
        self
    }

    /// Supplies both HFP and HSP PCM pairs.
    #[cfg(all(feature = "hfp", feature = "hsp"))]
    #[must_use]
    pub const fn with_audio_gateway(
        self,
        hfp: PcmBuffers<'a, i16>,
        hsp: PcmBuffers<'a, u8>,
    ) -> Self {
        self.with_hfp(hfp).with_hsp(hsp)
    }

    #[cfg(feature = "a2dp")]
    pub(crate) fn take_a2dp(&mut self) -> Option<PcmRing<'a, i16>> {
        self.a2dp.take()
    }

    #[cfg(feature = "hfp")]
    pub(crate) fn take_hfp(&mut self) -> Option<PcmBuffers<'a, i16>> {
        self.hfp.take()
    }

    #[cfg(feature = "hsp")]
    pub(crate) fn take_hsp(&mut self) -> Option<PcmBuffers<'a, u8>> {
        self.hsp.take()
    }
}
