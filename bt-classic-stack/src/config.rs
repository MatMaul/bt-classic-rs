//! Configuration and application-owned media buffers.

use bt_classic_rfcomm::RfcommConfig;
use core::marker::PhantomData;

#[cfg(feature = "hfp")]
use bt_classic_core::pcm::PcmBuffers;
#[cfg(feature = "a2dp")]
use bt_classic_core::pcm::PcmRing;

#[cfg(feature = "a2dp")]
use bt_classic_a2dp::SourceConfig;
#[cfg(feature = "avrcp")]
use bt_classic_avrcp::AvrcpConfig;
#[cfg(feature = "hfp")]
use bt_classic_hfp::{HfpConfig, HspConfig};
#[cfg(feature = "spp")]
use bt_classic_spp::SppConfig;

/// The default shared RFCOMM frame size.
///
/// The Hands-Free Profile needs at least 290 bytes and its default is 512. The
/// generic RFCOMM default of 127 cannot carry the `+CIND` indicator list, so
/// the umbrella raises the shared session's information-field size.
pub const DEFAULT_RFCOMM_FRAME_SIZE: u16 = 512;

/// Configuration for the profiles enabled in a [`crate::BluetoothStack`].
///
/// Every field is optional so an application can build a feature-enabled crate
/// but run a smaller subset. The defaults enable every compiled profile.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Config {
    /// RFCOMM configuration for the one shared multiplexer.
    ///
    /// The umbrella forces `auto_accept = false` so it can route each inbound
    /// DLC by server channel. The profile crates' own RFCOMM configurations are
    /// ignored by the umbrella; use this field to tune frame size, credits,
    /// timers, and L2CAP parameters.
    pub rfcomm: RfcommConfig,
    /// A2DP Audio Source, or `None` to leave it out.
    #[cfg(feature = "a2dp")]
    pub a2dp: Option<SourceConfig>,
    /// AVRCP Target, or `None` to leave it out.
    #[cfg(feature = "avrcp")]
    pub avrcp: Option<AvrcpConfig>,
    /// HFP and HSP Audio Gateway engines, or `None` to leave them out.
    #[cfg(feature = "hfp")]
    pub audio_gateway: Option<AgConfig>,
    /// SPP serial port, or `None` to leave it out.
    #[cfg(feature = "spp")]
    pub spp: Option<SppConfig>,
}

/// The HFP and HSP Audio Gateway configuration.
///
/// Both engines always exist because they share the RFCOMM routing table. The
/// `hfp` and `hsp` crate features select which profile is enabled by
/// [`crate::BluetoothStack::listen`]. The server channels must differ.
#[cfg(feature = "hfp")]
#[derive(Clone, Copy, Debug)]
pub struct AgConfig {
    /// HFP Audio Gateway configuration.
    pub hfp: HfpConfig,
    /// HSP Audio Gateway configuration.
    pub hsp: HspConfig,
}

#[cfg(feature = "hfp")]
impl Default for AgConfig {
    fn default() -> Self {
        Self {
            hfp: HfpConfig::audio_gateway(3),
            hsp: HspConfig::audio_gateway(4),
        }
    }
}

#[cfg(feature = "hfp")]
impl AgConfig {
    /// Creates a gateway configuration with explicit server channels.
    #[must_use]
    pub fn new(hfp_server_channel: u8, hsp_server_channel: u8) -> Self {
        Self {
            hfp: HfpConfig::audio_gateway(hfp_server_channel),
            hsp: HspConfig::audio_gateway(hsp_server_channel),
        }
    }

    /// Restricts both engines to the given link-security policy.
    #[must_use]
    pub fn with_security(
        mut self,
        security: Option<bt_classic_core::SecurityRequirements>,
    ) -> Self {
        self.hfp.security = security;
        self.hsp.security = security;
        self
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
            audio_gateway: Some(AgConfig::default()),
            #[cfg(feature = "spp")]
            spp: Some(SppConfig::default()),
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
            audio_gateway: None,
            #[cfg(feature = "spp")]
            spp: None,
        }
    }

    /// Returns whether any enabled profile uses the shared RFCOMM session.
    #[must_use]
    #[allow(unused_mut)]
    pub const fn uses_rfcomm(&self) -> bool {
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
}

/// Caller-owned PCM storage for the media profiles.
///
/// A2DP borrows an interleaved 16-bit ring. The combined Audio Gateway borrows
/// one 16-bit pair for HFP and one 8-bit pair for HSP, so the two profiles can
/// live in different memory regions.
#[derive(Default)]
pub struct Media<'a> {
    #[cfg(feature = "a2dp")]
    a2dp: Option<PcmRing<'a, i16>>,
    #[cfg(feature = "hfp")]
    hfp: Option<PcmBuffers<'a, i16>>,
    #[cfg(feature = "hfp")]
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
            #[cfg(feature = "hfp")]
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

    /// Supplies the HFP 16-bit and HSP 8-bit PCM pairs.
    #[cfg(feature = "hfp")]
    #[must_use]
    pub const fn with_audio_gateway(
        mut self,
        hfp: PcmBuffers<'a, i16>,
        hsp: PcmBuffers<'a, u8>,
    ) -> Self {
        self.hfp = Some(hfp);
        self.hsp = Some(hsp);
        self
    }

    #[cfg(feature = "a2dp")]
    pub(crate) fn take_a2dp(&mut self) -> Option<PcmRing<'a, i16>> {
        self.a2dp.take()
    }

    #[cfg(feature = "hfp")]
    pub(crate) fn take_audio_gateway(
        &mut self,
    ) -> Option<(PcmBuffers<'a, i16>, PcmBuffers<'a, u8>)> {
        match (self.hfp.take(), self.hsp.take()) {
            (Some(hfp), Some(hsp)) => Some((hfp, hsp)),
            _ => None,
        }
    }
}
