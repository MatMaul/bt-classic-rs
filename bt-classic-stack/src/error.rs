//! Errors produced by the composed stack.

/// An error produced by [`crate::BluetoothStack`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display, derive_more::From)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum Error {
    /// The core rejected the request or reported a protocol error.
    #[display("core error: {_0}")]
    Core(bt_classic_core::Error),
    /// The shared RFCOMM session rejected the request.
    #[display("rfcomm error: {_0}")]
    Rfcomm(bt_classic_rfcomm::Error),
    /// An A2DP operation failed.
    #[cfg(feature = "a2dp")]
    #[display("a2dp error: {_0}")]
    A2dp(bt_classic_a2dp::Error),
    /// An AVRCP operation failed.
    #[cfg(feature = "avrcp")]
    #[display("avrcp error: {_0}")]
    Avrcp(bt_classic_avrcp::Error),
    /// An HFP operation failed.
    #[cfg(feature = "hfp")]
    #[display("hfp error: {_0}")]
    Hfp(bt_classic_hfp::Error),
    /// An HSP operation failed.
    #[cfg(feature = "hsp")]
    #[display("hsp error: {_0}")]
    Hsp(bt_classic_hsp::Error),
    /// An SPP operation failed.
    #[cfg(feature = "spp")]
    #[display("spp error: {_0}")]
    Spp(bt_classic_spp::Error),
    /// A PBAP operation failed.
    #[cfg(feature = "pbap")]
    #[display("pbap error: {_0}")]
    Pbap(bt_classic_pbap::Error),
    /// A MAP operation failed.
    #[cfg(feature = "map")]
    #[display("map error: {_0}")]
    Map(bt_classic_map::Error),
    /// An OBEX action failed while driving an OBEX facade.
    #[cfg(any(feature = "pbap", feature = "map"))]
    #[display("obex error: {_0}")]
    Obex(bt_classic_obex::Error),
    /// A configuration value is outside its protocol-defined range.
    #[display("invalid parameter")]
    InvalidParameter,
    /// A profile or operation is not available in this build.
    #[from(ignore)]
    #[display("unsupported: {_0}")]
    Unsupported(&'static str),
    /// An enabled profile was not given its PCM buffers.
    #[display("missing PCM buffers for {_0}")]
    MissingMedia(&'static str),
}

impl Error {
    /// Returns whether the same operation may succeed if retried later.
    #[must_use]
    pub const fn is_would_block(self) -> bool {
        match self {
            Self::Core(error) => error.is_would_block(),
            Self::Rfcomm(error) => error.is_would_block(),
            #[cfg(feature = "a2dp")]
            Self::A2dp(error) => error.is_would_block(),
            #[cfg(feature = "avrcp")]
            Self::Avrcp(error) => error.is_would_block(),
            #[cfg(feature = "hfp")]
            Self::Hfp(error) => error.is_would_block(),
            #[cfg(feature = "hsp")]
            Self::Hsp(error) => error.is_would_block(),
            #[cfg(feature = "spp")]
            Self::Spp(error) => error.is_would_block(),
            #[cfg(feature = "pbap")]
            Self::Pbap(error) => error.is_would_block(),
            #[cfg(feature = "map")]
            Self::Map(error) => error.is_would_block(),
            #[cfg(any(feature = "pbap", feature = "map"))]
            Self::Obex(error) => error.is_would_block(),
            _ => false,
        }
    }
}
