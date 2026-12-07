//! Errors produced by the composed stack.

use bt_classic_rfcomm::RouteError;

use crate::plan::{PlanError, Slot};

/// An error produced by [`crate::ComposedStack`].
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
    #[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
    #[display("a2dp error: {_0}")]
    A2dp(bt_classic_a2dp::Error),
    /// An AVRCP operation failed.
    #[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
    #[display("avrcp error: {_0}")]
    Avrcp(bt_classic_avrcp::Error),
    /// An HFP operation failed.
    #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
    #[display("hfp error: {_0}")]
    Hfp(bt_classic_hfp::Error),
    /// An HSP operation failed.
    #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
    #[display("hsp error: {_0}")]
    Hsp(bt_classic_hsp::Error),
    /// An SPP operation failed.
    #[cfg(feature = "spp")]
    #[display("spp error: {_0}")]
    Spp(bt_classic_spp::Error),
    /// A PBAP operation failed.
    #[cfg(feature = "pbap-server")]
    #[display("pbap error: {_0}")]
    Pbap(bt_classic_pbap::Error),
    /// A MAP operation failed.
    #[cfg(feature = "map-server")]
    #[display("map error: {_0}")]
    Map(bt_classic_map::Error),
    /// An OBEX action failed while driving an OBEX facade.
    #[cfg(any(feature = "pbap-server", feature = "map-server"))]
    #[display("obex error: {_0}")]
    Obex(bt_classic_obex::Error),
    /// The enabled profiles claim the same local RFCOMM channel or L2CAP PSM.
    #[display("service plan error: {_0}")]
    Plan(PlanError),
    /// The shared RFCOMM router rejected a validated route.
    #[display("rfcomm route error: {_0:?}")]
    Route(RouteError<Slot>),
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
            #[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
            Self::A2dp(error) => error.is_would_block(),
            #[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
            Self::Avrcp(error) => error.is_would_block(),
            #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
            Self::Hfp(error) => error.is_would_block(),
            #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
            Self::Hsp(error) => error.is_would_block(),
            #[cfg(feature = "spp")]
            Self::Spp(error) => error.is_would_block(),
            #[cfg(feature = "pbap-server")]
            Self::Pbap(error) => error.is_would_block(),
            #[cfg(feature = "map-server")]
            Self::Map(error) => error.is_would_block(),
            #[cfg(any(feature = "pbap-server", feature = "map-server"))]
            Self::Obex(error) => error.is_would_block(),
            _ => false,
        }
    }
}
