//! Shared A2DP interoperability suite.
//!
//! Every live peer drives the same Rust-side `A2dpSource`/`A2dpSink` facades and
//! reports its observations through the same `key=value` result file. This
//! module contains the peer-independent test bodies. Each `interop_*.rs` file
//! declares a [`Backend`] describing what its peer can do and instantiates only
//! the tests that peer supports with the [`suite_tests!`] macro.
//!
//! A backend describes two kinds of support:
//!
//! - [`Reports`] — optional result fields. Tests assert a field only when the
//!   peer actually emits it, so the same body works across peers with different
//!   telemetry.
//! - [`Events`] — optional entries in the peer's comma-separated `events`
//!   field.
//!
//! The suite bodies always assert Rust-side behavior (state machines, PCM
//! statistics, counters, and application events). Peer-side assertions are
//! layered on top where the peer provides the data.
//!
//! Tests that require a feature a peer does not implement are deliberately not
//! instantiated for that peer. See each `interop_*.rs` module documentation for
//! the exact coverage matrix.
//!
//! The bodies are grouped by direction:
//!
//! - [`source`] — our A2DP source against a peer sink.
//! - [`sink`] — a peer source against our A2DP sink.
//! - [`transactions`] — raw AVDTP signaling without an A2DP facade.
//! - [`ertm`] — raw L2CAP Enhanced Retransmission Mode.
//!
//! [`session`] and [`assertions`] hold the helpers those groups share, and
//! [`config`] holds the codec configurations.
#![allow(dead_code, unused_imports, unused_macros)]

use super::a2dp::{InteropSession, SessionOptions, narrow_sink_config};
use bt_classic_a2dp::SinkConfig;
use bt_classic_a2dp::avdtp::ProtocolError;
use bt_classic_sbc::{
    AllocationMethod, Blocks, ChannelMode, Config as SbcConfig, SamplingFrequency, Subbands,
};

mod assertions;
mod config;
mod ertm;
mod session;
mod sink;
mod source;
mod transactions;

use config::{default_reconfigure_sink_config, sbc_config};

pub use self::ertm::{
    ertm_channel_accepts_retransmissions, ertm_channel_exchanges_data, ertm_channel_retransmits,
    ertm_channel_survives_a_peer_without_fcs, ertm_channel_uses_a_small_peer_mtu,
};
pub use self::sink::{
    sink_connects_directly_to_source, sink_connects_to_encrypted_source, sink_connects_to_source,
    sink_skips_incompatible_endpoint, source_aborts_sink, source_drives_sink_lifecycle,
    source_reconfigures_sink, source_streams_to_listening_sink,
};
pub use self::source::{
    source_applies_rtp_header_configuration, source_connects_directly_to_sink,
    source_limits_media_packet_size, source_retries_after_security_required,
    source_skips_incompatible_endpoint, source_streams_to_encrypted_sink, source_streams_to_sink,
    source_suspend_resume_and_close,
};
pub use self::transactions::{
    session_exercises_get_configuration_reconfigure_and_abort,
    session_observes_reconfigure_rejection, session_observes_set_configuration_rejection,
};

// ---------------------------------------------------------------------------
// Backend capabilities
// ---------------------------------------------------------------------------

/// Result fields a peer may emit. Tests gate optional assertions on these so a
/// single test body works against every peer.
#[derive(Clone, Copy, Debug)]
pub struct Reports {
    /// The peer reports the A2DP version it resolved through SDP.
    pub sdp_version: bool,
    /// A sink peer inspected our Audio Source record's service class.
    pub sdp_source_class: bool,
    /// A sink peer inspected whether our Audio Source record also claims the
    /// Audio Sink class.
    pub sdp_sink_class: bool,
    /// A sink peer reports the AVDTP PSM found in our record.
    pub sdp_avdtp_psm: bool,
    /// A sink peer reports our Audio Source feature flags.
    pub sdp_features: bool,
    /// The peer reports whether it configured the stream.
    pub configured: bool,
    /// The peer reports the negotiated codec.
    pub configured_codec: bool,
    /// A sink peer reports the SEID it configured (multi-endpoint selection).
    pub configured_seid: bool,
    /// The peer reports decoded SBC frames.
    pub sbc_frames: bool,
    /// The peer reports decoded PCM samples.
    pub decoded_samples: bool,
    /// A sink peer reports that it sent a delay report.
    pub delay_sent: bool,
    /// A source peer reports that it received a delay report.
    pub delay_received: bool,
    /// A source peer reports the received delay in 100 µs units.
    pub delay_100us: bool,
    /// The peer reports the encryption key size.
    pub encryption_key_size: bool,
    /// A sink peer reports the first RTP header and packet-size fields used by
    /// the source-side configuration tests.
    pub rtp_header: bool,
    /// A source peer reports its own reconfiguration result.
    pub reconfigure: bool,
}

impl Reports {
    /// No optional fields.
    pub const NONE: Self = Self {
        sdp_version: false,
        sdp_source_class: false,
        sdp_sink_class: false,
        sdp_avdtp_psm: false,
        sdp_features: false,
        configured: false,
        configured_codec: false,
        configured_seid: false,
        sbc_frames: false,
        decoded_samples: false,
        delay_sent: false,
        delay_received: false,
        delay_100us: false,
        encryption_key_size: false,
        rtp_header: false,
        reconfigure: false,
    };
}

/// Entries a peer may record in its comma-separated `events` field.
#[derive(Clone, Copy, Debug)]
pub struct Events {
    /// The stream reached Start.
    pub start: bool,
    /// The stream Suspend was accepted.
    pub suspend: bool,
    /// The stream was released or closed.
    pub close: bool,
    /// A stream was configured or reconfigured.
    pub configure: bool,
    /// The peer sent or observed Abort.
    pub abort: bool,
    /// The AVDTP signaling channel opened.
    pub signaling: bool,
    /// The AVDTP signaling channel closed.
    pub signaling_close: bool,
    /// The link encryption state changed.
    pub security: bool,
    /// A delay report crossed the link.
    pub delay: bool,
    /// A stream was reconfigured.
    pub reconfigure: bool,
    /// The peer observed the stream stopping outside Close.
    pub stream_stopped: bool,
}

impl Events {
    /// No optional events.
    pub const NONE: Self = Self {
        start: false,
        suspend: false,
        close: false,
        configure: false,
        abort: false,
        signaling: false,
        signaling_close: false,
        security: false,
        delay: false,
        reconfigure: false,
        stream_stopped: false,
    };
}

/// A live interoperability peer.
pub trait Backend {
    /// Human-readable peer name, used in assertion messages.
    const NAME: &'static str;

    /// The peer only accepts an authenticated, encrypted link before it opens
    /// A2DP, so every scenario is started with `--encrypt` and the Rust side
    /// secures the ACL first.
    const REQUIRES_LINK_ENCRYPTION: bool = false;

    /// Optional result fields the peer reports.
    const REPORTS: Reports;

    /// Optional events the peer records.
    const EVENTS: Events;

    /// The sink configuration used when our sink negotiates with a peer source.
    ///
    /// Peers differ in the SBC capabilities they advertise. A backend whose
    /// source cannot represent the narrow default can narrow our endpoint to a
    /// mutually supported configuration here.
    fn sink_config() -> SinkConfig {
        narrow_sink_config()
    }

    /// The sink configuration used by [`source_reconfigures_sink`].
    ///
    /// Peers whose source encoder only supports a particular bitpool range can
    /// override this while still accepting both sampling frequencies.
    fn reconfigure_sink_config() -> SinkConfig {
        default_reconfigure_sink_config()
    }

    /// Spawns the peer and brings up an initialized stack.
    fn start(mut options: SessionOptions) -> Result<InteropSession, String> {
        if Self::REQUIRES_LINK_ENCRYPTION {
            options = options.encrypted();
        }
        InteropSession::start_with(options)
    }

    /// The Media Codec configuration used by the raw Reconfigure test.
    ///
    /// Defaults to the BTstack-compatible 4-subband configuration. A peer whose
    /// endpoint advertises a narrower capability set can override this with a
    /// configuration it validates as supported.
    fn reconfigure_config() -> SbcConfig {
        sbc_config(
            SamplingFrequency::Hz44100,
            ChannelMode::JointStereo,
            Blocks::Sixteen,
            Subbands::Four,
            AllocationMethod::Loudness,
        )
    }

    /// The AVDTP error the peer returns for the invalid SetConfiguration used
    /// by [`session_observes_set_configuration_rejection`], when it validates
    /// the codec parameters.
    fn set_configuration_rejection() -> Option<ProtocolError> {
        None
    }

    /// The AVDTP error the peer returns for the invalid Reconfigure used by
    /// [`session_observes_reconfigure_rejection`], when it validates the
    /// capability categories.
    fn reconfigure_rejection() -> Option<ProtocolError> {
        None
    }
}

/// Generates the live tests a backend supports.
///
/// Tests for unsupported features are intentionally omitted rather than
/// silently passing; each backend's module documentation records the gaps.
macro_rules! suite_tests {
    (
        backend = $backend:ty;
        ignore = $ignore:literal;
        $( $name:ident => $func:ident ),* $(,)?
    ) => {
        $(
            #[test]
            #[ignore = $ignore]
            fn $name() {
                $crate::support::interop_suite::$func::<$backend>();
            }
        )*
    };
}
pub(crate) use suite_tests;

/// Generates the one-off (non-suite) live tests a backend supports.
///
/// The body is an expression, usually a call into one of the `support` modules
/// followed by `expect`. Sharing one `ignore` reason across the block keeps the
/// setup-requirement text from drifting between tests.
macro_rules! peer_tests {
    (
        ignore = $ignore:literal;
        $( $name:ident => $body:expr ),* $(,)?
    ) => {
        $(
            #[test]
            #[ignore = $ignore]
            fn $name() {
                $body
            }
        )*
    };
}
pub(crate) use peer_tests;
