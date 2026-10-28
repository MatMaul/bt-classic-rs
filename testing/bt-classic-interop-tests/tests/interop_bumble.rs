//! Live A2DP interoperability tests against Bumble.
//!
//! Bumble is an independent, pure-Python Bluetooth stack. Each test spawns
//! `bumble_peer.py`, connects its HCI controller over a Unix socket, and drives
//! `bt-classic-core` through the same H4 framing a real transport would use.
//!
//! The test bodies live in [`support::interop_suite`]. This file declares the
//! Bumble backend and instantiates the subset of the suite that
//! `bumble_peer.py` implements, plus two Bumble-only scenarios below.
//!
//! These tests are `#[ignore]`d by default because they need Python and a
//! pinned Bumble installation. Install it once with:
//!
//! ```text
//! testing/bt-classic-interop-tests/scripts/install-interop-bumble.sh
//! ```
//!
//! Then run the tests against the resulting environment:
//!
//! ```text
//! BT_INTEROP_PYTHON="$PWD/testing/bt-classic-interop-tests/interop/.interop-venv/bin/python" \
//! BT_INTEROP_PEER=testing/bt-classic-interop-tests/interop/bumble_peer.py \
//!     cargo test -p bt-classic-interop-tests --test interop_bumble -- --ignored --test-threads=1
//! ```
//!
//! The tests assert semantics, not byte identity: AVDTP state transitions, RTP
//! sequence/timestamp advance, SBC framing, and decoded PCM. They deliberately
//! do not compare RTP packets or PCM sample-for-sample with Bumble.
//!
//! ## Suite coverage
//!
//! Bumble supports the common streaming, encryption, lifecycle, direct-connect,
//! and source-multi-endpoint paths. It reports SDP probe results and
//! encryption key size, so those assertions stay enabled.
//!
//! The following suite tests are deliberately not instantiated because
//! `bumble_peer.py` does not implement the required scenario or telemetry:
//!
//! - `a_source_reconfigures_our_sink` and `a_source_aborts_our_sink`: the
//!   Bumble peer source only implements `stream`, `source-lifecycle`, and
//!   `acceptor`.
//! - `our_sink_skips_an_incompatible_endpoint`: the Bumble passive source
//!   advertises a single SBC endpoint.
//! - `our_source_applies_rtp_header_configuration` and
//!   `our_source_limits_media_packet_size`: the Bumble sink does not report the
//!   first-RTP/max-packet fields.
//! - `our_session_exercises_get_configuration_reconfigure_and_abort`,
//!   `our_session_observes_a_set_configuration_rejection`, and
//!   `our_session_observes_a_reconfigure_rejection`: Bumble has no `signaling`
//!   scenario.
//! - The raw ERTM tests: `bumble_peer.py` has no ERTM role.
//!
//! Bumble-only coverage remains for the narrowband sink configuration and AVDTP
//! signaling fragmentation, which neither BTstack nor Zephyr currently exposes.
//!
//! ## RFCOMM coverage
//!
//! Bumble's independent RFCOMM implementation is driven in both directions:
//! our client connects to a Bumble server, and our server accepts a Bumble
//! client. Both tests exchange [`support::rfcomm::EXCHANGE_BYTES`] in each
//! direction, check the echo, and close the DLC and multiplexer. A third test
//! asks Bumble for a 96-octet RFCOMM L2CAP MTU, which forces our session to
//! shrink its frames from the configured 127-octet maximum.
//!
//! ## HFP coverage
//!
//! Bumble's HFP Hands-Free and Audio Gateway implementations are driven in both
//! directions on top of the same RFCOMM, SDP, and virtual SCO stacks. Each test
//! exercises SLC establishment, an incoming call, answer, volume reports, and
//! PCM in both directions.
//!
//! ## A2DP-to-HFP profile switch
//!
//! `our_audio_gateway_switches_from_a2dp_to_hfp` drives the combined `a2dp-hf`
//! peer: our source streams A2DP, suspends the stream, opens the HFP SLC as the
//! Audio Gateway, exchanges PCM in both directions, then resumes A2DP and closes
//! the HFP session on the same ACL link. `our_hands_free_switches_from_a2dp_to_hfp`
//! uses the `a2dp-ag` peer: our side is the Hands-Free unit and the peer Audio
//! Gateway rings after our SLC. `our_sink_switches_from_a2dp_to_hfp` is the full
//! reverse (`a2dp-source-ag`): the peer is the A2DP source and Audio Gateway, so
//! it pages us, streams into our sink, and resumes after our Hands-Free unit
//! closes the SLC. All three directions exchange the deterministic PCM sequence.

#![cfg(unix)]

mod support;

use std::time::Duration as StdDuration;

use bt_classic_a2dp::SourceConfig;

use support::a2dp::{PACKETS, SourceHarness};
use support::avrcp::AvrcpCapabilities;
use support::interop::PeerScenario;
use support::interop_suite::{Backend, Events, Reports, suite_tests};

struct Bumble;

impl Backend for Bumble {
    const NAME: &'static str = "Bumble";

    const REPORTS: Reports = Reports {
        sdp_version: true,
        sdp_source_class: true,
        sdp_sink_class: true,
        sdp_avdtp_psm: true,
        sdp_features: true,
        configured: true,
        configured_codec: true,
        configured_seid: true,
        sbc_frames: true,
        encryption_key_size: true,
        ..Reports::NONE
    };

    const EVENTS: Events = Events {
        start: true,
        suspend: true,
        close: true,
        abort: true,
        ..Events::NONE
    };
}

suite_tests! {
    backend = Bumble;
    ignore = "requires Python and a pinned Bumble install; see testing/bt-classic-interop-tests/scripts/install-interop-bumble.sh";

    our_source_streams_to_a_sink => source_streams_to_sink,
    our_source_streams_to_an_encrypted_sink => source_streams_to_encrypted_sink,
    our_source_retries_after_security_required => source_retries_after_security_required,
    our_sink_connects_to_a_source => sink_connects_to_source,
    a_source_streams_to_our_listening_sink => source_streams_to_listening_sink,
    a_source_drives_our_sink_lifecycle => source_drives_sink_lifecycle,
    our_sink_connects_to_an_encrypted_source => sink_connects_to_encrypted_source,
    our_source_suspend_resume_and_close => source_suspend_resume_and_close,
    our_source_connects_directly_to_a_sink => source_connects_directly_to_sink,
    our_sink_connects_directly_to_a_source => sink_connects_directly_to_source,
    our_source_skips_an_incompatible_endpoint => source_skips_incompatible_endpoint,
}

/// Runs our source against a Bumble sink and returns both sides' observations.
fn stream_our_source(
    scenario: PeerScenario,
    config: SourceConfig,
) -> (support::interop::PeerOutcome, u32) {
    let mut harness = SourceHarness::start(scenario, config, PACKETS, false, false)
        .expect("source should connect and stream");
    harness.run_to(PACKETS).expect("source should stream");
    harness
        .drain(StdDuration::from_secs(2))
        .expect("drain source");
    let produced = harness.produced;
    let outcome = harness.finish().expect("peer should finish");
    (outcome, produced)
}

#[test]
#[ignore = "requires Python and a pinned Bumble install; see testing/bt-classic-interop-tests/scripts/install-interop-bumble.sh"]
fn our_rfcomm_client_exchanges_data_with_a_bumble_server() {
    support::rfcomm::client_exchanges_data_with_a_peer_server()
        .expect("RFCOMM client interop with Bumble");
}

#[test]
#[ignore = "requires Python and a pinned Bumble install; see testing/bt-classic-interop-tests/scripts/install-interop-bumble.sh"]
fn our_rfcomm_server_exchanges_data_with_a_bumble_client() {
    support::rfcomm::server_exchanges_data_with_a_peer_client()
        .expect("RFCOMM server interop with Bumble");
}

#[test]
#[ignore = "requires Python and a pinned Bumble install; see testing/bt-classic-interop-tests/scripts/install-interop-bumble.sh"]
fn our_rfcomm_client_survives_a_small_peer_l2cap_mtu() {
    support::rfcomm::client_exchanges_data_with_a_small_peer_l2cap_mtu()
        .expect("RFCOMM client small peer MTU against Bumble");
}

// ---------------------------------------------------------------------------
// HFP coverage
// ---------------------------------------------------------------------------
//
// Bumble implements both HFP roles on top of its RFCOMM, SDP, and virtual SCO
// stacks, so both directions run a full SLC, call, and audio session. Bumble is
// also the PCM-capable peer: the shared harness exchanges the deterministic SCO
// payload in both directions.

#[test]
#[ignore = "requires Python and a pinned Bumble install; see testing/bt-classic-interop-tests/scripts/install-interop-bumble.sh"]
fn our_hands_free_connects_to_a_bumble_audio_gateway() {
    support::hfp::hands_free_connects_to_a_peer_audio_gateway(support::hfp::HfpCapabilities::FULL)
        .expect("HFP Hands-Free interop with Bumble");
}

#[test]
#[ignore = "requires Python and a pinned Bumble install; see testing/bt-classic-interop-tests/scripts/install-interop-bumble.sh"]
fn our_audio_gateway_accepts_a_bumble_hands_free() {
    support::hfp::audio_gateway_accepts_a_peer_hands_free(support::hfp::HfpCapabilities::FULL)
        .expect("HFP Audio Gateway interop with Bumble");
}

#[test]
#[ignore = "requires Python and a pinned Bumble install; see testing/bt-classic-interop-tests/scripts/install-interop-bumble.sh"]
fn our_hands_free_negotiates_msbc_with_a_bumble_audio_gateway() {
    support::hfp::hands_free_negotiates_msbc_with_a_peer_audio_gateway(
        support::hfp::HfpCapabilities::CONTROL_ONLY,
    )
    .expect("HFP mSBC Hands-Free interop with Bumble");
}

#[test]
#[ignore = "requires Python and a pinned Bumble install; see testing/bt-classic-interop-tests/scripts/install-interop-bumble.sh"]
fn our_audio_gateway_negotiates_msbc_with_a_bumble_hands_free() {
    support::hfp::audio_gateway_negotiates_msbc_with_a_peer_hands_free(
        support::hfp::HfpCapabilities::CONTROL_ONLY,
    )
    .expect("HFP mSBC Audio Gateway interop with Bumble");
}

#[test]
#[ignore = "requires Python and a pinned Bumble install; see testing/bt-classic-interop-tests/scripts/install-interop-bumble.sh"]
fn our_audio_gateway_switches_from_a2dp_to_hfp() {
    support::a2dp_hfp::audio_gateway_switches_from_a2dp_to_hfp(
        support::hfp::HfpCodec::Cvsd,
        support::hfp::HfpCapabilities::FULL,
        false,
    )
    .expect("A2DP-to-HFP profile switch against Bumble");
}

#[test]
#[ignore = "requires Python and a pinned Bumble install; see testing/bt-classic-interop-tests/scripts/install-interop-bumble.sh"]
fn our_hands_free_switches_from_a2dp_to_hfp_with_a_bumble_audio_gateway() {
    support::a2dp_hfp::hands_free_switches_from_a2dp_to_hfp(
        support::hfp::HfpCodec::Cvsd,
        support::hfp::HfpCapabilities::FULL,
        false,
    )
    .expect("A2DP-to-HFP reverse profile switch against Bumble");
}

#[test]
#[ignore = "requires Python and a pinned Bumble install; see testing/bt-classic-interop-tests/scripts/install-interop-bumble.sh"]
fn our_sink_switches_from_a2dp_to_hfp_with_a_bumble_audio_gateway() {
    support::a2dp_sink_hfp::sink_hands_free_switches_from_a2dp_to_hfp(
        support::hfp::HfpCodec::Cvsd,
        support::hfp::HfpCapabilities::FULL,
        false,
        support::a2dp::narrow_sink_config(),
    )
    .expect("full-reverse A2DP-to-HFP switch against Bumble");
}

// ---------------------------------------------------------------------------
// AVRCP coverage
// ---------------------------------------------------------------------------
//
// Bumble implements the AVRCP control channel but not the optional browsing
// channel, and its Target answers capability, play-status, volume, and
// passthrough requests without a now-playing metadata database. The Rust
// Controller therefore skips unit/subunit info and metadata against Bumble,
// while the Rust Target (driven by Bumble's Controller) still exercises
// metadata because it responds from `TargetConfig`.

const BUMBLE_AVRCP_TARGET: AvrcpCapabilities = AvrcpCapabilities {
    unit_info: false,
    company_ids: true,
    metadata: false,
    browsing: false,
};

const BUMBLE_AVRCP_CONTROLLER: AvrcpCapabilities = AvrcpCapabilities {
    unit_info: false,
    company_ids: true,
    metadata: true,
    browsing: false,
};

#[test]
#[ignore = "requires Python and a pinned Bumble install; see testing/bt-classic-interop-tests/scripts/install-interop-bumble.sh"]
fn our_controller_connects_to_a_bumble_target() {
    support::avrcp::controller_drives_a_peer_target(BUMBLE_AVRCP_TARGET)
        .expect("AVRCP Controller interop with Bumble");
}

#[test]
#[ignore = "requires Python and a pinned Bumble install; see testing/bt-classic-interop-tests/scripts/install-interop-bumble.sh"]
fn our_target_accepts_a_bumble_controller() {
    support::avrcp::target_serves_a_peer_controller(BUMBLE_AVRCP_CONTROLLER)
        .expect("AVRCP Target interop with Bumble");
}

#[test]
#[ignore = "requires Python and a pinned Bumble install; see testing/bt-classic-interop-tests/scripts/install-interop-bumble.sh"]
fn our_source_streams_narrowband_to_a_sink() {
    // The Bumble sink advertises 16 blocks and 4 subbands, so one SBC frame
    // carries 64 samples instead of the common 128.
    let (outcome, produced) = stream_our_source(PeerScenario::NarrowSink, SourceConfig::default());
    outcome
        .require_success()
        .expect("Bumble narrowband sink should succeed");

    assert_eq!(outcome.text("configured_codec"), Some("sbc"));
    assert!(
        outcome.bool("valid").expect("valid field"),
        "Bumble rejected the narrowband RTP stream: {:?}",
        outcome.text("error")
    );
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= PACKETS - 10,
        "Bumble received {received} of {produced} produced packets"
    );
    assert!(produced >= PACKETS - 10, "source produced only {produced}");
}

#[test]
#[ignore = "requires Python and a pinned Bumble install; see testing/bt-classic-interop-tests/scripts/install-interop-bumble.sh"]
fn our_source_fragments_and_reassembles_avdtp_signaling() {
    // The 48-byte MTU is the smallest AVDTP accepts. With a tiny
    // max_signal_packet our SetConfiguration is split into Start/Continue/End,
    // and the peer's oversized capability list makes its responses fragment.
    let mut config = SourceConfig::default();
    config.avdtp.signaling_mtu = 48;
    config.avdtp.max_signal_packet = 8;

    let (outcome, produced) = stream_our_source(PeerScenario::Fragmented, config);
    outcome
        .require_success()
        .expect("Bumble sink should succeed");
    assert!(
        outcome.bool("valid").expect("valid field"),
        "Bumble rejected the RTP stream: {:?}",
        outcome.text("error")
    );
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= PACKETS - 10,
        "Bumble received {received} of {produced} produced packets"
    );
    assert!(produced >= PACKETS - 10, "source produced only {produced}");
}
