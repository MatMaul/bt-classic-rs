//! Live A2DP interoperability tests against Zephyr's classic host.
//!
//! Zephyr (`https://github.com/zephyrproject-rtos/zephyr`) is an independent
//! BR/EDR host. Each test spawns `zephyr_peer.py`, which runs the pinned Zephyr
//! application on `native_sim/native/64` and connects it to one of two Bumble
//! virtual controllers over the rootless `BT_USERCHAN` H4 Unix socket. Bumble
//! supplies only the controller/baseband emulation; SDP, AVDTP, RTP, and SBC on
//! the peer side are Zephyr.
//!
//! The test bodies live in [`support::interop_suite`]. This file declares the
//! Zephyr backend and instantiates the subset of the suite that the pinned
//! Zephyr application can drive, plus a Zephyr-only direct-connect peer-source
//! test below.
//!
//! These tests are `#[ignore]`d by default because they need Python, a pinned
//! Bumble installation, and a built Zephyr peer. Prepare them with:
//!
//! ```text
//! testing/bt-classic-interop-tests/scripts/install-interop-bumble.sh
//! testing/bt-classic-interop-tests/scripts/build-interop-zephyr.sh
//! ```
//!
//! Then run the tests:
//!
//! ```text
//! BT_INTEROP_PYTHON="$PWD/testing/bt-classic-interop-tests/interop/.interop-venv/bin/python" \
//! BT_INTEROP_PEER=testing/bt-classic-interop-tests/interop/zephyr_peer.py \
//!     cargo test -p bt-classic-interop-tests --test interop_zephyr -- --ignored
//! ```
//!
//! `BT_INTEROP_ZEPHYR_BINARY` overrides the built `zephyr.exe`;
//! `BT_INTEROP_ZEPHYR_SOURCE_BINARY` and `BT_INTEROP_ZEPHYR_SINK_BINARY` allow
//! role-specific images.
//!
//! ## Encryption
//!
//! Zephyr's AVDTP L2CAP server requires `BT_SECURITY_L2`, so every scenario
//! authenticates and encrypts the ACL first. That is a Zephyr limit, not a
//! harness choice, so [`Backend::REQUIRES_LINK_ENCRYPTION`] is set and the
//! suite always starts the peer with `--encrypt` and secures Rust-initiated
//! links.
//!
//! ## Suite coverage
//!
//! Zephyr supports Rust-initiated streaming, encryption, lifecycle, direct
//! connect, Zephyr-initiated source scenarios, incompatible-endpoint discovery,
//! raw AVDTP transactions, and RTP header configuration. It reports delay
//! telemetry, decoded SBC frame/sample counts, and the RTP header fields our
//! source emits.
//!
//! The following suite tests are deliberately not instantiated:
//!
//! - `our_session_observes_a_reconfigure_rejection`: Zephyr rejects the invalid
//!   Reconfigure correctly, but its host crashes when the signaling channel is
//!   torn down while the stream is still Open. The SetConfiguration rejection
//!   path is covered, and the BTstack peer covers the Reconfigure rejection.
//! - The raw ERTM tests: the Zephyr peer has no raw L2CAP ERTM role.
//!
//! Zephyr's SDP client uses a 64-byte receive MTU. The SDP server fragments a
//! Service Search Attribute response with continuation state at attribute
//! boundaries, which is what lets Zephyr-initiated source scenarios discover
//! our sink.
//!
//! ## AVRCP control and cover art
//!
//! Zephyr implements the AVRCP control plane in both roles. Our Controller
//! drives Zephyr's Target through SDP discovery, capabilities, play status,
//! metadata, passthrough, absolute volume, a volume notification, and the
//! browsing channel (`SetBrowsedPlayer` and `GetTotalNumberOfItems`). Our Target
//! serves Zephyr's Controller through the same sequence and answers its
//! browsing requests. Both directions secure the ACL link and use ERTM for the
//! browsing channel, which is what Zephyr's AVCTP browsing server requires.
//!
//! Zephyr also implements OBEX/GOEP, BIP Image Pull, and both AVRCP 1.6
//! cover-art roles. Our Controller discovers the cover-art PSM from Zephyr's
//! AVRCP target record and fetches image properties, an image, and a linked
//! thumbnail; our Target serves Zephyr's controller the same objects. Both
//! directions secure the ACL link and open the OBEX channel in ERTM, which is
//! what Zephyr's BIP transport selects; the peer image enables
//! `CONFIG_BT_L2CAP_FCS` so Zephyr accepts our FCS option.
//!
//! ## HID and PBAP
//!
//! Zephyr v4.5 also implements both HID roles and both PBAP roles behind
//! `CONFIG_BT_HID_*` and `CONFIG_BT_PBAP_*`. Its HID L2CAP servers and GOEP
//! transport require `BT_SECURITY_L2`, so the HID and PBAP tests secure the
//! ACL first. PBAP additionally negotiates SRM on the GOEP v2 L2CAP bearer.
//! Our host/device and PCE/PSE facades run against the corresponding Zephyr
//! role; the peer reports the same completion fields as the BTstack HID and
//! PBAP peers.
//!

#![cfg(unix)]

mod support;

use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_a2dp::avdtp;
use bt_classic_a2dp::{A2dpEvent, A2dpSink, SinkConfig, SinkState};
use bt_classic_sbc::{
    AllocationMethod, BitpoolPolicy, Blocks, Capabilities, ChannelMode, Config as SbcConfig,
    MAX_BITPOOL, MIN_BITPOOL, Preferences, SamplingFrequency, Subbands,
};

use support::a2dp::{
    InteropSession, PACKETS, SessionOptions, pump_sink_recording, wait_sink_streaming,
};
use support::interop::{PeerRole, PeerScenario};
use support::interop_suite::{Backend, Events, Reports, peer_tests, suite_tests};

struct Zephyr;

impl Backend for Zephyr {
    const NAME: &'static str = "Zephyr";
    const REQUIRES_LINK_ENCRYPTION: bool = true;

    const REPORTS: Reports = Reports {
        configured: true,
        configured_codec: true,
        sbc_frames: true,
        decoded_samples: true,
        delay_sent: true,
        delay_received: true,
        delay_100us: true,
        reconfigure: true,
        rtp_header: true,
        ..Reports::NONE
    };

    const EVENTS: Events = Events {
        start: true,
        suspend: true,
        close: true,
        configure: true,
        signaling: true,
        security: true,
        delay: true,
        reconfigure: true,
        ..Events::NONE
    };

    fn sink_config() -> SinkConfig {
        zephyr_sink_config()
    }

    fn reconfigure_sink_config() -> SinkConfig {
        zephyr_reconfigure_sink_config()
    }

    fn reconfigure_config() -> SbcConfig {
        // Zephyr's sink endpoint only advertises 8 subbands, so reconfigure to
        // the other supported sampling frequency instead of narrowing the
        // subband count.
        SbcConfig {
            frequency: SamplingFrequency::Hz48000,
            channel_mode: ChannelMode::JointStereo,
            blocks: Blocks::Sixteen,
            subbands: Subbands::Eight,
            allocation: AllocationMethod::Loudness,
            bitpool: 32,
        }
    }

    fn set_configuration_rejection() -> Option<avdtp::ProtocolError> {
        // A configuration with two sampling-frequency bits set is rejected by
        // Zephyr's SBC parameter validation.
        Some(avdtp::ProtocolError::CodecSpecific(0xC3))
    }
}

suite_tests! {
    backend = Zephyr;
    ignore = "requires a built Zephyr peer; see testing/bt-classic-interop-tests/scripts/build-interop-zephyr.sh";

    our_source_streams_to_a_sink => source_streams_to_sink,
    our_source_streams_to_an_encrypted_sink => source_streams_to_encrypted_sink,
    our_source_retries_after_security_required => source_retries_after_security_required,
    our_sink_connects_to_a_source => sink_connects_to_source,
    a_source_streams_to_our_listening_sink => source_streams_to_listening_sink,
    a_source_drives_our_sink_lifecycle => source_drives_sink_lifecycle,
    a_source_reconfigures_our_sink => source_reconfigures_sink,
    a_source_aborts_our_sink => source_aborts_sink,
    our_sink_connects_to_an_encrypted_source => sink_connects_to_encrypted_source,
    our_source_suspend_resume_and_close => source_suspend_resume_and_close,
    our_source_connects_directly_to_a_sink => source_connects_directly_to_sink,
    our_sink_connects_directly_to_a_source => sink_connects_directly_to_source,
    our_session_exercises_get_configuration_reconfigure_and_abort => session_exercises_get_configuration_reconfigure_and_abort,
    our_session_observes_a_set_configuration_rejection => session_observes_set_configuration_rejection,
    our_source_skips_an_incompatible_endpoint => source_skips_incompatible_endpoint,
    our_sink_skips_an_incompatible_endpoint => sink_skips_incompatible_endpoint,
    our_source_applies_rtp_header_configuration => source_applies_rtp_header_configuration,
    our_source_limits_media_packet_size => source_limits_media_packet_size,
}

// ---------------------------------------------------------------------------
// HFP coverage
// ---------------------------------------------------------------------------
//
// Zephyr implements both HFP roles on top of its RFCOMM, SDP, and SCO stacks.
// The peer application exercises the service-level connection, an incoming
// call, the answer, and the audio link in both directions. Zephyr's host does
// not carry SCO payload bytes in this configuration, so these tests assert the
// audio link's control plane; Bumble is the PCM peer.
//
// ## A2DP-to-HFP profile switch
//
// The combined `a2dp-hf`, `a2dp-ag`, and `a2dp-source-ag` roles put one A2DP
// role and an HFP role behind one ACL link. The source-sided roles stream A2DP
// from our stack; the full reverse has Zephyr page our sink, stream into it, and
// suspend while our Hands-Free unit runs the mSBC call. Closing the SLC resumes
// A2DP on the same link. Zephyr exposes no host-side SCO payload path here, so
// PCM telemetry stays with Bumble.

const ZEPHYR_HFP: support::hfp::HfpCapabilities = support::hfp::HfpCapabilities {
    audio_data: false,
    peer_volume: true,
};

peer_tests! {
    ignore = "requires a built Zephyr peer; see testing/bt-classic-interop-tests/scripts/build-interop-zephyr.sh";

    our_hands_free_connects_to_a_zephyr_audio_gateway =>
        support::hfp::hands_free_connects_to_a_peer_audio_gateway(ZEPHYR_HFP)
            .expect("HFP Hands-Free interop with Zephyr"),
    our_audio_gateway_accepts_a_zephyr_hands_free =>
        support::hfp::audio_gateway_accepts_a_peer_hands_free(ZEPHYR_HFP)
            .expect("HFP Audio Gateway interop with Zephyr"),
    our_hands_free_negotiates_msbc_with_a_zephyr_audio_gateway =>
        support::hfp::hands_free_negotiates_msbc_with_a_peer_audio_gateway(ZEPHYR_HFP)
            .expect("HFP mSBC Hands-Free interop with Zephyr"),
    our_audio_gateway_negotiates_msbc_with_a_zephyr_hands_free =>
        support::hfp::audio_gateway_negotiates_msbc_with_a_peer_hands_free(ZEPHYR_HFP)
            .expect("HFP mSBC Audio Gateway interop with Zephyr"),
    our_audio_gateway_switches_from_a2dp_to_msbc_hfp_with_a_zephyr_hands_free =>
        support::a2dp_hfp::audio_gateway_switches_from_a2dp_to_hfp(
            support::hfp::HfpCodec::Msbc,
            ZEPHYR_HFP,
            true,
        )
        .expect("A2DP-to-mSBC HFP profile switch against Zephyr"),
    our_hands_free_switches_from_a2dp_to_msbc_hfp_with_a_zephyr_audio_gateway =>
        support::a2dp_hfp::hands_free_switches_from_a2dp_to_hfp(
            support::hfp::HfpCodec::Msbc,
            ZEPHYR_HFP,
            true,
        )
        .expect("A2DP-to-mSBC HFP reverse profile switch against Zephyr"),
    our_sink_switches_from_a2dp_to_msbc_hfp_with_a_zephyr_audio_gateway =>
        support::a2dp_sink_hfp::sink_hands_free_switches_from_a2dp_to_hfp(
            support::hfp::HfpCodec::Msbc,
            ZEPHYR_HFP,
            true,
            zephyr_sink_config(),
        )
        .expect("full-reverse A2DP-to-mSBC HFP switch against Zephyr"),
}

// ---------------------------------------------------------------------------
// RFCOMM coverage
// ---------------------------------------------------------------------------
//
// Zephyr's RFCOMM implementation is independent of ours. Both multiplexer
// roles are exercised: our client connects to Zephyr's server and our server
// accepts Zephyr's client. The exchange payload is echoed and checked on both
// sides before the DLC and multiplexer close.

peer_tests! {
    ignore = "requires a built Zephyr peer; see testing/bt-classic-interop-tests/scripts/build-interop-zephyr.sh";

    our_rfcomm_client_exchanges_data_with_a_zephyr_server =>
        support::rfcomm::client_exchanges_data_with_a_peer_server()
            .expect("RFCOMM client interop with Zephyr"),
    our_rfcomm_server_exchanges_data_with_a_zephyr_client =>
        support::rfcomm::server_exchanges_data_with_a_peer_client()
            .expect("RFCOMM server interop with Zephyr"),
}

// ---------------------------------------------------------------------------
// HID coverage
// ---------------------------------------------------------------------------
//
// Zephyr's pinned classic host implements both HID roles. Its HID L2CAP
// servers require `BT_SECURITY_L2`, so the harness secures the ACL before the
// channels open. Our host discovers the peer keyboard record, receives its
// input report, and drives SET_REPORT/GET_REPORT; our device accepts Zephyr's
// host, sends the same input report, and answers its control requests.

peer_tests! {
    ignore = "requires a built Zephyr peer; see testing/bt-classic-interop-tests/scripts/build-interop-zephyr.sh";

    our_hid_host_connects_to_a_zephyr_device =>
        support::hid::host_connects_to_a_peer_device_encrypted()
            .expect("HID Host interop with Zephyr"),
    our_hid_device_accepts_a_zephyr_host =>
        support::hid::device_accepts_a_peer_host_encrypted()
            .expect("HID Device interop with Zephyr"),
}

// ---------------------------------------------------------------------------
// PBAP coverage
// ---------------------------------------------------------------------------
//
// Zephyr implements both PBAP roles over GOEP/L2CAP. Its GOEP transport
// requires `BT_SECURITY_L2`, so both directions secure the ACL first. The peer
// PCE discovers our PSE record and runs the same size/phonebook/folder/list/
// vCard sequence as the BTstack client; our PCE discovers Zephyr's PSE record
// and runs the same sequence against the peer's deterministic database.

peer_tests! {
    ignore = "requires a built Zephyr peer; see testing/bt-classic-interop-tests/scripts/build-interop-zephyr.sh";

    our_pbap_server_serves_a_zephyr_client =>
        support::pbap::server_serves_a_peer_client_encrypted()
            .expect("PBAP PSE interop with a Zephyr client"),
    our_pbap_client_pulls_from_a_zephyr_server =>
        support::pbap::client_pulls_from_a_peer_server()
            .expect("PBAP PCE interop with a Zephyr server"),
    our_pbap_server_serves_a_zephyr_client_over_rfcomm =>
        support::pbap::server_serves_a_peer_client_rfcomm()
            .expect("PBAP PSE RFCOMM interop with a Zephyr client"),
    our_pbap_client_pulls_from_a_zephyr_server_over_rfcomm =>
        support::pbap::client_pulls_from_a_peer_server_rfcomm()
            .expect("PBAP PCE RFCOMM interop with a Zephyr server"),
}

// ---------------------------------------------------------------------------
// AVRCP control-plane and browsing coverage
// ---------------------------------------------------------------------------
//
// Zephyr implements AVRCP 1.6 in both roles with `CONFIG_BT_AVRCP_BROWSING`.
// Our Controller drives Zephyr's Target through SDP discovery, capabilities,
// play status, metadata, passthrough, absolute volume, a volume notification,
// and the browsing channel. Our Target answers Zephyr's Controller through the
// same sequence. Both directions secure the ACL link because Zephyr's AVCTP
// servers require `BT_SECURITY_L2`, and the browsing channel uses ERTM.

const ZEPHYR_AVRCP: support::avrcp::AvrcpCapabilities = support::avrcp::AvrcpCapabilities {
    unit_info: true,
    company_ids: true,
    metadata: true,
    browsing: true,
};

peer_tests! {
    ignore = "requires a built Zephyr peer; see testing/bt-classic-interop-tests/scripts/build-interop-zephyr.sh";

    our_controller_drives_a_zephyr_avrcp_target =>
        support::avrcp::controller_drives_a_peer_target(ZEPHYR_AVRCP)
            .expect("AVRCP control-plane interop with a Zephyr target"),
    our_target_serves_a_zephyr_avrcp_controller =>
        support::avrcp::target_serves_a_peer_controller(ZEPHYR_AVRCP)
            .expect("AVRCP control-plane interop with a Zephyr controller"),
}

// ---------------------------------------------------------------------------
// AVRCP 1.6 cover-art coverage
// ---------------------------------------------------------------------------
//
// Zephyr's pinned classic host implements OBEX/GOEP, BIP Image Pull, and both
// AVRCP cover-art roles. Our controller discovers the cover-art PSM from
// Zephyr's AVRCP target record and fetches image properties, an image, and a
// linked thumbnail. Zephyr's controller discovers our target's cover-art
// transport the same way and fetches the same objects from our target.

peer_tests! {
    ignore = "requires a built Zephyr peer; see testing/bt-classic-interop-tests/scripts/build-interop-zephyr.sh";

    our_controller_fetches_cover_art_from_a_zephyr_target =>
        support::avrcp::controller_fetches_peer_cover_art_ertm()
            .expect("AVRCP 1.6 cover-art interop with a Zephyr target"),
    our_target_serves_a_zephyr_cover_art_controller =>
        support::avrcp::target_serves_peer_cover_art(support::avrcp::CoverArtTransport::SECURE_ERTM)
            .expect("AVRCP 1.6 cover-art interop with a Zephyr controller"),
}

fn zephyr_sink_config() -> SinkConfig {
    // Zephyr's default SBC source endpoint advertises 16 blocks, 8 subbands,
    // loudness allocation, joint stereo, and 44.1/48 kHz. Its encoder runs at
    // 229 kbps in this peer and therefore emits bitpool 35; pin the sink's
    // preference to the same value so the negotiated and frame configs match.
    SinkConfig {
        preferences: Preferences {
            bitpool: BitpoolPolicy::Fixed(35),
            ..Preferences::default()
        },
        ..SinkConfig::default()
    }
}

fn zephyr_reconfigure_sink_config() -> SinkConfig {
    // The reconfigure test starts at 44.1 kHz and moves to 48 kHz. Keep the
    // same 35-bitpool envelope as `zephyr_sink_config` so Zephyr's 229 kbps
    // encoder can initialize, and advertise both sampling frequencies.
    let base = SbcConfig {
        frequency: SamplingFrequency::Hz44100,
        channel_mode: ChannelMode::JointStereo,
        blocks: Blocks::Sixteen,
        subbands: Subbands::Eight,
        allocation: AllocationMethod::Loudness,
        bitpool: 35,
    };
    let mut local_capabilities = Capabilities::from_config(base);
    local_capabilities.sampling_frequencies |= SamplingFrequency::Hz48000.mask();
    // Zephyr derives the bitpool from a fixed 229 kbps bit rate, so moving to
    // 48 kHz without changing that rate yields a lower bitpool than 35. Advertise
    // the full SBC range while preferring 35 for the initial 44.1 kHz stream.
    local_capabilities.min_bitpool = MIN_BITPOOL;
    local_capabilities.max_bitpool = MAX_BITPOOL;
    SinkConfig {
        local_capabilities,
        preferences: Preferences {
            frequency: SamplingFrequency::Hz44100,
            channel_mode: base.channel_mode,
            blocks: base.blocks,
            subbands: base.subbands,
            allocation: base.allocation,
            bitpool: BitpoolPolicy::Fixed(base.bitpool),
        },
        ..SinkConfig::default()
    }
}

#[test]
#[ignore = "requires a built Zephyr peer; see testing/bt-classic-interop-tests/scripts/build-interop-zephyr.sh"]
fn a_source_connects_directly_and_streams_to_our_sink() {
    // Zephyr-initiated sources normally use SDP. This test keeps the
    // direct-connect path covered by skipping the SDP query explicitly.
    let InteropSession {
        mut peer,
        mut link,
        clock,
    } = Zephyr::start(
        SessionOptions::new(PeerRole::Source, PeerScenario::DirectConnect).incoming(),
    )
    .expect("start Zephyr peer");

    // Zephyr requires an authenticated, encrypted link before it opens AVDTP.
    // Its host initiates the SSP procedure; answer the prompts.
    link.answer_security(true);

    let mut sink = A2dpSink::new(
        zephyr_sink_config(),
        bt_classic_tests::support::pcm::pcm_ring_i16(bt_classic_a2dp::sink::DEFAULT_PCM_SAMPLES),
    )
    .expect("create sink");
    sink.listen(clock.now()).expect("sink should listen");
    peer.signal_rust_ready().expect("signal rust ready");

    let mut events = wait_sink_streaming(&mut link, &mut sink, &clock, StdDuration::from_secs(25))
        .expect("sink should reach Streaming");
    assert_eq!(sink.state(), SinkState::Streaming);

    let mut pcm = [0i16; 2048];
    let mut non_silent = 0u64;
    let deadline = StdInstant::now() + StdDuration::from_secs(20);
    while StdInstant::now() < deadline {
        let now = clock.now();
        pump_sink_recording(&mut link, &mut sink, now, &mut events).expect("pump sink");
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
        if sink.stats().received >= PACKETS || link.is_closed() {
            break;
        }
    }

    let grace = StdInstant::now() + StdDuration::from_secs(1);
    while StdInstant::now() < grace && !link.is_closed() {
        let now = clock.now();
        pump_sink_recording(&mut link, &mut sink, now, &mut events).expect("drain sink");
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
    }

    let stats = sink.stats();
    let outcome = peer
        .finish(StdDuration::from_secs(15))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("Zephyr source should succeed");

    assert!(
        outcome.bool("encrypted").expect("encrypted field"),
        "Zephyr did not observe an encrypted link: {:?}",
        outcome.text("error")
    );
    assert_eq!(outcome.text("configured"), Some("true"));
    assert_eq!(outcome.text("streaming"), Some("true"));
    let events_text = outcome.text("events").unwrap_or_default();
    assert!(
        events_text.split(',').any(|event| event == "start"),
        "Zephyr saw no Start transition: `{events_text}`"
    );
    let sent = outcome.u32("packets_sent").expect("packets_sent field");
    assert!(sent >= PACKETS - 10, "Zephyr sent only {sent} packets");
    assert_eq!(stats.malformed, 0, "sink rejected malformed media");
    assert_eq!(stats.lost, 0, "sink reported lost media: {stats:?}");
    assert!(
        stats.received >= PACKETS - 10,
        "sink received only {} packets: {stats:?}",
        stats.received
    );
    assert!(non_silent > 0, "the sink decoded only silence: {stats:?}");
    assert!(
        events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Streaming { .. })),
        "sink saw no Streaming event: {events:?}"
    );
}

// ---------------------------------------------------------------------------
// MAP coverage
// ---------------------------------------------------------------------------
//
// Zephyr v4.5 implements both MAP roles. Our MAS client discovers and drives
// Zephyr's MSE MAS server, and Zephyr's MCE MAS client discovers and drives our
// MAS server. Both directions negotiate OBEX over L2CAP, navigate to the inbox,
// fetch the folder and message listings and a bMessage, register notifications,
// change a message status, upload a message, update the inbox, and disconnect.
//
// Bumble and BTstack have no MAP implementation in the pinned peers, so this
// suite does not instantiate MAP against them. The in-process `stack_map` and
// `stack_map_notification` suites cover the remaining MAS and MNS combinations.

peer_tests! {
    ignore = "requires a built Zephyr peer; see testing/bt-classic-interop-tests/scripts/build-interop-zephyr.sh";

    our_map_client_lists_messages_from_a_zephyr_mse =>
        support::map::client_lists_messages_from_a_peer_mse()
            .expect("MAP MAS client interop with Zephyr"),
    our_map_server_serves_a_zephyr_mce =>
        support::map::server_serves_a_peer_mce().expect("MAP MAS server interop with Zephyr"),
    our_map_client_lists_messages_from_a_zephyr_mse_over_rfcomm =>
        support::map::client_lists_messages_from_a_peer_mse_over_rfcomm()
            .expect("MAP MAS client RFCOMM interop with Zephyr"),
    our_map_server_serves_a_zephyr_mce_over_rfcomm =>
        support::map::server_serves_a_peer_mce_over_rfcomm()
            .expect("MAP MAS server RFCOMM interop with Zephyr"),
    our_map_notification_server_receives_a_zephyr_mse_event_over_rfcomm =>
        support::map::notification_server_receives_a_peer_mse_event()
            .expect("MAP MNS event-report interop with Zephyr"),
}
