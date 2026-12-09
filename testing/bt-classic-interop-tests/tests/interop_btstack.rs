//! Live A2DP interoperability tests against BlueKitchen BTstack.
//!
//! BTstack (`https://github.com/bluekitchen/btstack`) is an independent C
//! Bluetooth stack. Each test spawns `btstack_peer.py`, which builds a virtual
//! BR/EDR link out of two Bumble controllers: one serves the Rust stack over a
//! Unix socket, and BTstack's POSIX H4 transport is bridged to the other over a
//! PTY. Bumble supplies only the controller/baseband emulation; SDP, AVDTP,
//! RTP, and SBC on the peer side are all BTstack.
//!
//! The test bodies live in [`support::interop_suite`]; this file declares the
//! BTstack backend and instantiates every suite test. BTstack is the reference
//! peer for the suite because it implements every scenario and reports the
//! richest set of result fields.
//!
//! These tests are `#[ignore]`d by default because they need Python, a pinned
//! Bumble installation, and a compiled BTstack peer. Prepare both with:
//!
//! ```text
//! testing/bt-classic-interop-tests/scripts/install-interop-bumble.sh
//! testing/bt-classic-interop-tests/scripts/build-interop-btstack.sh
//! ```
//!
//! Then run the tests:
//!
//! ```text
//! BT_INTEROP_PYTHON="$PWD/testing/bt-classic-interop-tests/interop/.interop-venv/bin/python" \
//! BT_INTEROP_PEER=testing/bt-classic-interop-tests/interop/btstack_peer.py \
//!     cargo test -p bt-classic-interop-tests --test interop_btstack -- --ignored
//! ```
//!
//! `BT_INTEROP_BTSTACK_BINARY` overrides the built peer path, which defaults to
//! `testing/bt-classic-interop-tests/interop/.btstack-build/btstack_peer`.
//!
//! The assertions are semantic, not byte-identical: AVDTP lifecycle, RTP
//! sequence/timestamp progression, SBC frame counts, and decoded non-silent
//! PCM. BTstack's SSRC, timestamps, pacing, and bitpool choices legitimately
//! differ from ours.
//!
//! ## Raw ERTM coverage
//!
//! BTstack's A2DP media channel is basic-mode L2CAP, so A2DP cannot exercise
//! ERTM against it. The peer therefore also exposes a raw ERTM service on a
//! private PSM (`--role ertm`). Our stack opens an ERTM channel to it, exchanges
//! deterministic SDUs larger than the negotiated MPS in both directions, and
//! the tests deliberately drop I-frame fragments to prove that each stack's
//! retransmission path works against the other. BTstack reports its own SDU and
//! byte counts in the result file; the Rust side validates every payload.
//!
//! ### ERTM extended-features interoperability
//!
//! BTstack decides whether a peer supports ERTM by testing bit 3 (`0x08`) of
//! the L2CAP extended-features mask, and its own advertised mask is `0x28`
//! (ERTM bit 3 and FCS bit 5). `bt-classic-core` advertises the same `0x28`,
//! which is what lets BTstack accept our mandatory-ERTM channel. In Enhanced
//! Retransmission mode, an absent FCS option means the default 16-bit FCS, so
//! BTstack's and Zephyr's option-less requests still get FCS.
//!
//! ### ERTM peer configuration
//!
//! The raw ERTM peer accepts `--ertm-mtu` and `--ertm-fcs` so the suite can
//! vary what the independent stack advertises. One test pins a 500-octet peer
//! MTU, and another disables the peer's FCS option to prove that our channel
//! uses the channel-wide union (`local || remote`) that BTstack expects rather
//! than negotiating each direction independently.
//!
//! ## AVRCP 1.6 cover art
//!
//! BTstack has an AVRCP cover-art *client* (`ENABLE_AVRCP_COVER_ART`) but no BIP
//! Imaging Responder. Our Target advertises the cover-art PSM in its AVRCP
//! record's additional protocol descriptor list, and the BTstack client opens
//! the OBEX channel in ERTM and fetches image properties, an image, and a
//! linked thumbnail. The reverse direction is not generated.
//!
//! ## HSP coverage
//!
//! BTstack's built-in HSP Audio Gateway and Headset are driven in both
//! directions: our Headset discovers and connects to a BTstack Audio Gateway,
//! and our Audio Gateway accepts a BTstack Headset. BTstack's HSP Audio Gateway
//! record does not advertise `RemoteAudioVolumeControl`, so the Headset test
//! expects no volume-control capability from that peer. The peer routes raw
//! SCO payloads over HCI, so both tests exchange the deterministic PCM sequence
//! in each direction.
//!
//! ## HFP coverage
//!
//! BTstack's built-in HFP Audio Gateway and Hands-Free unit are driven in both
//! directions: SLC establishment, indicators, an incoming call, answer, volume,
//! and the SCO control plane. BTstack exposes no SCO payload path here, so PCM
//! telemetry remains Bumble-only.
//!
//! ## A2DP-to-HFP profile switch
//!
//! The combined `a2dp-hf`, `a2dp-ag`, and `a2dp-source-ag` roles put one A2DP
//! role and one HFP role behind a single ACL link. The first two directions have
//! our side as the A2DP source; the third is the full reverse, where the peer
//! source pages our sink, suspends while our Hands-Free unit runs the call, and
//! resumes after the SLC closes. All three use mSBC and assert the negotiation
//! and audio link; BTstack exposes no host-side SCO payload path here, so PCM
//! telemetry stays with Bumble.
//!
//! ## Reverse-direction coverage
//!
//! The reverse direction uses BTstack's passive A2DP source (the acceptor
//! scenario): our sink discovers the BTstack Audio Source record through SDP
//! and drives AVDTP. BTstack's SDP client requires the AVDTP PSM to be encoded
//! as a 16-bit integer (`de_element_get_uint16`); `bt-classic-core` emits
//! fixed-width 16-bit protocol parameters, so that previous
//! `SDP_SERVICE_NOT_FOUND` blocker no longer applies. The peer does not
//! currently expose a BTstack-initiated A2DP scenario, so that path is not
//! exercised here; the suite drives the acceptor path explicitly.
//!
//! ## AVDTP transactions and media statistics
//!
//! The `signaling` scenario keeps BTstack in the A2DP sink role without media
//! and lets the suite drive `GetAllCapabilities`, `GetConfiguration`,
//! `Reconfigure`, and `Abort` through a raw `Session`. This covers the
//! transaction paths that the streaming tests never issue. It also pins the
//! wire format of the GetConfiguration response: AVDTP carries only the
//! configured capability list, with no SEIDs (BTstack and Bumble agree).
//!
//! The RTP header knobs (`payload_type`, `ssrc`, initial sequence/timestamp,
//! `frames_per_packet`, `max_media_packet`) and both `connect_direct` paths are
//! also exercised against BTstack. The sink-side jitter, loss, malformed-media,
//! and PCM ring behaviour is covered in-process by `bt-classic-tests`.
//!
//! The `multi-endpoint` scenario advertises an incompatible AAC endpoint ahead
//! of the SBC endpoint in both roles. The suite checks that our source and our
//! sink discover past it and configure the SBC endpoint.

//! ## PAN/BNEP coverage
//!
//! BTstack implements BNEP/PAN natively, so the suite drives both directions:
//! our PAN user discovers and connects to a BTstack NAP or GN, and our NAP or
//! GN accepts a BTstack PAN user. The peer registers its BNEP service and SDP
//! record with `bnep_register_service` and `pan_create_*_sdp_record`; a PAN
//! user connects directly with `bnep_connect` (no SDP).
//!
//! Each session exchanges eight frames that cover the general header, all
//! three compressed forms, and one larger payload. BTstack resolves an omitted
//! compressed destination from the local BD_ADDR and an omitted source from the
//! remote BD_ADDR, matching Linux/BlueZ; the Rust facade therefore learns both
//! addresses from `Event::Ready` and `Event::Connected`. Both filter-request
//! directions and the L2CAP teardown are exercised as well. The peer reports
//! its role, frame and byte counts, filter requests, and payload validation.
//!
//! Frames stay within the shared live host's 672-octet L2CAP reassembly buffer,
//! and the virtual controller does not fragment HCI ACL packets, so ACL-MTU
//! fragmentation remains an in-process test.

#![cfg(unix)]

mod support;

use bt_classic_a2dp::avdtp;
use bt_classic_pan::PanRole;
use support::avrcp::AvrcpCapabilities;
use support::interop::{PeerRole, PeerTuning};
use support::interop_suite::{Backend, Events, Reports, peer_tests, suite_tests};

struct Btstack;

impl Backend for Btstack {
    const NAME: &'static str = "BTstack";

    const REPORTS: Reports = Reports {
        configured: true,
        configured_codec: true,
        sbc_frames: true,
        decoded_samples: true,
        delay_sent: true,
        delay_received: true,
        delay_100us: true,
        rtp_header: true,
        reconfigure: true,
        ..Reports::NONE
    };

    const EVENTS: Events = Events {
        start: true,
        suspend: true,
        close: true,
        configure: true,
        abort: true,
        signaling: true,
        signaling_close: true,
        security: true,
        delay: true,
        reconfigure: true,
        stream_stopped: true,
    };

    fn set_configuration_rejection() -> Option<avdtp::ProtocolError> {
        Some(avdtp::ProtocolError::CodecSpecific(0xC3))
    }

    fn reconfigure_rejection() -> Option<avdtp::ProtocolError> {
        Some(avdtp::ProtocolError::InvalidCapabilities)
    }
}

suite_tests! {
    backend = Btstack;
    ignore = "requires a built BTstack peer; see testing/bt-classic-interop-tests/scripts/build-interop-btstack.sh";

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
    our_source_skips_an_incompatible_endpoint => source_skips_incompatible_endpoint,
    our_sink_skips_an_incompatible_endpoint => sink_skips_incompatible_endpoint,
    our_source_applies_rtp_header_configuration => source_applies_rtp_header_configuration,
    our_source_limits_media_packet_size => source_limits_media_packet_size,
    our_session_exercises_get_configuration_reconfigure_and_abort => session_exercises_get_configuration_reconfigure_and_abort,
    our_session_observes_a_set_configuration_rejection => session_observes_set_configuration_rejection,
    our_session_observes_a_reconfigure_rejection => session_observes_reconfigure_rejection,
    our_ertm_channel_exchanges_data => ertm_channel_exchanges_data,
    our_ertm_channel_retransmits => ertm_channel_retransmits,
    our_ertm_channel_accepts_retransmissions => ertm_channel_accepts_retransmissions,
    our_ertm_channel_uses_a_small_peer_mtu => ertm_channel_uses_a_small_peer_mtu,
    our_ertm_channel_survives_a_peer_without_fcs => ertm_channel_survives_a_peer_without_fcs,
}

// ---------------------------------------------------------------------------
// HFP coverage
// ---------------------------------------------------------------------------
//
// BTstack's built-in HFP Audio Gateway and Hands-Free unit are driven in both
// directions. The dedicated CVSD and mSBC sessions pass `--hfp-audio` so the
// peer exchanges real SCO payloads: CVSD compares the deterministic byte
// sequence and mSBC uses BTstack's native H2 encoder and decoder. The combined
// A2DP-to-HFP mSBC sessions stay control-only.

const BTSTACK_HFP: support::hfp::HfpCapabilities = support::hfp::HfpCapabilities {
    audio_data: false,
    peer_volume: true,
};

const BTSTACK_HFP_AUDIO: support::hfp::HfpCapabilities = support::hfp::HfpCapabilities {
    audio_data: true,
    peer_volume: true,
};

peer_tests! {
    ignore = "requires a built BTstack peer; see testing/bt-classic-interop-tests/scripts/build-interop-btstack.sh";

    our_hands_free_connects_to_a_btstack_audio_gateway =>
        support::hfp::hands_free_connects_to_a_peer_audio_gateway_with_tuning(
            BTSTACK_HFP_AUDIO,
            PeerTuning::default().hfp_audio(),
        )
            .expect("HFP Hands-Free interop with BTstack"),
    our_audio_gateway_accepts_a_btstack_hands_free =>
        support::hfp::audio_gateway_accepts_a_peer_hands_free_with_tuning(
            BTSTACK_HFP_AUDIO,
            PeerTuning::default().hfp_audio(),
        )
            .expect("HFP Audio Gateway interop with BTstack"),
    our_hands_free_negotiates_msbc_with_a_btstack_audio_gateway =>
        support::hfp::hands_free_negotiates_msbc_with_a_peer_audio_gateway_with_tuning(
            BTSTACK_HFP_AUDIO,
            PeerTuning::default().hfp_audio(),
        )
            .expect("HFP mSBC Hands-Free interop with BTstack"),
    our_audio_gateway_negotiates_msbc_with_a_btstack_hands_free =>
        support::hfp::audio_gateway_negotiates_msbc_with_a_peer_hands_free_with_tuning(
            BTSTACK_HFP_AUDIO,
            PeerTuning::default().hfp_audio(),
        )
            .expect("HFP mSBC Audio Gateway interop with BTstack"),
    our_audio_gateway_switches_from_a2dp_to_msbc_hfp_with_a_btstack_hands_free =>
        support::a2dp_hfp::audio_gateway_switches_from_a2dp_to_hfp(
            support::hfp::HfpCodec::Msbc,
            BTSTACK_HFP,
            false,
        )
        .expect("A2DP-to-mSBC HFP profile switch against BTstack"),
    our_hands_free_switches_from_a2dp_to_msbc_hfp_with_a_btstack_audio_gateway =>
        support::a2dp_hfp::hands_free_switches_from_a2dp_to_hfp(
            support::hfp::HfpCodec::Msbc,
            BTSTACK_HFP,
            false,
        )
        .expect("A2DP-to-mSBC HFP reverse profile switch against BTstack"),
    our_sink_switches_from_a2dp_to_msbc_hfp_with_a_btstack_audio_gateway =>
        support::a2dp_sink_hfp::sink_hands_free_switches_from_a2dp_to_hfp(
            support::hfp::HfpCodec::Msbc,
            BTSTACK_HFP,
            false,
            support::a2dp::narrow_sink_config(),
        )
        .expect("full-reverse A2DP-to-mSBC HFP switch against BTstack"),
}

// ---------------------------------------------------------------------------
// HSP coverage
// ---------------------------------------------------------------------------
//
// BTstack's built-in HSP Audio Gateway and Headset are driven in both
// directions. BTstack's HSP Audio Gateway record does not advertise
// RemoteAudioVolumeControl. The peer routes raw SCO payloads over HCI, so the
// tests exchange the deterministic PCM sequence in both directions.

const BTSTACK_HSP: support::hsp::HspCapabilities = support::hsp::HspCapabilities {
    peer_volume_control: false,
    audio_data: true,
};

peer_tests! {
    ignore = "requires a built BTstack peer; see testing/bt-classic-interop-tests/scripts/build-interop-btstack.sh";

    our_headset_connects_to_a_btstack_audio_gateway =>
        support::hsp::headset_connects_to_a_peer_audio_gateway(BTSTACK_HSP)
            .expect("HSP headset interop with BTstack"),
    our_audio_gateway_accepts_a_btstack_headset =>
        support::hsp::audio_gateway_accepts_a_peer_headset(BTSTACK_HSP)
            .expect("HSP Audio Gateway interop with BTstack"),
}

// ---------------------------------------------------------------------------
// AVRCP coverage
// ---------------------------------------------------------------------------
//
// BTstack implements both AVRCP roles, including unit/subunit info, the
// now-playing metadata database, and the browsing channel. Browsing runs over
// an ERTM L2CAP channel on an authenticated and encrypted ACL link, because
// BTstack's browsing service requires Enhanced Retransmission mode and
// security level 2. Both control-channel directions run here.
//
// BTstack also implements the AVRCP 1.6 cover-art controller
// (`ENABLE_AVRCP_COVER_ART`). It discovers our target's cover-art PSM from the
// additional protocol descriptor list, opens an ERTM OBEX channel, and fetches
// image properties, an image, and a linked thumbnail. BTstack has no BIP
// Imaging Responder, so the reverse cover-art direction is not generated; our
// controller fetches from Bumble and Zephyr instead.

const BTSTACK_AVRCP: AvrcpCapabilities = AvrcpCapabilities {
    unit_info: true,
    company_ids: true,
    metadata: true,
    browsing: true,
};

peer_tests! {
    ignore = "requires a built BTstack peer; see testing/bt-classic-interop-tests/scripts/build-interop-btstack.sh";

    our_controller_connects_to_a_btstack_target =>
        support::avrcp::controller_drives_a_peer_target(BTSTACK_AVRCP)
            .expect("AVRCP Controller interop with BTstack"),
    our_target_accepts_a_btstack_controller =>
        support::avrcp::target_serves_a_peer_controller(BTSTACK_AVRCP)
            .expect("AVRCP Target interop with BTstack"),
    our_target_serves_a_btstack_cover_art_controller =>
        support::avrcp::target_serves_peer_cover_art(support::avrcp::CoverArtTransport::ERTM)
            .expect("AVRCP 1.6 cover-art interop with a BTstack controller"),
}

// ---------------------------------------------------------------------------
// RFCOMM coverage
// ---------------------------------------------------------------------------
//
// BTstack's RFCOMM implementation is independent of ours, so both multiplexer
// roles are exercised: our client connects to BTstack's server and our server
// accepts BTstack's client. Each side exchanges a deterministic payload and
// checks the echo before closing the DLC and multiplexer.

peer_tests! {
    ignore = "requires a built BTstack peer; see testing/bt-classic-interop-tests/scripts/build-interop-btstack.sh";

    our_rfcomm_client_exchanges_data_with_a_btstack_server =>
        support::rfcomm::client_exchanges_data_with_a_peer_server()
            .expect("RFCOMM client interop with BTstack"),
    our_rfcomm_server_exchanges_data_with_a_btstack_client =>
        support::rfcomm::server_exchanges_data_with_a_peer_client()
            .expect("RFCOMM server interop with BTstack"),
}

// ---------------------------------------------------------------------------
// SPP coverage
// ---------------------------------------------------------------------------
//
// BTstack has an SPP server record helper and its SDP client can discover an
// RFCOMM server channel, so both SPP directions run here. The peer verifies the
// SDP record/channel, the deterministic payload, and the echo byte counts.
// Bumble and Zephyr expose RFCOMM but no SPP profile, so these tests are
// BTstack-only.

peer_tests! {
    ignore = "requires a built BTstack peer; see testing/bt-classic-interop-tests/scripts/build-interop-btstack.sh";

    our_spp_client_exchanges_data_with_a_btstack_server =>
        support::spp::client_exchanges_data_with_a_peer_server()
            .expect("SPP client interop with BTstack"),
    our_spp_server_exchanges_data_with_a_btstack_client =>
        support::spp::server_exchanges_data_with_a_peer_client()
            .expect("SPP server interop with BTstack"),
}

// ---------------------------------------------------------------------------
// HID coverage
// ---------------------------------------------------------------------------
//
// BTstack has both a HID Host and a HID Device. Our host discovers and drives
// BTstack's keyboard, and our device accepts BTstack's host. Bumble and Zephyr
// do not implement HID, so these tests are BTstack-only.

peer_tests! {
    ignore = "requires a built BTstack peer; see testing/bt-classic-interop-tests/scripts/build-interop-btstack.sh";

    our_hid_host_connects_to_a_btstack_device =>
        support::hid::host_connects_to_a_peer_device().expect("HID Host interop with BTstack"),
    our_hid_device_accepts_a_btstack_host =>
        support::hid::device_accepts_a_peer_host().expect("HID Device interop with BTstack"),
}

// ---------------------------------------------------------------------------
// PBAP coverage
// ---------------------------------------------------------------------------
//
// BTstack implements a Phonebook Access Client but no PSE, so the live
// direction is BTstack's client against our server. It discovers our PSE
// record over SDP, opens OBEX over L2CAP in ERTM, queries the phonebook size,
// pulls the phonebook, navigates folders, pulls a vCard listing and one vCard,
// and disconnects. Bumble and Zephyr do not implement PBAP; the reverse
// direction remains covered by the in-process two-stack suite.

peer_tests! {
    ignore = "requires a built BTstack peer; see testing/bt-classic-interop-tests/scripts/build-interop-btstack.sh";

    our_pbap_server_serves_a_btstack_client =>
        support::pbap::server_serves_a_peer_client()
            .expect("PBAP PSE interop with a BTstack client"),
}

// ---------------------------------------------------------------------------
// PAN/BNEP coverage
// ---------------------------------------------------------------------------
//
// BTstack implements BNEP and PAN natively. Both directions run: our PAN user
// discovers and connects to BTstack's NAP or GN, and our NAP or GN accepts
// BTstack's PAN user. Each session exchanges a deterministic frame sequence
// that exercises general, source-only, destination-only, and fully compressed
// headers, one larger payload, both filter request directions, and teardown.
// BTstack reports its role, frame and byte counts, filter requests, and payload
// validation in the result file.

peer_tests! {
    ignore = "requires a built BTstack peer; see testing/bt-classic-interop-tests/scripts/build-interop-btstack.sh";

    our_panu_connects_to_a_btstack_nap =>
        support::pan::panu_connects_to_a_btstack_gateway(PeerRole::Nap)
            .expect("PAN user interop with a BTstack NAP"),
    our_panu_connects_to_a_btstack_gn =>
        support::pan::panu_connects_to_a_btstack_gateway(PeerRole::Gn)
            .expect("PAN user interop with a BTstack GN"),
    our_nap_accepts_a_btstack_panu =>
        support::pan::gateway_accepts_a_btstack_panu(PanRole::Nap)
            .expect("PAN NAP interop with a BTstack PAN user"),
    our_gn_accepts_a_btstack_panu =>
        support::pan::gateway_accepts_a_btstack_panu(PanRole::Gn)
            .expect("PAN GN interop with a BTstack PAN user"),
}
