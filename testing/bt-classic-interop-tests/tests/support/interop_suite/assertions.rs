//! Shared assertions over the peer's reported result fields.

use bt_classic_a2dp::{A2dpEvent, SinkStats};

use super::super::a2dp::{PACKETS, event_count};
use super::super::interop::PeerOutcome;
use super::Backend;

pub(super) fn assert_configured_codec<B: Backend>(outcome: &PeerOutcome, codec: &str) {
    if B::REPORTS.configured_codec {
        assert_eq!(
            outcome.text("configured_codec"),
            Some(codec),
            "{} configured the wrong codec: {:?}",
            B::NAME,
            outcome.text("error")
        );
    }
}

/// Asserts the common sink-side observations of a completed stream.
pub(super) fn assert_sink_stream<B: Backend>(
    outcome: &PeerOutcome,
    stats: &SinkStats,
    events: &[A2dpEvent],
    non_silent: u64,
    received_at_least: u32,
) {
    assert_eq!(
        outcome.text("configured"),
        Some("true"),
        "{} did not accept our SetConfiguration: {:?}",
        B::NAME,
        outcome.text("error")
    );
    assert_eq!(stats.malformed, 0, "sink rejected malformed media");
    assert_eq!(stats.lost, 0, "sink reported lost media: {stats:?}");
    assert!(
        stats.received >= received_at_least,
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

pub(super) fn assert_streaming<B: Backend>(outcome: &PeerOutcome) {
    assert_eq!(
        outcome.text("streaming"),
        Some("true"),
        "{} did not reach Streaming: {:?}",
        B::NAME,
        outcome.text("error")
    );
}

pub(super) fn assert_valid<B: Backend>(outcome: &PeerOutcome) {
    assert!(
        outcome.bool("valid").expect("valid field"),
        "{} rejected the RTP stream: {:?}",
        B::NAME,
        outcome.text("error")
    );
}

pub(super) fn assert_sink_media<B: Backend>(outcome: &PeerOutcome, produced: u32) {
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= produced.saturating_sub(10),
        "{} received {received} of {produced} produced packets",
        B::NAME
    );
    if B::REPORTS.sbc_frames {
        assert!(
            outcome.u32("sbc_frames").expect("sbc_frames field") > 0,
            "{} decoded no SBC frames",
            B::NAME
        );
    }
    if B::REPORTS.decoded_samples {
        assert!(
            outcome
                .u32("decoded_samples")
                .expect("decoded_samples field")
                > 0,
            "{} decoded no PCM samples",
            B::NAME
        );
    }
}

/// Asserts the common source-side observations of a completed stream: the peer
/// accepted SBC, reached Streaming, validated the RTP stream, and received the
/// media our source produced.
pub(super) fn assert_source_streamed<B: Backend>(outcome: &PeerOutcome, produced: u32) {
    assert_configured_codec::<B>(outcome, "sbc");
    assert_streaming::<B>(outcome);
    assert_valid::<B>(outcome);
    assert_sink_media::<B>(outcome, produced);
}

pub(super) fn assert_source_media<B: Backend>(outcome: &PeerOutcome) {
    let sent = outcome.u32("packets_sent").expect("packets_sent field");
    assert!(
        sent >= PACKETS.saturating_sub(10),
        "{} sent only {sent} packets",
        B::NAME
    );
}

pub(super) fn assert_encrypted_outcome<B: Backend>(outcome: &PeerOutcome) {
    assert!(
        outcome.bool("encrypted").expect("encrypted field"),
        "{} did not observe an encrypted link: {:?}",
        B::NAME,
        outcome.text("error")
    );
    if B::REPORTS.encryption_key_size {
        assert_eq!(
            outcome
                .u32("encryption_key_size")
                .expect("encryption_key_size field"),
            16,
            "{} reported an unexpected key size",
            B::NAME
        );
    }
    if B::EVENTS.security {
        let events = outcome.text("events").unwrap_or_default();
        assert!(
            event_count(events, "encryption") >= 1 || event_count(events, "encrypted") >= 1,
            "{} did not report an encryption change: `{events}`",
            B::NAME
        );
    }
}

pub(super) fn assert_delay_received<B: Backend>(outcome: &PeerOutcome) {
    assert!(
        outcome
            .bool("delay_received")
            .expect("delay_received field"),
        "{} did not receive the delay report",
        B::NAME
    );
    if B::REPORTS.delay_100us {
        assert_eq!(
            outcome.u32("delay_100us").expect("delay_100us field"),
            1500,
            "{} reported the wrong delay",
            B::NAME
        );
    }
}
