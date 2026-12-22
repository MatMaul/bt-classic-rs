//! Raw AVDTP transactions driven without an A2DP facade.

use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_a2dp::avdtp::{self, MediaType, SepType, Session, SessionConfig, StreamState};
use bt_classic_core::{Event as CoreEvent, L2capAction};
use bt_classic_sbc::{
    AllocationMethod, Blocks, Capabilities, ChannelMode, Config as SbcConfig, SamplingFrequency,
    Subbands,
};
use bt_classic_tests::support::{avdtp as shared_avdtp, record::CoreRecord};
use bt_core::Instant;

use super::super::a2dp::{InteropSession, SessionOptions, event_count};
use super::super::interop::{Clock, HciLink, PeerRole, PeerScenario};
use super::Backend;
use super::config::sbc_config;
use super::session::{CONNECT_TIMEOUT, finish_peer, page_for_session, require_success};

/// Opens raw AVDTP signaling to a peer sink and discovers its audio sink
/// endpoint. Returns the session, the local SEID, and the peer's SEID.
fn open_raw_avdtp<B: Backend>() -> (InteropSession, Session, u8, u8) {
    let mut interop = B::start(
        SessionOptions::new(PeerRole::Sink, PeerScenario::Signaling)
            .packets(1)
            .duration(StdDuration::from_secs(20)),
    )
    .expect("start peer");
    let handle = page_for_session::<B>(&mut interop).expect("the ACL link should come up");

    let local_capabilities = mandatory_capabilities();
    let mut session = Session::new(SessionConfig::default()).expect("create AVDTP session");
    let local_seid = session
        .add_audio_sep(SepType::Source, &local_capabilities)
        .expect("add source endpoint");

    session
        .connect_signaling(interop.clock.now(), handle)
        .expect("open AVDTP signaling");
    wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::SignalingConnected { .. }),
    )
    .expect("signaling should connect");

    session
        .discover(interop.clock.now())
        .expect("discover endpoints");
    wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::DiscoveryComplete { .. }),
    )
    .expect("discovery should complete");

    let seid = session
        .remote_seps()
        .iter()
        .find(|sep| sep.tsep == SepType::Sink && sep.media_type == MediaType::Audio)
        .map(|sep| sep.seid)
        .expect("the peer should expose an audio sink endpoint");

    (interop, session, local_seid, seid)
}

/// Configures the peer sink with the standard SBC capability set and opens the
/// stream, waiting for both accepts.
fn configure_and_open(
    interop: &mut InteropSession,
    session: &mut Session,
    local_seid: u8,
    seid: u8,
) -> Vec<u8> {
    let configuration = configuration_capabilities(
        sbc_config(
            SamplingFrequency::Hz44100,
            ChannelMode::JointStereo,
            Blocks::Sixteen,
            Subbands::Eight,
            AllocationMethod::Loudness,
        ),
        true,
    );
    session
        .set_configuration(interop.clock.now(), seid, local_seid, &configuration)
        .expect("configure the stream");
    wait_avdtp_event(
        &mut interop.link,
        session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::Configured { .. }),
    )
    .expect("SetConfiguration should be accepted");
    session
        .open(interop.clock.now(), seid)
        .expect("open the stream");
    wait_avdtp_event(
        &mut interop.link,
        session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::Opened { .. }),
    )
    .expect("Open should be accepted");
    configuration
}

/// Our raw AVDTP session drives GetConfiguration, Reconfigure, and Abort.
pub fn session_exercises_get_configuration_reconfigure_and_abort<B: Backend>() {
    let (mut interop, mut session, local_seid, seid) = open_raw_avdtp::<B>();
    let signaling_cid = session.signaling_cid();

    // GetAllCapabilities is the only way to see Delay Reporting, which
    // GetCapabilities omits.
    session
        .get_all_capabilities(interop.clock.now(), seid)
        .expect("request all capabilities");
    wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::CapabilitiesReceived { seid: received } if *received == seid),
    )
    .expect("all capabilities should arrive");
    let remote = session.remote_sep(seid).expect("cached endpoint");
    assert!(remote.contains_category(0x01), "Media Transport missing");
    assert!(remote.contains_category(0x07), "Media Codec missing");
    assert!(
        remote.contains_category(0x08),
        "GetAllCapabilities did not return Delay Reporting"
    );

    configure_and_open(&mut interop, &mut session, local_seid, seid);

    let media_cid = match wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::MediaConnected { .. }),
    )
    .expect("the media channel should connect")
    {
        avdtp::Event::MediaConnected { cid } => cid,
        other => panic!("unexpected AVDTP event: {other:?}"),
    };

    session
        .get_configuration(interop.clock.now(), seid)
        .expect("request the configuration");
    wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::CapabilitiesReceived { seid: received } if *received == seid),
    )
    .expect("GetConfiguration should return a configuration");
    assert!(
        session
            .remote_sep(seid)
            .expect("cached endpoint")
            .contains_category(0x07),
        "GetConfiguration response has no Media Codec"
    );

    let reconfigured = codec_capabilities(B::reconfigure_config());
    session
        .reconfigure(interop.clock.now(), seid, &reconfigured)
        .expect("reconfigure the stream");
    wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::Configured { .. }),
    )
    .expect("Reconfigure should be accepted");
    assert_eq!(
        session.stream().expect("active stream").capabilities,
        reconfigured.as_slice()
    );

    session
        .start(interop.clock.now(), seid)
        .expect("start the stream");
    wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::Started { .. }),
    )
    .expect("Start should be accepted");

    session
        .abort(interop.clock.now(), seid)
        .expect("abort the stream");
    assert_eq!(
        session.stream().expect("active stream").state,
        StreamState::Aborting,
        "Abort must stay in ABORTING until the response arrives"
    );
    assert!(
        session.media_cid().is_some(),
        "Abort released the media channel before the response"
    );

    // Let Abort complete on both sides before closing the signaling channel.
    // The peer acknowledges Abort and tears down its media channel, and the
    // single outstanding L2CAP signaling transaction must finish first.
    let settle = StdInstant::now() + StdDuration::from_secs(1);
    while StdInstant::now() < settle && interop.link.stack.l2cap_channel(media_cid).is_some() {
        pump_avdtp(&mut interop.link, &mut session, &interop.clock).expect("pump abort");
    }
    assert!(
        session.stream().is_none(),
        "Abort kept a stream after completion"
    );
    assert!(
        session.media_cid().is_none(),
        "Abort kept the media channel after completion"
    );
    assert!(
        interop.link.stack.l2cap_channel(media_cid).is_none(),
        "the media channel did not close after Abort"
    );

    session.disconnect().expect("disconnect signaling");

    // A local `Session::disconnect` tears the session down immediately, so it
    // does not emit `SignalingClosed`; wait for the L2CAP channel itself.
    let signaling_cid = signaling_cid.expect("signaling channel");
    let settle = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < settle
        && !interop.link.is_closed()
        && interop.link.stack.l2cap_channel(signaling_cid).is_some()
    {
        pump_avdtp(&mut interop.link, &mut session, &interop.clock).expect("pump disconnect");
    }
    assert!(
        interop.link.stack.l2cap_channel(signaling_cid).is_none() || interop.link.is_closed(),
        "the signaling channel did not close"
    );

    let finish_window = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < finish_window && !interop.link.is_closed() {
        pump_avdtp(&mut interop.link, &mut session, &interop.clock).expect("pump signaling");
    }

    let outcome = finish_peer(&mut interop);
    require_success(&outcome);
    let peer_events = outcome.text("events").unwrap_or_default();
    // Peers differ in whether they report the SetConfiguration and the
    // Reconfigure as two `configure` events or as `configure` + `reconfigure`.
    let configuration_events =
        event_count(peer_events, "configure") + event_count(peer_events, "reconfigure");
    assert!(
        configuration_events >= 2,
        "{} did not report the SetConfiguration and Reconfigure: `{peer_events}`",
        B::NAME
    );
    assert!(
        event_count(peer_events, "close") >= 1,
        "{} did not release the stream on Abort: `{peer_events}`",
        B::NAME
    );
    if B::EVENTS.signaling_close {
        assert!(
            event_count(peer_events, "signaling-close") >= 1,
            "{} did not observe the signaling channel closing: `{peer_events}`",
            B::NAME
        );
    }
}

/// Our raw AVDTP session observes the peer rejecting an invalid SetConfiguration.
pub fn session_observes_set_configuration_rejection<B: Backend>() {
    let (mut interop, mut session, local_seid, seid) = open_raw_avdtp::<B>();

    // Two sampling-frequency bits set: the peer reports a codec-specific error.
    let invalid_configuration = [0x01, 0x00, 0x07, 0x06, 0x00, 0x00, 0x31, 0x15, 0x20, 0x20];
    session
        .set_configuration(
            interop.clock.now(),
            seid,
            local_seid,
            &invalid_configuration,
        )
        .expect("send an invalid configuration");
    let rejected = wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::Rejected { .. }),
    )
    .expect("the peer should reject the invalid SBC configuration");
    let expected = B::set_configuration_rejection()
        .expect("this backend must validate codec parameters to run this test");
    match rejected {
        avdtp::Event::Rejected {
            signal,
            error,
            detail: _,
        } => {
            assert_eq!(signal, avdtp::SignalId::SetConfiguration);
            assert_eq!(error, expected);
        }
        other => panic!("unexpected event {other:?}"),
    }
    assert!(
        session.stream().is_none(),
        "a rejected configuration kept a stream"
    );
    assert_eq!(
        session.local_seps()[0].state,
        StreamState::Idle,
        "a rejected configuration changed the local endpoint state"
    );

    let signaling_cid = session.signaling_cid().expect("signaling channel");
    session.disconnect().expect("disconnect signaling");
    let settle = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < settle
        && !interop.link.is_closed()
        && interop.link.stack.l2cap_channel(signaling_cid).is_some()
    {
        pump_avdtp(&mut interop.link, &mut session, &interop.clock).expect("pump disconnect");
    }

    let outcome = finish_peer(&mut interop);
    require_success(&outcome);
}

/// Our raw AVDTP session observes the peer rejecting an invalid Reconfigure.
pub fn session_observes_reconfigure_rejection<B: Backend>() {
    let (mut interop, mut session, local_seid, seid) = open_raw_avdtp::<B>();

    let configuration = configure_and_open(&mut interop, &mut session, local_seid, seid);

    // Reconfigure may only carry Media Codec or Content Protection.
    session
        .reconfigure(interop.clock.now(), seid, &[0x01, 0x00])
        .expect("send an invalid reconfigure");
    let rejected = wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::Rejected { .. }),
    )
    .expect("the peer should reject a Reconfigure with Media Transport");
    let expected = B::reconfigure_rejection()
        .expect("this backend must validate capability categories to run this test");
    match rejected {
        avdtp::Event::Rejected {
            signal,
            error,
            detail: _,
        } => {
            assert_eq!(signal, avdtp::SignalId::Reconfigure);
            assert_eq!(error, expected);
        }
        other => panic!("unexpected event {other:?}"),
    }
    assert_eq!(
        session.stream().expect("active stream").state,
        StreamState::Open,
        "a rejected Reconfigure changed the stream state"
    );
    assert_eq!(
        session.stream().expect("active stream").capabilities,
        configuration.as_slice(),
        "a rejected Reconfigure changed the stream capabilities"
    );

    let signaling_cid = session.signaling_cid().expect("signaling channel");
    session.disconnect().expect("disconnect signaling");
    let settle = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < settle
        && !interop.link.is_closed()
        && interop.link.stack.l2cap_channel(signaling_cid).is_some()
    {
        pump_avdtp(&mut interop.link, &mut session, &interop.clock).expect("pump disconnect");
    }

    let outcome = finish_peer(&mut interop);
    require_success(&outcome);
}

// ---------------------------------------------------------------------------
// Configuration helpers
// ---------------------------------------------------------------------------

/// Builds an AVDTP capability list for one SBC configuration.
fn configuration_capabilities(config: SbcConfig, delay_reporting: bool) -> Vec<u8> {
    let mut sbc = [0u8; 6];
    let len = Capabilities::from_config(config)
        .encode(&mut sbc)
        .expect("encode SBC capabilities");
    let mut capabilities = vec![
        0x01,
        0x00,
        0x07,
        u8::try_from(len).expect("capability length"),
    ];
    capabilities.extend_from_slice(&sbc[..len]);
    if delay_reporting {
        capabilities.extend_from_slice(&[0x08, 0x00]);
    }
    capabilities
}

/// Builds the Media Codec capability that Reconfigure allows.
fn codec_capabilities(config: SbcConfig) -> Vec<u8> {
    let mut sbc = [0u8; 6];
    let len = Capabilities::from_config(config)
        .encode(&mut sbc)
        .expect("encode SBC capabilities");
    let mut capabilities = vec![0x07, u8::try_from(len).expect("capability length")];
    capabilities.extend_from_slice(&sbc[..len]);
    capabilities
}

/// Builds the full mandatory SBC capability list plus Delay Reporting.
fn mandatory_capabilities() -> Vec<u8> {
    let mut sbc = [0u8; 6];
    let len = Capabilities::a2dp_mandatory()
        .encode(&mut sbc)
        .expect("encode SBC capabilities");
    let mut capabilities = vec![
        0x01,
        0x00,
        0x07,
        u8::try_from(len).expect("capability length"),
    ];
    capabilities.extend_from_slice(&sbc[..len]);
    capabilities.extend_from_slice(&[0x08, 0x00]);
    capabilities
}

// ---------------------------------------------------------------------------
// Raw AVDTP plumbing
// ---------------------------------------------------------------------------

/// Forwards one core event to an AVDTP session.
fn forward_avdtp(session: &mut Session, now: Instant, event: CoreEvent<'_>) -> Result<(), String> {
    if let Some(record) = CoreRecord::from_core(event)
        && let Some(input) = shared_avdtp::input(&record)
    {
        session
            .handle_core_event(now, &input)
            .map_err(|error| format!("AVDTP session rejected a core event: {error:?}"))?;
    }
    Ok(())
}

/// Applies one AVDTP action to the core stack.
fn apply_avdtp(link: &mut HciLink, now: Instant, action: L2capAction<'_>) -> Result<(), String> {
    shared_avdtp::apply_action(&mut link.stack, now, action, &mut link.pending)
}

fn pump_avdtp(link: &mut HciLink, session: &mut Session, clock: &Clock) -> Result<(), String> {
    let now = clock.now();
    link.service(now, |now, event| forward_avdtp(session, now, event))?;
    while let Some(action) = session.poll_action() {
        apply_avdtp(link, now, action)?;
    }
    session.handle_timeout(now);
    Ok(())
}

/// Drives an AVDTP session until `matches` accepts an event.
fn wait_avdtp_event(
    link: &mut HciLink,
    session: &mut Session,
    clock: &Clock,
    timeout: StdDuration,
    mut matches: impl FnMut(&avdtp::Event) -> bool,
) -> Result<avdtp::Event, String> {
    let start = StdInstant::now();
    while start.elapsed() < timeout {
        pump_avdtp(link, session, clock)?;
        while let Some(event) = session.poll_event() {
            if matches(&event) {
                return Ok(event);
            }
        }
        if link.is_closed() {
            return Err("peer closed the transport while waiting for AVDTP".into());
        }
    }
    Err(format!(
        "AVDTP transaction did not complete; stream={:?} counters={:?}",
        session.stream().map(|stream| stream.state),
        session.counters()
    ))
}
