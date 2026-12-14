//! Raw L2CAP Enhanced Retransmission Mode against a peer ERTM service.

use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_core::{
    ChannelId, ChannelState, ErtmParams, Event as CoreEvent, L2capChannelParams, L2capMode,
    ReliabilityCounters, SegmentedParams,
};
use bt_core::{ConnHandle, Error, Status};

use super::super::a2dp::{InteropSession, SessionOptions, event_count};
use super::super::interop::{
    Clock, HciLink, PEER_ADDR, Peer, PeerOutcome, PeerRole, PeerScenario, PeerTuning,
};
use super::Backend;

/// The private PSM the peer registers for its raw ERTM service.
const ERTM_PSM: u16 = 0x1001;
/// The MPS our side advertises, small enough that test SDUs are segmented into
/// several I-frames in both directions.
const ERTM_MPS: u16 = 128;
const ERTM_TX_WINDOW: u8 = 8;
/// The number of SDUs each direction exchanges. The peer also uses this value
/// as its receive expectation, so both sides send and expect the same count.
const ERTM_PACKETS: u32 = 24;

fn ertm_channel_params() -> L2capChannelParams {
    ertm_channel_params_with_mps(ERTM_MPS)
}

fn ertm_channel_params_with_mps(mps: u16) -> L2capChannelParams {
    L2capChannelParams::enhanced_retransmission(
        672,
        SegmentedParams { mps, fcs: true },
        ErtmParams {
            tx_window: ERTM_TX_WINDOW,
            max_transmit: 3,
            retransmission_timeout: 200,
            monitor_timeout: 12_000,
        },
    )
}

/// Rebuilds the SDUs the peer sends, so the test validates the peer's payloads
/// instead of merely counting them.
fn peer_sdu(index: u32) -> Vec<u8> {
    let length = 160 + usize::try_from(index % 4).expect("small index") * 80;
    (0..length)
        .map(|offset| {
            (index
                .wrapping_mul(37)
                .wrapping_add((offset as u32).wrapping_mul(11))
                .wrapping_add(5)) as u8
        })
        .collect()
}

/// Builds the SDUs the Rust side sends. The peer echoes them unchanged.
fn rust_sdu(index: u32) -> Vec<u8> {
    let length = 150 + usize::try_from(index % 4).expect("small index") * 100;
    (0..length)
        .map(|offset| {
            (index
                .wrapping_mul(53)
                .wrapping_add((offset as u32).wrapping_mul(17))
                .wrapping_add(3)) as u8
        })
        .collect()
}

fn peer_bytes() -> u32 {
    (0..ERTM_PACKETS)
        .map(|index| peer_sdu(index).len() as u32)
        .sum()
}

fn rust_bytes() -> u32 {
    (0..ERTM_PACKETS)
        .map(|index| rust_sdu(index).len() as u32)
        .sum()
}

#[derive(Debug)]
enum ErtmEvent {
    Data { cid: ChannelId, data: Vec<u8> },
    Closed { cid: ChannelId, reason: Status },
}

fn service_ertm(
    link: &mut HciLink,
    clock: &Clock,
    events: &mut Vec<ErtmEvent>,
) -> Result<(), String> {
    link.service(clock.now(), |_, event| {
        match event {
            CoreEvent::L2capData { cid, data, .. } => events.push(ErtmEvent::Data {
                cid,
                data: data.to_vec(),
            }),
            CoreEvent::L2capChannelClosed { cid, reason, .. } => {
                events.push(ErtmEvent::Closed { cid, reason });
            }
            CoreEvent::InitFailed { stage, status } => {
                return Err(format!(
                    "HCI initialization failed at {stage:?}: {status:?}"
                ));
            }
            CoreEvent::Disconnected { reason, .. } => {
                return Err(format!("the link disconnected: {reason:?}"));
            }
            _ => {}
        }
        Ok(())
    })
}

/// Pages the peer, waits for the ACL link, and opens an ERTM channel to its
/// raw L2CAP service.
fn open_ertm_channel(
    link: &mut HciLink,
    clock: &Clock,
    timeout: StdDuration,
    events: &mut Vec<ErtmEvent>,
) -> Result<(ConnHandle, ChannelId), String> {
    open_ertm_channel_with_params(link, clock, timeout, events, ertm_channel_params())
}

fn open_ertm_channel_with_params(
    link: &mut HciLink,
    clock: &Clock,
    timeout: StdDuration,
    events: &mut Vec<ErtmEvent>,
    params: L2capChannelParams,
) -> Result<(ConnHandle, ChannelId), String> {
    let start = StdInstant::now();
    link.stack
        .connect(clock.now(), PEER_ADDR)
        .map_err(|error| format!("cannot page the peer: {error:?}"))?;

    let handle = loop {
        service_ertm(link, clock, events)?;
        if let Some(connection) = link.stack.connections().next() {
            break connection.handle;
        }
        if link.is_closed() {
            return Err("peer closed the transport before the link was established".into());
        }
        if start.elapsed() >= timeout {
            return Err("the link was not established in time".into());
        }
    };

    let start = StdInstant::now();
    let cid = loop {
        match link.stack.l2cap_connect_with_params(
            clock.now(),
            handle,
            bt_classic_core::Psm::new(ERTM_PSM).unwrap(),
            params,
        ) {
            Ok(cid) => break cid,
            Err(Error::WouldBlock) => {
                service_ertm(link, clock, events)?;
                if start.elapsed() >= timeout {
                    return Err("L2CAP signaling stayed busy".into());
                }
            }
            Err(error) => return Err(format!("cannot open the ERTM channel: {error:?}")),
        }
    };

    let start = StdInstant::now();
    loop {
        service_ertm(link, clock, events)?;
        let closed = events.iter().find_map(|event| match event {
            ErtmEvent::Closed {
                cid: closed,
                reason,
            } if *closed == cid => Some(*reason),
            _ => None,
        });
        match link.stack.l2cap_channel(cid) {
            Some(info) if info.state == ChannelState::Open => return Ok((handle, cid)),
            None => {
                return Err(match closed {
                    Some(reason) => format!("the ERTM channel closed before opening ({reason:?})"),
                    None => "the peer rejected the ERTM channel".to_string(),
                });
            }
            Some(_) => {}
        }
        if start.elapsed() >= timeout {
            return Err("the ERTM channel did not open in time".into());
        }
    }
}

struct ErtmExchange {
    counters: ReliabilityCounters,
}

/// Sends one SDU at a time, waits for its echo, and records the peer's own
/// SDUs. The core retains one SDU per direction, so the next send waits until
/// the previous echo proves the SDU was acknowledged.
fn exchange_ertm(
    link: &mut HciLink,
    clock: &Clock,
    cid: ChannelId,
    timeout: StdDuration,
    events: &mut Vec<ErtmEvent>,
) -> Result<ErtmExchange, String> {
    let mut sent = 0u32;
    let mut echoes = 0u32;
    let mut peer_sdus = 0u32;
    let start = StdInstant::now();

    while echoes < ERTM_PACKETS || peer_sdus < ERTM_PACKETS {
        service_ertm(link, clock, events)?;

        for event in events.drain(..) {
            match event {
                ErtmEvent::Data {
                    cid: data_cid,
                    data,
                } if data_cid == cid => {
                    if echoes < ERTM_PACKETS && data == rust_sdu(echoes) {
                        echoes += 1;
                    } else if peer_sdus < ERTM_PACKETS && data == peer_sdu(peer_sdus) {
                        peer_sdus += 1;
                    } else {
                        return Err(format!(
                            "unexpected ERTM SDU ({} bytes) after {echoes} echoes and \
                             {peer_sdus} peer SDUs",
                            data.len()
                        ));
                    }
                }
                ErtmEvent::Closed {
                    cid: closed,
                    reason,
                } if closed == cid => {
                    return Err(format!(
                        "the ERTM channel closed ({reason:?}) after {echoes} echoes and \
                         {peer_sdus} peer SDUs"
                    ));
                }
                _ => {}
            }
        }

        if sent < ERTM_PACKETS && echoes >= sent {
            match link.stack.l2cap_send(cid, &rust_sdu(sent)) {
                Ok(()) => sent += 1,
                Err(Error::WouldBlock) => {}
                Err(error) => return Err(format!("cannot send ERTM SDU {sent}: {error:?}")),
            }
        }

        if start.elapsed() >= timeout {
            return Err(format!(
                "ERTM exchange stalled after {echoes} echoes and {peer_sdus} peer SDUs; \
                 sent {sent}"
            ));
        }
    }

    let counters = link
        .stack
        .l2cap_reliability_counters(cid)
        .ok_or_else(|| "the ERTM channel has no counters".to_string())?;
    Ok(ErtmExchange { counters })
}

fn close_ertm_channel(
    link: &mut HciLink,
    clock: &Clock,
    cid: ChannelId,
    timeout: StdDuration,
) -> Result<(), String> {
    let _ = link.stack.l2cap_disconnect(cid);
    let mut events = Vec::new();
    let start = StdInstant::now();

    loop {
        service_ertm(link, clock, &mut events)?;
        if events
            .iter()
            .any(|event| matches!(event, ErtmEvent::Closed { cid: closed, .. } if *closed == cid))
        {
            return Ok(());
        }
        events.clear();
        if link.is_closed() {
            return Err("peer closed the transport before the channel closed".into());
        }
        if start.elapsed() >= timeout {
            return Err("the ERTM channel did not close in time".into());
        }
    }
}

/// Spawns the peer's raw ERTM service, brings up the link, and opens the
/// channel. The returned event buffer preserves SDUs that arrived while the
/// channel was completing configuration.
fn start_ertm_peer<B: Backend>() -> (Peer, HciLink, Clock, ChannelId, Vec<ErtmEvent>) {
    start_ertm_peer_with::<B>(
        SessionOptions::new(PeerRole::Ertm, PeerScenario::Stream)
            .packets(ERTM_PACKETS)
            .duration(StdDuration::from_secs(40)),
    )
}

fn start_ertm_peer_with<B: Backend>(
    options: SessionOptions,
) -> (Peer, HciLink, Clock, ChannelId, Vec<ErtmEvent>) {
    let InteropSession {
        peer,
        mut link,
        clock,
    } = B::start(options).expect("start peer");
    peer.signal_rust_ready().expect("signal rust ready");

    let mut events = Vec::new();
    let (_handle, cid) =
        open_ertm_channel(&mut link, &clock, StdDuration::from_secs(10), &mut events)
            .expect("the ERTM channel should open");
    (peer, link, clock, cid, events)
}

/// Runs the exchange, checks that the stack rejected no frames, then closes the
/// channel and the peer. Returns the channel counters for test-specific checks.
fn exchange_and_finish(
    mut peer: Peer,
    mut link: HciLink,
    clock: Clock,
    cid: ChannelId,
    mut events: Vec<ErtmEvent>,
    timeout: StdDuration,
) -> ErtmExchange {
    let result = exchange_ertm(&mut link, &clock, cid, timeout, &mut events)
        .expect("the ERTM exchange should complete");
    assert_eq!(
        result.counters.fcs_errors, 0,
        "the stack rejected ERTM frames: {:?}",
        result.counters
    );
    close_ertm_channel(&mut link, &clock, cid, StdDuration::from_secs(10))
        .expect("the ERTM channel should close");
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    assert_ertm_outcome(&outcome);
    result
}

fn assert_ertm_outcome(outcome: &PeerOutcome) {
    outcome
        .require_success()
        .expect("the ERTM peer should succeed");
    assert_eq!(outcome.text("role"), Some("ertm"));
    assert!(
        outcome.bool("valid").expect("valid field"),
        "the peer reported an ERTM error: {:?}",
        outcome.text("error")
    );
    assert_eq!(
        outcome.u32("sdus_sent").expect("sdus_sent field"),
        ERTM_PACKETS,
        "the peer sent the wrong number of SDUs"
    );
    assert_eq!(
        outcome.u32("sdus_received").expect("sdus_received field"),
        ERTM_PACKETS,
        "the peer received the wrong number of SDUs"
    );
    assert_eq!(
        outcome.u32("bytes_sent").expect("bytes_sent field"),
        peer_bytes(),
        "the peer reported the wrong number of sent bytes"
    );
    assert_eq!(
        outcome.u32("bytes_received").expect("bytes_received field"),
        rust_bytes(),
        "the peer reported the wrong number of received bytes"
    );
    assert!(
        !outcome
            .bool("ertm_channel_open")
            .expect("ertm_channel_open field"),
        "the peer still reports an open ERTM channel"
    );
    let events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(events, "open") >= 1,
        "the peer did not report the ERTM channel opening: `{events}`"
    );
    assert!(
        event_count(events, "close") >= 1,
        "the peer did not report the ERTM channel closing: `{events}`"
    );
}

/// Our ERTM channel exchanges data with the peer.
pub fn ertm_channel_exchanges_data<B: Backend>() {
    let (peer, link, clock, cid, events) = start_ertm_peer::<B>();

    let info = link
        .stack
        .l2cap_channel(cid)
        .expect("the ERTM channel should still exist");
    assert_eq!(info.mode, L2capMode::EnhancedRetransmission);
    assert_eq!(info.local_mtu, 672);
    let remote_segmented = info
        .remote_segmented
        .expect("the peer did not configure ERTM segmentation");
    let remote = info.remote_ertm.expect("the peer did not configure ERTM");
    assert!(remote_segmented.fcs, "the peer disabled FCS");
    assert!(
        remote_segmented.mps >= ERTM_MPS,
        "the peer advertised an MPS smaller than ours: {}",
        remote_segmented.mps
    );
    assert_eq!(
        remote.tx_window, ERTM_TX_WINDOW,
        "unexpected remote TX window"
    );
    assert_eq!(
        remote.retransmission_timeout, 2_000,
        "unexpected remote retransmission timeout"
    );
    assert_eq!(
        remote.monitor_timeout, 12_000,
        "unexpected remote monitor timeout"
    );
    assert_eq!(info.remote_mtu, Some(672), "unexpected remote MTU");

    let result = exchange_and_finish(peer, link, clock, cid, events, StdDuration::from_secs(20));
    assert_eq!(
        result.counters.sequence_errors, 0,
        "the peer violated the ERTM sequence: {:?}",
        result.counters
    );
}

/// Our ERTM channel retransmits when the peer loses an I-frame.
pub fn ertm_channel_retransmits<B: Backend>() {
    let (peer, mut link, clock, cid, events) = start_ertm_peer::<B>();

    let info = link
        .stack
        .l2cap_channel(cid)
        .expect("the ERTM channel should still exist");
    let remote_cid = info.remote_cid.expect("the peer CID should be known");

    // Drop the first fragment of the first I-frame we send. The peer never sees
    // that frame, so only our retransmission can complete the SDU.
    link.drop_next_outgoing_acl(remote_cid, 1);

    let result = exchange_and_finish(peer, link, clock, cid, events, StdDuration::from_secs(20));
    assert!(
        result.counters.retransmissions >= 1,
        "the stack did not retransmit the dropped I-frame: {:?}",
        result.counters
    );
}

// ---------------------------------------------------------------------------
// Peer configuration canaries
// ---------------------------------------------------------------------------
//
// The broader ACL fault matrix (loss, duplication, reordering, corruption,
// truncation, and hard disconnects) is exercised in-process by
// `bt-classic-tests`; these tests only vary what the independent peer
// advertises.

/// Our ERTM channel works when the peer advertises a smaller local MTU.
pub fn ertm_channel_uses_a_small_peer_mtu<B: Backend>() {
    let (peer, link, clock, cid, events) = start_ertm_peer_with::<B>(
        SessionOptions::new(PeerRole::Ertm, PeerScenario::Stream)
            .packets(ERTM_PACKETS)
            .duration(StdDuration::from_secs(40))
            .tuning(PeerTuning::default().ertm_mtu(500)),
    );

    let info = link
        .stack
        .l2cap_channel(cid)
        .expect("the ERTM channel should still exist");
    assert_eq!(
        info.remote_mtu,
        Some(500),
        "the stack did not record the peer's MTU"
    );

    exchange_and_finish(peer, link, clock, cid, events, StdDuration::from_secs(20));
}

/// Our ERTM channel interoperates with a peer that disables FCS.
pub fn ertm_channel_survives_a_peer_without_fcs<B: Backend>() {
    let (peer, link, clock, cid, events) = start_ertm_peer_with::<B>(
        SessionOptions::new(PeerRole::Ertm, PeerScenario::Stream)
            .packets(ERTM_PACKETS)
            .duration(StdDuration::from_secs(40))
            .tuning(PeerTuning::default().ertm_fcs(false)),
    );

    let info = link
        .stack
        .l2cap_channel(cid)
        .expect("the ERTM channel should still exist");
    let remote_segmented = info
        .remote_segmented
        .expect("the peer did not configure ERTM segmentation");
    assert!(
        !remote_segmented.fcs,
        "the stack did not record the peer's FCS option"
    );

    exchange_and_finish(peer, link, clock, cid, events, StdDuration::from_secs(20));
}

/// Our ERTM channel accepts retransmissions from the peer.
pub fn ertm_channel_accepts_retransmissions<B: Backend>() {
    let (peer, mut link, clock, cid, events) = start_ertm_peer::<B>();

    // Drop the next I-frame the peer sends before the stack sees it. The peer
    // must retransmit it for the exchange to complete.
    link.drop_next_incoming_acl(cid.raw(), 1);

    exchange_and_finish(peer, link, clock, cid, events, StdDuration::from_secs(20));
}
