//! Segmented L2CAP reliability state machine (ERTM and Streaming).
//!
//! This module layers transmit and receive behavior on top of the stateless
//! frame codec in [`super::frame`]. For ERTM it owns the 6-bit sequence space,
//! the transmit window, retransmission and monitor timers, and receive-window
//! tracking. For Streaming mode it keeps the sequence and SAR state but sends
//! every segment immediately, without acknowledgements, windows, or timers. The
//! SDU buffers themselves live in [`super::state::Channel`] so that Basic and
//! segmented channels share the same per-channel storage.

use bt_core::collections::Vec;

use super::{ErtmParams, ReliabilityCounters, SegmentedParams};
use super::{frame, frame::Control, frame::MAX_SEQ, frame::Sar, frame::Supervisory};
use bt_core::time::{Duration, Instant};

/// The width of the ERTM sequence space.
const SEQ_MODULUS: u8 = 64;

/// Returns the forward distance from `base` to `seq` in the 6-bit sequence
/// space.
fn distance(base: u8, seq: u8) -> u8 {
    seq.wrapping_sub(base) & (SEQ_MODULUS - 1)
}

/// An I-frame or supervisory frame selected for transmission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TxFrame {
    /// An information frame.
    I {
        /// Transmit sequence number.
        seq: u8,
        /// Next sequence number expected by the receiver.
        req_seq: u8,
        /// Segmentation value.
        sar: Sar,
        /// Offset of the payload in the retained SDU.
        data_offset: usize,
        /// Number of SDU octets carried by this frame.
        data_len: usize,
        /// SDU length prefix for a Start frame.
        sdu_length: Option<u16>,
        /// Final bit. Only the first I-frame retransmitted in response to a
        /// polled REJ/SREJ sets it (§8.6.5.6 `Retransmit-I-frames`).
        final_bit: bool,
    },
    /// A supervisory frame.
    S {
        /// Supervisory function.
        function: Supervisory,
        /// Next sequence number expected by the receiver.
        req_seq: u8,
        /// Poll bit.
        poll: bool,
        /// Final bit.
        final_bit: bool,
    },
}

impl TxFrame {
    /// Returns the length of the information field.
    const fn information_len(self) -> usize {
        match self {
            Self::I {
                data_len,
                sdu_length,
                ..
            } => data_len + if sdu_length.is_some() { 2 } else { 0 },
            Self::S { .. } => 0,
        }
    }

    /// Returns the complete encoded L2CAP PDU length.
    #[must_use]
    pub(crate) const fn encoded_len(self, fcs: bool) -> usize {
        4 + 2 + self.information_len() + if fcs { 2 } else { 0 }
    }
}

/// The outcome of a retransmission or monitor-timer expiry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TimeoutOutcome {
    /// No deadline expired, or the expiry was suppressed.
    None,
    /// A poll (supervisory frame with P=1) was queued, either for the first
    /// time (XMIT, `RetransTimer-Expires`) or as a retry (WAIT_F,
    /// `MonitorTimer-Expires`).
    Retransmit,
    /// The channel must be closed.
    Fatal,
}

/// The result of processing one complete ERTM PDU.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RxResult {
    /// A complete SDU is available in the channel receive buffer.
    pub data: bool,
    /// The frame contributed to a multi-frame Streaming SDU that is not yet
    /// complete, so any previously buffered SDU has been discarded.
    pub incomplete: bool,
    /// The current transmit SDU is fully acknowledged.
    pub tx_complete: bool,
    /// The frame carried a protocol error that requires the channel to be
    /// closed through the normal disconnection procedure (§8.6.5.5
    /// `With-Invalid-ReqSeq` / `With-Invalid-TxSeq`, §8.6.5.9, or a §3.3.7
    /// step 3/4 invalid-frame condition).
    pub fatal: bool,
}

/// The outcome of a controller flush.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FlushOutcome {
    /// The affected transmit sequence range, when frames were outstanding.
    pub lost: Option<(u8, u8)>,
    /// Whether an SDU was aborted and the TX buffer should be released.
    pub aborted: bool,
    /// Whether the flush exhausted `MaxTransmit`, so the channel must be
    /// closed through the normal disconnection procedure (§8.6.5.6).
    pub fatal: bool,
}

/// The receive-side action selected once the control field is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RxAction {
    Pending,
    Deliver,
    Duplicate,
    OutOfOrder,
    /// The I-frame's TxSeq is outside the receive window advertised to the
    /// peer (§8.6.5.5 `With-Invalid-TxSeq`).
    InvalidTxSeq,
    /// Streaming mode: the I-frame is valid but follows one or more missing
    /// frames, so the partial SDU is abandoned and the frame ignored
    /// (§3.3.7 step 5, §8.7.2).
    StreamGap,
    RemoteBusy,
    Supervisory,
    Discard,
}

/// State for the PDU currently being reassembled from ACL fragments.
#[derive(Clone, Copy, Debug)]
struct RxPdu {
    info_len: usize,
    fcs_len: usize,
    control: [u8; 2],
    control_len: u8,
    decoded: Option<Control>,
    start_len: [u8; 2],
    fcs: [u8; 2],
    fcs_seen: u8,
    crc: u16,
    action: RxAction,
    malformed: bool,
    /// Whether the frame's TxSeq equals `ExpectedTxSeq`.
    in_sequence: bool,
}

/// The per-channel ERTM reliability state.
///
/// The same state also implements Streaming mode (Core Vol 3 Part A §8.7).
/// Streaming reuses the enhanced control field, SAR, sequence space, and FCS,
/// but sends only I-frames: no acknowledgements, polls, windows, or timers.
pub(crate) struct SegmentedChannel {
    /// Whether the channel uses Streaming mode rather than ERTM.
    streaming: bool,
    // Effective, negotiated parameters.
    tx_fcs: bool,
    rx_fcs: bool,
    remote_mps: u16,
    local_mps: u16,
    tx_window: u8,
    rx_window: u8,
    max_transmit: u8,
    retransmission_timeout: Duration,
    monitor_timeout: Duration,

    // Transmit state.
    tx_active: bool,
    seg_count: u16,
    seg_base: u16,
    base_seq: u8,
    next_seq: u8,
    send_seq: u8,
    unacked: u8,
    tx_counts: [u8; SEQ_MODULUS as usize],
    remote_busy: bool,
    selective: Option<u8>,
    retransmission_deadline: Option<Instant>,
    monitor_deadline: Option<Instant>,
    // WAIT_F: an S-frame with P=1 is outstanding, so no new I-frame may be
    // sent until a frame with F=1 (or a REJ/SREJ) arrives (§8.6.5.8).
    wait_f: bool,
    // Number of times the outstanding poll has been transmitted
    // (`RetryCount` in §8.6.5.3). It bounds the Monitor Timer retries.
    retry_count: u8,
    // A poll (RRorRNR with P=1) is queued for the next transmit opportunity.
    send_poll: bool,
    stalled: bool,

    // Receive state.
    rx_expected: u8,
    // The next sequence number last acknowledged to the peer. It anchors the
    // sender's window (`BufferSeq` in §8.6.5.5) and only advances when a frame
    // carrying the acknowledgement is actually built.
    rx_buffer_seq: u8,
    // Receive reorder tracking. Bit `d` describes the I-frame `d` sequence
    // numbers ahead of `rx_expected` in the 6-bit space:
    // - `rx_received` records that the frame was seen out of order and its
    //   payload discarded (out-of-order payloads are not buffered);
    // - `rx_missing` records a gap that needs a selective reject;
    // - `rx_srej_requested` records that an SREJ was already sent for the gap,
    //   so a burst of out-of-order frames does not repeat the request.
    // The 63-frame ERTM window keeps every distance below 64, so the masks fit
    // in a `u64` without allocation.
    rx_received: u64,
    rx_missing: u64,
    rx_srej_requested: u64,
    // Streaming mode: a valid Continue/End arrived after missing frames, so
    // the current segmented SDU is broken. Further Continue/End fragments of
    // the same SDU may be ignored until a new Start/Complete arrives
    // (§3.3.7 step 5).
    rx_stream_drop: bool,
    rx_sdu_len: usize,
    rx_sdu_expected: Option<usize>,
    rx_pdu: Option<RxPdu>,
    pending_ack: bool,
    pending_rnr: bool,
    respond_poll: bool,
    // §8.6.5.3: `LocalBusy` is set once the buffered SDU has not been pulled by
    // the application, and `RNRsent` records that an RNR told the peer about it.
    local_busy: bool,
    rnr_sent: bool,
    // `Local-Busy-Clear` with `RNRsent` owes an `RR(P=1)` followed by a WAIT_F
    // handshake (§8.6.5.7).
    busy_clear_poll: bool,

    counters: ReliabilityCounters,
}

impl SegmentedChannel {
    /// Creates the ERTM reliability state from the negotiated local and peer
    /// parameters.
    #[must_use]
    pub(crate) fn new_ertm(
        local: &SegmentedParams,
        remote: &SegmentedParams,
        local_ertm: &ErtmParams,
        remote_ertm: &ErtmParams,
    ) -> Self {
        Self::with_mode(local, remote, Some((local_ertm, remote_ertm)), false)
    }

    /// Creates the Streaming-mode state from the negotiated local and peer
    /// segmentation parameters.
    #[must_use]
    pub(crate) fn new_streaming(local: &SegmentedParams, remote: &SegmentedParams) -> Self {
        Self::with_mode(local, remote, None, true)
    }

    fn with_mode(
        local: &SegmentedParams,
        remote: &SegmentedParams,
        ertm: Option<(&ErtmParams, &ErtmParams)>,
        streaming: bool,
    ) -> Self {
        // FCS is a channel-wide option in practice: BTstack activates it when
        // either Configuration Request asks for it, and uses that setting in
        // both directions. Negotiating each direction independently makes us
        // omit the FCS that such a peer still expects and reject the frames it
        // sends, so use the same union here.
        let fcs = local.fcs || remote.fcs;
        let (tx_window, rx_window, max_transmit, retransmission_timeout, monitor_timeout) =
            match ertm {
                Some((local_ertm, remote_ertm)) => (
                    // The peer's TX window bounds our outstanding frames; our own
                    // TX window is the receive window we advertised.
                    remote_ertm.tx_window,
                    local_ertm.tx_window,
                    // §5.4: the sender of the Retransmission and Flow Control
                    // option in a Configure Request specifies the value its peer
                    // must use, and MaxTransmit in a Configure Response is
                    // ignored. The peer's request therefore sets our
                    // retransmission limit.
                    remote_ertm.max_transmit,
                    // §8.6.2.1: over ACL-U the Retransmission and Monitor timers
                    // have locally-derived floors. The peer's request carries
                    // zeros (the required wire value) and is never used as a
                    // timer budget.
                    Duration::from_millis(u64::from(local_ertm.effective_retransmission_timeout())),
                    Duration::from_millis(u64::from(local_ertm.effective_monitor_timeout())),
                ),
                // Streaming reserves these fields; they are never consulted.
                None => (
                    super::ERTM_DEFAULT_TX_WINDOW,
                    super::ERTM_DEFAULT_TX_WINDOW,
                    super::ERTM_DEFAULT_MAX_TRANSMIT,
                    Duration::ZERO,
                    Duration::ZERO,
                ),
            };
        Self {
            streaming,
            tx_fcs: fcs,
            rx_fcs: fcs,
            remote_mps: remote.mps,
            local_mps: local.mps,
            tx_window,
            rx_window,
            max_transmit,
            retransmission_timeout,
            monitor_timeout,
            tx_active: false,
            seg_count: 0,
            seg_base: 0,
            base_seq: 0,
            next_seq: 0,
            send_seq: 0,
            unacked: 0,
            tx_counts: [0; SEQ_MODULUS as usize],
            remote_busy: false,
            selective: None,
            retransmission_deadline: None,
            monitor_deadline: None,
            wait_f: false,
            retry_count: 0,
            send_poll: false,
            stalled: false,
            rx_expected: 0,
            rx_buffer_seq: 0,
            rx_received: 0,
            rx_missing: 0,
            rx_srej_requested: 0,
            rx_stream_drop: false,
            rx_sdu_len: 0,
            rx_sdu_expected: None,
            rx_pdu: None,
            pending_ack: false,
            pending_rnr: false,
            respond_poll: false,
            local_busy: false,
            rnr_sent: false,
            busy_clear_poll: false,
            counters: ReliabilityCounters::default(),
        }
    }

    /// Returns whether ERTM FCS is active on this channel.
    ///
    /// FCS is negotiated channel-wide: either side's request enables it in both
    /// directions.
    #[must_use]
    pub(crate) const fn tx_fcs(&self) -> bool {
        self.tx_fcs
    }

    /// Returns whether ERTM FCS is active on this channel.
    ///
    /// FCS is negotiated channel-wide: either side's request enables it in both
    /// directions.
    #[must_use]
    pub(crate) const fn rx_fcs(&self) -> bool {
        self.rx_fcs
    }

    /// Returns the local receive MPS.
    #[must_use]
    pub(crate) const fn local_mps(&self) -> u16 {
        self.local_mps
    }

    /// Returns the effective Retransmission and Monitor timers.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn timeouts(&self) -> (Duration, Duration) {
        (self.retransmission_timeout, self.monitor_timeout)
    }

    /// Applies renegotiated Retransmission and Monitor timers to a live channel.
    ///
    /// A reconfiguration after the channel reaches OPEN may change only these
    /// two parameters (Core Vol 3 Part A §5.4). A timer that is already running
    /// keeps its current deadline; the new value applies the next time it
    /// starts.
    pub(crate) fn set_effective_timeouts(&mut self, params: &ErtmParams) {
        self.retransmission_timeout =
            Duration::from_millis(u64::from(params.effective_retransmission_timeout()));
        self.monitor_timeout = Duration::from_millis(u64::from(params.effective_monitor_timeout()));
    }

    /// Returns whether an SDU is awaiting acknowledgement.
    #[must_use]
    pub(crate) const fn tx_active(&self) -> bool {
        self.tx_active
    }

    /// Returns whether any frame of the current transmit SDU has been handed to
    /// the controller.
    ///
    /// A controller flush only covers frames already submitted; an SDU whose
    /// first frame has not been emitted is still host-local and must stay
    /// queued.
    #[must_use]
    pub(crate) const fn has_sent_frames(&self) -> bool {
        if self.streaming {
            self.tx_active && self.seg_base > 0
        } else {
            self.unacked > 0
        }
    }

    /// Returns whether transmission is currently stalled.
    #[must_use]
    pub(crate) const fn stalled(&self) -> bool {
        self.stalled
    }

    /// Returns a copy of the reliability counters.
    #[must_use]
    pub(crate) const fn counters(&self) -> ReliabilityCounters {
        self.counters
    }

    /// Records a supervisory frame handed to the transmit path.
    fn note_s_frame_sent(&mut self, function: Supervisory) {
        self.counters.sframes_sent = self.counters.sframes_sent.saturating_add(1);
        match function {
            Supervisory::Srej => {
                self.counters.srej_sent = self.counters.srej_sent.saturating_add(1);
            }
            Supervisory::Rej => {
                self.counters.rej_sent = self.counters.rej_sent.saturating_add(1);
            }
            Supervisory::Rnr => {
                self.counters.rnr_sent = self.counters.rnr_sent.saturating_add(1);
            }
            Supervisory::Rr => {
                self.counters.rr_sent = self.counters.rr_sent.saturating_add(1);
            }
        }
    }

    /// Returns whether the channel has a control or information frame ready.
    #[must_use]
    pub(crate) fn has_tx(&self) -> bool {
        if self.streaming {
            // Streaming sends every remaining segment as soon as the ACL path
            // asks; there is no window, remote-busy state, or poll to wait for.
            return self.tx_active && usize::from(self.seg_base) < usize::from(self.seg_count);
        }
        if self.send_poll
            || self.busy_clear_poll
            || self.pending_ack
            || self.pending_rnr
            || (!self.local_busy && self.next_srej_offset().is_some())
        {
            return true;
        }
        // WAIT_F forbids new I-frames until the outstanding poll is answered.
        if !self.tx_active || self.wait_f {
            return false;
        }
        if self.selective.is_some() {
            return true;
        }
        if self.remote_busy {
            return false;
        }
        self.send_seq != self.next_seq
            || (usize::from(self.unacked) < usize::from(self.tx_window)
                && usize::from(self.seg_base) + usize::from(self.unacked)
                    < usize::from(self.seg_count))
    }

    /// Returns the earliest retransmission or monitor deadline.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        bt_core::earliest([self.retransmission_deadline, self.monitor_deadline])
    }

    /// Starts a new SDU.
    ///
    /// `len` is the SDU length. The caller has already validated that the SDU
    /// fits in the channel buffer.
    pub(crate) fn start_sdu(&mut self, len: usize) -> Result<(), bt_core::error::Error> {
        if len > usize::from(u16::MAX) {
            return Err(bt_core::error::Error::InvalidParameter);
        }
        let seg_count =
            segment_count(len, self.remote_mps).ok_or(bt_core::error::Error::InvalidParameter)?;
        self.seg_count = seg_count;
        self.seg_base = 0;
        self.base_seq = self.next_seq;
        self.send_seq = self.next_seq;
        self.unacked = 0;
        self.selective = None;
        // A remote-busy condition persists across SDUs until the peer sends RR.
        // An outstanding poll also belongs to the channel, not the SDU: its
        // WAIT_F state and Monitor Timer must survive until the peer answers
        // with F=1, and the new SDU stays pending until then (§8.6.1.5,
        // §8.6.5.8).
        self.retransmission_deadline = None;
        self.stalled = false;
        self.tx_counts = [0; SEQ_MODULUS as usize];
        self.tx_active = true;
        self.update_stall();
        Ok(())
    }
    /// Selects the next frame to transmit.
    ///
    /// Control frames take priority over information frames. When there is
    /// nothing to send, `None` is returned.
    pub(crate) fn next_frame(&mut self, now: Instant, sdu: &[u8]) -> Option<TxFrame> {
        if self.streaming {
            return self.next_streaming_frame(sdu);
        }
        let frame = self.select_frame(now, sdu)?;
        // Track the next expected sequence that went on the wire. The sender's
        // window is anchored at the last acknowledged sequence, so the
        // invalid-TxSeq check below must not assume every received frame has
        // already been acknowledged.
        // Advance `BufferSeq` only for frames whose ReqSeq carries an
        // acknowledgement. An SREJ(P=0) names a missing frame to retransmit;
        // §8.6.1.4 explicitly states that its ReqSeq shall not indicate
        // acknowledgment of I-frames.
        let acknowledged = match frame {
            TxFrame::I { req_seq, .. } => Some(req_seq),
            TxFrame::S {
                function: Supervisory::Srej,
                poll: false,
                ..
            } => None,
            TxFrame::S { req_seq, .. } => Some(req_seq),
        };
        if let Some(req_seq) = acknowledged
            && distance(self.rx_buffer_seq, req_seq)
                <= distance(self.rx_buffer_seq, self.rx_expected)
        {
            self.rx_buffer_seq = req_seq;
        }
        Some(frame)
    }

    fn select_frame(&mut self, now: Instant, sdu: &[u8]) -> Option<TxFrame> {
        if self.busy_clear_poll {
            // §8.6.5.7 XMIT, `Local-Busy-Clear` with RNRsent = TRUE: send
            // RR(P=1), RetryCount := 1, stop the Retransmission Timer, start
            // the Monitor Timer, and wait for the final acknowledgement.
            self.busy_clear_poll = false;
            self.send_poll = false;
            self.pending_rnr = false;
            self.clear_rx_gaps();
            self.wait_f = true;
            self.retry_count = 1;
            self.retransmission_deadline = None;
            self.monitor_deadline = Some(now.wrapping_add(self.monitor_timeout));
            // An owed F=1 must travel in its own frame (§8.6.1.5).
            self.pending_ack = core::mem::take(&mut self.respond_poll);
            // If the receiver became busy again before this frame was built,
            // `Send RRorRNR(P=1)` selects RNR for the poll.
            let function = if self.local_busy {
                self.rnr_sent = true;
                Supervisory::Rnr
            } else {
                Supervisory::Rr
            };
            self.note_s_frame_sent(function);
            return Some(TxFrame::S {
                function,
                req_seq: self.rx_expected,
                poll: true,
                final_bit: false,
            });
        }
        // §8.6.5.9: while LocalBusy a receiver only acknowledges; it does not
        // request missing I-frames. The RR that clears the busy condition
        // releases the peer's retransmission instead. The gaps stay recorded
        // so they can still be requested once the busy condition clears.
        if !self.local_busy
            && let Some(offset) = self.next_srej_offset()
        {
            let frame = 1u64 << offset;
            self.rx_missing &= !frame;
            self.rx_srej_requested |= frame;
            let final_bit = core::mem::take(&mut self.respond_poll);
            self.note_s_frame_sent(Supervisory::Srej);
            return Some(TxFrame::S {
                function: Supervisory::Srej,
                req_seq: self.rx_expected.wrapping_add(offset) & MAX_SEQ,
                poll: false,
                final_bit,
            });
        }
        if self.send_poll {
            // §8.6.5.7: `RetransTimer-Expires` in XMIT sends RRorRNR with P=1
            // (RNR while the local receiver is busy) and waits for F=1. The
            // poll's ReqSeq acknowledges everything received so far.
            self.send_poll = false;
            self.wait_f = true;
            let function = if self.local_busy {
                self.rnr_sent = true;
                Supervisory::Rnr
            } else {
                Supervisory::Rr
            };
            self.pending_rnr = false;
            // The poll answers any outstanding peer poll through its ReqSeq,
            // except that an F=1 must travel in its own frame (§8.6.1.5), so
            // leave `respond_poll` set to emit a trailing RR(F=1) when owed.
            self.pending_ack = self.respond_poll;
            self.note_s_frame_sent(function);
            return Some(TxFrame::S {
                function,
                req_seq: self.rx_expected,
                poll: true,
                final_bit: false,
            });
        }
        if self.pending_rnr {
            self.pending_rnr = false;
            // A Send-Ack emits one frame, so the RNR supersedes a queued RR.
            self.pending_ack = false;
            self.rnr_sent |= self.local_busy;
            let final_bit = core::mem::take(&mut self.respond_poll);
            self.note_s_frame_sent(Supervisory::Rnr);
            return Some(TxFrame::S {
                function: Supervisory::Rnr,
                req_seq: self.rx_expected,
                poll: false,
                final_bit,
            });
        }
        if self.pending_ack {
            self.pending_ack = false;
            let final_bit = core::mem::take(&mut self.respond_poll);
            // §8.6.5.6 Send-Ack: an RNR when LocalBusy is TRUE.
            let function = if self.local_busy {
                self.rnr_sent = true;
                Supervisory::Rnr
            } else {
                Supervisory::Rr
            };
            self.note_s_frame_sent(function);
            return Some(TxFrame::S {
                function,
                req_seq: self.rx_expected,
                poll: false,
                final_bit,
            });
        }

        // New I-frames are pending data in WAIT_F: they stay queued until the
        // outstanding poll is answered (§8.6.5.8, `Pend-Data`).
        if !self.tx_active || self.wait_f {
            return None;
        }

        if let Some(seq) = self.selective.take()
            && distance(self.base_seq, seq) < self.unacked
        {
            return self.build_i_frame(now, sdu, seq, false);
        }

        if self.remote_busy {
            self.update_stall();
            return None;
        }

        if self.send_seq != self.next_seq {
            return self.build_i_frame(now, sdu, self.send_seq, true);
        }

        if usize::from(self.unacked) < usize::from(self.tx_window)
            && usize::from(self.seg_base) + usize::from(self.unacked) < usize::from(self.seg_count)
        {
            return self.build_i_frame(now, sdu, self.next_seq, true);
        }

        self.update_stall();
        None
    }

    /// Selects the next Streaming-mode I-frame.
    ///
    /// §8.7.1: ReqSeq is always zero, TxSeq is the next sequence number, and
    /// every segment is sent without waiting for an acknowledgement. The F-bit
    /// is always zero.
    fn next_streaming_frame(&mut self, sdu: &[u8]) -> Option<TxFrame> {
        if !self.tx_active || usize::from(self.seg_base) >= usize::from(self.seg_count) {
            return None;
        }
        let (sar, data_offset, data_len, sdu_length) =
            segment_layout(sdu.len(), self.remote_mps, self.seg_base)?;
        let seq = self.next_seq;
        self.next_seq = seq.wrapping_add(1) & MAX_SEQ;
        self.send_seq = self.next_seq;
        self.seg_base = self.seg_base.saturating_add(1);
        self.counters.iframes_sent = self.counters.iframes_sent.saturating_add(1);
        Some(TxFrame::I {
            seq,
            req_seq: 0,
            sar,
            data_offset,
            data_len,
            sdu_length,
            final_bit: false,
        })
    }

    /// Reports that one encoded frame was fully handed to the ACL transport.
    ///
    /// Streaming mode keeps the transmit SDU alive until the last I-frame has
    /// been written, so the application cannot overwrite the buffer mid-frame.
    /// Returns `true` when this frame completed the SDU.
    #[must_use]
    pub(crate) fn frame_complete(&mut self) -> bool {
        if !self.streaming || !self.tx_active {
            return false;
        }
        if usize::from(self.seg_base) < usize::from(self.seg_count) {
            return false;
        }
        self.tx_active = false;
        self.stalled = false;
        true
    }

    fn build_i_frame(
        &mut self,
        now: Instant,
        sdu: &[u8],
        seq: u8,
        advance: bool,
    ) -> Option<TxFrame> {
        let offset = distance(self.base_seq, seq);
        if offset > self.unacked {
            return None;
        }
        let seg_index = u32::from(self.seg_base) + u32::from(offset);
        if seg_index >= u32::from(self.seg_count) {
            return None;
        }
        let (sar, data_offset, data_len, sdu_length) =
            segment_layout(sdu.len(), self.remote_mps, seg_index as u16)?;

        let new = seq == self.next_seq && offset == self.unacked;
        let count = self.tx_counts[usize::from(seq)].saturating_add(1);
        self.tx_counts[usize::from(seq)] = count;
        // §8.6.5.6 `Retransmit-I-frames`/`Retransmit-Requested-I-frame`: the
        // first I-frame retransmitted in response to a polled REJ/SREJ carries
        // F=1. Any later frame sent in the same recovery carries F=0 because
        // `respond_poll` has been consumed.
        let final_bit = !new && core::mem::take(&mut self.respond_poll);

        if new {
            self.next_seq = seq.wrapping_add(1) & MAX_SEQ;
            self.send_seq = self.next_seq;
            self.unacked = self.unacked.saturating_add(1);
            if u32::from(self.unacked) > self.counters.max_unacked_frames {
                self.counters.max_unacked_frames = u32::from(self.unacked);
            }
        } else {
            self.counters.retransmissions = self.counters.retransmissions.saturating_add(1);
            if advance {
                self.send_seq = seq.wrapping_add(1) & MAX_SEQ;
            }
        }

        if self.retransmission_deadline.is_none() {
            self.retransmission_deadline = Some(now.wrapping_add(self.retransmission_timeout));
        }
        // The Monitor Timer is deliberately not armed here: it only detects a
        // lost S-frame carrying P=1 (§8.6.1.5 and §8.6.2), and `handle_timeout`
        // arms it when the Retransmission Timer turns into a poll.
        self.update_stall();

        self.counters.iframes_sent = self.counters.iframes_sent.saturating_add(1);
        Some(TxFrame::I {
            seq,
            req_seq: self.rx_expected,
            sar,
            data_offset,
            data_len,
            sdu_length,
            final_bit,
        })
    }

    fn update_stall(&mut self) {
        let sent = u32::from(self.seg_base) + u32::from(self.unacked);
        let unsent = self.tx_active && sent < u32::from(self.seg_count);
        let window_full = unsent && usize::from(self.unacked) >= usize::from(self.tx_window);
        let remote_busy = self.remote_busy && self.tx_active;
        let stalled = self.tx_active && (window_full || remote_busy);
        if stalled && !self.stalled {
            self.counters.window_stalls = self.counters.window_stalls.saturating_add(1);
        }
        self.stalled = stalled;
    }

    /// Acknowledges every frame before `req_seq`.
    ///
    /// Returns `None` when `req_seq` is outside the range the peer may
    /// acknowledge (ExpectedAckSeq ≤ ReqSeq ≤ NextTxSeq, §8.6.5.5
    /// `With-Invalid-ReqSeq`). Otherwise returns `Some(true)` when the current
    /// transmit SDU is fully acknowledged.
    fn acknowledge(&mut self, req_seq: u8, now: Instant) -> Option<bool> {
        let count = distance(self.base_seq, req_seq);
        if count > self.unacked {
            return None;
        }
        if count == 0 {
            return Some(false);
        }

        let mut seq = self.base_seq;
        for _ in 0..count {
            self.tx_counts[usize::from(seq)] = 0;
            seq = seq.wrapping_add(1) & MAX_SEQ;
        }

        self.base_seq = req_seq;
        self.unacked -= count;
        self.seg_base = self.seg_base.saturating_add(u16::from(count));

        if distance(self.base_seq, self.send_seq) >= self.unacked {
            self.send_seq = self.next_seq;
        }
        if let Some(seq) = self.selective
            && distance(self.base_seq, seq) >= self.unacked
        {
            self.selective = None;
        }

        if self.unacked == 0 {
            self.retransmission_deadline = None;
            // While a poll is outstanding the Monitor Timer keeps running even
            // if the peer acknowledges in an F=0 frame: the F=1 response is
            // still owed (§8.6.5.8, `Recv ReqSeqAndFbit` with F=0).
            if !self.wait_f {
                self.monitor_deadline = None;
            }
        } else if !self.wait_f {
            // Start-RetransTimer never runs while a poll is outstanding: the
            // two timers are mutually exclusive (§8.6.5.6).
            self.retransmission_deadline = Some(now.wrapping_add(self.retransmission_timeout));
        }

        if self.tx_active && self.seg_base >= self.seg_count {
            self.tx_active = false;
            self.stalled = false;
            return Some(true);
        }
        Some(false)
    }

    /// Returns whether retransmitting `count` I-frames starting at `seq` would
    /// exceed the peer's MaxTransmit limit.
    ///
    /// `RetryIframes[seq]` is set to 1 by `Send-Data` and incremented for each
    /// retransmission, so a frame already transmitted MaxTransmit times must
    /// not be resent (§8.6.5.3, §8.6.5.6 `Retransmit-I-frames`). A value of 0
    /// means infinite transmissions and never trips the limit.
    fn retransmit_exhausted(&self, seq: u8, count: u8) -> bool {
        if self.max_transmit == 0 {
            return false;
        }
        let mut seq = seq;
        for _ in 0..count {
            if self.tx_counts[usize::from(seq)] >= self.max_transmit {
                return true;
            }
            seq = seq.wrapping_add(1) & MAX_SEQ;
        }
        false
    }

    /// Handles a retransmission or monitor timer expiry.
    #[must_use]
    pub(crate) fn handle_timeout(&mut self, now: Instant) -> TimeoutOutcome {
        if self.streaming {
            // §8.7: the Monitor and Retransmission timers are not used in
            // Streaming mode.
            return TimeoutOutcome::None;
        }
        if self.wait_f {
            // §8.6.5.8 WAIT_F, `MonitorTimer-Expires`: retry the poll up to
            // MaxTransmit, then close the channel.
            if !self
                .monitor_deadline
                .is_some_and(|deadline| Instant::reached(now, deadline))
            {
                return TimeoutOutcome::None;
            }
            self.counters.monitor_timeouts = self.counters.monitor_timeouts.saturating_add(1);
            // MaxTransmit = 0 means infinite retransmissions (CORE-ERTM-003);
            // never turn it into an immediate close here.
            if self.max_transmit != 0 && self.retry_count >= self.max_transmit {
                self.counters.max_transmit_exceeded =
                    self.counters.max_transmit_exceeded.saturating_add(1);
                self.monitor_deadline = None;
                return TimeoutOutcome::Fatal;
            }
            self.retry_count = self.retry_count.saturating_add(1);
            self.send_poll = true;
            self.monitor_deadline = Some(now.wrapping_add(self.monitor_timeout));
            return TimeoutOutcome::Retransmit;
        }

        if self.unacked == 0 {
            self.retransmission_deadline = None;
            self.monitor_deadline = None;
            return TimeoutOutcome::None;
        }
        if !self.tx_active {
            return TimeoutOutcome::None;
        }
        if !self
            .retransmission_deadline
            .is_some_and(|deadline| Instant::reached(now, deadline))
        {
            return TimeoutOutcome::None;
        }
        // §8.6.5.7 XMIT, `RetransTimer-Expires`: Send RRorRNR(P=1),
        // RetryCount := 1, Start-MonitorTimer, and enter WAIT_F. The I-frames
        // are retransmitted only once an F=1 response arrives (§8.6.5.8), so
        // the two timers never run together. `MaxTransmit` for I-frames is
        // checked when `Retransmit-I-frames` actually retransmits them, not
        // when the poll is sent: the peer may have received every I-frame and
        // only the acknowledgement was lost.
        self.retransmission_deadline = None;
        self.retry_count = 1;
        self.send_poll = true;
        self.wait_f = true;
        self.monitor_deadline = Some(now.wrapping_add(self.monitor_timeout));
        TimeoutOutcome::Retransmit
    }

    /// Leaves WAIT_F after the outstanding poll is answered or superseded.
    fn exit_wait_f(&mut self) {
        self.wait_f = false;
        // A poll that has not been sent yet must not go out any more: nothing
        // would wait for its answer.
        self.send_poll = false;
        self.retry_count = 0;
        self.monitor_deadline = None;
    }

    /// Recovers the transmit SDU after a controller flush.
    ///
    /// §8.3.1.1 requires a retransmitted I-frame to keep its original TxSeq,
    /// and §8.6.2.1 permits immediate error recovery once a flush is known.
    /// The SDU is retained and every unacknowledged frame is rewound for
    /// retransmission with its existing sequence number; a peer that already
    /// received one of them discards the duplicate. Only Streaming mode, which
    /// has no retransmission, aborts and releases the SDU.
    #[must_use]
    pub(crate) fn flush(&mut self, now: Instant) -> FlushOutcome {
        self.counters.flushes = self.counters.flushes.saturating_add(1);
        if self.streaming {
            // Streaming has no sequence-recovery state to report; the SDU is
            // simply aborted and the owner may resend it.
            let aborted = self.tx_active;
            self.tx_active = false;
            self.seg_count = 0;
            self.seg_base = 0;
            self.stalled = false;
            return FlushOutcome {
                lost: None,
                aborted,
                fatal: false,
            };
        }
        if !self.tx_active {
            return FlushOutcome::default();
        }
        if self.unacked == 0 {
            // Nothing has left the local entity yet; the pending SDU is intact.
            return FlushOutcome::default();
        }
        let lost = Some((
            self.base_seq,
            self.next_seq.wrapping_add(SEQ_MODULUS - 1) & MAX_SEQ,
        ));
        // §8.6.5.6 Retransmit-I-frames/Retransmit-Requested-I-frame: a frame
        // already transmitted MaxTransmit times must not be resent.
        if self.retransmit_exhausted(self.base_seq, self.unacked) {
            self.counters.max_transmit_exceeded =
                self.counters.max_transmit_exceeded.saturating_add(1);
            return FlushOutcome {
                lost,
                aborted: false,
                fatal: true,
            };
        }
        self.send_seq = self.base_seq;
        self.selective = None;
        if !self.wait_f {
            self.retransmission_deadline = Some(now.wrapping_add(self.retransmission_timeout));
        }
        self.update_stall();
        FlushOutcome {
            lost,
            aborted: false,
            fatal: false,
        }
    }

    /// Stops retransmission after a fatal expiry.
    ///
    /// The fatal outcome of a Retransmission or Monitor timeout hands the
    /// channel to the normal disconnection procedure (§8.6.5.6 "Close
    /// Channel"). No further I-frames, polls, or acknowledgements may be sent
    /// while `WAIT_DISCONNECT` runs, and the already-expired deadline must not
    /// fire again. The counters and the buffered SDU are left untouched.
    pub(crate) fn abort(&mut self) {
        self.tx_active = false;
        self.seg_count = 0;
        self.seg_base = 0;
        self.unacked = 0;
        self.selective = None;
        self.remote_busy = false;
        self.retransmission_deadline = None;
        self.monitor_deadline = None;
        self.wait_f = false;
        self.retry_count = 0;
        self.send_poll = false;
        self.stalled = false;
        self.pending_ack = false;
        self.pending_rnr = false;
        self.respond_poll = false;
        self.clear_rx_gaps();
        self.local_busy = false;
        self.rnr_sent = false;
        self.busy_clear_poll = false;
    }

    /// Records a PDU rejected by the §3.3.7 invalid-frame checks (steps 3 and
    /// 4) that do not require the frame to be reassembled, such as a PDU whose
    /// declared length is too small or too large. The caller closes the channel.
    pub(crate) fn note_framing_error(&mut self) {
        self.counters.framing_errors = self.counters.framing_errors.saturating_add(1);
    }

    /// Marks the receive buffer as consumed and acknowledges it on the next
    /// opportunity.
    pub(crate) fn rx_consumed(&mut self) {
        if self.streaming {
            // Streaming sends no acknowledgements; consuming the buffer only
            // makes room for the next SDU.
            return;
        }
        self.pending_rnr = false;
        if self.local_busy {
            self.local_busy = false;
            if self.rnr_sent {
                // §8.6.5.7 XMIT, `Local-Busy-Clear` with RNRsent = TRUE: send
                // RR(P=1), RetryCount := 1, stop the Retransmission Timer,
                // start the Monitor Timer, and wait for the final
                // acknowledgement. The peer drives its own retransmission from
                // the RR, so no SREJ is needed.
                self.rnr_sent = false;
                self.pending_ack = false;
                self.clear_rx_gaps();
                self.busy_clear_poll = true;
                return;
            }
            self.rnr_sent = false;
        }
        self.pending_ack = true;
    }

    /// Returns the distance of the earliest gap that still needs an SREJ.
    fn next_srej_offset(&self) -> Option<u8> {
        let pending = self.rx_missing & !self.rx_srej_requested;
        (pending != 0).then(|| pending.trailing_zeros() as u8)
    }

    /// Records an out-of-order I-frame and every gap before it.
    fn note_out_of_order(&mut self, offset: u8) {
        let frame = 1u64 << offset;
        // The frame arrived, so it is no longer a gap even if an SREJ already
        // asked for it. Its payload was discarded, so it is re-requested only
        // once `rx_expected` reaches it again (see `advance_rx_expected`).
        self.rx_missing &= !frame;
        self.rx_srej_requested &= !frame;
        // Every sequence between `rx_expected` and this frame that has not
        // arrived is a gap. `rx_received` keeps a frame already seen further
        // ahead from being requested by an earlier gap.
        self.rx_missing |= ((1u64 << offset) - 1) & !self.rx_received;
        self.rx_received |= frame;
    }

    /// Advances `rx_expected` after an in-order I-frame and shifts the reorder
    /// masks into the new frame of reference.
    fn advance_rx_expected(&mut self) {
        self.rx_received >>= 1;
        self.rx_missing >>= 1;
        self.rx_srej_requested >>= 1;
        if self.rx_received & 1 != 0 {
            // The frame now expected was seen out of order earlier and its
            // payload was discarded, so ask for it again.
            self.rx_received &= !1;
            self.rx_missing |= 1;
            self.rx_srej_requested &= !1;
        } else if self.rx_srej_requested & 1 != 0 {
            // The frame now expected was requested but has still not arrived;
            // re-arm the request for the head-of-line gap.
            self.rx_missing |= 1;
            self.rx_srej_requested &= !1;
        }
        self.rx_expected = self.rx_expected.wrapping_add(1) & MAX_SEQ;
    }

    /// Drops the receive reorder state when a busy-clear RR releases the
    /// peer's retransmission instead of selective rejection.
    fn clear_rx_gaps(&mut self) {
        self.rx_received = 0;
        self.rx_missing = 0;
        self.rx_srej_requested = 0;
    }

    // ---- receive path ----

    /// Begins reassembling a segmented PDU.
    ///
    /// The information payload is staged in `stage` until the FCS and all
    /// receive checks pass. Nothing in the reassembly buffer or channel state
    /// is mutated while bytes arrive, so an ignored PDU (FCS error, unknown
    /// frame, invalid ReqSeq) cannot disturb a previously delivered or
    /// partially reassembled SDU (§3.3.7 step 2).
    pub(crate) fn begin_pdu<const M: usize>(
        &mut self,
        stage: &mut Vec<u8, M>,
        header: &[u8; 4],
        info_len: usize,
        fcs_len: usize,
    ) {
        stage.clear();
        self.rx_pdu = Some(RxPdu {
            info_len,
            fcs_len,
            control: [0; 2],
            control_len: 0,
            decoded: None,
            start_len: [0; 2],
            fcs: [0; 2],
            fcs_seen: 0,
            crc: frame::compute_fcs(header),
            action: RxAction::Pending,
            malformed: false,
            in_sequence: true,
        });
    }

    /// Consumes payload bytes of the current PDU.
    ///
    /// `offset` is the offset of the first byte within the PDU payload
    /// (excluding the four-octet L2CAP header). `local_mtu` is the receive MTU
    /// negotiated for this channel; a Start frame whose L2CAP SDU Length
    /// exceeds it is an invalid-frame condition (§3.3.7 step 4c).
    pub(crate) fn ingest<const N: usize, const M: usize>(
        &mut self,
        stage: &mut Vec<u8, M>,
        sdu: &mut Vec<u8, N>,
        rx_ready: bool,
        local_mtu: u16,
        offset: usize,
        bytes: &[u8],
    ) {
        let local_mps = self.local_mps;
        let rx_window = self.rx_window;
        let rx_expected = self.rx_expected;
        let rx_buffer_seq = self.rx_buffer_seq;
        let rx_sdu_len = self.rx_sdu_len;
        let rx_sdu_expected = self.rx_sdu_expected;
        let rx_stream_drop = self.rx_stream_drop;
        let streaming = self.streaming;
        // §8.6.5.3: the application owning the previous SDU is what makes the
        // local receiver busy. Mirror the channel's receive-buffer state before
        // the frame is classified so a poll and an out-of-order I-frame see it.
        // Streaming mode never applies backpressure, so it is never "busy".
        self.local_busy = rx_ready && !streaming;

        let Some(pdu) = self.rx_pdu.as_mut() else {
            return;
        };

        for (index, &byte) in bytes.iter().enumerate() {
            let position = offset + index;
            let info_end = 2 + pdu.info_len;
            let fcs_end = info_end + pdu.fcs_len;

            if position < 2 {
                pdu.control[position] = byte;
                pdu.crc = frame::update_fcs(pdu.crc, byte);
                pdu.control_len += 1;
                if pdu.control_len == 2 {
                    if streaming {
                        decide_streaming(
                            pdu,
                            local_mps,
                            rx_expected,
                            rx_sdu_len,
                            rx_sdu_expected,
                            rx_stream_drop,
                        );
                    } else {
                        decide(
                            pdu,
                            rx_ready,
                            local_mps,
                            rx_window,
                            rx_expected,
                            rx_buffer_seq,
                            rx_sdu_len,
                            rx_sdu_expected,
                        );
                    }
                    if pdu.action == RxAction::Deliver && !frame_capacity_fits(pdu, sdu, rx_sdu_len)
                    {
                        if streaming && !pdu.in_sequence {
                            pdu.action = RxAction::StreamGap;
                        } else {
                            pdu.malformed = true;
                            pdu.action = RxAction::Discard;
                        }
                    }
                }
            } else if position < info_end {
                pdu.crc = frame::update_fcs(pdu.crc, byte);
                if pdu.action == RxAction::Deliver {
                    let info_offset = position - 2;
                    let is_start = matches!(
                        pdu.decoded,
                        Some(Control::I {
                            sar: Sar::Start,
                            ..
                        })
                    );
                    if is_start && info_offset < frame::SDU_LENGTH_LEN {
                        pdu.start_len[info_offset] = byte;
                        if info_offset == 1 {
                            let expected = usize::from(u16::from_le_bytes(pdu.start_len));
                            let data_len = pdu.info_len.saturating_sub(frame::SDU_LENGTH_LEN);
                            // §3.3.3/§3.3.7 step 4c: the sender's SDU Length
                            // may not exceed the receive MTU this channel
                            // advertised. The buffer-capacity bound is kept as
                            // a secondary defence.
                            if expected <= data_len
                                || expected > usize::from(local_mtu)
                                || expected > sdu.capacity()
                            {
                                if streaming && !pdu.in_sequence {
                                    // §3.3.7 step 4c applies only to a frame
                                    // received in the correct sequence;
                                    // out-of-sequence frames may resynchronise.
                                    pdu.action = RxAction::StreamGap;
                                } else {
                                    pdu.malformed = true;
                                    pdu.action = RxAction::Discard;
                                }
                            }
                        }
                    } else if stage.push(byte).is_err() {
                        pdu.malformed = true;
                        pdu.action = RxAction::Discard;
                    }
                }
            } else if position < fcs_end {
                if usize::from(pdu.fcs_seen) < pdu.fcs.len() {
                    pdu.fcs[usize::from(pdu.fcs_seen)] = byte;
                }
                pdu.fcs_seen = pdu.fcs_seen.saturating_add(1);
            } else {
                pdu.malformed = true;
            }
        }
    }

    /// Completes the current PDU, validating the FCS and updating reliability
    /// state.
    #[must_use]
    pub(crate) fn finish_pdu<const N: usize, const M: usize>(
        &mut self,
        stage: &mut Vec<u8, M>,
        sdu: &mut Vec<u8, N>,
        now: Instant,
    ) -> RxResult {
        if self.streaming {
            return self.finish_streaming_pdu(stage, sdu);
        }
        let Some(pdu) = self.rx_pdu.take() else {
            stage.clear();
            return RxResult::default();
        };

        if pdu.fcs_len > 0
            && (usize::from(pdu.fcs_seen) != pdu.fcs_len || pdu.crc != u16::from_le_bytes(pdu.fcs))
        {
            // §3.3.7 step 2: an FCS error is ignored without touching the
            // receive state.
            stage.clear();
            self.counters.fcs_errors = self.counters.fcs_errors.saturating_add(1);
            return RxResult::default();
        }

        let Some(control) = pdu.decoded else {
            stage.clear();
            self.counters.sequence_errors = self.counters.sequence_errors.saturating_add(1);
            return RxResult::default();
        };

        if pdu.malformed {
            // §3.3.7 steps 3 and 4: a bad PDU length, an S-frame with an
            // information field, or an invalid SAR sequence is a fatal framing
            // error. The frame was never committed, is never acknowledged or
            // delivered, and the channel is closed by the caller.
            stage.clear();
            self.counters.framing_errors = self.counters.framing_errors.saturating_add(1);
            return RxResult {
                data: false,
                incomplete: false,
                tx_complete: false,
                fatal: true,
            };
        }

        // Count every well-formed frame that passed the FCS and length checks,
        // including duplicates, out-of-order I-frames, and frames later rejected
        // by the sequence checks below.
        match control {
            Control::I { .. } => {
                self.counters.iframes_received = self.counters.iframes_received.saturating_add(1);
            }
            Control::S { .. } => {
                self.counters.sframes_received = self.counters.sframes_received.saturating_add(1);
            }
        }

        // §8.6.5.9: an I-frame whose TxSeq is outside the receive window is
        // either closed or, when the window is small enough that a wrapped
        // sequence is ambiguous, ignored. Its ReqSeq is not processed. Do this
        // before acknowledging so an invalid frame never advances the transmit
        // state or delivers a payload.
        if pdu.action == RxAction::InvalidTxSeq {
            stage.clear();
            self.counters.invalid_tx_seq = self.counters.invalid_tx_seq.saturating_add(1);
            return RxResult {
                data: false,
                incomplete: false,
                tx_complete: false,
                fatal: self.rx_window > SEQ_MODULUS / 2,
            };
        }

        // §8.6.5.4: "The F-bit and the P-bit shall not both be set to 1 in a
        // transmitted S-frame so received S-frames with both P and F set to 1
        // should be ignored." The codec still decodes the value; ignore it here
        // before ReqSeq or the supervisory function changes any state.
        if matches!(
            control,
            Control::S {
                poll: true,
                final_bit: true,
                ..
            }
        ) {
            stage.clear();
            self.counters.sequence_errors = self.counters.sequence_errors.saturating_add(1);
            return RxResult::default();
        }

        let req_seq = match control {
            Control::I { req_seq, .. } | Control::S { req_seq, .. } => req_seq,
        };
        let final_bit = match control {
            Control::I { final_bit, .. } | Control::S { final_bit, .. } => final_bit,
        };
        // §8.6.5.5 With-Valid-F-bit: F=1 is valid only while a frame sent with
        // P=1 is unanswered (WAIT_F). A frame carrying an invalid F-bit is
        // ignored before its ReqSeq or payload can change any state.
        if final_bit && !self.wait_f {
            stage.clear();
            self.counters.sequence_errors = self.counters.sequence_errors.saturating_add(1);
            return RxResult::default();
        }
        // §8.6.5.5 With-Invalid-ReqSeq-Retrans: a REJ/SREJ ReqSeq is valid only
        // in the Retrans range ExpectedAckSeq ≤ ReqSeq < NextTxSeq. The state
        // tables (§8.6.5.9–§8.6.5.11) require closing the channel on violation,
        // and no acknowledgement is processed. Validate before `acknowledge`.
        let retrans = matches!(
            control,
            Control::S {
                function: Supervisory::Rej | Supervisory::Srej,
                ..
            }
        );
        if retrans && distance(self.base_seq, req_seq) >= self.unacked {
            stage.clear();
            self.counters.invalid_req_seq = self.counters.invalid_req_seq.saturating_add(1);
            return RxResult {
                data: false,
                incomplete: false,
                tx_complete: false,
                fatal: true,
            };
        }
        // §8.6.1.4: "If the P-bit is set to 0 then the ReqSeq field in the SREJ
        // shall not indicate acknowledgment of I-frames." The §8.6.5.9 RECV
        // table likewise passes only the F-bit (`PassToTxFbit`) for SREJ(P=0).
        // Every other I/S frame, including SREJ(P=1), processes ReqSeq.
        let acknowledges = !matches!(
            control,
            Control::S {
                function: Supervisory::Srej,
                poll: false,
                ..
            }
        );
        let mut result = RxResult::default();
        if acknowledges {
            let Some(tx_complete) = self.acknowledge(req_seq, now) else {
                // §8.6.5.5 With-Invalid-ReqSeq / §8.6.5.9: the peer
                // acknowledged frames it never sent, or acknowledged behind
                // ExpectedAckSeq. Abort this frame without delivering or
                // acknowledging it and hand the channel to the disconnection
                // procedure.
                stage.clear();
                self.counters.invalid_req_seq = self.counters.invalid_req_seq.saturating_add(1);
                return RxResult {
                    data: false,
                    incomplete: false,
                    tx_complete: false,
                    fatal: true,
                };
            };
            result.tx_complete = tx_complete;
        }

        match pdu.action {
            RxAction::Deliver => {
                let Control::I { .. } = control else {
                    stage.clear();
                    return result;
                };
                let Some(complete) = self.commit_sdu(&pdu, stage.as_slice(), sdu) else {
                    stage.clear();
                    self.counters.framing_errors = self.counters.framing_errors.saturating_add(1);
                    return RxResult {
                        data: false,
                        incomplete: false,
                        tx_complete: false,
                        fatal: true,
                    };
                };
                self.rx_stream_drop = false;
                self.advance_rx_expected();
                self.pending_ack = true;
                if complete {
                    self.rx_sdu_len = 0;
                    result.data = true;
                }
            }
            RxAction::OutOfOrder => {
                let Control::I { tx_seq, .. } = control else {
                    return result;
                };
                let ahead = distance(self.rx_expected, tx_seq);
                self.note_out_of_order(ahead);
            }
            RxAction::Duplicate => {
                self.pending_ack = true;
            }
            RxAction::RemoteBusy => {
                // §8.6.5.9: with LocalBusy = TRUE an in-order I-frame is
                // discarded, but its ReqSeq is still acknowledged with an RNR.
                self.local_busy = true;
                self.pending_rnr = true;
            }
            RxAction::Supervisory => {
                let Control::S { function, poll, .. } = control else {
                    return result;
                };
                let mut retransmitting = false;
                match function {
                    Supervisory::Rr => {
                        let was_busy = self.remote_busy;
                        self.remote_busy = false;
                        // §8.6.5.9: a busy-clear RR restarts the Retransmission
                        // Timer when unacknowledged I-frames remain. Pending
                        // I-frames are sent by `select_frame`; already-sent
                        // frames wait for the timer or an explicit REJ/SREJ.
                        if was_busy && self.unacked > 0 && !self.wait_f {
                            self.retransmission_deadline =
                                Some(now.wrapping_add(self.retransmission_timeout));
                        }
                    }
                    Supervisory::Rnr => {
                        // §8.6.5.9: Recv RNR -> RemoteBusy := TRUE; stop the
                        // Retransmission Timer. Do not rewind `send_seq`: the
                        // peer asked to pause, not to retransmit the window.
                        self.remote_busy = true;
                        self.retransmission_deadline = None;
                    }
                    Supervisory::Rej => {
                        self.remote_busy = false;
                        // A REJ is the peer's own recovery request. It
                        // supersedes a poll we are still waiting on, so the
                        // retransmission is not delayed to a later F=1.
                        self.exit_wait_f();
                        if self.unacked > 0 {
                            // §8.6.5.9/§8.6.5.10/§8.6.5.11: before
                            // retransmitting, close the channel when any frame
                            // in the go-back range has already used
                            // MaxTransmit (RetryIframes[i] >= MaxTransmit).
                            if self.retransmit_exhausted(self.base_seq, self.unacked) {
                                self.counters.max_transmit_exceeded =
                                    self.counters.max_transmit_exceeded.saturating_add(1);
                                return RxResult {
                                    fatal: true,
                                    ..result
                                };
                            }
                            self.send_seq = self.base_seq;
                            self.retransmission_deadline =
                                Some(now.wrapping_add(self.retransmission_timeout));
                            retransmitting = true;
                        }
                    }
                    Supervisory::Srej => {
                        self.remote_busy = false;
                        self.exit_wait_f();
                        // §8.6.5.9/§8.6.5.10/§8.6.5.11: the requested frame
                        // must not exceed MaxTransmit. Its ReqSeq was validated
                        // as With-Valid-ReqSeq-Retrans above.
                        if self.retransmit_exhausted(req_seq, 1) {
                            self.counters.max_transmit_exceeded =
                                self.counters.max_transmit_exceeded.saturating_add(1);
                            return RxResult {
                                fatal: true,
                                ..result
                            };
                        }
                        self.selective = Some(req_seq);
                        retransmitting = true;
                    }
                }
                if poll {
                    if retransmitting {
                        // §8.6.5.6 Retransmit-I-frames: F=1 travels on the
                        // first retransmitted I-frame, not on a separate RR.
                        self.respond_poll = true;
                    } else if self.local_busy {
                        // §8.6.5.6 Send IorRRorRNR(F=1): answer with an RNR
                        // when LocalBusy is TRUE. `respond_poll` puts the F bit
                        // on the RNR built by `select_frame`.
                        self.pending_rnr = true;
                        self.respond_poll = true;
                    } else {
                        self.pending_ack = true;
                        self.respond_poll = true;
                    }
                }
            }
            // InvalidTxSeq is handled before the ReqSeq is processed. The
            // streaming-only gap action does not apply to ERTM.
            RxAction::InvalidTxSeq
            | RxAction::Pending
            | RxAction::Discard
            | RxAction::StreamGap => {}
        }
        stage.clear();

        // §8.6.5.8 WAIT_F, `Recv ReqSeqAndFbit` with F=1: the outstanding poll
        // is answered. Leave WAIT_F, stop the Monitor Timer, and retransmit the
        // I-frames still unacknowledged after ReqSeq was processed. An F=1 is
        // only meaningful while a poll of our own is unanswered (§8.6.5.5).
        if final_bit && self.wait_f {
            self.exit_wait_f();
            if self.unacked > 0 {
                // An SREJ already selected the single frame to resend.
                let exhausted = if let Some(seq) = self.selective {
                    self.retransmit_exhausted(seq, 1)
                } else {
                    self.retransmit_exhausted(self.base_seq, self.unacked)
                };
                if exhausted {
                    self.counters.max_transmit_exceeded =
                        self.counters.max_transmit_exceeded.saturating_add(1);
                    self.update_stall();
                    return RxResult {
                        fatal: true,
                        ..result
                    };
                }
                if self.selective.is_none() {
                    self.send_seq = self.base_seq;
                }
                self.retransmission_deadline = Some(now.wrapping_add(self.retransmission_timeout));
            }
        }

        self.update_stall();
        result
    }

    /// Completes a Streaming-mode PDU.
    ///
    /// §8.7.2: a valid in-order I-frame is delivered. When the peer skipped
    /// sequence numbers the missing I-frames are treated as lost and
    /// `ExpectedTxSeq` jumps to the received sequence, so a lost Start frame
    /// leaves its Continue/End fragments to be ignored until the next Start or
    /// Complete arrives. No acknowledgement is generated.
    ///
    /// §3.3.7: an invalid frame condition in steps 3 or 4 is fatal, just as in
    /// ERTM. Only frames after missing I-frames are allowed to be ignored.
    fn finish_streaming_pdu<const N: usize, const M: usize>(
        &mut self,
        stage: &mut Vec<u8, M>,
        sdu: &mut Vec<u8, N>,
    ) -> RxResult {
        let Some(pdu) = self.rx_pdu.take() else {
            stage.clear();
            return RxResult::default();
        };
        if pdu.fcs_len > 0
            && (usize::from(pdu.fcs_seen) != pdu.fcs_len || pdu.crc != u16::from_le_bytes(pdu.fcs))
        {
            // §3.3.7 step 2: ignore the PDU without touching the receive state.
            stage.clear();
            self.counters.fcs_errors = self.counters.fcs_errors.saturating_add(1);
            return RxResult::default();
        }
        let Some(control) = pdu.decoded else {
            stage.clear();
            self.counters.sequence_errors = self.counters.sequence_errors.saturating_add(1);
            return RxResult::default();
        };
        if pdu.malformed {
            // §3.3.7 steps 3/4 (in-sequence invalid shape or SAR transition) are
            // fatal in Streaming mode as well; the caller closes the channel.
            stage.clear();
            self.counters.framing_errors = self.counters.framing_errors.saturating_add(1);
            return RxResult {
                data: false,
                incomplete: false,
                tx_complete: false,
                fatal: true,
            };
        }

        let Control::I { tx_seq, .. } = control else {
            // §8.7: S-frames are not used in Streaming mode. A well-formed one
            // (PDU Length 2/4) is ignored; an S-frame carrying an information
            // field was already rejected as malformed (§3.3.7 step 3c).
            stage.clear();
            self.counters.sframes_received = self.counters.sframes_received.saturating_add(1);
            return RxResult::default();
        };
        self.counters.iframes_received = self.counters.iframes_received.saturating_add(1);

        match pdu.action {
            RxAction::Deliver => {
                let complete = match self.commit_sdu(&pdu, stage.as_slice(), sdu) {
                    Some(complete) => complete,
                    None => {
                        stage.clear();
                        self.counters.framing_errors =
                            self.counters.framing_errors.saturating_add(1);
                        return RxResult {
                            data: false,
                            incomplete: false,
                            tx_complete: false,
                            fatal: true,
                        };
                    }
                };
                self.rx_stream_drop = false;
                self.rx_expected = tx_seq.wrapping_add(1) & MAX_SEQ;
                self.clear_rx_gaps();
                stage.clear();
                if complete {
                    self.rx_sdu_len = 0;
                    RxResult {
                        data: true,
                        incomplete: false,
                        tx_complete: false,
                        fatal: false,
                    }
                } else {
                    RxResult {
                        data: false,
                        incomplete: true,
                        tx_complete: false,
                        fatal: false,
                    }
                }
            }
            RxAction::StreamGap => {
                // A valid I-frame after missing frames (§8.7.2) or a remaining
                // fragment of a broken segmented SDU (§3.3.7 step 5): abandon
                // the partial SDU and resynchronise to this frame's sequence.
                sdu.clear();
                self.rx_sdu_len = 0;
                self.rx_sdu_expected = None;
                self.rx_stream_drop = true;
                self.rx_expected = tx_seq.wrapping_add(1) & MAX_SEQ;
                self.clear_rx_gaps();
                stage.clear();
                RxResult::default()
            }
            _ => {
                stage.clear();
                RxResult::default()
            }
        }
    }

    /// Commits the staged information payload of a valid in-sequence I-frame
    /// to the reassembly buffer, returning whether it completed the SDU.
    ///
    /// Returns `None` when the SAR state or buffer capacity does not permit the
    /// frame, so the caller can treat it as a fatal framing error without any
    /// partial write.
    fn commit_sdu<const M: usize>(
        &mut self,
        pdu: &RxPdu,
        payload: &[u8],
        sdu: &mut Vec<u8, M>,
    ) -> Option<bool> {
        let Some(Control::I { sar, .. }) = pdu.decoded else {
            return None;
        };
        match sar {
            Sar::Complete => {
                if payload.len() != pdu.info_len || payload.len() > sdu.capacity() {
                    return None;
                }
                sdu.clear();
                sdu.extend_from_slice(payload).ok()?;
                self.rx_sdu_len = payload.len();
                self.rx_sdu_expected = None;
                Some(true)
            }
            Sar::Start => {
                if pdu.info_len < frame::SDU_LENGTH_LEN {
                    return None;
                }
                let expected = usize::from(u16::from_le_bytes(pdu.start_len));
                let data_len = pdu.info_len - frame::SDU_LENGTH_LEN;
                if payload.len() != data_len || expected <= data_len || expected > sdu.capacity() {
                    return None;
                }
                sdu.clear();
                sdu.extend_from_slice(payload).ok()?;
                self.rx_sdu_len = payload.len();
                self.rx_sdu_expected = Some(expected);
                Some(false)
            }
            Sar::Continue | Sar::End => {
                let expected = self.rx_sdu_expected?;
                let new_len = self.rx_sdu_len.checked_add(payload.len())?;
                let valid = match sar {
                    Sar::End => new_len == expected,
                    _ => new_len <= expected,
                };
                if !valid
                    || sdu.len() != self.rx_sdu_len
                    || sdu.len().checked_add(payload.len())? > sdu.capacity()
                {
                    return None;
                }
                sdu.extend_from_slice(payload).ok()?;
                self.rx_sdu_len = new_len;
                if matches!(sar, Sar::End) {
                    self.rx_sdu_expected = None;
                    Some(true)
                } else {
                    Some(false)
                }
            }
        }
    }

    /// Abandons a partially received PDU. No receive state was mutated while
    /// its bytes were staged, so only the staging buffer is discarded.
    pub(crate) fn abort_pdu<const M: usize>(&mut self, stage: &mut Vec<u8, M>) {
        self.rx_pdu = None;
        stage.clear();
    }
}

/// Selects the receive action for a frame once its control field is known.
#[allow(clippy::too_many_arguments)]
fn decide(
    pdu: &mut RxPdu,
    rx_ready: bool,
    local_mps: u16,
    rx_window: u8,
    rx_expected: u8,
    rx_buffer_seq: u8,
    rx_sdu_len: usize,
    rx_sdu_expected: Option<usize>,
) {
    let control = Control::decode(u16::from_le_bytes(pdu.control));
    pdu.decoded = Some(control);

    match control {
        Control::S { .. } => {
            if pdu.info_len == 0 {
                pdu.action = RxAction::Supervisory;
            } else {
                pdu.malformed = true;
                pdu.action = RxAction::Discard;
            }
        }
        Control::I { sar, tx_seq, .. } => {
            // A sender may use a smaller MPS than the one we advertised; only
            // the upper bound is enforceable here. Zephyr, for example, caps
            // its transmit MPS at `CONFIG_BT_L2CAP_MPS` (48 by default) even
            // when the peer advertises a full-MTU MPS, so requiring an exact
            // match would discard every segmented SDU it sends.
            //
            // §3.3.4: MPS bounds the Information Payload, i.e. the SDU data.
            // A Start frame's information field also carries the two-octet
            // L2CAP SDU Length prefix, which is not part of the payload, so
            // that field may be up to `MPS + 2` octets (§3.3.1, §3.3.7 a).
            let data_len = if matches!(sar, Sar::Start) {
                pdu.info_len.saturating_sub(frame::SDU_LENGTH_LEN)
            } else {
                pdu.info_len
            };
            let shape_valid = data_len <= usize::from(local_mps)
                && match sar {
                    Sar::Complete => true,
                    Sar::Start => pdu.info_len >= frame::SDU_LENGTH_LEN,
                    Sar::Continue | Sar::End => pdu.info_len > 0,
                };

            // §8.3.2.3: every I-frame's TxSeq must lie in the receive window
            // anchored at BufferSeq, i.e. in `[BufferSeq, BufferSeq + TxWindow)`.
            // The window is the only valid basis for classifying a frame:
            // ExpectedTxSeq is merely a point inside it. A hard-coded half-space
            // heuristic would be wrong for every negotiated window above 32
            // (ERTM allows up to 63).
            let offset = distance(rx_expected, tx_seq);
            let buffer_offset = distance(rx_buffer_seq, tx_seq);
            let expected_offset = distance(rx_buffer_seq, rx_expected);
            pdu.in_sequence = offset == 0;

            // §8.6.5.5 With-Invalid-TxSeq: a TxSeq outside the receive window.
            // The caller closes the channel when the window is wide enough that
            // the sequence is unambiguous (§8.6.5.9).
            if buffer_offset >= rx_window {
                pdu.action = RxAction::InvalidTxSeq;
            } else if offset != 0 && buffer_offset < expected_offset {
                // §8.6.5.5 With-duplicate-TxSeq: inside the window but earlier
                // than ExpectedTxSeq, i.e. a frame that has already been
                // received (a lost acknowledgement being the usual cause). The
                // payload is discarded and the frame only acknowledged.
                pdu.action = RxAction::Duplicate;
            } else if offset == 0 {
                let state_valid = match sar {
                    Sar::Complete | Sar::Start => rx_sdu_expected.is_none(),
                    Sar::Continue => rx_sdu_expected
                        .is_some_and(|expected| rx_sdu_len + pdu.info_len <= expected),
                    Sar::End => rx_sdu_expected
                        .is_some_and(|expected| rx_sdu_len + pdu.info_len == expected),
                };
                if !shape_valid || !state_valid {
                    pdu.malformed = true;
                    pdu.action = RxAction::Discard;
                    return;
                }
                if rx_ready {
                    pdu.action = RxAction::RemoteBusy;
                } else {
                    pdu.action = RxAction::Deliver;
                }
            } else {
                // §8.6.5.5 With-unexpected-TxSeq: inside the window but later
                // than ExpectedTxSeq. Out-of-order frames are discarded and
                // selectively rejected, so only the frame shape is validated
                // here.
                if !shape_valid {
                    pdu.malformed = true;
                    pdu.action = RxAction::Discard;
                    return;
                }
                if rx_ready {
                    // §8.6.5.9 RECV: with LocalBusy = TRUE a
                    // Not-With-Expected-TxSeq I-frame is only passed to TX;
                    // it must not trigger a SREJ/REJ.
                    pdu.action = RxAction::Discard;
                } else {
                    pdu.action = RxAction::OutOfOrder;
                }
            }
        }
    }
}

/// Selects the receive action for a Streaming-mode frame.
///
/// §3.3.7 applies to Streaming mode as well as ERTM: step 3 shape violations
/// are always fatal, and step 4 SAR violations are fatal when the frame is
/// received in the correct sequence. §3.3.7 step 5 and §8.7.2 allow frames in
/// a broken segmented SDU after missing I-frames to be ignored instead.
fn decide_streaming(
    pdu: &mut RxPdu,
    local_mps: u16,
    rx_expected: u8,
    rx_sdu_len: usize,
    rx_sdu_expected: Option<usize>,
    rx_stream_drop: bool,
) {
    let control = Control::decode(u16::from_le_bytes(pdu.control));
    pdu.decoded = Some(control);

    match control {
        Control::S { .. } => {
            // §3.3.7 step 3c: an S-frame's PDU Length must be 2/4 (no
            // information field). §8.7 says S-frames are not used in Streaming
            // mode, so a well-formed one is ignored.
            if pdu.info_len == 0 {
                pdu.action = RxAction::Discard;
            } else {
                pdu.malformed = true;
                pdu.action = RxAction::Discard;
            }
        }
        Control::I { sar, tx_seq, .. } => {
            let data_len = if matches!(sar, Sar::Start) {
                pdu.info_len.saturating_sub(frame::SDU_LENGTH_LEN)
            } else {
                pdu.info_len
            };
            // §3.3.7 step 3: unconditional payload-size and minimum-length
            // checks. Step 4a (Start length prefix) is a SAR check below.
            let shape_valid = data_len <= usize::from(local_mps)
                && !(matches!(sar, Sar::Continue | Sar::End) && pdu.info_len == 0);
            if !shape_valid {
                pdu.malformed = true;
                pdu.action = RxAction::Discard;
                return;
            }

            let in_sequence = tx_seq == rx_expected;
            pdu.in_sequence = in_sequence;
            if !in_sequence {
                // §8.7.2: the skipped frames are lost. An unsegmented frame or
                // a new Start resynchronises; Continue/End fragments of the
                // broken SDU are ignored (§3.3.7 step 5).
                pdu.action = match sar {
                    Sar::Complete => RxAction::Deliver,
                    Sar::Start if pdu.info_len >= frame::SDU_LENGTH_LEN => RxAction::Deliver,
                    Sar::Start | Sar::Continue | Sar::End => RxAction::StreamGap,
                };
                return;
            }

            if rx_stream_drop && matches!(sar, Sar::Continue | Sar::End) {
                // Remaining fragments of an SDU whose earlier frame was lost
                // may be ignored (§3.3.7 step 5).
                pdu.action = RxAction::StreamGap;
                return;
            }

            let state_valid = match sar {
                Sar::Complete => rx_sdu_expected.is_none(),
                Sar::Start => pdu.info_len >= frame::SDU_LENGTH_LEN && rx_sdu_expected.is_none(),
                Sar::Continue => {
                    rx_sdu_expected.is_some_and(|expected| rx_sdu_len + pdu.info_len <= expected)
                }
                Sar::End => {
                    rx_sdu_expected.is_some_and(|expected| rx_sdu_len + pdu.info_len == expected)
                }
            };
            if !state_valid {
                pdu.malformed = true;
                pdu.action = RxAction::Discard;
                return;
            }
            pdu.action = RxAction::Deliver;
        }
    }
}

/// Returns whether the staged payload of a deliverable frame fits the receive
/// SDU buffer.
fn frame_capacity_fits<const M: usize>(pdu: &RxPdu, sdu: &Vec<u8, M>, rx_sdu_len: usize) -> bool {
    let capacity = sdu.capacity();
    let Some(Control::I { sar, .. }) = pdu.decoded else {
        return false;
    };
    match sar {
        Sar::Complete => pdu.info_len <= capacity,
        Sar::Start => {
            pdu.info_len >= frame::SDU_LENGTH_LEN
                && pdu.info_len - frame::SDU_LENGTH_LEN <= capacity
        }
        Sar::Continue | Sar::End => rx_sdu_len
            .checked_add(pdu.info_len)
            .is_some_and(|len| len <= capacity),
    }
}

/// Returns the number of I-frames required to carry `sdu_len` octets.
///
/// MPS bounds the SDU data in each frame (§3.3.4). A Start frame additionally
/// carries the two-octet SDU Length prefix, so it still fills a full `MPS`
/// octets of data.
pub(crate) fn segment_count(sdu_len: usize, mps: u16) -> Option<u16> {
    let mps = usize::from(mps);
    if sdu_len > usize::from(u16::MAX) || mps == 0 {
        return None;
    }
    if sdu_len <= mps {
        return Some(1);
    }
    let remaining = sdu_len - mps;
    let continuations = remaining.div_ceil(mps);
    let total = 1 + continuations;
    u16::try_from(total).ok()
}

/// Returns the SAR value and payload range for one segment.
///
/// The returned tuple is `(SAR, data offset in the SDU, data length, SDU length
/// prefix)`. A Start frame carries the two-octet SDU length followed by `MPS`
/// data octets; Continue frames carry `MPS`; the End frame carries the
/// remainder.
fn segment_layout(
    sdu_len: usize,
    mps: u16,
    index: u16,
) -> Option<(Sar, usize, usize, Option<u16>)> {
    let mps = usize::from(mps);
    if mps == 0 || sdu_len > usize::from(u16::MAX) {
        return None;
    }
    if sdu_len <= mps {
        return (index == 0).then_some((Sar::Complete, 0, sdu_len, None));
    }

    if index == 0 {
        return Some((Sar::Start, 0, mps, Some(sdu_len as u16)));
    }

    let offset = mps + (usize::from(index) - 1) * mps;
    if offset >= sdu_len {
        return None;
    }
    let end = (offset + mps).min(sdu_len);
    let sar = if end == sdu_len {
        Sar::End
    } else {
        Sar::Continue
    };
    Some((sar, offset, end - offset, None))
}

/// Writes a slice of an encoded ERTM frame into `out` and returns the number of
/// bytes written.
pub(crate) fn write_frame(
    frame: &TxFrame,
    cid: u16,
    fcs: bool,
    sdu: &[u8],
    offset: usize,
    out: &mut [u8],
) -> usize {
    let total = frame.encoded_len(fcs);
    if offset >= total || out.is_empty() {
        return 0;
    }
    let len = out.len().min(total - offset);
    let out = &mut out[..len];
    let info_len = frame.information_len();
    let info_start = 6;
    let fcs_start = info_start + info_len;
    let end = offset + len;

    let header = frame_header(frame, cid, fcs);
    let mut written = 0;
    if offset < info_start {
        let take = (info_start - offset).min(len);
        out[..take].copy_from_slice(&header[offset..offset + take]);
        written = take;
    }
    if end > info_start && offset < fcs_start {
        let info_begin = offset.max(info_start);
        // The information field ends where the FCS begins; do not let the FCS
        // bytes leak into this segment.
        let info_end = end.min(fcs_start);
        let count = info_end - info_begin;
        write_info(
            frame,
            sdu,
            info_begin - info_start,
            &mut out[written..written + count],
        );
        written += count;
    }
    if end > fcs_start {
        let crc = frame_fcs(frame, cid, fcs, sdu).to_le_bytes();
        let fcs_begin = offset.max(fcs_start);
        let count = end - fcs_begin;
        let crc_offset = fcs_begin - fcs_start;
        out[written..written + count].copy_from_slice(&crc[crc_offset..crc_offset + count]);
        written += count;
    }
    written
}

fn frame_header(frame: &TxFrame, cid: u16, fcs: bool) -> [u8; 6] {
    let info_len = frame.information_len();
    let length = (2 + info_len + if fcs { 2 } else { 0 }) as u16;
    let length = length.to_le_bytes();
    let cid = cid.to_le_bytes();
    let control = match *frame {
        TxFrame::I {
            seq,
            req_seq,
            sar,
            final_bit,
            ..
        } => Control::I {
            sar,
            req_seq,
            tx_seq: seq,
            final_bit,
        },
        TxFrame::S {
            function,
            req_seq,
            poll,
            final_bit,
        } => Control::S {
            function,
            req_seq,
            poll,
            final_bit,
        },
    };
    let control = control.encode().unwrap_or(0).to_le_bytes();
    [length[0], length[1], cid[0], cid[1], control[0], control[1]]
}

fn frame_fcs(frame: &TxFrame, cid: u16, fcs: bool, sdu: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &byte in &frame_header(frame, cid, fcs) {
        crc = frame::update_fcs(crc, byte);
    }
    if let TxFrame::I {
        data_offset,
        data_len,
        sdu_length,
        ..
    } = *frame
    {
        if let Some(prefix) = sdu_length {
            for &byte in &prefix.to_le_bytes() {
                crc = frame::update_fcs(crc, byte);
            }
        }
        let start = data_offset.min(sdu.len());
        let end = (data_offset + data_len).min(sdu.len());
        for &byte in &sdu[start..end] {
            crc = frame::update_fcs(crc, byte);
        }
    }
    crc
}

fn write_info(frame: &TxFrame, sdu: &[u8], info_offset: usize, out: &mut [u8]) {
    let TxFrame::I {
        data_offset,
        data_len,
        sdu_length,
        ..
    } = *frame
    else {
        out.fill(0);
        return;
    };

    let mut written = 0;
    if let Some(prefix) = sdu_length {
        let prefix = prefix.to_le_bytes();
        if info_offset < prefix.len() {
            let take = (prefix.len() - info_offset).min(out.len());
            out[..take].copy_from_slice(&prefix[info_offset..info_offset + take]);
            written = take;
        }
        if written < out.len() {
            let data_start = info_offset.saturating_sub(prefix.len());
            let available = data_len.saturating_sub(data_start);
            let take = (out.len() - written).min(available);
            let start = (data_offset + data_start).min(sdu.len());
            let end = (start + take).min(sdu.len());
            out[written..written + (end - start)].copy_from_slice(&sdu[start..end]);
            written += end - start;
        }
    } else {
        let available = data_len.saturating_sub(info_offset);
        let take = out.len().min(available);
        let start = (data_offset + info_offset).min(sdu.len());
        let end = (start + take).min(sdu.len());
        out[..end - start].copy_from_slice(&sdu[start..end]);
        written = end - start;
    }
    if written < out.len() {
        out[written..].fill(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{l2cap::DEFAULT_MTU, l2cap::ERTM_INFINITE_MAX_TRANSMIT};

    #[test]
    fn segmentation_matches_the_codec_iterator() {
        let sdu = [0u8; 1200];
        for len in [0usize, 1, 10, 31, 32, 33, 100, 671, 672, 673, 1200] {
            for mps in [2u16, 3, 10, 30, 64, 672] {
                let count = segment_count(len, mps).unwrap();
                let mut index = 0u16;
                for segment in frame::SduSegments::new(&sdu[..len], mps).unwrap() {
                    let (sar, offset, data_len, sdu_length) =
                        segment_layout(len, mps, index).unwrap();
                    assert_eq!(sar, segment.sar, "len {len} mps {mps} index {index}");
                    assert_eq!(data_len, segment.data.len(), "len {len} mps {mps}");
                    assert_eq!(sdu_length, segment.sdu_length, "len {len} mps {mps}");
                    assert_eq!(
                        &sdu[offset..offset + data_len],
                        segment.data,
                        "len {len} mps {mps} index {index}"
                    );
                    index += 1;
                }
                assert_eq!(
                    usize::from(count),
                    usize::from(index),
                    "len {len} mps {mps}"
                );
                assert!(segment_layout(len, mps, index).is_none());
            }
        }
    }

    #[test]
    fn frame_bytes_match_the_codec_encoder() {
        let sdu = [0x11u8; 40];
        let frame = TxFrame::I {
            seq: 7,
            req_seq: 3,
            sar: Sar::Start,
            data_offset: 0,
            data_len: 8,
            sdu_length: Some(40),
            final_bit: false,
        };
        let mut encoded = [0u8; 32];
        let len = write_frame(&frame, 0x0040, true, &sdu, 0, &mut encoded);
        assert_eq!(len, frame.encoded_len(true));
        let decoded = frame::Frame::decode(&encoded[..len], true).unwrap();
        assert_eq!(
            decoded.control,
            Control::I {
                sar: Sar::Start,
                req_seq: 3,
                tx_seq: 7,
                final_bit: false,
            }
        );
        assert_eq!(decoded.information.len(), 10);
    }

    #[test]
    fn sequence_arithmetic_wraps_at_sixty_four() {
        assert_eq!(distance(63, 0), 1);
        assert_eq!(distance(0, 63), 63);
        assert_eq!(distance(10, 10), 0);
    }

    fn i_frame(sar: Sar, tx_seq: u8) -> Control {
        Control::I {
            sar,
            req_seq: 0,
            tx_seq,
            final_bit: false,
        }
    }

    /// Feeds one complete ERTM PDU into the reliability receive path.
    fn receive<const N: usize>(
        channel: &mut SegmentedChannel,
        sdu: &mut Vec<u8, N>,
        control: Control,
        info: &[u8],
        fcs: bool,
    ) -> RxResult {
        receive_with_mtu(channel, sdu, DEFAULT_MTU, control, info, fcs)
    }

    /// Feeds one complete ERTM PDU into the reliability receive path with an
    /// explicit channel receive MTU.
    fn receive_with_mtu<const N: usize>(
        channel: &mut SegmentedChannel,
        sdu: &mut Vec<u8, N>,
        local_mtu: u16,
        control: Control,
        info: &[u8],
        fcs: bool,
    ) -> RxResult {
        receive_with_state(channel, sdu, local_mtu, false, control, info, fcs)
    }

    /// Feeds one complete ERTM PDU into the reliability receive path with an
    /// explicit receive-buffer state, matching the `rx_ready` value the L2CAP
    /// channel passes for the frame.
    #[allow(clippy::too_many_arguments)]
    fn receive_with_state<const N: usize>(
        channel: &mut SegmentedChannel,
        sdu: &mut Vec<u8, N>,
        local_mtu: u16,
        rx_ready: bool,
        control: Control,
        info: &[u8],
        fcs: bool,
    ) -> RxResult {
        let fcs_len = if fcs { 2 } else { 0 };
        let info_len = info.len();
        let length = (info_len + fcs_len) as u16;
        let header = [length.to_le_bytes()[0], length.to_le_bytes()[1], 0x40, 0x00];
        let mut stage = Vec::<u8, 1024>::new();
        channel.begin_pdu(&mut stage, &header, info_len, fcs_len);

        let raw = control.raw_bits_for_test().to_le_bytes();
        let mut bytes = Vec::<u8, 700>::new();
        bytes.extend_from_slice(&raw).unwrap();
        bytes.extend_from_slice(info).unwrap();
        if fcs {
            let mut crc = frame::compute_fcs(&header);
            for byte in &bytes {
                crc = frame::update_fcs(crc, *byte);
            }
            bytes.extend_from_slice(&crc.to_le_bytes()).unwrap();
        }
        channel.ingest(&mut stage, sdu, rx_ready, local_mtu, 0, &bytes);
        channel.finish_pdu(&mut stage, sdu, Instant::ZERO)
    }

    #[test]
    fn fcs_is_active_when_either_side_requests_it() {
        let mut local = SegmentedParams::new();
        let mut remote = SegmentedParams::new();
        for (local_fcs, remote_fcs, expected) in [
            (true, true, true),
            (true, false, true),
            (false, true, true),
            (false, false, false),
        ] {
            local.fcs = local_fcs;
            remote.fcs = remote_fcs;
            let channel =
                SegmentedChannel::new_ertm(&local, &remote, &ErtmParams::new(), &ErtmParams::new());
            assert_eq!(channel.tx_fcs(), expected, "tx {local_fcs}/{remote_fcs}");
            assert_eq!(channel.rx_fcs(), expected, "rx {local_fcs}/{remote_fcs}");
        }
    }

    #[test]
    fn max_transmit_follows_the_peer_request() {
        let mut local = ErtmParams::new();
        local.tx_window = 3;
        local.max_transmit = 1;
        let mut local_segmented = SegmentedParams::new();
        local_segmented.mps = 128;
        let mut remote = ErtmParams::new();
        remote.tx_window = 9;
        remote.max_transmit = 7;
        let mut remote_segmented = SegmentedParams::new();
        remote_segmented.mps = 512;

        let channel =
            SegmentedChannel::new_ertm(&local_segmented, &remote_segmented, &local, &remote);
        // §5.4: the value in the peer's Configure Request is the limit we must
        // honour; our own value only binds the peer's transmissions.
        assert_eq!(channel.max_transmit, remote.max_transmit);
        // The directionality of the other parameters must not change.
        assert_eq!(channel.tx_window, remote.tx_window);
        assert_eq!(channel.rx_window, local.tx_window);
        assert_eq!(channel.remote_mps, remote_segmented.mps);
        assert_eq!(channel.local_mps, local_segmented.mps);

        // A peer that requests infinite retransmissions keeps that meaning
        // even when our local preference is finite (CORE-ERTM-003).
        remote.max_transmit = ERTM_INFINITE_MAX_TRANSMIT;
        let channel =
            SegmentedChannel::new_ertm(&local_segmented, &remote_segmented, &local, &remote);
        assert_eq!(channel.max_transmit, ERTM_INFINITE_MAX_TRANSMIT);
    }

    #[test]
    fn acl_u_timers_use_the_no_flush_floor() {
        // Zero is the required Configure Request value (§8.6.2.1) and must
        // never become a zero-duration local timer.
        let local = ErtmParams::new();
        let remote = ErtmParams::new();
        let channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &local,
            &remote,
        );
        assert_eq!(channel.retransmission_timeout, Duration::from_millis(2_000));
        assert_eq!(channel.monitor_timeout, Duration::from_millis(12_000));
    }

    #[test]
    fn acl_u_timers_raise_sub_floor_values() {
        let mut local = ErtmParams::new();
        local.retransmission_timeout = 200;
        local.monitor_timeout = 1_000;
        let remote = ErtmParams::new();
        let channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &local,
            &remote,
        );
        assert_eq!(channel.retransmission_timeout, Duration::from_millis(2_000));
        assert_eq!(channel.monitor_timeout, Duration::from_millis(12_000));
    }

    #[test]
    fn acl_u_timers_honor_values_above_the_floor() {
        let mut local = ErtmParams::new();
        local.retransmission_timeout = 5_000;
        local.monitor_timeout = 12_000;
        let remote = ErtmParams::new();
        let channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &local,
            &remote,
        );
        assert_eq!(channel.retransmission_timeout, Duration::from_millis(5_000));
        assert_eq!(channel.monitor_timeout, Duration::from_millis(12_000));
    }

    #[test]
    fn renegotiated_timers_update_the_live_channel() {
        // A post-OPEN reconfiguration may change only these two values (§5.4).
        let local = ErtmParams::new();
        let remote = ErtmParams::new();
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &local,
            &remote,
        );
        assert_eq!(
            channel.timeouts(),
            (Duration::from_millis(2_000), Duration::from_millis(12_000))
        );

        let mut renegotiated = local;
        renegotiated.retransmission_timeout = 5_000;
        renegotiated.monitor_timeout = 12_000;
        channel.set_effective_timeouts(&renegotiated);
        assert_eq!(
            channel.timeouts(),
            (Duration::from_millis(5_000), Duration::from_millis(12_000))
        );

        // The ACL-U floor still applies to a sub-floor renegotiated value.
        let mut sub_floor = local;
        sub_floor.retransmission_timeout = 200;
        sub_floor.monitor_timeout = 1_000;
        channel.set_effective_timeouts(&sub_floor);
        assert_eq!(
            channel.timeouts(),
            (Duration::from_millis(2_000), Duration::from_millis(12_000))
        );
    }

    #[test]
    fn receive_accepts_payloads_smaller_than_the_advertised_mps() {
        // A peer may segment with a smaller MPS than the one we advertised.
        // Zephyr caps its transmit MPS at CONFIG_BT_L2CAP_MPS, so a peer with a
        // 672-octet announced MPS still sends 48-octet Start/Continue frames.
        let local = SegmentedParams::new();
        assert_eq!(local.mps, 672);
        let remote = SegmentedParams::new();
        let mut channel =
            SegmentedChannel::new_ertm(&local, &remote, &ErtmParams::new(), &ErtmParams::new());
        let mut sdu = Vec::<u8, 1024>::new();
        let payload = [0x5au8; 12];

        let mut start = Vec::<u8, 16>::new();
        start
            .extend_from_slice(&(payload.len() as u16).to_le_bytes())
            .unwrap();
        start.extend_from_slice(&payload[..8]).unwrap();
        let result = receive(&mut channel, &mut sdu, i_frame(Sar::Start, 0), &start, true);
        assert!(!result.data);
        assert_eq!(channel.counters().sequence_errors, 0);

        let result = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::End, 1),
            &payload[8..],
            true,
        );
        assert!(result.data);
        assert_eq!(&sdu[..], &payload[..]);
        assert_eq!(channel.counters().sequence_errors, 0);
    }

    #[test]
    fn receive_accepts_a_full_mps_start_frame() {
        // §3.3.4/§3.3.7 3a: MPS bounds the SDU data, not the two-octet SDU
        // Length prefix. A conformant peer (e.g. Linux/BlueZ) fills a Start
        // frame with a full MPS of data, so its information field is MPS + 2
        // octets and must not be treated as an invalid frame.
        let mut local = SegmentedParams::new();
        local.mps = 8;
        let mut remote = SegmentedParams::new();
        remote.mps = 8;
        let mut channel =
            SegmentedChannel::new_ertm(&local, &remote, &ErtmParams::new(), &ErtmParams::new());
        let mut sdu = Vec::<u8, 1024>::new();

        let payload = [0x5au8; 12];
        let mut start = Vec::<u8, 16>::new();
        start
            .extend_from_slice(&(payload.len() as u16).to_le_bytes())
            .unwrap();
        start.extend_from_slice(&payload[..8]).unwrap();
        assert_eq!(start.len(), 10, "Start information field is MPS + 2");

        let result = receive(&mut channel, &mut sdu, i_frame(Sar::Start, 0), &start, true);
        assert!(!result.fatal, "a full-MPS Start frame closed the channel");
        assert!(!result.data);
        assert_eq!(channel.counters().sequence_errors, 0);

        let result = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::End, 1),
            &payload[8..],
            true,
        );
        assert!(result.data);
        assert_eq!(&sdu[..], &payload[..]);
        assert_eq!(channel.counters().sequence_errors, 0);
    }

    /// Builds an I-frame control field with an explicit ReqSeq.
    fn i_frame_with_req(sar: Sar, req_seq: u8, tx_seq: u8) -> Control {
        Control::I {
            sar,
            req_seq,
            tx_seq,
            final_bit: false,
        }
    }

    #[test]
    fn invalid_req_seq_aborts_and_requests_close() {
        let local = ErtmParams::new();
        let remote = ErtmParams::new();
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &local,
            &remote,
        );
        let mut sdu = Vec::<u8, 1024>::new();

        // No frame is outstanding, so any ReqSeq other than the initial
        // ExpectedAckSeq acknowledges frames that were never sent.
        let result = receive(
            &mut channel,
            &mut sdu,
            i_frame_with_req(Sar::Complete, 5, 0),
            &[0x11, 0x22, 0x33],
            true,
        );

        assert!(result.fatal, "invalid ReqSeq must request a close");
        assert!(!result.data, "invalid ReqSeq must not deliver a payload");
        assert!(sdu.is_empty(), "the payload was partially delivered");
        assert_eq!(channel.counters().invalid_req_seq, 1);
        assert_eq!(channel.counters().sequence_errors, 0);
    }

    #[test]
    fn malformed_frame_rolls_back_bytes_already_appended() {
        // A frame whose payload exceeds the receive SDU capacity is a fatal
        // framing error and must not leave bytes in the buffer.
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &ErtmParams::new(),
            &ErtmParams::new(),
        );
        let mut sdu = Vec::<u8, 32>::new();

        let result = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 0),
            &[0xaau8; 40],
            true,
        );

        assert!(result.fatal);
        assert_eq!(channel.counters().framing_errors, 1);
        assert!(
            sdu.is_empty(),
            "bytes appended to the malformed frame leaked into the buffer"
        );
        assert_eq!(channel.rx_sdu_len, 0);
    }

    #[test]
    fn ahead_of_window_tx_seq_closes() {
        // A window wider than half the 6-bit space leaves room for an I-frame
        // that is ahead of the receive window while its acknowledgement is
        // still pending (the sender's window is anchored at our last ReqSeq).
        let mut local = ErtmParams::new();
        local.tx_window = 40;
        let remote = ErtmParams::new();
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &local,
            &remote,
        );
        let mut sdu = Vec::<u8, 1024>::new();

        // Receive in order without building any acknowledgement, so the buffer
        // sequence stays at 0 while the expected sequence advances to 10.
        for tx_seq in 0..10 {
            let result = receive(
                &mut channel,
                &mut sdu,
                i_frame(Sar::Complete, tx_seq),
                &[tx_seq],
                true,
            );
            assert!(result.data);
            assert!(!result.fatal);
        }

        // Forward distance from ExpectedTxSeq is 32, but from the last
        // acknowledged sequence it is 42, outside the window of 40.
        let result = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 42),
            &[0x42],
            true,
        );

        assert!(result.fatal, "ahead-of-window TxSeq must close");
        assert!(!result.data);
        assert_eq!(channel.counters().invalid_tx_seq, 1);
        assert_eq!(channel.counters().sequence_errors, 0);
    }

    #[test]
    fn behind_window_duplicate_only_acks() {
        let mut local = ErtmParams::new();
        local.tx_window = 4;
        let remote = ErtmParams::new();
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &local,
            &remote,
        );
        let mut sdu = Vec::<u8, 1024>::new();

        let first = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 0),
            &[0x01],
            true,
        );
        assert!(first.data);
        let delivered = sdu.len();

        // Retransmit the already received I-frame; it is behind ExpectedTxSeq.
        let duplicate = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 0),
            &[0x01],
            true,
        );

        assert!(!duplicate.fatal, "a duplicate must not close the channel");
        assert!(!duplicate.data, "a duplicate must not be delivered again");
        assert_eq!(sdu.len(), delivered, "duplicate data reached the buffer");
        assert!(channel.pending_ack, "the duplicate must be acknowledged");
        assert_eq!(channel.counters().invalid_tx_seq, 0);
        assert_eq!(channel.counters().sequence_errors, 0);
    }

    #[test]
    fn far_ahead_frame_with_wide_window_is_out_of_order() {
        // A TxWindow above 32 lets a frame be more than half the 6-bit space
        // ahead of ExpectedTxSeq while still inside the receive window. It must
        // be classified as out-of-order and selectively rejected, not written
        // off as a stale duplicate.
        let mut local = ErtmParams::new();
        local.tx_window = 40;
        let remote = ErtmParams::new();
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &local,
            &remote,
        );
        let mut sdu = Vec::<u8, 1024>::new();

        // Deliver frame 0 in order without building an acknowledgement, so
        // BufferSeq stays at 0 while ExpectedTxSeq advances to 1.
        let first = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 0),
            &[0x00],
            true,
        );
        assert!(first.data);

        // Send the acknowledgement, so BufferSeq advances to 1 while the
        // channel waits for ExpectedTxSeq = 1.
        assert!(matches!(
            channel.next_frame(Instant::ZERO, &[]),
            Some(TxFrame::S {
                function: Supervisory::Rr,
                ..
            })
        ));

        // Frame 35 is 34 ahead of ExpectedTxSeq but only 34 into the 40-frame
        // window anchored at BufferSeq, so it is With-unexpected-TxSeq.
        let result = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 35),
            &[0x35],
            true,
        );
        assert!(!result.fatal, "an in-window TxSeq must not close");
        assert!(!result.data, "an out-of-order payload must be discarded");
        assert_eq!(channel.counters().invalid_tx_seq, 0);

        // Frames 1 through 34 are now gaps and must be selectively rejected.
        let mut srejs = Vec::<u8, 64>::new();
        while let Some(req_seq) = next_srej(&mut channel) {
            srejs.push(req_seq).unwrap();
        }
        assert_eq!(srejs.len(), 34);
        assert_eq!(srejs.first().copied(), Some(1));
        assert_eq!(srejs.last().copied(), Some(34));
    }

    #[test]
    fn small_window_invalid_tx_seq_is_ignored() {
        // With TxWindow <= MaxTxWin/2 the state table allows CloseChannelOrIgnore.
        let mut local = ErtmParams::new();
        local.tx_window = 8;
        let remote = ErtmParams::new();
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &local,
            &remote,
        );
        let mut sdu = Vec::<u8, 1024>::new();

        let result = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 8),
            &[0x08],
            true,
        );

        assert!(!result.fatal, "a small window may ignore the frame");
        assert!(!result.data);
        assert!(sdu.is_empty());
        assert_eq!(channel.counters().invalid_tx_seq, 1);
    }

    fn s_frame(function: Supervisory) -> Control {
        Control::S {
            function,
            req_seq: 0,
            poll: false,
            final_bit: false,
        }
    }

    /// Feeds a complete ERTM PDU whose FCS octets are deliberately wrong.
    fn receive_corrupt_fcs(
        channel: &mut SegmentedChannel,
        sdu: &mut Vec<u8, 1024>,
        control: Control,
        info: &[u8],
    ) -> RxResult {
        let fcs_len = 2;
        let info_len = info.len();
        let length = (info_len + fcs_len) as u16;
        let header = [length.to_le_bytes()[0], length.to_le_bytes()[1], 0x40, 0x00];
        let mut stage = Vec::<u8, 1024>::new();
        channel.begin_pdu(&mut stage, &header, info_len, fcs_len);

        let raw = control.raw_bits_for_test().to_le_bytes();
        let mut bytes = Vec::<u8, 700>::new();
        bytes.extend_from_slice(&raw).unwrap();
        bytes.extend_from_slice(info).unwrap();
        let mut crc = frame::compute_fcs(&header);
        for byte in &bytes {
            crc = frame::update_fcs(crc, *byte);
        }
        let mut fcs = crc.to_le_bytes();
        fcs[0] ^= 0xff;
        bytes.extend_from_slice(&fcs).unwrap();
        channel.ingest(&mut stage, sdu, false, DEFAULT_MTU, 0, &bytes);
        channel.finish_pdu(&mut stage, sdu, Instant::ZERO)
    }

    #[test]
    fn s_frame_with_information_closes() {
        // §3.3.7 step 3c: an S-frame whose PDU Length is not 2/4 (i.e. that
        // carries an information field) is a fatal framing error.
        let local = ErtmParams::new();
        let remote = ErtmParams::new();
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &local,
            &remote,
        );
        let mut sdu = Vec::<u8, 1024>::new();

        let result = receive(
            &mut channel,
            &mut sdu,
            s_frame(Supervisory::Rr),
            &[0x00],
            true,
        );

        assert!(
            result.fatal,
            "an S-frame with a payload must close the channel"
        );
        assert!(!result.data);
        assert!(!channel.pending_ack, "an invalid S-frame must not be acked");
        assert_eq!(channel.counters().framing_errors, 1);
        assert_eq!(channel.counters().sequence_errors, 0);
    }

    #[test]
    fn start_without_length_closes() {
        // §3.3.7 step 4a: a Start I-frame must carry the two-octet L2CAP SDU
        // Length field.
        let local = ErtmParams::new();
        let remote = ErtmParams::new();
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &local,
            &remote,
        );
        let mut sdu = Vec::<u8, 1024>::new();

        let result = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Start, 0),
            &[0x03],
            true,
        );

        assert!(result.fatal, "a Start frame without a length must close");
        assert!(!result.data);
        assert!(sdu.is_empty());
        assert_eq!(channel.counters().framing_errors, 1);
        assert_eq!(channel.counters().sequence_errors, 0);
    }

    #[test]
    fn continuation_without_start_closes() {
        // §3.3.7 step 4b: a continuation that does not follow a Start is an
        // invalid SAR sequence.
        let local = ErtmParams::new();
        let remote = ErtmParams::new();
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &local,
            &remote,
        );
        let mut sdu = Vec::<u8, 1024>::new();

        let result = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Continue, 0),
            &[0x01],
            true,
        );

        assert!(result.fatal, "a stray continuation must close");
        assert!(!result.data);
        assert_eq!(channel.counters().framing_errors, 1);
        assert_eq!(channel.counters().sequence_errors, 0);
    }

    #[test]
    fn end_without_start_closes() {
        // §3.3.7 step 4b: an End frame that does not complete a segmented SDU is
        // an invalid SAR sequence.
        let local = ErtmParams::new();
        let remote = ErtmParams::new();
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &local,
            &remote,
        );
        let mut sdu = Vec::<u8, 1024>::new();

        let result = receive(&mut channel, &mut sdu, i_frame(Sar::End, 0), &[0x01], true);

        assert!(result.fatal, "an End frame without a Start must close");
        assert!(!result.data);
        assert_eq!(channel.counters().framing_errors, 1);
    }

    #[test]
    fn second_start_while_segmented_closes() {
        // §3.3.7 step 4b: a Start frame arriving while an SDU is already being
        // reassembled is not a valid SAR sequence.
        let local = ErtmParams::new();
        let remote = ErtmParams::new();
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &local,
            &remote,
        );
        let mut sdu = Vec::<u8, 1024>::new();

        let start = [0x04, 0x00, 0xaa, 0xbb];
        let first = receive(&mut channel, &mut sdu, i_frame(Sar::Start, 0), &start, true);
        assert!(!first.fatal);
        assert_eq!(sdu.as_slice(), &[0xaa, 0xbb]);

        let result = receive(&mut channel, &mut sdu, i_frame(Sar::Start, 1), &start, true);

        assert!(result.fatal, "a second Start must close the channel");
        assert_eq!(channel.counters().framing_errors, 1);
    }

    #[test]
    fn start_with_sdu_length_above_local_mtu_closes() {
        // §3.3.3 / §3.3.7 step 4c: the L2CAP SDU Length must not exceed the
        // receive MTU negotiated for the channel. The shared receive buffer is
        // larger (1024 octets), so only the MTU bound can reject this frame.
        let local = ErtmParams::new();
        let remote = ErtmParams::new();
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &local,
            &remote,
        );
        let mut sdu = Vec::<u8, 1024>::new();

        let mut info = Vec::<u8, 8>::new();
        info.extend_from_slice(&100u16.to_le_bytes()).unwrap();
        info.extend_from_slice(&[0xaa; 4]).unwrap();
        let result = receive_with_mtu(
            &mut channel,
            &mut sdu,
            48,
            i_frame(Sar::Start, 0),
            &info,
            true,
        );

        assert!(result.fatal, "an SDU Length above the local MTU must close");
        assert!(!result.data);
        assert!(sdu.is_empty());
        assert_eq!(channel.counters().framing_errors, 1);
    }

    #[test]
    fn start_with_sdu_length_equal_to_local_mtu_is_delivered() {
        // A Start/End pair that reassembles to exactly the negotiated MTU is
        // valid and must reach the application.
        let local = ErtmParams::new();
        let remote = ErtmParams::new();
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &local,
            &remote,
        );
        let mut sdu = Vec::<u8, 1024>::new();

        let mut start = Vec::<u8, 8>::new();
        start.extend_from_slice(&64u16.to_le_bytes()).unwrap();
        start.extend_from_slice(&[0x11; 4]).unwrap();
        let first = receive_with_mtu(
            &mut channel,
            &mut sdu,
            64,
            i_frame(Sar::Start, 0),
            &start,
            true,
        );
        assert!(!first.fatal, "a Start at the MTU must be accepted");
        assert_eq!(sdu.len(), 4);

        let end = [0x22u8; 60];
        let last = receive_with_mtu(&mut channel, &mut sdu, 64, i_frame(Sar::End, 1), &end, true);

        assert!(!last.fatal);
        assert!(last.data, "a complete SDU at the MTU was not delivered");
        assert_eq!(sdu.len(), 64);
        assert_eq!(channel.counters().framing_errors, 0);
    }

    #[test]
    fn start_with_sdu_length_above_capacity_closes() {
        // §3.3.7 step 4c: a Start frame whose L2CAP SDU Length exceeds the
        // receive buffer is invalid even when the negotiated MTU is larger. The
        // buffer-capacity bound is a secondary defence behind the MTU check.
        let local = ErtmParams::new();
        let remote = ErtmParams::new();
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &local,
            &remote,
        );
        let mut sdu = Vec::<u8, 1024>::new();

        let mut info = Vec::<u8, 8>::new();
        info.extend_from_slice(&2_000u16.to_le_bytes()).unwrap();
        info.extend_from_slice(&[0xaa; 4]).unwrap();
        let result = receive_with_mtu(
            &mut channel,
            &mut sdu,
            u16::MAX,
            i_frame(Sar::Start, 0),
            &info,
            true,
        );

        assert!(result.fatal, "an oversized SDU Length must close");
        assert!(!result.data);
        assert!(sdu.is_empty());
        assert_eq!(channel.counters().framing_errors, 1);
    }

    #[test]
    fn fcs_error_is_ignored() {
        // §3.3.7 step 2: an FCS error is ignored and the channel stays open.
        let local = ErtmParams::new();
        let remote = ErtmParams::new();
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &local,
            &remote,
        );
        let mut sdu = Vec::<u8, 1024>::new();

        let result = receive_corrupt_fcs(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 0),
            &[0x11, 0x22],
        );

        assert!(!result.fatal, "an FCS error must not close the channel");
        assert!(!result.data);
        assert!(sdu.is_empty());
        assert_eq!(channel.counters().fcs_errors, 1);
        assert_eq!(channel.counters().framing_errors, 0);

        // The retransmitted frame is accepted, so the channel is still usable.
        let retry = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 0),
            &[0x11, 0x22],
            true,
        );
        assert!(retry.data);
        assert_eq!(sdu.as_slice(), &[0x11, 0x22]);
    }

    /// Builds a channel with five outstanding I-frames (a 38-octet SDU
    /// segmented at an MPS of 8: 8 octets in Start, then 8, 8, 8 in Continue
    /// and 6 in End).
    fn channel_with_five_unacked() -> SegmentedChannel {
        let mut local = ErtmParams::new();
        local.tx_window = 8;
        let mut remote = ErtmParams::new();
        remote.tx_window = 8;
        let mut local_segmented = SegmentedParams::new();
        local_segmented.mps = 8;
        let mut remote_segmented = SegmentedParams::new();
        remote_segmented.mps = 8;
        let mut channel =
            SegmentedChannel::new_ertm(&local_segmented, &remote_segmented, &local, &remote);
        let payload = [0xaau8; 38];
        channel.start_sdu(payload.len()).unwrap();
        assert_eq!(channel.seg_count, 5);
        for _ in 0..5 {
            let frame = channel
                .next_frame(Instant::ZERO, &payload)
                .expect("no I-frame");
            assert!(matches!(frame, TxFrame::I { .. }));
        }
        assert_eq!(channel.base_seq, 0);
        assert_eq!(channel.unacked, 5);
        channel
    }

    fn s_frame_with_req(function: Supervisory, req_seq: u8, poll: bool) -> Control {
        Control::S {
            function,
            req_seq,
            poll,
            final_bit: false,
        }
    }

    /// Selects the next SREJ and returns its ReqSeq, panicking on any other
    /// frame so a test cannot silently skip a queued SREJ.
    fn next_srej(channel: &mut SegmentedChannel) -> Option<u8> {
        match channel.next_frame(Instant::ZERO, &[]) {
            Some(TxFrame::S {
                function: Supervisory::Srej,
                req_seq,
                ..
            }) => Some(req_seq),
            Some(other) => panic!("unexpected frame {other:?}"),
            None => None,
        }
    }

    fn channel_with_max_transmit(max_transmit: u8) -> (SegmentedChannel, [u8; 38]) {
        let mut local = ErtmParams::new();
        local.tx_window = 8;
        let mut remote = ErtmParams::new();
        remote.tx_window = 8;
        // §5.4: the peer's Configure Request sets the retransmission limit.
        remote.max_transmit = max_transmit;
        let mut local_segmented = SegmentedParams::new();
        local_segmented.mps = 8;
        let mut remote_segmented = SegmentedParams::new();
        remote_segmented.mps = 8;
        let mut channel =
            SegmentedChannel::new_ertm(&local_segmented, &remote_segmented, &local, &remote);
        let payload = [0xaau8; 38];
        channel.start_sdu(payload.len()).unwrap();
        for _ in 0..5 {
            let frame = channel
                .next_frame(Instant::ZERO, &payload)
                .expect("no I-frame");
            assert!(matches!(frame, TxFrame::I { .. }));
        }
        (channel, payload)
    }

    #[test]
    fn repeated_rej_closes_at_max_transmit() {
        // MaxTransmit counts total transmissions: the initial send sets
        // RetryIframes to 1, and each REJ-triggered resend adds one.
        let (mut channel, payload) = channel_with_max_transmit(3);
        let mut sdu = Vec::<u8, 1024>::new();
        assert_eq!(channel.tx_counts[0], 1);

        // Two REJs take the count from 1 to 3 without closing.
        for expected in 2..=3u8 {
            let result = receive(
                &mut channel,
                &mut sdu,
                s_frame_with_req(Supervisory::Rej, 0, false),
                &[],
                true,
            );
            assert!(!result.fatal, "REJ {expected} closed too early");
            let frame = channel
                .next_frame(Instant::ZERO, &payload)
                .expect("no retransmission");
            assert!(matches!(frame, TxFrame::I { seq: 0, .. }));
            assert_eq!(channel.tx_counts[0], expected);
        }

        // The third REJ would be the fourth transmission and must close.
        let result = receive(
            &mut channel,
            &mut sdu,
            s_frame_with_req(Supervisory::Rej, 0, false),
            &[],
            true,
        );
        assert!(result.fatal, "a REJ exceeded MaxTransmit without closing");
        assert_eq!(channel.counters().max_transmit_exceeded, 1);
    }

    #[test]
    fn infinite_max_transmit_never_closes_on_rej() {
        // §5.4: MaxTransmit 0 means infinite retransmissions.
        let (mut channel, payload) = channel_with_max_transmit(0);
        let mut sdu = Vec::<u8, 1024>::new();

        for _ in 0..10 {
            let result = receive(
                &mut channel,
                &mut sdu,
                s_frame_with_req(Supervisory::Rej, 0, false),
                &[],
                true,
            );
            assert!(!result.fatal, "MaxTransmit = 0 must never close");
            assert!(channel.next_frame(Instant::ZERO, &payload).is_some());
        }
        assert!(channel.tx_counts[0] > 3);
    }

    #[test]
    fn polled_rej_sets_final_bit_on_first_retransmitted_iframe() {
        let (mut channel, payload) = channel_with_max_transmit(3);
        let mut sdu = Vec::<u8, 1024>::new();

        let result = receive(
            &mut channel,
            &mut sdu,
            s_frame_with_req(Supervisory::Rej, 0, true),
            &[],
            true,
        );
        assert!(!result.fatal);
        assert!(
            !channel.pending_ack,
            "an RR answered the poll before the retransmission"
        );
        assert!(channel.respond_poll);

        let first = channel
            .next_frame(Instant::ZERO, &payload)
            .expect("no retransmission");
        assert!(
            matches!(
                first,
                TxFrame::I {
                    seq: 0,
                    final_bit: true,
                    ..
                }
            ),
            "the first retransmitted I-frame did not carry F=1: {first:?}"
        );

        let second = channel
            .next_frame(Instant::ZERO, &payload)
            .expect("no go-back continuation");
        assert!(
            matches!(
                second,
                TxFrame::I {
                    seq: 1,
                    final_bit: false,
                    ..
                }
            ),
            "a later retransmission also carried F=1: {second:?}"
        );
    }

    #[test]
    fn srej_without_poll_does_not_acknowledge() {
        // §8.6.1.4: an SREJ with P=0 does not acknowledge I-frames; its ReqSeq
        // only names the frame to resend (RECV: `PassToTxFbit`).
        let mut channel = channel_with_five_unacked();
        let mut sdu = Vec::<u8, 1024>::new();

        let result = receive(
            &mut channel,
            &mut sdu,
            s_frame_with_req(Supervisory::Srej, 1, false),
            &[],
            true,
        );

        assert!(!result.fatal);
        assert!(!result.tx_complete, "SREJ(P=0) acknowledged the SDU");
        assert_eq!(channel.base_seq, 0, "SREJ(P=0) advanced ExpectedAckSeq");
        assert_eq!(channel.unacked, 5, "SREJ(P=0) freed outstanding frames");
        assert_eq!(channel.seg_base, 0);
        assert_eq!(channel.tx_counts[0], 1, "a retry counter was cleared");
        assert_eq!(channel.counters().sequence_errors, 0);
        // The named frame is still selected for selective retransmission.
        assert_eq!(channel.selective, Some(1));

        let payload = [0xaau8; 38];
        let frame = channel
            .next_frame(Instant::ZERO, &payload)
            .expect("no selective retransmission");
        assert!(matches!(frame, TxFrame::I { seq: 1, .. }));
        assert_eq!(channel.counters().retransmissions, 1);
        assert_eq!(channel.tx_counts[1], 2);
        assert_eq!(channel.send_seq, 5, "a P=0 retransmission advanced SendSeq");
    }

    #[test]
    fn srej_with_poll_acknowledges() {
        // §8.6.1.4: with P=1 the I-frames up to ReqSeq-1 are acknowledged.
        let mut channel = channel_with_five_unacked();
        let mut sdu = Vec::<u8, 1024>::new();

        let result = receive(
            &mut channel,
            &mut sdu,
            s_frame_with_req(Supervisory::Srej, 1, true),
            &[],
            true,
        );

        assert!(!result.fatal);
        assert_eq!(
            channel.base_seq, 1,
            "SREJ(P=1) did not acknowledge ReqSeq-1"
        );
        assert_eq!(channel.unacked, 4);
        assert_eq!(channel.seg_base, 1);
        assert_eq!(
            channel.tx_counts[0], 0,
            "an acknowledged retry counter survived"
        );
        assert_eq!(channel.selective, Some(1));
        assert!(
            !channel.pending_ack,
            "the poll must be answered by the retransmitted I-frame"
        );
        assert!(channel.respond_poll, "the F=1 response was not kept");

        // §8.6.5.6 `Retransmit-Requested-I-frame`: the retransmitted I-frame
        // carries F=1 and no separate RR is sent first.
        let frame = channel
            .next_frame(Instant::ZERO, &[0xaa; 38])
            .expect("no selective retransmission");
        assert!(
            matches!(
                frame,
                TxFrame::I {
                    seq: 1,
                    final_bit: true,
                    ..
                }
            ),
            "the retransmitted I-frame did not carry F=1: {frame:?}"
        );
    }

    #[test]
    fn rnr_pauses_without_rewinding_send_seq() {
        // §8.6.5.9: RNR sets RemoteBusy and stops the Retransmission Timer
        // without rewinding SendSeq; the busy-clear RR restarts the timer and
        // resumes pending I-frames without a go-back retransmission burst.
        let mut channel = channel_with_five_unacked();
        let payload = [0xaau8; 38];
        let mut sdu = Vec::<u8, 1024>::new();
        assert!(channel.retransmission_deadline.is_some());

        let result = receive(
            &mut channel,
            &mut sdu,
            s_frame_with_req(Supervisory::Rnr, 0, false),
            &[],
            true,
        );
        assert!(!result.fatal);
        assert!(channel.remote_busy);
        assert_eq!(channel.send_seq, 5, "RNR rewound SendSeq");
        assert_eq!(channel.send_seq, channel.next_seq);
        assert!(
            channel.retransmission_deadline.is_none(),
            "RNR did not stop the Retransmission Timer"
        );
        assert!(
            channel.next_frame(Instant::ZERO, &payload).is_none(),
            "an I-frame was sent while the remote was busy"
        );

        let result = receive(
            &mut channel,
            &mut sdu,
            s_frame_with_req(Supervisory::Rr, 0, false),
            &[],
            true,
        );
        assert!(!result.fatal);
        assert!(!channel.remote_busy);
        assert_eq!(channel.send_seq, 5, "busy-clear rewound SendSeq");
        assert!(
            channel.retransmission_deadline.is_some(),
            "the busy-clear RR did not restart the Retransmission Timer"
        );
        assert!(
            channel.next_frame(Instant::ZERO, &payload).is_none(),
            "busy-clear triggered a go-back retransmission burst"
        );
        assert_eq!(channel.counters().retransmissions, 0);
    }

    #[test]
    fn supervisory_frame_with_poll_and_final_is_ignored() {
        // §8.6.5.4: an S-frame with both P and F set must be ignored. Its
        // ReqSeq must not acknowledge data and its supervisory function must
        // not change the busy state.
        let mut channel = channel_with_five_unacked();
        let mut sdu = Vec::<u8, 1024>::new();

        let result = receive(
            &mut channel,
            &mut sdu,
            Control::S {
                function: Supervisory::Rnr,
                req_seq: 1,
                poll: true,
                final_bit: true,
            },
            &[],
            true,
        );

        assert!(
            !result.fatal,
            "a P=1/F=1 S-frame must not close the channel"
        );
        assert!(!result.tx_complete);
        assert_eq!(channel.base_seq, 0, "a P=1/F=1 S-frame acknowledged data");
        assert_eq!(channel.unacked, 5, "a P=1/F=1 S-frame freed frames");
        assert!(!channel.remote_busy, "a P=1/F=1 RNR changed the busy state");
        assert!(!channel.pending_ack, "a P=1/F=1 S-frame queued a response");
        assert!(!channel.respond_poll);
        assert_eq!(channel.counters().sequence_errors, 1);
    }

    #[test]
    fn srej_without_poll_still_validates_req_seq() {
        // The P=0 path does not acknowledge, but a ReqSeq that names no sent
        // frame is still a §8.6.5.9 `With-Invalid-ReqSeq` protocol error.
        let mut channel = channel_with_five_unacked();
        let mut sdu = Vec::<u8, 1024>::new();

        let result = receive(
            &mut channel,
            &mut sdu,
            s_frame_with_req(Supervisory::Srej, 40, false),
            &[],
            true,
        );

        assert!(result.fatal, "an out-of-window SREJ ReqSeq must close");
        assert_eq!(channel.counters().invalid_req_seq, 1);
        assert_eq!(channel.base_seq, 0, "the invalid SREJ moved ExpectedAckSeq");
        assert_eq!(channel.unacked, 5);
    }

    #[test]
    fn rej_and_srej_req_seq_must_be_below_next_tx_seq() {
        // §8.6.5.5 With-Invalid-ReqSeq-Retrans: for REJ/SREJ the valid range is
        // ExpectedAckSeq ≤ ReqSeq < NextTxSeq. ReqSeq == NextTxSeq names no
        // frame to retransmit and must close the channel.
        for (function, poll) in [
            (Supervisory::Rej, false),
            (Supervisory::Srej, false),
            (Supervisory::Srej, true),
        ] {
            let mut channel = channel_with_five_unacked();
            assert_eq!(channel.next_seq, 5);
            let mut sdu = Vec::<u8, 1024>::new();

            let result = receive(
                &mut channel,
                &mut sdu,
                s_frame_with_req(function, 5, poll),
                &[],
                true,
            );

            assert!(
                result.fatal,
                "{function:?} with ReqSeq == NextTxSeq must close"
            );
            assert_eq!(channel.counters().invalid_req_seq, 1);
            assert_eq!(channel.base_seq, 0);
            assert_eq!(channel.unacked, 5);
            assert_eq!(channel.selective, None);
        }
    }

    #[test]
    fn acknowledgement_after_srej_without_poll_advances_normally() {
        // A P=0 SREJ leaves the acknowledgement point alone, so a later RR
        // (or SREJ(P=1)) acknowledges the whole range as usual.
        let mut channel = channel_with_five_unacked();
        let mut sdu = Vec::<u8, 1024>::new();

        receive(
            &mut channel,
            &mut sdu,
            s_frame_with_req(Supervisory::Srej, 1, false),
            &[],
            true,
        );
        assert_eq!(channel.base_seq, 0);
        assert_eq!(channel.unacked, 5);

        let result = receive(
            &mut channel,
            &mut sdu,
            s_frame_with_req(Supervisory::Rr, 3, false),
            &[],
            true,
        );
        assert!(!result.fatal);
        assert_eq!(channel.base_seq, 3, "the later RR was not processed");
        assert_eq!(channel.unacked, 2);
        assert_eq!(channel.tx_counts[0], 0);
        assert_eq!(channel.tx_counts[2], 0);
        assert_eq!(
            channel.selective, None,
            "a stale selection survived the ACK"
        );

        let result = receive(
            &mut channel,
            &mut sdu,
            s_frame_with_req(Supervisory::Rr, 5, false),
            &[],
            true,
        );
        assert!(
            result.tx_complete,
            "the SDU was not acknowledged once covered"
        );
        assert!(!channel.tx_active());
    }

    #[test]
    fn poll_while_local_busy_is_answered_with_rnr() {
        // §8.6.5.6 `Send IorRRorRNR(F=1)`: an RNR must answer the poll while
        // LocalBusy is TRUE.
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &ErtmParams::new(),
            &ErtmParams::new(),
        );
        let mut sdu = Vec::<u8, 1024>::new();

        let delivered = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 0),
            &[0x22],
            true,
        );
        assert!(delivered.data);

        // The peer polls before the application has pulled the SDU.
        let result = receive_with_state(
            &mut channel,
            &mut sdu,
            DEFAULT_MTU,
            true,
            s_frame_with_req(Supervisory::Rr, 0, true),
            &[],
            true,
        );
        assert!(!result.fatal);
        assert!(
            channel.local_busy,
            "the unconsumed SDU did not make the receiver busy"
        );

        let frame = channel
            .next_frame(Instant::ZERO, &[])
            .expect("no poll answer");
        match frame {
            TxFrame::S {
                function,
                poll,
                final_bit,
                ..
            } => {
                assert_eq!(function, Supervisory::Rnr);
                assert!(!poll);
                assert!(final_bit, "the answer did not carry F=1");
            }
            other => panic!("unexpected frame {other:?}"),
        }
        assert!(channel.rnr_sent, "RNRsent was not recorded");
    }

    #[test]
    fn out_of_order_iframe_while_local_busy_does_not_srej() {
        // §8.6.5.9 RECV: with LocalBusy = TRUE an unexpected I-frame is only
        // passed to the transmitter; no SREJ is requested.
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &ErtmParams::new(),
            &ErtmParams::new(),
        );
        let mut sdu = Vec::<u8, 1024>::new();

        let delivered = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 0),
            &[0x22],
            true,
        );
        assert!(delivered.data);
        // Flush the plain RR that acknowledges the delivered SDU.
        let ack = channel.next_frame(Instant::ZERO, &[]).expect("no ack");
        assert!(matches!(
            ack,
            TxFrame::S {
                function: Supervisory::Rr,
                ..
            }
        ));

        // TxSeq 2 is inside the receive window but ahead of ExpectedTxSeq (1).
        let result = receive_with_state(
            &mut channel,
            &mut sdu,
            DEFAULT_MTU,
            true,
            i_frame(Sar::Complete, 2),
            &[0x33],
            true,
        );
        assert!(!result.fatal);
        assert!(!result.data);
        assert!(channel.local_busy, "the busy condition was not detected");
        assert_eq!(
            channel.rx_expected, 1,
            "the busy frame advanced ExpectedTxSeq"
        );
        assert_eq!(
            channel.next_srej_offset(),
            None,
            "an SREJ was queued while busy"
        );
        assert_eq!(channel.rx_missing, 0, "a gap was recorded while busy");
        assert!(
            channel.next_frame(Instant::ZERO, &[]).is_none(),
            "a supervisory frame was sent while busy"
        );
    }

    #[test]
    fn out_of_order_window_requests_every_gap_in_one_pass() {
        // Frames 0 and 1 never arrive; frames 2 and 4 do. The receiver must
        // request each of 0, 1, and 3 once, instead of only the head gap.
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &ErtmParams::new(),
            &ErtmParams::new(),
        );
        let mut sdu = Vec::<u8, 1024>::new();

        receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 2),
            &[0x22],
            true,
        );
        receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 4),
            &[0x44],
            true,
        );

        let mut srejs = Vec::<u8, 8>::new();
        while let Some(req_seq) = next_srej(&mut channel) {
            srejs.push(req_seq).unwrap();
        }
        assert_eq!(
            srejs.as_slice(),
            &[0, 1, 3],
            "each gap must be requested once"
        );
        assert_eq!(channel.counters().srej_sent, 3);
        assert_eq!(channel.counters().sframes_sent, 3);
        assert_eq!(channel.counters().iframes_received, 2);
    }

    #[test]
    fn frame_counters_track_traffic_and_peak_window() {
        // Five I-frames are outstanding together, so the peak UnackedFrames
        // gauge matches the transmit sequence span.
        let mut channel = channel_with_five_unacked();
        let counters = channel.counters();
        assert_eq!(counters.iframes_sent, 5);
        assert_eq!(counters.max_unacked_frames, 5);

        // A complete I-frame from the peer counts in the receive direction.
        let mut sdu = Vec::<u8, 1024>::new();
        let result = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 0),
            &[0x11, 0x22],
            true,
        );
        assert!(result.data);
        assert_eq!(channel.counters().iframes_received, 1);

        // The in-order I-frame owes an acknowledgement, sent as an RR.
        let frame = channel
            .next_frame(Instant::ZERO, &[0xaa; 38])
            .expect("no acknowledgement");
        assert!(matches!(
            frame,
            TxFrame::S {
                function: Supervisory::Rr,
                ..
            }
        ));
        let counters = channel.counters();
        assert_eq!(counters.sframes_sent, 1);
        assert_eq!(counters.rr_sent, 1);
        assert_eq!(counters.srej_sent, 0);
        assert_eq!(counters.sframes_received, 0);
    }

    #[test]
    fn late_out_of_order_frame_fills_its_gap_without_a_new_srej() {
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &ErtmParams::new(),
            &ErtmParams::new(),
        );
        let mut sdu = Vec::<u8, 1024>::new();

        // Frame 2 arrives first, so 0 and 1 are requested.
        receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 2),
            &[0x22],
            true,
        );
        assert_eq!(next_srej(&mut channel), Some(0));
        assert_eq!(next_srej(&mut channel), Some(1));
        assert_eq!(next_srej(&mut channel), None);

        // The late frame 1 fills its gap. While it is still ahead of
        // ExpectedTxSeq it must not be requested again.
        receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 1),
            &[0x11],
            true,
        );
        assert_eq!(
            next_srej(&mut channel),
            None,
            "the late frame was requested again"
        );
    }

    #[test]
    fn out_of_order_gaps_wrap_at_sixty_four() {
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &ErtmParams::new(),
            &ErtmParams::new(),
        );
        let mut sdu = Vec::<u8, 1024>::new();

        // Advance ExpectedTxSeq to 63, then flush the queued acknowledgements.
        for seq in 0..63u8 {
            let result = receive(
                &mut channel,
                &mut sdu,
                i_frame(Sar::Complete, seq),
                &[],
                true,
            );
            assert!(result.data);
        }
        assert_eq!(channel.rx_expected, 63);
        while channel.next_frame(Instant::ZERO, &[]).is_some() {}

        // TxSeq 1 is two frames ahead of 63 across the wrap, so the gaps are
        // 63 and 0.
        receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 1),
            &[0x11],
            true,
        );
        assert_eq!(next_srej(&mut channel), Some(63));
        assert_eq!(next_srej(&mut channel), Some(0));
        assert_eq!(next_srej(&mut channel), None);

        // Deliver the wrapped frame 63 and the already-seen frame 0 in order;
        // ExpectedTxSeq reaches 1, which must be requested next.
        let result = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 63),
            &[],
            true,
        );
        assert!(result.data);
        let result = receive(&mut channel, &mut sdu, i_frame(Sar::Complete, 0), &[], true);
        assert!(result.data);
        assert_eq!(channel.rx_expected, 1);
        assert_eq!(
            next_srej(&mut channel),
            Some(1),
            "the wrapped gap was not tracked"
        );
    }

    #[test]
    fn busy_clear_after_rnr_sends_rr_poll_and_waits_for_final() {
        // §8.6.5.7 XMIT, `Local-Busy-Clear` with RNRsent = TRUE.
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &ErtmParams::new(),
            &ErtmParams::new(),
        );
        let mut sdu = Vec::<u8, 1024>::new();

        let delivered = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 0),
            &[0x22],
            true,
        );
        assert!(delivered.data);
        // Poll while the application still owns the SDU: the answer is an RNR,
        // which records RNRsent.
        let result = receive_with_state(
            &mut channel,
            &mut sdu,
            DEFAULT_MTU,
            true,
            s_frame_with_req(Supervisory::Rr, 0, true),
            &[],
            true,
        );
        assert!(!result.fatal);
        let answer = channel.next_frame(Instant::ZERO, &[]).expect("no answer");
        assert!(matches!(
            answer,
            TxFrame::S {
                function: Supervisory::Rnr,
                final_bit: true,
                ..
            }
        ));
        assert!(channel.rnr_sent);

        channel.rx_consumed();
        assert!(!channel.local_busy);
        assert!(!channel.rnr_sent);
        assert!(channel.busy_clear_poll);

        let poll = channel
            .next_frame(Instant::ZERO, &[])
            .expect("no busy-clear poll");
        match poll {
            TxFrame::S {
                function,
                poll,
                final_bit,
                ..
            } => {
                assert_eq!(function, Supervisory::Rr);
                assert!(poll, "the busy-clear frame did not carry P=1");
                assert!(!final_bit);
            }
            other => panic!("unexpected frame {other:?}"),
        }
        assert!(channel.wait_f, "the channel did not enter WAIT_F");
        assert_eq!(channel.retry_count, 1);
        let (_, monitor_timeout) = channel.timeouts();
        assert_eq!(
            channel.monitor_deadline,
            Some(Instant::ZERO.wrapping_add(monitor_timeout))
        );
        assert_eq!(channel.retransmission_deadline, None);

        // The peer's F=1 answer ends WAIT_F and stops the Monitor Timer.
        let result = receive_with_state(
            &mut channel,
            &mut sdu,
            DEFAULT_MTU,
            false,
            Control::S {
                function: Supervisory::Rr,
                req_seq: 0,
                poll: false,
                final_bit: true,
            },
            &[],
            true,
        );
        assert!(!result.fatal);
        assert!(!channel.wait_f);
        assert_eq!(channel.monitor_deadline, None);
    }

    #[test]
    fn busy_clear_without_rnr_sends_a_plain_rr() {
        // §8.6.5.7 XMIT, `Local-Busy-Clear` with RNRsent = FALSE.
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &ErtmParams::new(),
            &ErtmParams::new(),
        );
        let mut sdu = Vec::<u8, 1024>::new();

        let delivered = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 0),
            &[0x22],
            true,
        );
        assert!(delivered.data);
        // Consume before any busy condition was detected: the peer was never
        // told we were busy, so a plain RR (F=0) is enough and WAIT_F must not
        // start.
        channel.rx_consumed();
        assert!(!channel.local_busy);

        let frame = channel.next_frame(Instant::ZERO, &[]).expect("no ack");
        match frame {
            TxFrame::S {
                function,
                poll,
                final_bit,
                ..
            } => {
                assert_eq!(function, Supervisory::Rr);
                assert!(!poll);
                assert!(!final_bit);
            }
            other => panic!("unexpected frame {other:?}"),
        }
        assert!(!channel.wait_f);
        assert_eq!(channel.monitor_deadline, None);
    }

    #[test]
    fn streaming_sends_every_segment_without_waiting_for_acks() {
        let mut local = SegmentedParams::new();
        local.mps = 8;
        let mut remote = SegmentedParams::new();
        remote.mps = 8;
        let mut channel = SegmentedChannel::new_streaming(&local, &remote);
        let payload = [0x44u8; 20];

        channel.start_sdu(payload.len()).unwrap();
        assert_eq!(channel.seg_count, 3);

        // Start, Continue, End, all with ReqSeq = 0 and F = 0 (§8.7.1).
        for (index, expected_sar) in [Sar::Start, Sar::Continue, Sar::End].iter().enumerate() {
            let frame = channel
                .next_frame(Instant::ZERO, &payload)
                .expect("missing I-frame");
            match frame {
                TxFrame::I {
                    seq,
                    req_seq,
                    sar,
                    final_bit,
                    ..
                } => {
                    assert_eq!(seq, index as u8);
                    assert_eq!(req_seq, 0);
                    assert_eq!(sar, *expected_sar);
                    assert!(!final_bit);
                }
                other => panic!("unexpected frame {other:?}"),
            }
            // No acknowledgement is required before the next segment.
            assert!(!channel.stalled());
            let last = index == 2;
            assert_eq!(channel.has_tx(), !last);
            assert_eq!(channel.frame_complete(), last);
        }

        assert!(!channel.tx_active());
        assert_eq!(channel.next_deadline(), None);
        assert_eq!(channel.handle_timeout(Instant::ZERO), TimeoutOutcome::None);

        // Sequence numbers continue across SDUs; there is no reset to zero.
        channel.start_sdu(payload.len()).unwrap();
        let next = channel
            .next_frame(Instant::ZERO, &payload)
            .expect("missing I-frame");
        assert!(matches!(next, TxFrame::I { seq: 3, .. }));
    }

    #[test]
    fn streaming_receive_delivers_in_order_and_resynchronises_after_a_gap() {
        let mut local = SegmentedParams::new();
        local.mps = 8;
        let remote = SegmentedParams::new();
        let mut channel = SegmentedChannel::new_streaming(&local, &remote);
        let mut sdu = Vec::<u8, 1024>::new();

        let first = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 0),
            b"abc",
            true,
        );
        assert!(first.data);
        assert!(!first.fatal);
        assert_eq!(sdu.as_slice(), b"abc");

        // Frames 1 and 2 are lost; frame 3 is still delivered and the stream
        // continues from there (§8.7.2).
        sdu.clear();
        let skipped = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 3),
            b"def",
            true,
        );
        assert!(skipped.data);
        assert!(!skipped.fatal);
        assert_eq!(sdu.as_slice(), b"def");
        assert_eq!(channel.counters().iframes_received, 2);
        assert_eq!(channel.counters().sequence_errors, 0);
    }

    #[test]
    fn streaming_receive_ignores_supervisory_frames() {
        let local = SegmentedParams::new();
        let remote = SegmentedParams::new();
        let mut channel = SegmentedChannel::new_streaming(&local, &remote);
        let mut sdu = Vec::<u8, 1024>::new();

        let result = receive(
            &mut channel,
            &mut sdu,
            s_frame_with_req(Supervisory::Rr, 0, true),
            &[],
            true,
        );
        assert!(!result.fatal);
        assert!(!result.data);
        assert_eq!(channel.counters().sframes_received, 1);
        // No acknowledgement or poll is generated in response.
        assert!(!channel.has_tx());
    }

    #[test]
    fn streaming_mid_sdu_gap_abandons_the_partial_sdu() {
        let mut local = SegmentedParams::new();
        local.mps = 8;
        let remote = SegmentedParams::new();
        let mut channel = SegmentedChannel::new_streaming(&local, &remote);
        let mut sdu = Vec::<u8, 1024>::new();

        let mut start = Vec::<u8, 10>::new();
        start.extend_from_slice(&20u16.to_le_bytes()).unwrap();
        start.extend_from_slice(&[0x01; 8]).unwrap();
        let first = receive(&mut channel, &mut sdu, i_frame(Sar::Start, 0), &start, true);
        assert!(!first.data);
        assert_eq!(sdu.len(), 8);

        // Frame 1 is lost. The surviving Continue and End must not be spliced
        // onto the partial SDU even though their lengths could add up to the
        // declared SDU length.
        let gap = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Continue, 2),
            &[0x02; 8],
            true,
        );
        assert!(!gap.data);
        assert!(!gap.fatal);
        let end = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::End, 3),
            &[0x03; 4],
            true,
        );
        assert!(!end.data);
        assert!(!end.fatal);
        assert!(sdu.is_empty(), "the partial SDU must be abandoned");

        // The next Complete resynchronises and is delivered.
        let complete = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 4),
            b"ok",
            true,
        );
        assert!(complete.data);
        assert_eq!(sdu.as_slice(), b"ok");
    }

    #[test]
    fn streaming_missing_start_drops_continuation_and_resyncs_on_complete() {
        let mut local = SegmentedParams::new();
        local.mps = 8;
        let remote = SegmentedParams::new();
        let mut channel = SegmentedChannel::new_streaming(&local, &remote);
        let mut sdu = Vec::<u8, 1024>::new();

        // Start of a 20-octet SDU.
        let mut start = Vec::<u8, 10>::new();
        start.extend_from_slice(&20u16.to_le_bytes()).unwrap();
        start.extend_from_slice(&[0x01; 8]).unwrap();
        let first = receive(&mut channel, &mut sdu, i_frame(Sar::Start, 0), &start, true);
        assert!(!first.data);
        assert!(!first.fatal);
        assert_eq!(sdu.len(), 8);

        // The next frame is lost; the End no longer matches the partial SDU
        // and is dropped without closing the channel.
        let end = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::End, 2),
            &[0x02; 4],
            true,
        );
        assert!(!end.data);
        assert!(!end.fatal);

        // A later Complete resynchronises the stream.
        let complete = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 3),
            b"xyz",
            true,
        );
        assert!(complete.data);
        assert_eq!(sdu.as_slice(), b"xyz");
    }

    #[test]
    fn bad_fcs_after_delivery_preserves_the_delivered_sdu() {
        // §3.3.7 step 2: an FCS error must be ignored without altering the
        // buffered receive SDU or reassembly state.
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &ErtmParams::new(),
            &ErtmParams::new(),
        );
        let mut sdu = Vec::<u8, 1024>::new();

        let delivered = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 0),
            &[0x11, 0x22, 0x33],
            true,
        );
        assert!(delivered.data);
        assert_eq!(sdu.as_slice(), &[0x11, 0x22, 0x33]);

        let corrupt = receive_corrupt_fcs(
            &mut channel,
            &mut sdu,
            i_frame_with_req(Sar::Complete, 0, 1),
            &[0x44, 0x55],
        );
        assert!(!corrupt.data);
        assert!(!corrupt.fatal);
        assert_eq!(
            sdu.as_slice(),
            &[0x11, 0x22, 0x33],
            "a bad-FCS PDU erased the delivered SDU"
        );
        assert_eq!(channel.rx_sdu_len, 0);
        assert_eq!(channel.rx_sdu_expected, None);
        assert_eq!(channel.counters().fcs_errors, 1);

        let retry = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 1),
            &[0x44, 0x55],
            true,
        );
        assert!(retry.data);
        assert_eq!(sdu.as_slice(), &[0x44, 0x55]);
    }

    #[test]
    fn bad_fcs_during_reassembly_preserves_the_partial_sdu() {
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &ErtmParams::new(),
            &ErtmParams::new(),
        );
        let mut sdu = Vec::<u8, 1024>::new();

        let mut start = Vec::<u8, 8>::new();
        start.extend_from_slice(&10u16.to_le_bytes()).unwrap();
        start.extend_from_slice(&[1, 2, 3, 4]).unwrap();
        let first = receive(&mut channel, &mut sdu, i_frame(Sar::Start, 0), &start, true);
        assert!(!first.fatal);
        assert_eq!(sdu.as_slice(), &[1, 2, 3, 4]);

        // A corrupted Continue and a corrupted second Start must both be
        // ignored without touching the in-progress reassembly.
        let corrupt_continue =
            receive_corrupt_fcs(&mut channel, &mut sdu, i_frame(Sar::Continue, 1), &[5, 6]);
        assert!(!corrupt_continue.fatal);
        assert_eq!(sdu.as_slice(), &[1, 2, 3, 4]);
        assert_eq!(channel.rx_sdu_len, 4);
        assert_eq!(channel.rx_sdu_expected, Some(10));

        let corrupt_start = receive_corrupt_fcs(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Start, 1),
            &[10, 0, 9, 9],
        );
        assert!(!corrupt_start.fatal);
        assert_eq!(sdu.as_slice(), &[1, 2, 3, 4]);
        assert_eq!(channel.rx_sdu_len, 4);
        assert_eq!(channel.rx_sdu_expected, Some(10));

        let continue_frame = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Continue, 1),
            &[5, 6],
            true,
        );
        assert!(!continue_frame.fatal);
        let end = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::End, 2),
            &[7, 8, 9, 0],
            true,
        );
        assert!(end.data);
        assert_eq!(sdu.as_slice(), &[1, 2, 3, 4, 5, 6, 7, 8, 9, 0]);
    }

    #[test]
    fn streaming_bad_fcs_preserves_delivered_and_partial_sdu() {
        let local = SegmentedParams::new();
        let remote = SegmentedParams::new();
        let mut channel = SegmentedChannel::new_streaming(&local, &remote);
        let mut sdu = Vec::<u8, 1024>::new();

        let delivered = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 0),
            b"old",
            true,
        );
        assert!(delivered.data);
        assert_eq!(sdu.as_slice(), b"old");
        assert_eq!(channel.rx_expected, 1);

        let corrupt =
            receive_corrupt_fcs(&mut channel, &mut sdu, i_frame(Sar::Complete, 1), b"new");
        assert!(!corrupt.data);
        assert!(!corrupt.fatal);
        assert_eq!(sdu.as_slice(), b"old");
        assert_eq!(channel.rx_expected, 1);
        assert_eq!(channel.rx_sdu_expected, None);

        let mut start = Vec::<u8, 8>::new();
        start.extend_from_slice(&8u16.to_le_bytes()).unwrap();
        start.extend_from_slice(&[1, 2, 3, 4]).unwrap();
        let partial = receive(&mut channel, &mut sdu, i_frame(Sar::Start, 1), &start, true);
        assert!(!partial.fatal);
        assert_eq!(sdu.as_slice(), &[1, 2, 3, 4]);
        assert_eq!(channel.rx_expected, 2);

        let corrupt_start = receive_corrupt_fcs(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Start, 2),
            &[8, 0, 9, 9],
        );
        assert!(!corrupt_start.fatal);
        assert_eq!(sdu.as_slice(), &[1, 2, 3, 4]);
        assert_eq!(channel.rx_sdu_len, 4);
        assert_eq!(channel.rx_sdu_expected, Some(8));
        assert_eq!(channel.rx_expected, 2);
    }

    #[test]
    fn streaming_invalid_sar_and_shape_frames_are_fatal() {
        let mut local = SegmentedParams::new();
        local.mps = 8;
        let remote = SegmentedParams::new();
        let mut sdu = Vec::<u8, 1024>::new();

        // Continue in the expected sequence without an active Start.
        let mut channel = SegmentedChannel::new_streaming(&local, &remote);
        let result = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Continue, 0),
            &[1, 2],
            true,
        );
        assert!(result.fatal, "stray in-sequence Continue must close");
        assert_eq!(channel.counters().framing_errors, 1);

        // End in the expected sequence without an active Start.
        let mut channel = SegmentedChannel::new_streaming(&local, &remote);
        let result = receive(&mut channel, &mut sdu, i_frame(Sar::End, 0), &[1, 2], true);
        assert!(result.fatal, "stray in-sequence End must close");
        assert_eq!(channel.counters().framing_errors, 1);

        // A second in-sequence Start while an SDU is being reassembled.
        let mut channel = SegmentedChannel::new_streaming(&local, &remote);
        let mut start = Vec::<u8, 10>::new();
        start.extend_from_slice(&16u16.to_le_bytes()).unwrap();
        start.extend_from_slice(&[0x01; 4]).unwrap();
        let first = receive(&mut channel, &mut sdu, i_frame(Sar::Start, 0), &start, true);
        assert!(!first.fatal);
        let result = receive(&mut channel, &mut sdu, i_frame(Sar::Start, 1), &start, true);
        assert!(
            result.fatal,
            "in-sequence Start during reassembly must close"
        );
        assert_eq!(channel.counters().framing_errors, 1);

        // An MPS violation is invalid for an out-of-sequence frame too.
        let mut channel = SegmentedChannel::new_streaming(&local, &remote);
        let result = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 5),
            &[0xaa; 9],
            true,
        );
        assert!(result.fatal, "MPS violation must close");
        assert_eq!(channel.counters().framing_errors, 1);

        // An S-frame carrying an information field violates §3.3.7 step 3c.
        let mut channel = SegmentedChannel::new_streaming(&local, &remote);
        let result = receive(
            &mut channel,
            &mut sdu,
            s_frame(Supervisory::Rr),
            &[0x00],
            true,
        );
        assert!(result.fatal, "S-frame with payload must close");
        assert_eq!(channel.counters().framing_errors, 1);

        // An out-of-sequence Start with an out-of-range SDU Length is a
        // step-4 check that only applies in sequence; as a gap it resyncs.
        let mut channel = SegmentedChannel::new_streaming(&local, &remote);
        let mut bad_start = Vec::<u8, 8>::new();
        bad_start
            .extend_from_slice(&1_000u16.to_le_bytes())
            .unwrap();
        bad_start.extend_from_slice(&[1, 2]).unwrap();
        let result = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Start, 2),
            &bad_start,
            true,
        );
        assert!(!result.fatal);
        assert!(!result.data);
        assert_eq!(channel.rx_expected, 3);
    }

    #[test]
    fn srej_without_poll_does_not_advance_rx_buffer_seq() {
        // §8.6.1.4: an SREJ(P=0) does not acknowledge I-frames, so building one
        // must not move BufferSeq to the missing frame's TxSeq.
        let mut channel = SegmentedChannel::new_ertm(
            &SegmentedParams::new(),
            &SegmentedParams::new(),
            &ErtmParams::new(),
            &ErtmParams::new(),
        );
        let mut sdu = Vec::<u8, 1024>::new();

        let first = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 0),
            &[0x00],
            true,
        );
        assert!(first.data);
        assert_eq!(channel.rx_expected, 1);
        assert_eq!(channel.rx_buffer_seq, 0);

        // Frame 2 arrives out of order; frame 1 must be selectively rejected.
        let ahead = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 2),
            &[0x22],
            true,
        );
        assert!(!ahead.fatal);
        let frame = channel
            .next_frame(Instant::ZERO, &[])
            .expect("no SREJ emitted");
        match frame {
            TxFrame::S {
                function: Supervisory::Srej,
                req_seq,
                poll,
                ..
            } => {
                assert_eq!(req_seq, 1);
                assert!(!poll);
            }
            other => panic!("unexpected frame {other:?}"),
        }
        assert_eq!(
            channel.rx_buffer_seq, 0,
            "SREJ(P=0) advanced the acknowledgement anchor"
        );

        // The original frame is a duplicate, not an invalid-TxSeq close.
        let duplicate = receive(
            &mut channel,
            &mut sdu,
            i_frame(Sar::Complete, 0),
            &[0x00],
            true,
        );
        assert!(!duplicate.fatal);
        assert!(!duplicate.data);
        assert_eq!(channel.counters().invalid_tx_seq, 0);
    }

    #[test]
    fn retransmission_timeout_polls_before_closing_at_max_transmit() {
        // §8.6.5.7: RetransTimer-Expires sends RR(P=1) and enters WAIT_F even
        // when MaxTransmit is already reached; the peer may have received the
        // I-frames and only the acknowledgement was lost.
        let (mut channel, payload) = channel_with_max_transmit(1);
        let mut sdu = Vec::<u8, 1024>::new();
        let expired = Instant::ZERO.wrapping_add(Duration::from_millis(2_500));

        assert_eq!(
            channel.handle_timeout(expired),
            TimeoutOutcome::Retransmit,
            "RetransTimer expiry must send a poll, not close"
        );
        assert_eq!(channel.counters().max_transmit_exceeded, 0);
        assert!(channel.wait_f);

        let poll = channel
            .next_frame(expired, &payload)
            .expect("no poll emitted");
        assert!(matches!(
            poll,
            TxFrame::S {
                function: Supervisory::Rr,
                poll: true,
                ..
            }
        ));

        // The peer received every I-frame and answers with RR(F=1).
        let answer = receive(
            &mut channel,
            &mut sdu,
            Control::S {
                function: Supervisory::Rr,
                req_seq: 5,
                poll: false,
                final_bit: true,
            },
            &[],
            true,
        );
        assert!(!answer.fatal);
        assert!(answer.tx_complete);
        assert!(!channel.tx_active());
        assert_eq!(channel.counters().max_transmit_exceeded, 0);
    }

    #[test]
    fn a_poll_not_yet_sent_is_dropped_when_wait_f_ends() {
        let (mut channel, payload) = channel_with_max_transmit(5);
        let mut sdu = Vec::<u8, 1024>::new();
        let expired = Instant::ZERO.wrapping_add(Duration::from_millis(2_500));
        assert_eq!(channel.handle_timeout(expired), TimeoutOutcome::Retransmit);
        assert!(channel.wait_f);

        // No controller buffer is free, so the poll waits. Meanwhile an SREJ
        // for the oldest frame ends WAIT_F and stops the monitor timer.
        let srej = s_frame_with_req(Supervisory::Srej, 0, false);
        assert!(!receive(&mut channel, &mut sdu, srej, &[], true).fatal);
        assert!(!channel.wait_f);
        while let Some(frame) = channel.next_frame(expired, &payload) {
            assert!(
                !matches!(frame, TxFrame::S { poll: true, .. }),
                "a poll without a timer for its answer: {frame:?}"
            );
        }
        assert!(channel.next_deadline().is_some());
    }

    #[test]
    fn f1_go_back_retransmission_respects_max_transmit_range() {
        // §8.6.5.6 Retransmit-I-frames: every retransmitted I-frame's
        // RetryIframes[] counter must stay below MaxTransmit.
        let (mut channel, payload) = channel_with_max_transmit(2);
        let mut sdu = Vec::<u8, 1024>::new();

        // Retransmit sequence 1 once via SREJ(P=0), bringing its counter to the
        // MaxTransmit limit while the base frame's counter stays below it.
        let srej = receive(
            &mut channel,
            &mut sdu,
            s_frame_with_req(Supervisory::Srej, 1, false),
            &[],
            true,
        );
        assert!(!srej.fatal);
        let resent = channel
            .next_frame(Instant::ZERO, &payload)
            .expect("no selective retransmission");
        assert!(matches!(resent, TxFrame::I { seq: 1, .. }));
        assert_eq!(channel.tx_counts[1], 2);

        // RetransTimer expiry sends a poll; an F=1 response without an
        // acknowledgement triggers go-back retransmission, which must close.
        let expired = Instant::ZERO.wrapping_add(Duration::from_millis(2_500));
        assert_eq!(channel.handle_timeout(expired), TimeoutOutcome::Retransmit);
        let poll = channel
            .next_frame(expired, &payload)
            .expect("no poll emitted");
        assert!(matches!(poll, TxFrame::S { poll: true, .. }));

        let result = receive(
            &mut channel,
            &mut sdu,
            Control::S {
                function: Supervisory::Rr,
                req_seq: 0,
                poll: false,
                final_bit: true,
            },
            &[],
            true,
        );
        assert!(result.fatal, "go-back retransmission exceeded MaxTransmit");
        assert_eq!(channel.counters().max_transmit_exceeded, 1);
    }

    #[test]
    fn final_bit_without_outstanding_poll_is_ignored() {
        // §8.6.5.5 With-Valid-F-bit: F=1 is invalid while no poll is
        // outstanding, and the frame must be ignored before ReqSeq or payload.
        let mut channel = channel_with_five_unacked();
        let mut sdu = Vec::<u8, 1024>::new();
        assert!(!channel.wait_f);

        let result = receive(
            &mut channel,
            &mut sdu,
            Control::I {
                sar: Sar::Complete,
                req_seq: 2,
                tx_seq: 0,
                final_bit: true,
            },
            &[0xaa],
            true,
        );
        assert!(!result.fatal);
        assert!(!result.data);
        assert!(!result.tx_complete);
        assert!(sdu.is_empty());
        assert_eq!(channel.base_seq, 0);
        assert_eq!(channel.unacked, 5);
        assert_eq!(channel.counters().sequence_errors, 1);

        let result = receive(
            &mut channel,
            &mut sdu,
            Control::S {
                function: Supervisory::Rnr,
                req_seq: 2,
                poll: false,
                final_bit: true,
            },
            &[],
            true,
        );
        assert!(!result.fatal);
        assert_eq!(channel.base_seq, 0);
        assert!(!channel.remote_busy);
        assert!(!channel.pending_ack);
        assert!(!channel.respond_poll);
        assert_eq!(channel.counters().sequence_errors, 2);
    }

    #[test]
    fn start_sdu_preserves_outstanding_wait_f_and_monitor_timer() {
        // §8.6.1.5: at most one P=1 frame is outstanding; a new SDU cannot
        // clear WAIT_F or the Monitor Timer owned by an earlier poll.
        let (mut channel, payload) = channel_with_max_transmit(3);
        let mut sdu = Vec::<u8, 1024>::new();
        let expired = Instant::ZERO.wrapping_add(Duration::from_millis(2_500));

        assert_eq!(channel.handle_timeout(expired), TimeoutOutcome::Retransmit);
        let poll = channel
            .next_frame(expired, &payload)
            .expect("no poll emitted");
        assert!(matches!(poll, TxFrame::S { poll: true, .. }));
        assert!(channel.wait_f);
        assert_eq!(channel.retry_count, 1);
        let monitor = channel.monitor_deadline;
        assert!(monitor.is_some());

        // F=0 acknowledges every I-frame while the poll is still unanswered.
        let ack = receive(
            &mut channel,
            &mut sdu,
            Control::S {
                function: Supervisory::Rr,
                req_seq: 5,
                poll: false,
                final_bit: false,
            },
            &[],
            true,
        );
        assert!(!ack.fatal);
        assert!(ack.tx_complete);
        assert!(!channel.tx_active());
        assert!(channel.wait_f);
        assert_eq!(channel.monitor_deadline, monitor);

        channel.start_sdu(8).unwrap();
        assert!(channel.wait_f);
        assert_eq!(channel.monitor_deadline, monitor);
        assert_eq!(channel.retry_count, 1);
        assert!(
            channel.next_frame(Instant::ZERO, &[0xaa; 8]).is_none(),
            "a new I-frame was sent during WAIT_F"
        );

        let done = receive(
            &mut channel,
            &mut sdu,
            Control::S {
                function: Supervisory::Rr,
                req_seq: 5,
                poll: false,
                final_bit: true,
            },
            &[],
            true,
        );
        assert!(!done.fatal);
        assert!(!channel.wait_f);
        assert_eq!(channel.monitor_deadline, None);
        let next = channel
            .next_frame(Instant::ZERO, &[0xaa; 8])
            .expect("the new SDU did not start after WAIT_F cleared");
        assert!(matches!(next, TxFrame::I { seq: 5, .. }));
    }

    #[test]
    fn flush_retransmits_unacknowledged_frames_with_original_seq() {
        // §8.3.1.1: a retransmitted I-frame keeps its TxSeq; §8.6.2.1 permits
        // immediate error recovery after a known flush.
        let mut channel = channel_with_five_unacked();
        let payload = [0xaau8; 38];
        let outcome = channel.flush(Instant::ZERO);
        assert_eq!(outcome.lost, Some((0, 4)));
        assert!(!outcome.aborted);
        assert!(!outcome.fatal);
        assert!(channel.tx_active());
        assert_eq!(channel.base_seq, 0);
        assert_eq!(channel.unacked, 5);

        let mut seqs = Vec::<u8, 8>::new();
        for _ in 0..5 {
            let frame = channel
                .next_frame(Instant::ZERO, &payload)
                .expect("no retransmission after flush");
            match frame {
                TxFrame::I { seq, .. } => seqs.push(seq).unwrap(),
                other => panic!("unexpected frame {other:?}"),
            }
        }
        assert_eq!(&seqs[..], &[0, 1, 2, 3, 4]);
        assert_eq!(channel.next_seq, 5);
        assert_eq!(channel.send_seq, 5);

        // After a partial acknowledgement, only the unacknowledged range is
        // retransmitted, still with its original sequence numbers.
        let mut channel = channel_with_five_unacked();
        let payload = [0xaau8; 38];
        let mut sdu = Vec::<u8, 1024>::new();
        let ack = receive(
            &mut channel,
            &mut sdu,
            s_frame_with_req(Supervisory::Rr, 2, false),
            &[],
            true,
        );
        assert!(!ack.fatal);
        let outcome = channel.flush(Instant::ZERO);
        assert_eq!(outcome.lost, Some((2, 4)));
        assert!(!outcome.fatal);
        let mut seqs = Vec::<u8, 8>::new();
        for _ in 0..3 {
            let frame = channel
                .next_frame(Instant::ZERO, &payload)
                .expect("no retransmission after partial ack");
            match frame {
                TxFrame::I { seq, .. } => seqs.push(seq).unwrap(),
                other => panic!("unexpected frame {other:?}"),
            }
        }
        assert_eq!(&seqs[..], &[2, 3, 4]);
    }

    #[test]
    fn flush_closes_when_retransmission_exceeds_max_transmit() {
        let (mut channel, payload) = channel_with_max_transmit(2);
        let mut sdu = Vec::<u8, 1024>::new();
        let srej = receive(
            &mut channel,
            &mut sdu,
            s_frame_with_req(Supervisory::Srej, 1, false),
            &[],
            true,
        );
        assert!(!srej.fatal);
        let resent = channel
            .next_frame(Instant::ZERO, &payload)
            .expect("no selective retransmission");
        assert!(matches!(resent, TxFrame::I { seq: 1, .. }));

        let outcome = channel.flush(Instant::ZERO);
        assert_eq!(outcome.lost, Some((0, 4)));
        assert!(outcome.fatal);
        assert_eq!(channel.counters().max_transmit_exceeded, 1);
    }
}
