//! L2CAP signaling command encoding and decoding.
//!
//! A signaling PDU has the following layout:
//!
//! ```text
//! Command Code (1) | Identifier (1) | Length (2, little-endian) | Data
//! ```
//!
//! One PDU may contain several commands. [`CommandIter`] walks them while
//! enforcing the signaled length exactly.

use bt_core::collections::Vec;
use bt_core::wire::Reader;

use super::{ErtmParams, MIN_MTU, Psm, SegmentedParams};
use bt_core::error::Error;

/// The signaling PDU header length.
pub(crate) const HEADER_LEN: usize = 4;

/// The largest signaling PDU accepted or produced by the core.
pub(crate) const MAX_PDU: usize = 64;

/// The largest Configuration option list retained across Continuation fragments,
/// per channel.
///
/// §4.4/§4.5 let the total option list of a Configure Request/Response exceed the
/// receiver's `MTU_sig`: the Continuation flag exists precisely so a list that
/// does not fit in one signaling frame can be spread over several. The join is
/// therefore bounded by this dedicated per-channel budget, not by [`MAX_PDU`].
/// It holds every option this stack emits or decodes (MTU, flush timeout, QoS,
/// Retransmission and Flow Control, FCS) with room for unknown options a peer may
/// interleave.
pub(crate) const MAX_CONFIG_OPTIONS: usize = 128;

/// The largest negative Configure Response option list this stack builds.
///
/// It bounds the echoed unknown options (`MAX_CONFIG_OPTIONS`) plus the largest
/// fixed set of locally acceptable proposals (MTU, RFC/mode, FCS, QoS).
pub(crate) const MAX_CONFIG_RESPONSE_OPTIONS: usize = MAX_CONFIG_OPTIONS + 48;

/// Maximum option bytes one Configure Response command can carry.
///
/// A signaling command is at most [`MAX_PDU`] including its 4-octet command
/// header; a Configure Response then spends 6 octets on SCID, Flags, and
/// Result, leaving this many for complete options (§4.5).
pub(crate) const MAX_CONFIGURE_RESPONSE_OPTION_FRAGMENT: usize = MAX_PDU - HEADER_LEN - 6;

/// Signaling command codes.
pub(crate) mod code {
    pub const COMMAND_REJECT: u8 = 0x01;
    pub const CONNECTION_REQUEST: u8 = 0x02;
    pub const CONNECTION_RESPONSE: u8 = 0x03;
    pub const CONFIGURE_REQUEST: u8 = 0x04;
    pub const CONFIGURE_RESPONSE: u8 = 0x05;
    pub const DISCONNECTION_REQUEST: u8 = 0x06;
    pub const DISCONNECTION_RESPONSE: u8 = 0x07;
    pub const ECHO_REQUEST: u8 = 0x08;
    pub const ECHO_RESPONSE: u8 = 0x09;
    pub const INFORMATION_REQUEST: u8 = 0x0a;
    pub const INFORMATION_RESPONSE: u8 = 0x0b;
    pub const CONNECTION_PARAMETER_UPDATE_RESPONSE: u8 = 0x13;
    pub const LE_CREDIT_BASED_CONNECTION_RESPONSE: u8 = 0x15;
    pub const CREDIT_BASED_CONNECTION_RESPONSE: u8 = 0x18;
    pub const CREDIT_BASED_RECONFIGURE_RESPONSE: u8 = 0x1a;
}

/// Command Reject reason codes.
pub(crate) mod reject_reason {
    pub const NOT_UNDERSTOOD: u16 = 0x0000;
    /// The C-frame was longer than this device's signaling MTU.
    ///
    /// The Reason Data field carries the local `MTU_sig` so the peer learns
    /// the supported limit.
    pub const SIGNALING_MTU_EXCEEDED: u16 = 0x0001;
    pub const INVALID_CID_IN_REQUEST: u16 = 0x0002;
}

/// Configuration Request/Response Flags field bits (Vol 3 Part A §4.4/§4.5).
pub(crate) mod configure_flags {
    /// Bit 0: more configuration fragments follow (Continuation flag).
    pub const CONTINUATION: u16 = 0x0001;
}

/// Configuration response result codes (Vol 3 Part A §4.5, Table 4.8).
pub(crate) mod config_result {
    pub const SUCCESS: u16 = 0x0000;
    pub const UNACCEPTABLE_PARAMETERS: u16 = 0x0001;
    pub const REJECTED: u16 = 0x0002;
    pub const UNKNOWN_OPTIONS: u16 = 0x0003;
    /// The final response follows after Controller arbitration (Lockstep process).
    ///
    /// The outstanding request stays alive under ERTX until it arrives (§6.2.2,
    /// §7.1.3).
    pub const PENDING: u16 = 0x0004;
    /// The peer's Controller cannot support the requested (Extended Flow Spec)
    /// QoS. This is a final negative result, not an unknown code (§4.5, §7.1.3).
    pub const FLOW_SPEC_REJECTED: u16 = 0x0005;
}

/// Information request/response types.
pub(crate) mod info_type {
    pub const EXTENDED_FEATURES: u16 = 0x0002;
    pub const FIXED_CHANNELS_SUPPORTED: u16 = 0x0003;
}

/// Information response result codes.
pub(crate) mod info_result {
    pub const SUCCESS: u16 = 0x0000;
    pub const NOT_SUPPORTED: u16 = 0x0001;
}

/// Configuration option types.
pub(crate) mod option {
    pub const MTU: u8 = 0x01;
    pub const FLUSH_TIMEOUT: u8 = 0x02;
    pub const QOS: u8 = 0x03;
    pub const RETRANSMISSION_AND_FLOW_CONTROL: u8 = 0x04;
    pub const FCS: u8 = 0x05;
    pub const EXTENDED_FLOW_SPECIFICATION: u8 = 0x06;
    // 0x07 Extended Window Size is a non-goal (see `doc/L2CAP.md`), so the
    // window stays within the 6-bit Enhanced Control Field range of 1..=63.
}

/// The length of the Retransmission and Flow Control option value.
pub(crate) const RFC_OPTION_LEN: usize = 9;

/// The length of the FCS option value.
pub(crate) const FCS_OPTION_LEN: usize = 1;

/// The length of the QoS option value.
pub(crate) const QOS_OPTION_LEN: usize = 22;

/// QoS service types (Core Vol 3 Part A §5.3 Table 5.1).
mod qos_service_type {
    pub const NO_TRAFFIC: u8 = 0x00;
    pub const BEST_EFFORT: u8 = 0x01;
}

/// The length of the Extended Flow Specification option value.
pub(crate) const EFS_OPTION_LEN: usize = 16;

/// Bits advertised in the Information Response extended-features mask.
pub(crate) mod extended_features {
    /// Bit 3: Enhanced Retransmission mode.
    ///
    /// BlueKitchen BTstack tests this bit to decide whether a peer supports
    /// ERTM, so it must match the specification's ERTM position. Its own
    /// advertised mask is `0x28` (ERTM and FCS).
    pub const ENHANCED_RETRANSMISSION: u32 = 1 << 3;
    /// Bit 4: Streaming mode (Core Vol 3 Part A §4.12 Table 4.12).
    pub const STREAMING: u32 = 1 << 4;
    /// Bit 5: the FCS option.
    pub const FCS: u32 = 1 << 5;
    /// Bit 7: Fixed Channels supported over BR/EDR.
    ///
    /// §4.10 forbids requesting InfoType `0x0003` until this bit is seen, so it
    /// must be set whenever the stack answers that request (it does, reporting
    /// the mandatory signaling channel).
    pub const FIXED_CHANNELS: u32 = 1 << 7;
    /// The features supported by this implementation.
    pub const SUPPORTED: u32 = ENHANCED_RETRANSMISSION | STREAMING | FCS | FIXED_CHANNELS;
}

/// Returns whether `code` identifies a signaling response.
///
/// When a C-frame exceeds `MTU_sig`, §4.1 requires a single Command Reject
/// that matches the first request command, but a frame that carries only
/// responses is silently discarded. The receiver can only inspect the first
/// command without buffering a frame it has already rejected, so it uses this
/// classification for that command.
pub(crate) const fn is_response(code: u8) -> bool {
    matches!(
        code,
        code::COMMAND_REJECT
            | code::CONNECTION_RESPONSE
            | code::CONFIGURE_RESPONSE
            | code::DISCONNECTION_RESPONSE
            | code::ECHO_RESPONSE
            | code::INFORMATION_RESPONSE
            | code::CONNECTION_PARAMETER_UPDATE_RESPONSE
            | code::LE_CREDIT_BASED_CONNECTION_RESPONSE
            | code::CREDIT_BASED_CONNECTION_RESPONSE
            | code::CREDIT_BASED_RECONFIGURE_RESPONSE
    )
}

/// A decoded signaling command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Command<'a> {
    /// Command code.
    pub code: u8,
    /// Transaction identifier.
    pub identifier: u8,
    /// Command payload.
    pub data: &'a [u8],
}

/// Iterates over the commands contained in a signaling PDU.
pub(crate) struct CommandIter<'a> {
    rest: &'a [u8],
    failed: bool,
}

impl<'a> CommandIter<'a> {
    /// Creates an iterator over a signaling PDU payload.
    #[must_use]
    pub(crate) const fn new(pdu: &'a [u8]) -> Self {
        Self {
            rest: pdu,
            failed: false,
        }
    }

    /// The command bytes not yet yielded, so a caller can retain the tail of a
    /// frame it cannot process yet.
    #[must_use]
    pub(crate) const fn remaining(&self) -> &'a [u8] {
        self.rest
    }
}

impl<'a> Iterator for CommandIter<'a> {
    type Item = Result<Command<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.rest.is_empty() {
            return None;
        }
        if self.rest.len() < HEADER_LEN {
            self.failed = true;
            return Some(Err(Error::Malformed));
        }

        let code = self.rest[0];
        let identifier = self.rest[1];
        let length = usize::from(u16::from_le_bytes([self.rest[2], self.rest[3]]));
        let end = match HEADER_LEN.checked_add(length) {
            Some(end) => end,
            None => {
                self.failed = true;
                return Some(Err(Error::Malformed));
            }
        };
        let Some(data) = self.rest.get(HEADER_LEN..end) else {
            self.failed = true;
            return Some(Err(Error::Malformed));
        };
        self.rest = &self.rest[end..];
        Some(Ok(Command {
            code,
            identifier,
            data,
        }))
    }
}

/// Encodes one signaling command into a bounded PDU buffer.
pub(crate) fn encode(code: u8, identifier: u8, data: &[u8]) -> Result<Vec<u8, MAX_PDU>, Error> {
    if data.len() > MAX_PDU - HEADER_LEN || data.len() > usize::from(u16::MAX) {
        return Err(Error::BufferTooSmall);
    }

    let mut pdu = Vec::new();
    pdu.push(code).map_err(|_| Error::BufferTooSmall)?;
    pdu.push(identifier).map_err(|_| Error::BufferTooSmall)?;
    let length = data.len() as u16;
    pdu.extend_from_slice(&length.to_le_bytes())
        .map_err(|_| Error::BufferTooSmall)?;
    pdu.extend_from_slice(data)
        .map_err(|_| Error::BufferTooSmall)?;
    Ok(pdu)
}

/// The PSM decoded from an L2CAP Connection Request (§4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DecodedPsm {
    /// A canonical two-octet PSM, the only width the 16-bit registry can name.
    TwoOctet(Psm),
    /// A well-formed multi-octet PSM. The registry only stores canonical
    /// two-octet PSM values (the form used by assigned numbers and SDP), so a
    /// field longer than two octets can never match a registered service.
    Extended,
}

/// Splits an L2CAP Connection Request data field into its PSM and Source CID.
///
/// The PSM field is "at least two octets" (§4.2): every octet before the last
/// one has its least significant bit set, so the field ends at the first octet
/// with that bit clear. The two-octet Source CID follows immediately and must
/// be the whole remainder.
///
/// Returns `None` when the field is too short, has no terminating octet, or does
/// not leave exactly two octets for the Source CID; such a command is malformed
/// and is answered with `Command not understood`.
pub(crate) fn decode_connection_request_psm(data: &[u8]) -> Option<(DecodedPsm, u16)> {
    // Two PSM octets (the minimum) plus the two-octet Source CID.
    if data.len() < 4 {
        return None;
    }
    let psm_len = data.iter().position(|octet| octet & 0x01 == 0)? + 1;
    if psm_len + 2 != data.len() {
        return None;
    }
    let source_cid = u16::from_le_bytes([data[psm_len], data[psm_len + 1]]);
    let psm = if psm_len == 2 {
        // A terminating second octet means the first one is odd, so the raw
        // value is a valid two-octet PSM.
        DecodedPsm::TwoOctet(Psm::new(u16::from_le_bytes([data[0], data[1]]))?)
    } else {
        DecodedPsm::Extended
    };
    Some((psm, source_cid))
}

/// Decoded configuration options.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ConfigOptions {
    /// Peer receive MTU, if it sent the MTU option.
    pub mtu: Option<u16>,
    /// Peer flush timeout, if it sent the flush timeout option.
    pub flush_timeout: Option<u16>,
    /// Whether the peer's Flush Timeout option was rejected.
    pub flush_timeout_rejected: bool,
    /// Requested mode, if the peer sent a valid Retransmission and Flow Control
    /// option. `None` means the option was absent, which implies Basic mode.
    pub mode: Option<super::L2capMode>,
    /// Requested segmentation parameters, when the mode is Enhanced
    /// Retransmission or Streaming.
    pub segmented: Option<SegmentedParams>,
    /// Requested ERTM flow-control parameters, when the mode is Enhanced
    /// Retransmission.
    pub ertm: Option<ErtmParams>,
    /// FCS option value, when the peer sent a valid FCS option in a segmented
    /// mode. FCS is non-negotiable (§5.5), so an invalid use is fatal or is
    /// ignored in Basic mode rather than placed in a negative response.
    pub fcs: Option<bool>,
    /// Result to place in the Configure Response.
    pub result: u16,
    /// Raw rejected option bytes, in the order they were parsed.
    ///
    /// This mirrors the offending request options for diagnostics and the
    /// golden vectors; a negative response must not echo it because the values
    /// were rejected. Use [`append_negative_response_options`] to build the
    /// response option list from locally acceptable values instead.
    pub echo: Vec<u8, MAX_CONFIG_OPTIONS>,
    /// Whether the peer's MTU option was rejected.
    pub mtu_rejected: bool,
    /// Whether the peer's Retransmission and Flow Control option was rejected.
    pub rfc_rejected: bool,
    /// Whether the peer's QoS option used a service type this host cannot honour.
    pub qos_rejected: bool,
    /// Raw unknown non-hint options (types `0x00`-`0x7F`) to echo back.
    ///
    /// Hint options (`0x80`-`0xFF`) are ignored during parsing and never
    /// appear here.
    pub unknown: Vec<u8, MAX_CONFIG_OPTIONS>,
}

/// Encodes a Retransmission and Flow Control option for `mode` with the raw
/// timeout fields (no ACL-U zeroing).
///
/// Enhanced Retransmission mode carries the full parameter block. Streaming
/// mode reuses the option layout but reserves the transmit window, maximum
/// transmit, and both timeout fields; only the MPS is meaningful (Core Vol 3
/// Part A §5.4), so the reserved fields are encoded as zero.
#[must_use]
pub(crate) fn encode_rfc_mode_option(
    mode: super::L2capMode,
    segmented: &SegmentedParams,
    ertm: &ErtmParams,
) -> [u8; 11] {
    if mode.is_streaming() {
        let mps = segmented.mps.to_le_bytes();
        return [
            option::RETRANSMISSION_AND_FLOW_CONTROL,
            RFC_OPTION_LEN as u8,
            mode.as_raw(),
            0,
            0,
            0,
            0,
            0,
            0,
            mps[0],
            mps[1],
        ];
    }
    let retransmission = ertm.retransmission_timeout.to_le_bytes();
    let monitor = ertm.monitor_timeout.to_le_bytes();
    let mps = segmented.mps.to_le_bytes();
    [
        option::RETRANSMISSION_AND_FLOW_CONTROL,
        RFC_OPTION_LEN as u8,
        mode.as_raw(),
        ertm.tx_window,
        ertm.max_transmit,
        retransmission[0],
        retransmission[1],
        monitor[0],
        monitor[1],
        mps[0],
        mps[1],
    ]
}

/// Encodes the Retransmission and Flow Control option for a Configure Request in
/// `mode`.
///
/// Over ACL-U the Retransmission and Monitor timeout fields shall be zero
/// (Core Vol 3 Part A §8.6.2.1); the effective timers are derived locally from
/// the link's flush timeout, or from the no-flush floor.
#[must_use]
pub(crate) fn encode_rfc_request_option(
    mode: super::L2capMode,
    segmented: &SegmentedParams,
    ertm: &ErtmParams,
) -> [u8; 11] {
    encode_rfc_mode_option(mode, segmented, &ertm.request_timeouts())
}

/// Encodes the Retransmission and Flow Control option for a positive Configure
/// Response in `mode`.
///
/// The timeout fields carry the effective local values the responder will use
/// (Core Vol 3 Part A §5.4), never a peer's wire zeros.
#[must_use]
pub(crate) fn encode_rfc_response_option(
    mode: super::L2capMode,
    segmented: &SegmentedParams,
    ertm: &ErtmParams,
) -> [u8; 11] {
    encode_rfc_mode_option(mode, segmented, &ertm.response_timeouts())
}

/// Encodes the FCS option (type `0x05`).
#[must_use]
pub(crate) fn encode_fcs_option(fcs: bool) -> [u8; 3] {
    [option::FCS, FCS_OPTION_LEN as u8, u8::from(fcs)]
}

/// Encodes the Best-effort QoS option (type `0x03`) used in a negative
/// Configure Response.
///
/// The host performs no admission control and only supports the Best-effort
/// service type (§5.3), so this proposal carries wildcard or "do not care"
/// flow parameters. The peer remains free to use whatever resources actually
/// remain.
#[must_use]
pub(crate) fn encode_qos_best_effort_option() -> [u8; QOS_OPTION_LEN + 2] {
    let mut bytes = [0xff; QOS_OPTION_LEN + 2];
    bytes[0] = option::QOS;
    bytes[1] = QOS_OPTION_LEN as u8;
    bytes[2] = 0; // Flags: reserved.
    bytes[3] = qos_service_type::BEST_EFFORT;
    // Peak Bandwidth 0 means "do not care"; the remaining flow fields keep
    // their wildcard value.
    bytes[12..16].fill(0);
    bytes
}

/// Encodes a Retransmission and Flow Control option proposing `mode`.
///
/// Basic mode carries a zeroed parameter block; the peer ignores the values
/// after the mode octet. Enhanced Retransmission mode carries the supplied
/// parameters with the effective local timeout values, as required in a
/// positive response (Core Vol 3 Part A §5.4). The caller must have validated
/// the parameters.
#[must_use]
pub(crate) fn encode_mode_option(
    mode: super::L2capMode,
    segmented: &SegmentedParams,
    ertm: &ErtmParams,
) -> [u8; 11] {
    match mode {
        super::L2capMode::Basic => [
            option::RETRANSMISSION_AND_FLOW_CONTROL,
            RFC_OPTION_LEN as u8,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ],
        super::L2capMode::EnhancedRetransmission => {
            encode_rfc_response_option(mode, segmented, ertm)
        }
        super::L2capMode::Streaming => encode_rfc_mode_option(mode, segmented, ertm),
    }
}

/// Parses configuration options.
///
/// The MTU is accepted, the flush timeout is stored, and the QoS option is
/// checked against the only service types this host can honour. The
/// Retransmission and Flow Control and FCS options are decoded for mode
/// negotiation. The Extended Flow Specification option is refused because
/// this stack neither advertises the feature bit nor implements the Lockstep
/// process (§5.6, §7.1). Unknown option types produce `Unknown Options` and
/// are echoed back. Structurally invalid option lengths are malformed; option
/// values that are out of range, use an unsupported mode, require admission
/// control, or request an unsupported flow specification produce
/// `Unacceptable Parameters`.
pub(crate) fn parse_config_options(data: &[u8]) -> Result<ConfigOptions, Error> {
    let mut options = ConfigOptions {
        mtu: None,
        flush_timeout: None,
        flush_timeout_rejected: false,
        mode: None,
        segmented: None,
        ertm: None,
        fcs: None,
        result: config_result::SUCCESS,
        echo: Vec::new(),
        mtu_rejected: false,
        rfc_rejected: false,
        qos_rejected: false,
        unknown: Vec::new(),
    };

    let mut reader = Reader::new(data);
    while !reader.is_empty() {
        let header = reader.peek(2)?;
        let kind = header[0];
        let length = usize::from(header[1]);
        let raw = reader.take(2 + length)?;
        let value = &raw[2..];

        match kind {
            option::MTU => {
                if length != 2 {
                    return Err(Error::Malformed);
                }
                let mtu = Reader::new(value).le_u16()?;
                if mtu < MIN_MTU {
                    options.mtu_rejected = true;
                    mark_failure(&mut options, config_result::UNACCEPTABLE_PARAMETERS, raw);
                } else {
                    options.mtu = Some(mtu);
                }
            }
            option::FLUSH_TIMEOUT => {
                if length != 2 {
                    return Err(Error::Malformed);
                }
                // §5.2 defines 0x0001-0xFFFE (finite), 0xFFFF (infinite) and
                // leaves 0x0000 undefined. The option is negotiable, so an
                // undefined value is rejected with an acceptable proposal.
                let timeout = Reader::new(value).le_u16()?;
                if timeout == 0 {
                    options.flush_timeout_rejected = true;
                    mark_failure(&mut options, config_result::UNACCEPTABLE_PARAMETERS, raw);
                } else {
                    options.flush_timeout = Some(timeout);
                }
            }
            option::QOS => {
                if length != QOS_OPTION_LEN {
                    return Err(Error::Malformed);
                }
                // Flags is reserved for future use; Service Type follows it.
                // Without admission control the host can only honour No
                // traffic and Best effort (§5.3 Table 5.1). Guaranteed (and any
                // reserved value) is answered with Unacceptable Parameters and
                // a Best-effort proposal.
                let service_type = *value.get(1).ok_or(Error::Malformed)?;
                if !matches!(
                    service_type,
                    qos_service_type::NO_TRAFFIC | qos_service_type::BEST_EFFORT
                ) {
                    options.qos_rejected = true;
                    mark_failure(&mut options, config_result::UNACCEPTABLE_PARAMETERS, raw);
                }
            }
            option::EXTENDED_FLOW_SPECIFICATION => {
                if length != EFS_OPTION_LEN {
                    return Err(Error::Malformed);
                }
                // This stack does not advertise the Extended Flow Specification
                // feature bit (§4.12) and does not implement the Lockstep
                // process (§7.1), so it cannot honour a flow specification.
                // The option is non-negotiable (§5.6), so it may not be rejected
                // with Unacceptable Parameters: fail the configuration instead
                // without echoing it or proposing a negotiable option (§7.1.4
                // rule 4).
                mark_failure(&mut options, config_result::REJECTED, raw);
            }
            option::RETRANSMISSION_AND_FLOW_CONTROL => {
                if length != RFC_OPTION_LEN {
                    return Err(Error::Malformed);
                }
                let mut value = Reader::new(value);
                match super::L2capMode::from_raw(value.u8()?) {
                    Some(super::L2capMode::Basic) => {
                        options.mode = Some(super::L2capMode::Basic);
                    }
                    Some(super::L2capMode::EnhancedRetransmission) => {
                        let ertm = ErtmParams {
                            tx_window: value.u8()?,
                            max_transmit: value.u8()?,
                            retransmission_timeout: value.le_u16()?,
                            monitor_timeout: value.le_u16()?,
                        };
                        let segmented = SegmentedParams {
                            mps: value.le_u16()?,
                            // Enhanced Retransmission mode uses a 16-bit FCS by
                            // default. BTstack and Zephyr both omit the FCS
                            // option when they use that default, so absence
                            // must not be read as "no FCS".
                            fcs: true,
                        };
                        // Some stacks (CSR-based headsets, for example) leave
                        // the timeout fields zero in their Configure Request.
                        // Zero is in fact the required ACL-U value (§8.6.2.1),
                        // so accept it as-is; the local timers are derived
                        // independently and never from the peer's zeros.
                        if ertm.is_valid() && segmented.is_valid() {
                            options.mode = Some(super::L2capMode::EnhancedRetransmission);
                            options.segmented = Some(segmented);
                            options.ertm = Some(ertm);
                        } else {
                            options.rfc_rejected = true;
                            mark_failure(&mut options, config_result::UNACCEPTABLE_PARAMETERS, raw);
                        }
                    }
                    Some(super::L2capMode::Streaming) => {
                        // §5.4: in Streaming mode the TxWindow, MaxTransmit,
                        // Retransmission timeout, and Monitor timeout fields
                        // are reserved. Only the MPS describes a limit this
                        // device must honour, so read past the reserved fields
                        // and validate the MPS alone.
                        let _tx_window = value.u8()?;
                        let _max_transmit = value.u8()?;
                        let _retransmission_timeout = value.le_u16()?;
                        let _monitor_timeout = value.le_u16()?;
                        let segmented = SegmentedParams {
                            mps: value.le_u16()?,
                            fcs: true,
                        };
                        if segmented.is_valid() {
                            options.mode = Some(super::L2capMode::Streaming);
                            options.segmented = Some(segmented);
                        } else {
                            options.rfc_rejected = true;
                            mark_failure(&mut options, config_result::UNACCEPTABLE_PARAMETERS, raw);
                        }
                    }
                    None => {
                        options.rfc_rejected = true;
                        mark_failure(&mut options, config_result::UNACCEPTABLE_PARAMETERS, raw);
                    }
                }
            }
            option::FCS => {
                if length != FCS_OPTION_LEN {
                    return Err(Error::Malformed);
                }
                // §5.5: FCS is non-negotiable. Values other than 0/1 are
                // reserved, so the option is invalid rather than negotiable:
                // treat it as a malformed option, which fails the
                // configuration without listing FCS in a negative response.
                match Reader::new(value).u8()? {
                    0 => options.fcs = Some(false),
                    1 => options.fcs = Some(true),
                    _ => return Err(Error::Malformed),
                }
            }
            _ => {
                // The most significant bit marks an option hint. Unknown hints
                // (0x80-0xFF) must be ignored, not echoed or used as the sole
                // reason to reject the request (Core Vol 3 Part A §4.5/§5).
                if kind & 0x80 == 0 {
                    let _ = options.unknown.extend_from_slice(raw);
                    mark_failure(&mut options, config_result::UNKNOWN_OPTIONS, raw);
                }
            }
        }
    }

    if let Some(mode) = options.mode
        && mode.is_segmented()
    {
        if let (Some(params), Some(fcs)) = (options.segmented.as_mut(), options.fcs) {
            params.fcs = fcs;
        }
    } else {
        // §5.5: the FCS option is only defined in ERTM and Streaming mode. It
        // is non-negotiable, so a peer that includes it in a Basic-mode request
        // receives a positive response; the meaningless option is ignored and
        // the default FCS behaviour applies.
        options.fcs = None;
    }

    Ok(options)
}

/// Appends the option list for a negative Configure Response.
///
/// §7.1.4 rule 2 requires the rejected parameters in a negative response to
/// carry values that are acceptable to the responder. The peer's rejected
/// values therefore must not be echoed:
///
/// * a rejected MTU is answered with `local_mtu`, clamped to at least
///   [`MIN_MTU`];
/// * a rejected Flush Timeout is answered with the local value (or the default
///   infinite timeout when none is configured);
/// * a rejected Retransmission and Flow Control option is answered with the
///   local mode and its validated parameters;
/// * a rejected QoS option is answered with a Best-effort proposal, the only
///   service type this host can honour without admission control;
/// * unknown non-hint options are echoed unchanged so the peer learns which
///   option types to drop before retrying.
///
/// §7.1.4 rule 4 allows only negotiable options in a negative response. FCS
/// and Extended Flow Specification are non-negotiable (§5.5/§5.6), so neither
/// is ever included here; a fatal rejection (`Rejected`) carries no options.
/// Negotiable options that were accepted are omitted, which §7.1.4 rule 5
/// makes equivalent to accepting them.
pub(crate) fn append_negative_response_options<const N: usize>(
    options: &ConfigOptions,
    local_mtu: u16,
    local_flush_timeout: Option<u16>,
    local_mode: super::L2capMode,
    local_segmented: &SegmentedParams,
    local_ertm: &ErtmParams,
    out: &mut Vec<u8, N>,
) -> Result<(), Error> {
    if options.result == config_result::REJECTED {
        return Ok(());
    }
    let mut append = |bytes: &[u8]| {
        out.extend_from_slice(bytes)
            .map_err(|_| Error::BufferTooSmall)
    };
    if options.mtu_rejected {
        append(&[option::MTU, 2])?;
        append(&local_mtu.max(MIN_MTU).to_le_bytes())?;
    }
    if options.flush_timeout_rejected {
        append(&[option::FLUSH_TIMEOUT, 2])?;
        let timeout = match local_flush_timeout {
            Some(0) | None => u16::MAX,
            Some(timeout) => timeout,
        };
        append(&timeout.to_le_bytes())?;
    }
    if options.rfc_rejected {
        append(&encode_mode_option(local_mode, local_segmented, local_ertm))?;
    }
    if options.qos_rejected {
        append(&encode_qos_best_effort_option())?;
    }
    append(&options.unknown)?;
    Ok(())
}

fn mark_failure(options: &mut ConfigOptions, result: u16, raw: &[u8]) {
    if options.result == config_result::SUCCESS
        || (result == config_result::REJECTED && options.result != config_result::REJECTED)
    {
        options.result = result;
    }
    let _ = options.echo.extend_from_slice(raw);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l2cap::ERTM_INFINITE_MAX_TRANSMIT;

    #[test]
    fn extended_features_advertise_fixed_channels() {
        // §4.12 Table 4.12: ERTM is bit 3, Streaming is bit 4, FCS is bit 5,
        // and Fixed Channels over BR/EDR is bit 7. The Fixed Channels bit is
        // required because the signaling channel answers InfoType 0x0003
        // (§4.10).
        assert_eq!(extended_features::SUPPORTED, 0x00b8);
        assert_ne!(
            extended_features::SUPPORTED & extended_features::FIXED_CHANNELS,
            0
        );
    }

    #[test]
    fn command_iter_parses_multiple_commands() {
        let mut pdu = Vec::<u8, MAX_PDU>::new();
        pdu.extend_from_slice(&[code::ECHO_REQUEST, 7, 2, 0, 0xaa, 0xbb])
            .unwrap();
        pdu.extend_from_slice(&[code::INFORMATION_REQUEST, 8, 2, 0, 2, 0])
            .unwrap();

        let mut iter = CommandIter::new(&pdu);
        let first = iter.next().unwrap().unwrap();
        assert_eq!(first.code, code::ECHO_REQUEST);
        assert_eq!(first.identifier, 7);
        assert_eq!(first.data, &[0xaa, 0xbb]);

        let second = iter.next().unwrap().unwrap();
        assert_eq!(second.code, code::INFORMATION_REQUEST);
        assert_eq!(second.identifier, 8);
        assert_eq!(second.data, &[2, 0]);
        assert!(iter.next().is_none());
    }

    #[test]
    fn command_iter_rejects_truncated_commands() {
        let mut iter = CommandIter::new(&[code::ECHO_REQUEST, 1, 4, 0, 0xaa]);
        assert_eq!(iter.next(), Some(Err(Error::Malformed)));
        assert!(iter.next().is_none());

        let mut iter = CommandIter::new(&[code::ECHO_REQUEST, 1]);
        assert_eq!(iter.next(), Some(Err(Error::Malformed)));
    }

    #[test]
    fn connection_request_psm_is_variable_length() {
        // A canonical two-octet PSM: the low octet is odd, the high octet even.
        assert_eq!(
            decode_connection_request_psm(&[0x01, 0x00, 0x42, 0x00]),
            Some((DecodedPsm::TwoOctet(Psm::SDP), 0x0042))
        );

        // A three-octet PSM: every octet before the terminator is odd. It is
        // well-formed but wider than the 16-bit registry.
        assert_eq!(
            decode_connection_request_psm(&[0x01, 0x03, 0x20, 0x42, 0x00]),
            Some((DecodedPsm::Extended, 0x0042))
        );

        // Too short to hold a two-octet PSM and a Source CID.
        assert_eq!(decode_connection_request_psm(&[0x01, 0x00, 0x42]), None);
        // No terminating even octet before the Source CID.
        assert_eq!(
            decode_connection_request_psm(&[0x01, 0x03, 0x05, 0x01]),
            None
        );
        // Trailing octets after the Source CID.
        assert_eq!(
            decode_connection_request_psm(&[0x01, 0x00, 0x42, 0x00, 0x00]),
            None
        );
    }

    #[test]
    fn response_codes_are_classified() {
        for code in [
            code::COMMAND_REJECT,
            code::CONNECTION_RESPONSE,
            code::CONFIGURE_RESPONSE,
            code::DISCONNECTION_RESPONSE,
            code::ECHO_RESPONSE,
            code::INFORMATION_RESPONSE,
            code::CONNECTION_PARAMETER_UPDATE_RESPONSE,
            code::LE_CREDIT_BASED_CONNECTION_RESPONSE,
            code::CREDIT_BASED_CONNECTION_RESPONSE,
            code::CREDIT_BASED_RECONFIGURE_RESPONSE,
        ] {
            assert!(is_response(code), "0x{code:02x} is a response");
        }
        for code in [
            code::CONNECTION_REQUEST,
            code::CONFIGURE_REQUEST,
            code::DISCONNECTION_REQUEST,
            code::ECHO_REQUEST,
            code::INFORMATION_REQUEST,
            0x12,
            0x14,
            0x16,
            0x17,
            0x19,
            0x7f,
        ] {
            assert!(!is_response(code), "0x{code:02x} is not a response");
        }
    }

    #[test]
    fn encode_round_trips() {
        let pdu = encode(code::CONNECTION_REQUEST, 3, &[0x01, 0x00, 0x40, 0x00]).unwrap();
        assert_eq!(pdu, [0x02, 0x03, 0x04, 0x00, 0x01, 0x00, 0x40, 0x00]);
        let command = CommandIter::new(&pdu).next().unwrap().unwrap();
        assert_eq!(command.code, code::CONNECTION_REQUEST);
        assert_eq!(command.identifier, 3);
        assert_eq!(command.data, &[0x01, 0x00, 0x40, 0x00]);
    }

    #[test]
    fn config_options_accept_mtu_and_ignore_basic_options() {
        let data = [
            option::MTU,
            2,
            0xa0,
            0x02,
            option::FLUSH_TIMEOUT,
            2,
            0xff,
            0xff,
        ];
        let options = parse_config_options(&data).unwrap();
        assert_eq!(options.mtu, Some(672));
        assert_eq!(options.flush_timeout, Some(u16::MAX));
        assert_eq!(options.mode, None);
        assert_eq!(options.result, config_result::SUCCESS);
        assert!(options.echo.is_empty());
    }

    const ERTM_OPTION: [u8; 11] = [
        option::RETRANSMISSION_AND_FLOW_CONTROL,
        9,
        0x03,
        8,
        3,
        (200u16).to_le_bytes()[0],
        (200u16).to_le_bytes()[1],
        (12_000u16).to_le_bytes()[0],
        (12_000u16).to_le_bytes()[1],
        (672u16).to_le_bytes()[0],
        (672u16).to_le_bytes()[1],
    ];

    #[test]
    fn config_options_accept_basic_rfc() {
        let data = [
            option::RETRANSMISSION_AND_FLOW_CONTROL,
            9,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        let options = parse_config_options(&data).unwrap();
        assert_eq!(options.result, config_result::SUCCESS);
        assert_eq!(options.mode, Some(super::super::L2capMode::Basic));
        assert_eq!(options.ertm, None);
        assert!(options.echo.is_empty());
    }

    #[test]
    fn config_options_accept_ertm_and_fcs() {
        let mut data = [0u8; 14];
        data[..11].copy_from_slice(&ERTM_OPTION);
        data[11..].copy_from_slice(&[option::FCS, 1, 1]);
        let options = parse_config_options(&data).unwrap();
        assert_eq!(options.result, config_result::SUCCESS);
        assert_eq!(
            options.mode,
            Some(super::super::L2capMode::EnhancedRetransmission)
        );
        let params = options.ertm.expect("ERTM parameters");
        assert_eq!(params.tx_window, 8);
        assert_eq!(params.max_transmit, 3);
        assert_eq!(params.retransmission_timeout, 200);
        assert_eq!(params.monitor_timeout, 12_000);
        let segmented = options.segmented.expect("segmentation parameters");
        assert_eq!(segmented.mps, 672);
        assert!(segmented.fcs);
    }

    #[test]
    fn config_options_default_to_fcs_in_ertm() {
        // Zephyr and BTstack omit the FCS option when they use the default
        // 16-bit FCS, so an absent option must leave FCS enabled.
        let options = parse_config_options(&ERTM_OPTION).unwrap();
        assert_eq!(options.result, config_result::SUCCESS);
        assert!(options.segmented.expect("segmentation parameters").fcs);
    }

    #[test]
    fn config_options_accept_zeroed_ertm_timeouts_as_the_acl_u_wire_value() {
        // Core Vol 3 Part A §8.6.2.1 requires zero in an ACL-U Configure
        // Request; keep the parsed zeros instead of turning them into a
        // (locally meaningless) default.
        let mut data = ERTM_OPTION;
        data[5] = 0;
        data[6] = 0; // retransmission timeout
        data[7] = 0;
        data[8] = 0; // monitor timeout
        let options = parse_config_options(&data).unwrap();
        assert_eq!(options.result, config_result::SUCCESS);
        let params = options.ertm.expect("ERTM parameters");
        assert_eq!(params.retransmission_timeout, 0);
        assert_eq!(params.monitor_timeout, 0);
    }

    #[test]
    fn config_options_reject_unsupported_mode() {
        let mut data = ERTM_OPTION;
        data[2] = 0x01;
        let options = parse_config_options(&data).unwrap();
        assert_eq!(options.result, config_result::UNACCEPTABLE_PARAMETERS);
        assert_eq!(options.echo.as_slice(), &data[..]);
        assert_eq!(options.mode, None);
    }

    #[test]
    fn config_options_reject_out_of_range_rfc_fields() {
        for (offset, value) in [
            (3, 0u8),  // TX window below minimum
            (3, 64),   // TX window above maximum
            (9, 0x00), // MPS 0
        ] {
            let mut data = ERTM_OPTION;
            data[offset] = value;
            if offset == 9 {
                data[10] = 0;
            }
            let options = parse_config_options(&data).unwrap();
            assert_eq!(
                options.result,
                config_result::UNACCEPTABLE_PARAMETERS,
                "offset {offset}"
            );
            assert_eq!(options.echo.as_slice(), &data[..], "offset {offset}");
        }
    }

    #[test]
    fn config_options_accept_any_ertm_timeout_value() {
        // The timeout fields are plain 16-bit millisecond fields; effective
        // timers are floored locally, so any value is accepted.
        for (offset, bytes, expected) in [
            (5, [0xc7u8, 0x00], 199u16),
            (5, [0xe1, 0x2e], 12_001),
            (7, [0xe7, 0x03], 999),
            (7, [0xe1, 0x2e], 12_001),
        ] {
            let mut data = ERTM_OPTION;
            data[offset] = bytes[0];
            data[offset + 1] = bytes[1];
            let options = parse_config_options(&data).unwrap();
            assert_eq!(options.result, config_result::SUCCESS, "offset {offset}");
            let params = options.ertm.expect("ERTM parameters");
            if offset == 5 {
                assert_eq!(params.retransmission_timeout, expected);
            } else {
                assert_eq!(params.monitor_timeout, expected);
            }
        }
    }

    #[test]
    fn config_options_accept_zero_max_transmit_as_infinite() {
        // In Enhanced Retransmission mode MaxTransmit 0 means unlimited
        // retransmissions (Core Vol 3 Part A §5.4), so a peer may request it.
        let mut data = ERTM_OPTION;
        data[4] = ERTM_INFINITE_MAX_TRANSMIT;
        let options = parse_config_options(&data).unwrap();
        assert_eq!(options.result, config_result::SUCCESS);
        assert!(options.echo.is_empty());
        assert!(!options.rfc_rejected);
        assert_eq!(
            options.mode,
            Some(super::super::L2capMode::EnhancedRetransmission)
        );
        let params = options.ertm.expect("ERTM parameters");
        assert_eq!(params.max_transmit, 0);
    }

    #[test]
    fn config_options_ignore_fcs_in_basic_mode() {
        // §5.5: the FCS option is non-negotiable and only defined in ERTM or
        // Streaming mode. A Basic-mode request carrying it still receives a
        // positive response; the meaningless option is ignored, never echoed,
        // and never rejected with Unacceptable Parameters.
        let data = [
            option::RETRANSMISSION_AND_FLOW_CONTROL,
            9,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            option::FCS,
            1,
            1,
        ];
        let options = parse_config_options(&data).unwrap();
        assert_eq!(options.result, config_result::SUCCESS);
        assert_eq!(options.fcs, None);
        assert!(options.echo.is_empty());
    }

    #[test]
    fn config_options_reject_reserved_fcs_value_as_malformed() {
        let data = [
            option::RETRANSMISSION_AND_FLOW_CONTROL,
            9,
            3,
            8,
            3,
            0,
            0,
            0,
            0,
            0xa0,
            0x02,
            option::FCS,
            1,
            2,
        ];
        assert_eq!(parse_config_options(&data), Err(Error::Malformed));
    }

    #[test]
    fn config_options_reject_undefined_flush_timeout_value() {
        // §5.2: 0x0000 is not a defined Flush Timeout value. The option is
        // negotiable, so it is rejected and answered with a local proposal.
        let data = [option::FLUSH_TIMEOUT, 2, 0x00, 0x00];
        let options = parse_config_options(&data).unwrap();
        assert_eq!(options.result, config_result::UNACCEPTABLE_PARAMETERS);
        assert!(options.flush_timeout_rejected);
        assert_eq!(options.flush_timeout, None);
        assert_eq!(options.echo.as_slice(), &data[..]);

        let mut response = Vec::<u8, MAX_PDU>::new();
        append_negative_response_options(
            &options,
            672,
            Some(500),
            super::super::L2capMode::Basic,
            &SegmentedParams::new(),
            &ErtmParams::new(),
            &mut response,
        )
        .unwrap();
        assert_eq!(response.as_slice(), &[option::FLUSH_TIMEOUT, 2, 0xf4, 0x01]);
    }

    #[test]
    fn rfc_and_fcs_option_encoding_matches_the_specification() {
        let params = ErtmParams {
            tx_window: 8,
            max_transmit: 3,
            retransmission_timeout: 200,
            monitor_timeout: 12_000,
        };
        let segmented = SegmentedParams {
            mps: 672,
            fcs: true,
        };
        assert_eq!(
            encode_rfc_mode_option(
                super::super::L2capMode::EnhancedRetransmission,
                &segmented,
                &params
            ),
            [
                0x04, 0x09, 0x03, 0x08, 0x03, 0xc8, 0x00, 0xe0, 0x2e, 0xa0, 0x02
            ]
        );
        assert_eq!(encode_fcs_option(true), [0x05, 0x01, 0x01]);
        assert_eq!(encode_fcs_option(false), [0x05, 0x01, 0x00]);
    }

    #[test]
    fn configure_request_option_zeroes_the_acl_u_timeouts() {
        let params = ErtmParams {
            tx_window: 8,
            max_transmit: 3,
            retransmission_timeout: 500,
            monitor_timeout: 5_000,
        };
        let segmented = SegmentedParams {
            mps: 672,
            fcs: true,
        };
        // Core Vol 3 Part A §8.6.2.1: both timeout fields shall be zero over
        // ACL-U, regardless of the local configuration.
        assert_eq!(
            encode_rfc_request_option(
                super::super::L2capMode::EnhancedRetransmission,
                &segmented,
                &params
            ),
            [
                0x04, 0x09, 0x03, 0x08, 0x03, 0x00, 0x00, 0x00, 0x00, 0xa0, 0x02
            ]
        );
    }

    #[test]
    fn configure_response_option_carries_the_effective_acl_u_timeouts() {
        // Zero is the request wire value, not a runtime budget: the response
        // advertises (and the channel uses) the no-flush ACL-U floors.
        let params = ErtmParams {
            tx_window: 8,
            max_transmit: 3,
            retransmission_timeout: 0,
            monitor_timeout: 0,
        };
        let segmented = SegmentedParams {
            mps: 672,
            fcs: true,
        };
        assert_eq!(
            encode_rfc_response_option(
                super::super::L2capMode::EnhancedRetransmission,
                &segmented,
                &params
            ),
            [
                0x04, 0x09, 0x03, 0x08, 0x03, 0xd0, 0x07, // 2000 ms
                0xe0, 0x2e, // 12000 ms
                0xa0, 0x02
            ]
        );
    }

    fn efs_option() -> [u8; EFS_OPTION_LEN + 2] {
        // Identifier, service type, maximum SDU size, SDU inter-arrival time,
        // access latency, and flush timeout: 16 value octets.
        let mut data = [0u8; EFS_OPTION_LEN + 2];
        data[0] = option::EXTENDED_FLOW_SPECIFICATION;
        data[1] = EFS_OPTION_LEN as u8;
        data[2] = 0x01; // Identifier
        data[3] = 0x01; // Best-effort service type
        data[4..6].copy_from_slice(&672u16.to_le_bytes());
        data[6..10].copy_from_slice(&1000u32.to_le_bytes());
        data[10..14].copy_from_slice(&10_000u32.to_le_bytes());
        data[14..18].copy_from_slice(&u32::MAX.to_le_bytes());
        data
    }

    #[test]
    fn config_options_reject_extended_flow_specification() {
        // The feature bit is not advertised and Lockstep is not implemented, so
        // the non-negotiable option cannot be honoured. It is refused with
        // Rejected (not Unacceptable Parameters) and the response carries no
        // non-negotiable option (§5.6, §7.1.4 rule 4).
        let data = efs_option();
        let options = parse_config_options(&data).unwrap();
        assert_eq!(options.result, config_result::REJECTED);
        assert_eq!(options.echo.as_slice(), &data[..]);

        let local = ErtmParams::new();
        let local_segmented = SegmentedParams::new();
        let mut response = Vec::<u8, MAX_PDU>::new();
        append_negative_response_options(
            &options,
            672,
            None,
            super::super::L2capMode::Basic,
            &local_segmented,
            &local,
            &mut response,
        )
        .unwrap();
        assert!(response.is_empty());
    }

    #[test]
    fn config_options_reject_extended_flow_specification_with_flush_timeout() {
        // §5.6 forbids combining the Extended Flow Specification with the
        // Flush Timeout option; the fatal rejection still carries no options.
        let mut data = Vec::<u8, MAX_PDU>::new();
        data.extend_from_slice(&efs_option()).unwrap();
        data.extend_from_slice(&[option::FLUSH_TIMEOUT, 2, 0xff, 0xff])
            .unwrap();

        let options = parse_config_options(&data).unwrap();
        assert_eq!(options.result, config_result::REJECTED);
        assert_eq!(options.echo.as_slice(), &efs_option()[..]);

        let mut response = Vec::<u8, MAX_PDU>::new();
        append_negative_response_options(
            &options,
            672,
            None,
            super::super::L2capMode::Basic,
            &SegmentedParams::new(),
            &ErtmParams::new(),
            &mut response,
        )
        .unwrap();
        assert!(response.is_empty());
    }

    #[test]
    fn config_options_reject_extended_flow_specification_with_qos() {
        // §5.6 forbids combining the Extended Flow Specification with the QoS
        // option, even when the QoS service type alone would be acceptable.
        let mut data = Vec::<u8, MAX_PDU>::new();
        data.extend_from_slice(&efs_option()).unwrap();
        data.extend_from_slice(&qos_option(qos_service_type::BEST_EFFORT))
            .unwrap();

        let options = parse_config_options(&data).unwrap();
        assert_eq!(options.result, config_result::REJECTED);
        assert_eq!(options.echo.as_slice(), &efs_option()[..]);

        let mut response = Vec::<u8, MAX_PDU>::new();
        append_negative_response_options(
            &options,
            672,
            None,
            super::super::L2capMode::Basic,
            &SegmentedParams::new(),
            &ErtmParams::new(),
            &mut response,
        )
        .unwrap();
        assert!(response.is_empty());
    }

    fn qos_option(service_type: u8) -> [u8; QOS_OPTION_LEN + 2] {
        let mut data = [0u8; QOS_OPTION_LEN + 2];
        data[0] = option::QOS;
        data[1] = QOS_OPTION_LEN as u8;
        data[3] = service_type;
        data
    }

    #[test]
    fn config_options_accept_no_traffic_and_best_effort_qos() {
        for service_type in [qos_service_type::NO_TRAFFIC, qos_service_type::BEST_EFFORT] {
            let data = qos_option(service_type);
            let options = parse_config_options(&data).unwrap();
            assert_eq!(
                options.result,
                config_result::SUCCESS,
                "service type {service_type:#04x}"
            );
            assert!(!options.qos_rejected);
            assert!(options.echo.is_empty());
        }
    }

    #[test]
    fn config_options_reject_guaranteed_qos_with_a_best_effort_proposal() {
        let data = qos_option(0x02);
        let options = parse_config_options(&data).unwrap();
        assert_eq!(options.result, config_result::UNACCEPTABLE_PARAMETERS);
        assert!(options.qos_rejected);
        assert_eq!(options.echo.as_slice(), &data[..]);

        let mut response = Vec::<u8, MAX_PDU>::new();
        append_negative_response_options(
            &options,
            672,
            None,
            super::super::L2capMode::Basic,
            &SegmentedParams::new(),
            &ErtmParams::new(),
            &mut response,
        )
        .unwrap();
        assert_eq!(response.as_slice(), &encode_qos_best_effort_option());
        assert_eq!(response[3], qos_service_type::BEST_EFFORT);
    }

    #[test]
    fn config_options_reject_malformed_extended_flow_specification() {
        let mut data = [0u8; 19];
        data[0] = option::EXTENDED_FLOW_SPECIFICATION;
        data[1] = 17;
        assert_eq!(parse_config_options(&data), Err(Error::Malformed));
    }

    #[test]
    fn config_options_echo_unknown_option() {
        let data = [0x7f, 2, 0xaa, 0xbb];
        let options = parse_config_options(&data).unwrap();
        assert_eq!(options.result, config_result::UNKNOWN_OPTIONS);
        assert_eq!(options.echo.as_slice(), &data[..]);
    }

    #[test]
    fn config_options_ignore_unknown_hint_option() {
        // Types with bit 7 set are hints: ignore them without echoing and keep
        // processing the remaining options.
        let data = [0xff, 2, 0xaa, 0xbb, option::MTU, 2, 0x58, 0x02];
        let options = parse_config_options(&data).unwrap();
        assert_eq!(options.result, config_result::SUCCESS);
        assert_eq!(options.mtu, Some(600));
        assert!(options.echo.is_empty());
    }

    #[test]
    fn config_options_reject_malformed_lengths() {
        assert_eq!(
            parse_config_options(&[option::MTU, 1, 0]),
            Err(Error::Malformed)
        );
        assert_eq!(parse_config_options(&[option::MTU]), Err(Error::Malformed));
    }

    #[test]
    fn rejected_mtu_is_answered_with_a_local_proposal() {
        // Peer receive MTU of 32 is below the 48-octet minimum.
        let data = [option::MTU, 2, 32, 0];
        let options = parse_config_options(&data).unwrap();
        assert_eq!(options.result, config_result::UNACCEPTABLE_PARAMETERS);
        assert!(options.mtu_rejected);
        assert_eq!(options.echo.as_slice(), &data[..]);

        let local_ertm = ErtmParams::new();
        let mut response = Vec::<u8, MAX_PDU>::new();
        append_negative_response_options(
            &options,
            672,
            None,
            super::super::L2capMode::Basic,
            &SegmentedParams::new(),
            &local_ertm,
            &mut response,
        )
        .unwrap();
        // The response proposes the local receive MTU, never the rejected one.
        assert_eq!(response.as_slice(), &[option::MTU, 2, 0xa0, 0x02]);
        assert_ne!(response.as_slice(), &data[..]);
    }

    #[test]
    fn rejected_mtu_proposal_is_clamped_to_the_minimum() {
        let options = parse_config_options(&[option::MTU, 2, 0, 0]).unwrap();
        let mut response = Vec::<u8, MAX_PDU>::new();
        append_negative_response_options(
            &options,
            // A channel MTU below the minimum is still clamped for the probe.
            16,
            None,
            super::super::L2capMode::Basic,
            &SegmentedParams::new(),
            &ErtmParams::new(),
            &mut response,
        )
        .unwrap();
        assert_eq!(response.as_slice(), &[option::MTU, 2, 48, 0]);
    }

    #[test]
    fn rejected_mode_is_answered_with_the_local_mode() {
        // The peer requests an unsupported mode; the local preference is ERTM.
        let mut data = ERTM_OPTION;
        data[2] = 0x01;
        let options = parse_config_options(&data).unwrap();
        assert_eq!(options.result, config_result::UNACCEPTABLE_PARAMETERS);
        assert!(options.rfc_rejected);

        let local = ErtmParams {
            tx_window: 16,
            max_transmit: 4,
            retransmission_timeout: 500,
            monitor_timeout: 5_000,
        };
        let local_segmented = SegmentedParams {
            mps: 500,
            fcs: true,
        };
        assert!(local.is_valid());
        let mut response = Vec::<u8, MAX_PDU>::new();
        append_negative_response_options(
            &options,
            672,
            None,
            super::super::L2capMode::EnhancedRetransmission,
            &local_segmented,
            &local,
            &mut response,
        )
        .unwrap();
        // The proposal carries the local mode and effective parameters, not
        // the peer's.
        assert_eq!(
            response.as_slice(),
            &encode_rfc_response_option(
                super::super::L2capMode::EnhancedRetransmission,
                &local_segmented,
                &local
            )
        );
        assert_ne!(response.as_slice(), &data[..]);
    }

    #[test]
    fn rejected_mode_with_basic_preference_proposes_basic() {
        // Out-of-range ERTM parameters are rejected; the local mode is Basic.
        let mut data = ERTM_OPTION;
        data[3] = 0; // TxWindow below the minimum
        let options = parse_config_options(&data).unwrap();
        assert_eq!(options.result, config_result::UNACCEPTABLE_PARAMETERS);
        assert!(options.rfc_rejected);

        let mut response = Vec::<u8, MAX_PDU>::new();
        append_negative_response_options(
            &options,
            672,
            None,
            super::super::L2capMode::Basic,
            &SegmentedParams::new(),
            &ErtmParams::new(),
            &mut response,
        )
        .unwrap();
        assert_eq!(
            response.as_slice(),
            &[
                option::RETRANSMISSION_AND_FLOW_CONTROL,
                9,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0
            ]
        );
    }

    #[test]
    fn required_option_failure_keeps_the_negative_result_code() {
        // An unknown non-hint option is a required option: it must still be
        // reported as "Unknown Options" even though the proposal drops hints.
        let data = [0xff, 1, 0xaa, 0x7f, 2, 0xbb, 0xcc];
        let options = parse_config_options(&data).unwrap();
        assert_eq!(options.result, config_result::UNKNOWN_OPTIONS);
        assert_eq!(options.unknown.as_slice(), &[0x7f, 2, 0xbb, 0xcc]);

        let mut response = Vec::<u8, MAX_PDU>::new();
        append_negative_response_options(
            &options,
            672,
            None,
            super::super::L2capMode::Basic,
            &SegmentedParams::new(),
            &ErtmParams::new(),
            &mut response,
        )
        .unwrap();
        // Only the offending 0x00-0x7F option is echoed; the hint is dropped.
        assert_eq!(response.as_slice(), &[0x7f, 2, 0xbb, 0xcc]);
    }

    #[test]
    fn golden_signal_encoding_matches_the_corpus() {
        use bt_classic_test_vectors::load;

        let corpus = load().expect("embedded signaling vectors must validate");
        assert!(!corpus.l2cap_signal_encode.is_empty());
        for vector in &corpus.l2cap_signal_encode {
            let pdu = encode(vector.code, vector.identifier, &vector.data).unwrap();
            assert_eq!(pdu.as_slice(), vector.packet.as_slice(), "{}", vector.id);
        }
    }

    #[test]
    fn golden_signal_decoding_matches_the_corpus() {
        use bt_classic_test_vectors::{L2capDecodeOutcome, load};

        let corpus = load().expect("embedded signaling vectors must validate");
        assert!(!corpus.l2cap_signal_decode.is_empty());
        for vector in &corpus.l2cap_signal_decode {
            match &vector.outcome {
                L2capDecodeOutcome::Parsed(expected) => {
                    let actual: std::vec::Vec<_> = CommandIter::new(&vector.packet).collect();
                    assert_eq!(actual.len(), expected.len(), "{}", vector.id);
                    for (actual, expected) in actual.into_iter().zip(expected) {
                        let actual = actual.unwrap_or_else(|error| {
                            panic!("{}: unexpected decode error: {error:?}", vector.id)
                        });
                        assert_eq!(actual.code, expected.code, "{}: code", vector.id);
                        assert_eq!(
                            actual.identifier, expected.identifier,
                            "{}: identifier",
                            vector.id
                        );
                        assert_eq!(actual.data, expected.data.as_slice(), "{}: data", vector.id);
                    }
                }
                L2capDecodeOutcome::Malformed => {
                    let mut malformed = false;
                    for command in CommandIter::new(&vector.packet) {
                        if command.is_err() {
                            malformed = true;
                            break;
                        }
                    }
                    assert!(malformed, "{}: expected a malformed command", vector.id);
                }
            }
        }
    }

    #[test]
    fn golden_config_options_match_the_corpus() {
        use bt_classic_test_vectors::{L2capConfigOutcome, load};

        let corpus = load().expect("embedded signaling vectors must validate");
        assert!(!corpus.l2cap_config.is_empty());
        for vector in &corpus.l2cap_config {
            match &vector.outcome {
                L2capConfigOutcome::Parsed {
                    mtu,
                    flush_timeout,
                    mode,
                    ertm,
                    result,
                    echo,
                } => {
                    let parsed = parse_config_options(&vector.options)
                        .unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
                    assert_eq!(parsed.mtu, *mtu, "{}: MTU", vector.id);
                    assert_eq!(
                        parsed.flush_timeout, *flush_timeout,
                        "{}: flush timeout",
                        vector.id
                    );
                    assert_eq!(
                        parsed.mode.map(super::super::L2capMode::as_raw),
                        *mode,
                        "{}: mode",
                        vector.id
                    );
                    match (&parsed.ertm, ertm) {
                        (None, None) => {}
                        (Some(actual), Some(expected)) => {
                            assert_eq!(
                                actual.tx_window, expected.tx_window,
                                "{}: tx_window",
                                vector.id
                            );
                            assert_eq!(
                                actual.max_transmit, expected.max_transmit,
                                "{}: max_transmit",
                                vector.id
                            );
                            assert_eq!(
                                actual.retransmission_timeout, expected.retransmission_timeout,
                                "{}: retransmission_timeout",
                                vector.id
                            );
                            assert_eq!(
                                actual.monitor_timeout, expected.monitor_timeout,
                                "{}: monitor_timeout",
                                vector.id
                            );
                            let actual_segmented =
                                parsed.segmented.expect("segmentation parameters");
                            assert_eq!(actual_segmented.mps, expected.mps, "{}: mps", vector.id);
                            assert_eq!(
                                actual_segmented.fcs,
                                expected.fcs != 0,
                                "{}: fcs",
                                vector.id
                            );
                        }
                        (actual, expected) => panic!(
                            "{}: ERTM parameters mismatch: actual {actual:?}, expected {expected:?}",
                            vector.id
                        ),
                    }
                    assert_eq!(parsed.result, *result, "{}: result", vector.id);
                    assert_eq!(
                        parsed.echo.as_slice(),
                        echo.as_slice(),
                        "{}: echo",
                        vector.id
                    );
                }
                L2capConfigOutcome::Malformed => {
                    assert_eq!(
                        parse_config_options(&vector.options),
                        Err(Error::Malformed),
                        "{}",
                        vector.id
                    );
                }
            }
        }
    }
}
