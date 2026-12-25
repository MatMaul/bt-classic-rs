//! Logical Link Control and Adaptation Protocol.
//!
//! This module provides the public L2CAP value types. The per-stack state
//! machine is driven by [`crate::Host`]:
//!
//! - the signaling channel (`CID 0x0001`) with request/response matching,
//! - dynamic connection-oriented channels in Basic, Enhanced Retransmission,
//!   and Streaming modes,
//! - a bounded PSM registry,
//! - segmentation and reassembly across the HCI ACL MTU.
//!
//! Only one L2CAP PDU per channel is buffered in each direction. The
//! application is notified through [`crate::Event`] variants. While a received
//! SDU is waiting to be consumed, further complete SDUs are dropped and
//! reported with [`crate::Event::RxOverrun`]; after [`RX_OVERRUN_LIMIT`]
//! consecutive overruns the channel is closed because the application is not
//! draining its receive buffer (Vol 3 Part A §7.6). Streaming-mode channels are
//! the exception: a newer SDU replaces the buffered one instead of applying
//! backpressure (§8.7.2).
//!
//! ERTM and Streaming mode negotiation selects the channel mode through the
//! L2CAP configuration options. The state-independent frame codec in
//! `frame` handles the extended control field, SAR, MPS boundaries, and FCS;
//! the per-channel reliability state machine adds retransmission and flow
//! control for ERTM and sequenced, unacknowledged delivery for Streaming
//! mode. Several simultaneous channels may share a PSM on one connection, each
//! with its own negotiated mode, parameters, windows, timers, and teardown.

// Some standalone codec helpers are exercised only by unit tests.
#[allow(dead_code)]
pub(crate) mod frame;
pub(crate) mod reliability;
pub(crate) mod signal;
pub(crate) mod state;

pub(crate) use state::{Effects, L2capEvent, L2capState};

use core::num::NonZeroU16;

use crate::gap::SecurityRequirements;
use bt_core::addr::ConnHandle;

/// A validated L2CAP Protocol/Service Multiplexer value.
///
/// This is the 16-bit PSM value space shared by the PSM registry, the public
/// API, and SDP; all SIG-assigned and dynamically assigned PSMs fit here. On
/// the wire the Connection Request PSM field is variable length (Vol 3 Part A
/// §4.2) and is decoded before being matched against this value space.
///
/// PSMs are encoded with the least significant bit of the most significant
/// octet equal to `0` and the least significant bit of every other octet equal
/// to `1` (Vol 3 Part A §4.2). This two-octet encoding is the canonical form
/// for values that fit in 16 bits, so a raw value is valid when it is odd and
/// its high octet is even:
///
/// ```text
/// raw & 0x0001 == 1  &&  (raw >> 8) & 0x0001 == 0
/// ```
///
/// The rule covers one-octet values such as `0x0001` (`SDP`) because their high
/// octet is zero. The newtype keeps an invalid value from reaching the PSM
/// registry or a profile configuration.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, derive_more::Display)]
#[display("{_0}")]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Psm(NonZeroU16);

impl Psm {
    /// SDP (`0x0001`).
    pub const SDP: Self = Self::from_static(0x0001);
    /// RFCOMM (`0x0003`).
    pub const RFCOMM: Self = Self::from_static(0x0003);
    /// BNEP (`0x000f`).
    pub const BNEP: Self = Self::from_static(0x000f);
    /// HID control (`0x0011`).
    pub const HID_CONTROL: Self = Self::from_static(0x0011);
    /// HID interrupt (`0x0013`).
    pub const HID_INTERRUPT: Self = Self::from_static(0x0013);
    /// AVCTP control (`0x0017`).
    pub const AVCTP: Self = Self::from_static(0x0017);
    /// AVDTP (`0x0019`).
    pub const AVDTP: Self = Self::from_static(0x0019);
    /// AVCTP browsing (`0x001b`).
    pub const AVCTP_BROWSING: Self = Self::from_static(0x001b);
    /// OBEX (`0x1001`).
    pub const OBEX: Self = Self::from_static(0x1001);
    /// MAP notification (`0x1003`).
    pub const MAP_NOTIFICATION: Self = Self::from_static(0x1003);

    /// Returns whether a raw value is a valid two-octet PSM encoding.
    ///
    /// The low octet must be odd and the high octet even (§4.2). Zero is
    /// rejected by the odd-low-octet check.
    #[must_use]
    pub(crate) const fn is_valid_raw(raw: u16) -> bool {
        raw & 0x0001 == 1 && (raw >> 8) & 0x0001 == 0
    }

    /// Creates a PSM from a raw value, returning `None` for an invalid value.
    ///
    /// A value is invalid when it is zero, when its low octet is even, or when
    /// its high octet is odd (for example `0x0101`, `0x0305`, and the
    /// `0x0100-0x01FF` / `0x0300-0x03FF` ranges from Table 4.5 note 1).
    #[must_use]
    pub const fn new(raw: u16) -> Option<Self> {
        match NonZeroU16::new(raw) {
            Some(value) if Self::is_valid_raw(raw) => Some(Self(value)),
            _ => None,
        }
    }

    /// Creates a known-valid PSM in a `const` context.
    ///
    /// # Panics
    ///
    /// Panics at compile time when `raw` is not a valid two-octet PSM encoding.
    #[must_use]
    pub const fn from_static(raw: u16) -> Self {
        assert!(Self::is_valid_raw(raw), "invalid L2CAP PSM");
        match NonZeroU16::new(raw) {
            Some(value) => Self(value),
            None => panic!("invalid L2CAP PSM"),
        }
    }

    /// Returns the raw PSM value.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0.get()
    }

    /// Returns whether this is a fixed, SIG-assigned PSM.
    ///
    /// Table 4.5 defines the fixed range as `0x0001` through `0x0EFF`; values
    /// above `0x1000` are dynamically assigned. The intervening `0x0F00-0x1000`
    /// span contains no valid PSM because a high octet of `0x0F` is odd, so the
    /// two ranges are exhaustive for valid values. Classifying by the parsed
    /// value (rather than only testing `< 0x1000`) keeps the answer independent
    /// of the encoding rule.
    #[must_use]
    pub const fn is_fixed(self) -> bool {
        self.get() <= 0x0EFF
    }

    /// Returns whether this is a dynamically assigned PSM.
    ///
    /// Dynamic PSMs are those above `0x1000` (Table 4.5).
    #[must_use]
    pub const fn is_dynamic(self) -> bool {
        self.get() > 0x1000
    }
}

impl TryFrom<u16> for Psm {
    type Error = bt_core::Error;

    fn try_from(raw: u16) -> Result<Self, Self::Error> {
        Self::new(raw).ok_or(bt_core::Error::InvalidParameter)
    }
}

impl From<Psm> for u16 {
    fn from(psm: Psm) -> Self {
        psm.get()
    }
}

/// The fixed signaling channel identifier.
pub const SIGNALING_CID: u16 = 0x0001;

/// The first dynamically assigned channel identifier.
pub const MIN_DYNAMIC_CID: u16 = 0x0040;

/// Number of consecutive dropped SDUs after which a Basic-mode channel is
/// closed.
///
/// Each channel buffers a single received SDU. While the application has not
/// consumed it, further complete SDUs cannot be stored: each is discarded and
/// reported with [`crate::Event::RxOverrun`]. Basic mode has no L2CAP flow
/// control, so after this many consecutive overruns the channel is closed with
/// [`bt_core::Status::HOST_RX_OVERRUN`], the spec-sanctioned response to an
/// application that does not drain its receive buffer (Vol 3 Part A §7.6). The
/// count is reset whenever the application consumes the buffered SDU.
pub const RX_OVERRUN_LIMIT: u8 = 8;

/// The default L2CAP MTU used when an endpoint does not advertise one.
pub const DEFAULT_MTU: u16 = 672;

/// The minimum L2CAP MTU required by the specification.
pub const MIN_MTU: u16 = 48;

/// Returns whether `timeout` is a finite Flush Timeout option value.
///
/// Core Vol 3 Part A §5.2 defines `0x0001` through `0xFFFE` as finite baseband
/// flush timeouts, `0xFFFF` as the infinite (reliable) default, and leaves
/// `0x0000` undefined. A Streaming-mode channel requires a finite value (§8.7).
pub(crate) const fn is_finite_flush_timeout(timeout: u16) -> bool {
    timeout != 0 && timeout != u16::MAX
}

/// The smallest valid ERTM transmit window.
pub const ERTM_MIN_TX_WINDOW: u8 = 1;

/// The largest valid ERTM transmit window.
pub const ERTM_MAX_TX_WINDOW: u8 = 63;

/// The ACL-U retransmission timer floor when no flush timeout exists, in
/// milliseconds.
///
/// Core Vol 3 Part A §8.6.2.1 requires at least two seconds on an ACL-U link
/// without a flush timeout. The stack does not configure a controller ACL flush
/// timeout or mark ERTM ACL packets as flushable, so this floor applies to every
/// ERTM channel.
pub const ERTM_ACL_U_MIN_RETRANSMISSION_TIMEOUT: u16 = 2_000;

/// The ACL-U monitor timer floor when no flush timeout exists, in milliseconds.
///
/// Core Vol 3 Part A §8.6.2.1 requires at least 12 seconds on an ACL-U link
/// without a flush timeout.
pub const ERTM_ACL_U_MIN_MONITOR_TIMEOUT: u16 = 12_000;

/// The default ERTM transmit window.
pub const ERTM_DEFAULT_TX_WINDOW: u8 = ERTM_MAX_TX_WINDOW;

/// The default ERTM maximum transmit count.
pub const ERTM_DEFAULT_MAX_TRANSMIT: u8 = 3;

/// The ERTM `MaxTransmit` value that requests unlimited retransmissions.
///
/// In Enhanced Retransmission mode a `MaxTransmit` of zero means infinite
/// retransmissions (Core Vol 3 Part A §5.4). It is invalid in legacy
/// Retransmission mode, which is a non-goal (see `doc/L2CAP.md`).
pub const ERTM_INFINITE_MAX_TRANSMIT: u8 = 0;

/// The ERTM retransmission timeout sent in a Configure Request, in
/// milliseconds.
///
/// Core Vol 3 Part A §8.6.2.1 requires this field to be zero when configuring a
/// channel over an ACL-U link; the effective timer is derived locally (see
/// [`ErtmParams::effective_retransmission_timeout`]).
pub const ERTM_DEFAULT_RETRANSMISSION_TIMEOUT: u16 = 0;

/// The ERTM monitor timeout sent in a Configure Request, in milliseconds.
///
/// Core Vol 3 Part A §8.6.2.1 requires this field to be zero when configuring a
/// channel over an ACL-U link; the effective timer is derived locally (see
/// [`ErtmParams::effective_monitor_timeout`]).
pub const ERTM_DEFAULT_MONITOR_TIMEOUT: u16 = 0;

/// The default Maximum PDU Size (MPS) advertised for ERTM channels.
pub const DEFAULT_MPS: u16 = DEFAULT_MTU;

/// The L2CAP channel mode.
///
/// Basic, Enhanced Retransmission, and Streaming modes are supported. Legacy
/// Retransmission mode (0x01), Flow Control mode (0x02), and the Extended
/// Window Size option are non-goals (see `doc/L2CAP.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum L2capMode {
    /// Basic mode (the default for signaling, SDP, and application channels).
    Basic,
    /// Enhanced Retransmission Mode, used by A2DP media transport.
    EnhancedRetransmission,
    /// Streaming mode: sequenced and segmented, but not acknowledged or
    /// retransmitted (Core Vol 3 Part A §8.7).
    ///
    /// The receive side flushes buffered data instead of applying backpressure,
    /// which suits isochronous traffic that must not be stalled by flow control.
    Streaming,
}

impl L2capMode {
    /// Returns the mode value used by the Retransmission and Flow Control option.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Basic => 0x00,
            Self::EnhancedRetransmission => 0x03,
            Self::Streaming => 0x04,
        }
    }

    /// Decodes a mode value.
    ///
    /// Retransmission, flow-control, and reserved values return `None`; they
    /// are rejected during configuration.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            0x00 => Some(Self::Basic),
            0x03 => Some(Self::EnhancedRetransmission),
            0x04 => Some(Self::Streaming),
            _ => None,
        }
    }

    /// Returns whether this is Enhanced Retransmission Mode.
    #[must_use]
    pub const fn is_ertm(self) -> bool {
        matches!(self, Self::EnhancedRetransmission)
    }

    /// Returns whether this is Streaming mode.
    #[must_use]
    pub const fn is_streaming(self) -> bool {
        matches!(self, Self::Streaming)
    }

    /// Returns whether this mode uses the enhanced control field and
    /// segmentation (Enhanced Retransmission or Streaming).
    #[must_use]
    pub const fn is_segmented(self) -> bool {
        matches!(self, Self::EnhancedRetransmission | Self::Streaming)
    }

    /// Returns the mode's precedence in the §5.4 state-1 algorithm.
    ///
    /// Basic has the highest precedence, then Enhanced Retransmission, then
    /// Streaming. A higher value wins over a lower one.
    #[must_use]
    pub(crate) const fn precedence(self) -> u8 {
        match self {
            Self::Basic => 2,
            Self::EnhancedRetransmission => 1,
            Self::Streaming => 0,
        }
    }
}

/// A set of L2CAP modes.
///
/// Used by [`PsmPolicy::accept_modes`] for inbound channels and by
/// [`L2capChannelParams::accept_modes`] for the channel's own configuration to
/// state which modes the channel may settle on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct L2capModeMask(u8);

impl L2capModeMask {
    /// The empty set.
    pub const NONE: Self = Self(0);
    /// Basic mode.
    pub const BASIC: Self = Self(1 << 0);
    /// Enhanced Retransmission Mode.
    pub const ENHANCED_RETRANSMISSION: Self = Self(1 << 1);
    /// Streaming mode.
    pub const STREAMING: Self = Self(1 << 2);
    /// Basic, Enhanced Retransmission, and Streaming modes.
    pub const ALL: Self = Self(Self::BASIC.0 | Self::ENHANCED_RETRANSMISSION.0 | Self::STREAMING.0);

    /// Returns the mask containing exactly `mode`.
    #[must_use]
    pub const fn from_mode(mode: L2capMode) -> Self {
        match mode {
            L2capMode::Basic => Self::BASIC,
            L2capMode::EnhancedRetransmission => Self::ENHANCED_RETRANSMISSION,
            L2capMode::Streaming => Self::STREAMING,
        }
    }

    /// Returns whether `mode` is present.
    #[must_use]
    pub const fn contains(self, mode: L2capMode) -> bool {
        self.0 & Self::from_mode(mode).0 != 0
    }

    /// Returns the union of two masks.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns whether the mask is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns the raw bit mask.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }
}

impl core::ops::BitOr for L2capModeMask {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

/// Segmentation parameters shared by ERTM and Streaming mode.
///
/// These are the parameters of the Retransmission and Flow Control option that
/// are meaningful in every segmented mode: the receive MPS and the FCS option
/// (Core Vol 3 Part A §5.4/§5.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SegmentedParams {
    /// Maximum PDU payload size: the largest I-frame payload (1-65535).
    pub mps: u16,
    /// Whether I-frames carry a 16-bit FCS.
    pub fcs: bool,
}

impl SegmentedParams {
    /// Creates segmentation parameters with the default MPS and FCS enabled.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            mps: DEFAULT_MPS,
            fcs: true,
        }
    }

    /// Returns whether the MPS is non-zero.
    ///
    /// The upper bound relative to the local MTU is checked when a channel is
    /// created.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.mps >= 1
    }
}

impl Default for SegmentedParams {
    fn default() -> Self {
        Self::new()
    }
}

/// Bounded Enhanced Retransmission Mode flow-control parameters.
///
/// These fields exist only in ERTM; Streaming mode reserves them (Core Vol 3
/// Part A §5.4). The MPS and FCS live in [`SegmentedParams`] because both
/// segmented modes use them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ErtmParams {
    /// Transmit window size (1-63).
    pub tx_window: u8,
    /// Maximum number of transmissions (0-255).
    ///
    /// In Enhanced Retransmission mode zero means unlimited retransmissions
    /// (see [`ERTM_INFINITE_MAX_TRANSMIT`]). A non-zero value caps the retries
    /// of both I-frames and the WAIT_F poll before the channel closes.
    pub max_transmit: u8,
    /// Retransmission timeout in milliseconds (any 16-bit value).
    ///
    /// Zero is the value required in a Configure Request over ACL-U
    /// (§8.6.2.1); the effective local timer is then derived from the link's
    /// flush timeout, or from the ACL-U no-flush floor.
    pub retransmission_timeout: u16,
    /// Monitor timeout in milliseconds (any 16-bit value).
    ///
    /// Zero is the value required in a Configure Request over ACL-U
    /// (§8.6.2.1); the effective local timer is then derived from the link's
    /// flush timeout, or from the ACL-U no-flush floor.
    pub monitor_timeout: u16,
}

impl ErtmParams {
    /// Creates a parameter set with the default ERTM values.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tx_window: ERTM_DEFAULT_TX_WINDOW,
            max_transmit: ERTM_DEFAULT_MAX_TRANSMIT,
            retransmission_timeout: ERTM_DEFAULT_RETRANSMISSION_TIMEOUT,
            monitor_timeout: ERTM_DEFAULT_MONITOR_TIMEOUT,
        }
    }

    /// Returns whether every field is within the specification range.
    ///
    /// The timeout fields are plain 16-bit millisecond fields with no
    /// specified bounds beyond zero being the value required in a Configure
    /// Request over ACL-U (§8.6.2.1), so every u16 is accepted; effective
    /// timers are floored locally. `max_transmit` is accepted over its full
    /// range, including zero, which means unlimited retransmissions in Enhanced
    /// Retransmission mode.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.tx_window >= ERTM_MIN_TX_WINDOW && self.tx_window <= ERTM_MAX_TX_WINDOW
    }

    /// Returns the effective Retransmission timeout for an ACL-U link, in
    /// milliseconds.
    ///
    /// Core Vol 3 Part A §8.6.2.1: without a flush timeout the value shall be at
    /// least two seconds. The stack has no controller-level flush timeout
    /// information, so zero (the required Configure Request value) and any
    /// sub-floor value are raised to the two-second ACL-U floor.
    #[must_use]
    pub const fn effective_retransmission_timeout(&self) -> u16 {
        if self.retransmission_timeout < ERTM_ACL_U_MIN_RETRANSMISSION_TIMEOUT {
            ERTM_ACL_U_MIN_RETRANSMISSION_TIMEOUT
        } else {
            self.retransmission_timeout
        }
    }

    /// Returns the effective Monitor timeout for an ACL-U link, in milliseconds.
    ///
    /// Core Vol 3 Part A §8.6.2.1: without a flush timeout the value shall be at
    /// least 12 seconds. The stack has no controller-level flush timeout
    /// information, so zero (the required Configure Request value) and any
    /// sub-floor value are raised to the 12-second ACL-U floor.
    #[must_use]
    pub const fn effective_monitor_timeout(&self) -> u16 {
        if self.monitor_timeout < ERTM_ACL_U_MIN_MONITOR_TIMEOUT {
            ERTM_ACL_U_MIN_MONITOR_TIMEOUT
        } else {
            self.monitor_timeout
        }
    }

    /// Returns a copy with the timeout fields zeroed for a Configure Request.
    ///
    /// Core Vol 3 Part A §8.6.2.1 requires both fields to be zero over ACL-U.
    #[must_use]
    pub const fn request_timeouts(self) -> Self {
        Self {
            retransmission_timeout: 0,
            monitor_timeout: 0,
            ..self
        }
    }

    /// Returns a copy carrying the effective local timeouts for a positive
    /// Configure Response.
    ///
    /// Core Vol 3 Part A §5.4 requires the response to carry the values the
    /// responder will actually use.
    #[must_use]
    pub const fn response_timeouts(self) -> Self {
        Self {
            retransmission_timeout: self.effective_retransmission_timeout(),
            monitor_timeout: self.effective_monitor_timeout(),
            ..self
        }
    }
}

impl Default for ErtmParams {
    fn default() -> Self {
        Self::new()
    }
}

/// Per-channel L2CAP parameters.
///
/// The default is a Basic-mode channel with the default MTU, no flush timeout,
/// and default segmentation parameters that are only used when [`Self::mode`]
/// is a segmented mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct L2capChannelParams {
    /// Preferred channel mode.
    ///
    /// This is the mode this side asks for in its Configure Request. The
    /// configuration procedure may still settle on another mode in
    /// [`Self::accept_modes`].
    pub mode: L2capMode,
    /// Local receive MTU advertised in the configuration procedure.
    ///
    /// The value is clamped to the stack's `L2CAP_MTU` capacity and to the
    /// specification minimum of 48 octets.
    pub mtu: u16,
    /// Flush timeout in milliseconds, when the option should be sent.
    ///
    /// `None` leaves the default `0xFFFF` (infinite) in force. The undefined
    /// value `0x0000` is rejected, and a Streaming-mode channel requires a
    /// finite timeout in `0x0001..=0xFFFE` (Core Vol 3 Part A §5.2, §8.7).
    pub flush_timeout: Option<u16>,
    /// Segmentation parameters (MPS and FCS), used by ERTM and Streaming mode.
    pub segmented: SegmentedParams,
    /// ERTM flow-control parameters, used when `mode` is Enhanced
    /// Retransmission.
    pub ertm: ErtmParams,
    /// Modes the channel may settle on when the peer proposes a different one.
    ///
    /// The channel applies the §5.4 state-1 precedence algorithm: a peer's
    /// proposal with higher precedence than [`Self::mode`] (Basic > Enhanced
    /// Retransmission > Streaming) is adopted when it is in this mask, while a
    /// lower-precedence proposal is rejected with a negative Configure Response
    /// proposing the local mode. A channel whose mask excludes the peer's mode
    /// behaves as a state-2 device: a conflict in initial configuration
    /// disconnects the channel. Narrow the mask with
    /// [`Self::with_accept_modes`] to require the preferred mode.
    ///
    /// For an inbound channel, [`PsmPolicy::accept_modes`] bounds the
    /// negotiation instead: the policy belongs to the listening service and is
    /// validated when the channel is accepted.
    pub accept_modes: L2capModeMask,
}

impl L2capChannelParams {
    /// Creates Basic-mode parameters with the given MTU.
    #[must_use]
    pub const fn basic(mtu: u16) -> Self {
        Self {
            mode: L2capMode::Basic,
            mtu,
            flush_timeout: None,
            segmented: SegmentedParams::new(),
            ertm: ErtmParams::new(),
            accept_modes: L2capModeMask::ALL,
        }
    }

    /// Creates Enhanced Retransmission-mode parameters.
    #[must_use]
    pub const fn enhanced_retransmission(
        mtu: u16,
        segmented: SegmentedParams,
        ertm: ErtmParams,
    ) -> Self {
        Self {
            mode: L2capMode::EnhancedRetransmission,
            mtu,
            flush_timeout: None,
            segmented,
            ertm,
            accept_modes: L2capModeMask::ALL,
        }
    }

    /// Creates Streaming-mode parameters with a finite flush timeout.
    ///
    /// Core Vol 3 Part A §8.7 requires a Streaming-mode channel to be
    /// configured with a finite Flush Timeout on the transmitter. The value is
    /// validated when the channel is created: `0` and `0xFFFF` are rejected.
    #[must_use]
    pub const fn streaming(mtu: u16, segmented: SegmentedParams, flush_timeout: u16) -> Self {
        Self {
            mode: L2capMode::Streaming,
            mtu,
            flush_timeout: Some(flush_timeout),
            segmented,
            ertm: ErtmParams::new(),
            accept_modes: L2capModeMask::ALL,
        }
    }

    /// Sets the modes the channel may settle on during configuration.
    ///
    /// The preferred [`Self::mode`] should be present in `accept_modes`; the
    /// mask bounds which higher-precedence peer proposals can be adopted and
    /// turning it into a single mode turns the channel into a state-2 device.
    #[must_use]
    pub const fn with_accept_modes(mut self, accept_modes: L2capModeMask) -> Self {
        self.accept_modes = accept_modes;
        self
    }

    /// Sets the flush timeout option value.
    ///
    /// The value is validated when the channel is created: `0` is undefined
    /// (§5.2), and a Streaming-mode channel requires a finite value in
    /// `0x0001..=0xFFFE` (§8.7).
    #[must_use]
    pub const fn with_flush_timeout(mut self, timeout: u16) -> Self {
        self.flush_timeout = Some(timeout);
        self
    }

    /// Sets the segmentation parameters (MPS and FCS).
    #[must_use]
    pub const fn with_segmented(mut self, segmented: SegmentedParams) -> Self {
        self.segmented = segmented;
        self
    }

    /// Sets the ERTM flow-control parameters and selects Enhanced
    /// Retransmission mode.
    #[must_use]
    pub const fn with_ertm(mut self, ertm: ErtmParams) -> Self {
        self.mode = L2capMode::EnhancedRetransmission;
        self.ertm = ertm;
        self
    }

    /// Sets the segmentation parameters and selects Streaming mode with a
    /// finite flush timeout.
    ///
    /// Core Vol 3 Part A §8.7 requires a finite Flush Timeout on a Streaming
    /// transmitter; the value is validated when the channel is created.
    #[must_use]
    pub const fn with_streaming(mut self, segmented: SegmentedParams, flush_timeout: u16) -> Self {
        self.mode = L2capMode::Streaming;
        self.segmented = segmented;
        self.flush_timeout = Some(flush_timeout);
        self
    }

    /// Derives the parameters advertised by a PSM policy.
    #[must_use]
    pub(crate) const fn from_policy(policy: PsmPolicy, mtu: u16) -> Self {
        Self {
            mode: policy.mode,
            mtu,
            flush_timeout: policy.flush_timeout,
            segmented: policy.segmented,
            ertm: policy.ertm,
            accept_modes: policy.accept_modes,
        }
    }
}

impl Default for L2capChannelParams {
    fn default() -> Self {
        Self::basic(DEFAULT_MTU)
    }
}

/// An opaque routing key that identifies the profile facade owning a PSM or a
/// channel.
///
/// The core never interprets an owner. An application assigns one owner to
/// each facade, registers the facade's PSMs with that owner, and routes
/// channel-scoped and SDP transaction events by [`crate::RoutedEvent::owner`].
/// Channels and SDP transactions that no facade owns use [`Self::UNOWNED`],
/// which the dispatcher treats as a broadcast event.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, derive_more::Debug)]
#[debug("OwnerId({})", _0)]
pub struct OwnerId(u8);

impl OwnerId {
    /// The owner value assigned to channels and PSMs with no facade.
    pub const UNOWNED: Self = Self(0);

    /// Creates an owner from a raw value.
    ///
    /// Applications normally allocate values from `1..=u8::MAX`; `0` is
    /// reserved for [`Self::UNOWNED`].
    #[must_use]
    pub const fn new(raw: u8) -> Self {
        Self(raw)
    }

    /// Returns the raw value.
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }
}

impl Default for OwnerId {
    fn default() -> Self {
        Self::UNOWNED
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for OwnerId {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(f, "OwnerId({=u8})", self.0);
    }
}

/// A local L2CAP channel identifier.
///
/// Only dynamically allocated connection-oriented channels are exposed to the
/// application; the signaling channel is handled internally.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, derive_more::Debug)]
#[debug("ChannelId(0x{:04x})", _0)]
pub struct ChannelId(u16);

impl ChannelId {
    /// Creates a channel identifier if `raw` is in the dynamic range.
    ///
    /// Returns `None` for zero, the signaling channel, and other reserved
    /// identifiers.
    pub const fn new(raw: u16) -> Option<Self> {
        if raw >= MIN_DYNAMIC_CID {
            Some(Self(raw))
        } else {
            None
        }
    }

    #[must_use]
    pub(crate) const fn from_raw(raw: u16) -> Self {
        Self(raw)
    }

    /// Returns the raw 16-bit channel identifier.
    #[must_use]
    pub const fn raw(self) -> u16 {
        self.0
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for ChannelId {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(f, "ChannelId(0x{=u16:04x})", self.0);
    }
}

/// Policy for an incoming connection request to a registered PSM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct PsmPolicy {
    /// Accept matching incoming channels without application involvement.
    ///
    /// When `false`, the stack answers the peer with a `Pending` Connection
    /// Response, emits [`crate::Event::L2capChannelRequest`], and waits for
    /// [`crate::Host::l2cap_accept`] or [`crate::Host::l2cap_reject`]. The
    /// `Pending` response keeps the request alive under the peer's ERTX timer
    /// while the application decides (§6.1.1, §6.2.2).
    pub auto_accept: bool,
    /// Security properties required before the channel is accepted or opened.
    pub security: SecurityRequirements,
    /// Local receive MTU advertised in the configuration procedure.
    ///
    /// The value is clamped to the stack's `L2CAP_MTU` capacity and to the
    /// specification minimum of 48 octets.
    pub mtu: u16,
    /// Mode used for automatically accepted inbound channels and as the default
    /// for outbound connections to this PSM.
    ///
    /// This is a preference, not a restriction: see [`Self::accept_modes`] for
    /// the modes the channel may actually settle on.
    pub mode: L2capMode,
    /// Modes an inbound channel may settle on.
    ///
    /// An application accepting manually can choose any mode in this set with
    /// [`crate::Host::l2cap_accept_with_params`]. Auto-accepted channels start
    /// with [`Self::mode`] and apply the §5.4 state-1 precedence rules: a
    /// higher-precedence proposal in this mask is adopted, a lower-precedence
    /// one is refused with the local mode proposed. Narrow the mask to a single
    /// mode to make the channel a state-2 device that disconnects on a conflict.
    ///
    /// Defaults to [`L2capModeMask::ALL`].
    pub accept_modes: L2capModeMask,
    /// Flush timeout advertised for channels using this policy.
    ///
    /// `None` leaves the `0xFFFF` (infinite) default in force. A policy whose
    /// preferred [`Self::mode`] is Streaming requires a finite value in
    /// `0x0001..=0xFFFE` (Core Vol 3 Part A §5.2, §8.7).
    pub flush_timeout: Option<u16>,
    /// Segmentation parameters (MPS and FCS) for ERTM and Streaming channels.
    pub segmented: SegmentedParams,
    /// ERTM flow-control parameters used when the selected mode is Enhanced
    /// Retransmission.
    pub ertm: ErtmParams,
}

impl PsmPolicy {
    /// Creates a policy with an explicit MTU and no security requirements.
    #[must_use]
    pub const fn new(auto_accept: bool, mtu: u16) -> Self {
        Self {
            auto_accept,
            security: SecurityRequirements::NONE,
            mtu,
            mode: L2capMode::Basic,
            accept_modes: L2capModeMask::ALL,
            flush_timeout: None,
            segmented: SegmentedParams::new(),
            ertm: ErtmParams::new(),
        }
    }

    /// Sets the security requirements for the service.
    #[must_use]
    pub const fn with_security(mut self, security: SecurityRequirements) -> Self {
        self.security = security;
        self
    }

    /// Sets the default channel mode and adds it to the accepted modes.
    #[must_use]
    pub const fn with_mode(mut self, mode: L2capMode) -> Self {
        self.mode = mode;
        self.accept_modes = self.accept_modes.union(L2capModeMask::from_mode(mode));
        self
    }

    /// Sets the modes an inbound channel may settle on.
    ///
    /// The set must be non-empty. For auto-accepted channels it must also
    /// contain the default [`Self::mode`].
    #[must_use]
    pub const fn with_accept_modes(mut self, accept_modes: L2capModeMask) -> Self {
        self.accept_modes = accept_modes;
        self
    }

    /// Sets the flush timeout option value.
    ///
    /// The value is validated when the policy is registered: `0` is undefined
    /// (§5.2), and a Streaming preference requires a finite value in
    /// `0x0001..=0xFFFE` (§8.7).
    #[must_use]
    pub const fn with_flush_timeout(mut self, timeout: u16) -> Self {
        self.flush_timeout = Some(timeout);
        self
    }

    /// Sets the segmentation parameters (MPS and FCS).
    #[must_use]
    pub const fn with_segmented(mut self, segmented: SegmentedParams) -> Self {
        self.segmented = segmented;
        self
    }

    /// Sets the ERTM parameters and prefers Enhanced Retransmission mode.
    ///
    /// Basic has higher precedence in state 1, so a peer that proposes Basic
    /// still wins unless [`Self::accept_modes`] is narrowed to require ERTM.
    #[must_use]
    pub const fn with_ertm(mut self, ertm: ErtmParams) -> Self {
        self.mode = L2capMode::EnhancedRetransmission;
        self.accept_modes = self
            .accept_modes
            .union(L2capModeMask::ENHANCED_RETRANSMISSION);
        self.ertm = ertm;
        self
    }

    /// Sets the segmentation parameters and prefers Streaming mode with a
    /// finite flush timeout.
    ///
    /// Core Vol 3 Part A §8.7 requires a finite Flush Timeout on a Streaming
    /// transmitter; the value is validated when the policy is registered.
    ///
    /// Basic and Enhanced Retransmission have higher precedence in state 1, so
    /// a peer that proposes either still wins unless [`Self::accept_modes`] is
    /// narrowed to require Streaming.
    #[must_use]
    pub const fn with_streaming(mut self, segmented: SegmentedParams, flush_timeout: u16) -> Self {
        self.mode = L2capMode::Streaming;
        self.accept_modes = self.accept_modes.union(L2capModeMask::STREAMING);
        self.segmented = segmented;
        self.flush_timeout = Some(flush_timeout);
        self
    }

    /// Creates an auto-accept policy that prefers Streaming mode with a finite
    /// flush timeout.
    #[must_use]
    pub const fn accepting_streaming(
        mtu: u16,
        segmented: SegmentedParams,
        flush_timeout: u16,
    ) -> Self {
        Self::new(true, mtu).with_streaming(segmented, flush_timeout)
    }

    /// Creates an auto-accept policy that prefers Enhanced Retransmission mode.
    #[must_use]
    pub const fn accepting_ertm(mtu: u16, segmented: SegmentedParams, ertm: ErtmParams) -> Self {
        Self::new(true, mtu)
            .with_segmented(segmented)
            .with_ertm(ertm)
    }

    /// Creates an auto-accept policy.
    #[must_use]
    pub const fn accepting(mtu: u16) -> Self {
        Self::new(true, mtu)
    }

    /// Creates a manual-accept policy.
    #[must_use]
    pub const fn manual(mtu: u16) -> Self {
        Self::new(false, mtu)
    }

    /// Creates a manual-accept policy from channel parameters.
    ///
    /// The MTU, preferred mode, accepted modes, flush timeout, segmentation and
    /// ERTM parameters are taken from `params`. No security requirements are
    /// added.
    #[must_use]
    pub const fn from_channel_params(params: L2capChannelParams) -> Self {
        Self {
            auto_accept: false,
            security: SecurityRequirements::NONE,
            mtu: params.mtu,
            mode: params.mode,
            accept_modes: params.accept_modes,
            flush_timeout: params.flush_timeout,
            segmented: params.segmented,
            ertm: params.ertm,
        }
    }
}

impl Default for PsmPolicy {
    fn default() -> Self {
        Self::new(false, DEFAULT_MTU)
    }
}

/// The result code carried in an L2CAP Connection Response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u16)]
pub enum ConnectionResult {
    /// The connection was accepted.
    Success = 0x0000,
    /// The connection is pending; a final response will follow.
    Pending = 0x0001,
    /// The PSM is not supported.
    PsmNotSupported = 0x0002,
    /// The request was rejected for security reasons.
    SecurityBlock = 0x0003,
    /// No channel resources are available.
    NoResourcesAvailable = 0x0004,
    /// The source CID is not valid.
    InvalidSourceCid = 0x0006,
    /// The source CID is already in use.
    SourceCidAlreadyAllocated = 0x0007,
}

/// The state of a connection-oriented L2CAP channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ChannelState {
    /// An inbound connection request is waiting for the application.
    WaitConnect,
    /// An outbound connection request is waiting for a response.
    WaitConnectRsp,
    /// The channel is exchanging configuration parameters.
    Config,
    /// The channel is open and can carry SDUs.
    Open,
    /// A disconnect request is outstanding.
    WaitDisconnect,
    /// The channel has been closed locally. Closed channels are removed from
    /// the table and are never returned by the accessors.
    Closed,
}

/// Whether a connection-oriented channel was opened locally or by the peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ChannelDirection {
    /// The local stack sent the connection request.
    Outbound,
    /// The peer sent the connection request and the local stack accepted it.
    Inbound,
}

/// Counters for a segmented L2CAP channel (ERTM or Streaming).
///
/// Counters are monotonically increasing for the lifetime of a channel. They
/// are also accumulated by the L2CAP layer when a channel is torn down, so a
/// monitor timeout remains observable after the channel is gone. Fields that
/// only apply to ERTM stay zero on a Streaming channel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ReliabilityCounters {
    /// I-frames retransmitted because of a timeout, REJ, or SREJ.
    pub retransmissions: u32,
    /// Frames or acknowledgements rejected as out of sequence or malformed.
    pub sequence_errors: u32,
    /// Frames rejected because their ReqSeq was outside
    /// `ExpectedAckSeq..=NextTxSeq` (§8.6.5.5 `With-Invalid-ReqSeq`).
    pub invalid_req_seq: u32,
    /// I-frames rejected because their TxSeq was outside the receive window
    /// (§8.6.5.5 `With-Invalid-TxSeq`).
    pub invalid_tx_seq: u32,
    /// Times sending stalled because the negotiated transmit window was full.
    pub window_stalls: u32,
    /// Monitor Timer expiries, each of which retried the outstanding P=1 poll.
    pub monitor_timeouts: u32,
    /// Times the maximum-transmit limit terminated the channel.
    pub max_transmit_exceeded: u32,
    /// Frames discarded because their FCS did not match.
    pub fcs_errors: u32,
    /// PDUs rejected by the §3.3.7 invalid-frame checks (steps 3 and 4): a bad
    /// PDU length, an S-frame with an information field, or an invalid SAR
    /// sequence. Each of these closes the channel.
    pub framing_errors: u32,
    /// Controller flushes that affected this channel.
    pub flushes: u32,
    /// I-frames handed to the transmit path, including retransmissions.
    pub iframes_sent: u32,
    /// Well-formed I-frames received from the peer, including duplicates and
    /// out-of-order frames.
    pub iframes_received: u32,
    /// Supervisory frames handed to the transmit path.
    pub sframes_sent: u32,
    /// Well-formed supervisory frames received from the peer.
    pub sframes_received: u32,
    /// SREJ frames sent to request selective retransmission.
    pub srej_sent: u32,
    /// REJ frames sent to request go-back-N retransmission.
    pub rej_sent: u32,
    /// RNR frames sent to report a local receive-busy condition.
    pub rnr_sent: u32,
    /// RR frames sent to acknowledge received I-frames or answer a poll.
    pub rr_sent: u32,
    /// Peak value of the §8.6.5.3 `UnackedFrames` variable observed on this
    /// channel. Aggregation reports the maximum across channels.
    pub max_unacked_frames: u32,
}

impl ReliabilityCounters {
    /// Adds the counters from another channel to this one.
    pub(crate) fn accumulate(&mut self, other: Self) {
        self.retransmissions = self.retransmissions.saturating_add(other.retransmissions);
        self.sequence_errors = self.sequence_errors.saturating_add(other.sequence_errors);
        self.invalid_req_seq = self.invalid_req_seq.saturating_add(other.invalid_req_seq);
        self.invalid_tx_seq = self.invalid_tx_seq.saturating_add(other.invalid_tx_seq);
        self.window_stalls = self.window_stalls.saturating_add(other.window_stalls);
        self.monitor_timeouts = self.monitor_timeouts.saturating_add(other.monitor_timeouts);
        self.max_transmit_exceeded = self
            .max_transmit_exceeded
            .saturating_add(other.max_transmit_exceeded);
        self.fcs_errors = self.fcs_errors.saturating_add(other.fcs_errors);
        self.framing_errors = self.framing_errors.saturating_add(other.framing_errors);
        self.flushes = self.flushes.saturating_add(other.flushes);
        self.iframes_sent = self.iframes_sent.saturating_add(other.iframes_sent);
        self.iframes_received = self.iframes_received.saturating_add(other.iframes_received);
        self.sframes_sent = self.sframes_sent.saturating_add(other.sframes_sent);
        self.sframes_received = self.sframes_received.saturating_add(other.sframes_received);
        self.srej_sent = self.srej_sent.saturating_add(other.srej_sent);
        self.rej_sent = self.rej_sent.saturating_add(other.rej_sent);
        self.rnr_sent = self.rnr_sent.saturating_add(other.rnr_sent);
        self.rr_sent = self.rr_sent.saturating_add(other.rr_sent);
        // A peak gauge does not sum: the aggregate reports the largest
        // outstanding window seen on any channel.
        if other.max_unacked_frames > self.max_unacked_frames {
            self.max_unacked_frames = other.max_unacked_frames;
        }
    }
}

/// A snapshot of a connection-oriented L2CAP channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ChannelInfo {
    /// ACL connection handle.
    pub handle: ConnHandle,
    /// Local channel identifier.
    pub local_cid: ChannelId,
    /// Peer channel identifier, once it is known.
    pub remote_cid: Option<u16>,
    /// Protocol/service multiplexer value.
    pub psm: u16,
    /// Routing owner assigned to the channel, or [`OwnerId::UNOWNED`].
    pub owner: OwnerId,
    /// Current channel state.
    pub state: ChannelState,
    /// Whether the local stack opened this channel or accepted it from the
    /// peer.
    pub direction: ChannelDirection,
    /// Local receive MTU advertised to the peer.
    pub local_mtu: u16,
    /// Peer receive MTU, once it has been advertised.
    pub remote_mtu: Option<u16>,
    /// Whether a reliable Basic-mode channel discarded a PDU whose length did
    /// not match its L2CAP header and is now known to have lost data (Vol 3
    /// Part A §7.2.2).
    pub unreliable: bool,
    /// Negotiated channel mode.
    pub mode: L2capMode,
    /// Flush timeout advertised for this channel.
    pub flush_timeout: Option<u16>,
    /// Local segmentation parameters (MPS and FCS), present for ERTM and
    /// Streaming channels.
    pub segmented: Option<SegmentedParams>,
    /// Peer segmentation parameters, present once the peer has configured a
    /// segmented channel.
    pub remote_segmented: Option<SegmentedParams>,
    /// Local ERTM flow-control parameters, present when `mode` is Enhanced
    /// Retransmission.
    pub ertm: Option<ErtmParams>,
    /// Peer ERTM flow-control parameters, present once the peer has configured
    /// an ERTM channel.
    pub remote_ertm: Option<ErtmParams>,
    /// Whether ERTM transmission is currently stalled by a full transmit window
    /// or a remote-busy condition.
    pub stalled: bool,
    /// Reliability counters, present for ERTM and Streaming channels.
    pub reliability_counters: Option<ReliabilityCounters>,
}

impl ConnectionResult {
    /// Decodes a result code.
    pub const fn from_raw(value: u16) -> Option<Self> {
        match value {
            0x0000 => Some(Self::Success),
            0x0001 => Some(Self::Pending),
            0x0002 => Some(Self::PsmNotSupported),
            0x0003 => Some(Self::SecurityBlock),
            0x0004 => Some(Self::NoResourcesAvailable),
            0x0006 => Some(Self::InvalidSourceCid),
            0x0007 => Some(Self::SourceCidAlreadyAllocated),
            _ => None,
        }
    }

    /// Returns the raw result code.
    #[must_use]
    pub const fn as_raw(self) -> u16 {
        self as u16
    }

    #[must_use]
    pub(crate) const fn status(self) -> bt_core::Status {
        use bt_core::Status;

        match self {
            Self::Success | Self::Pending => Status::SUCCESS,
            Self::PsmNotSupported => Status::UNSUPPORTED_FEATURE,
            Self::SecurityBlock => Status::INSUFFICIENT_SECURITY,
            Self::NoResourcesAvailable => Status::MEMORY_CAPACITY_EXCEEDED,
            Self::InvalidSourceCid | Self::SourceCidAlreadyAllocated => {
                Status::INVALID_HCI_COMMAND_PARAMETERS
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ErtmParams, Psm};

    #[test]
    fn valid_fixed_psms_are_accepted() {
        // One-octet values (high octet zero) and two-octet fixed values.
        for raw in [0x0001u16, 0x0003, 0x0005, 0x0011, 0x0013, 0x001b, 0x0eff] {
            let psm = Psm::new(raw).unwrap_or_else(|| panic!("{raw:#06x} should be valid"));
            assert_eq!(psm.get(), raw);
            assert!(psm.is_fixed(), "{raw:#06x} should be fixed");
            assert!(!psm.is_dynamic(), "{raw:#06x} should not be dynamic");
        }
    }

    #[test]
    fn valid_dynamic_psms_are_accepted() {
        for raw in [0x1001u16, 0x1003, 0x10ff, 0x1201, 0xeeff] {
            let psm = Psm::new(raw).unwrap_or_else(|| panic!("{raw:#06x} should be valid"));
            assert_eq!(psm.get(), raw);
            assert!(psm.is_dynamic(), "{raw:#06x} should be dynamic");
            assert!(!psm.is_fixed(), "{raw:#06x} should not be fixed");
        }
    }

    #[test]
    fn ertm_accepts_any_timeout_value() {
        let mut params = ErtmParams::new();
        assert!(params.is_valid());
        // Any 16-bit timeout is accepted; effective timers are floored
        // locally rather than rejecting the peer's configure request.
        for timeout in [0u16, 1, 199, 200, 999, 1_000, 12_000, 12_001, u16::MAX] {
            params.retransmission_timeout = timeout;
            assert!(params.is_valid(), "retransmission timeout {timeout}");
            params.monitor_timeout = timeout;
            assert!(params.is_valid(), "monitor timeout {timeout}");
        }
        params.tx_window = 0;
        assert!(!params.is_valid());
    }

    #[test]
    fn invalid_psms_are_rejected() {
        for raw in [
            0x0000u16, // zero
            0x0002,    // even low octet
            0x0100,    // even low octet and odd high octet
            0x0101,    // odd high octet
            0x01ff,    // odd high octet
            0x0300,    // even low octet and odd high octet
            0x0305,    // odd high octet
            0x0f01,    // odd high octet
            0x1000,    // even low octet
            0x1101,    // odd high octet
        ] {
            assert_eq!(Psm::new(raw), None, "{raw:#06x} should be invalid");
            assert!(
                <Psm as TryFrom<u16>>::try_from(raw).is_err(),
                "{raw:#06x} should fail TryFrom"
            );
        }
    }
}
