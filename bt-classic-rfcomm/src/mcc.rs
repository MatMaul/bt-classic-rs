//! RFCOMM multiplexer control commands (MCC).
//!
//! MCC commands travel in the information field of UIH frames on DLCI 0. Each
//! command starts with a type octet and a length octet, followed by a
//! command-specific value. The helpers in this module code and decode those
//! values; [`crate::session`] owns the state machine that consumes them.

use bt_classic_core::wire::{Reader, Writer};

use crate::error::FrameError;
use crate::frame;

/// Parameter Negotiation command type.
pub const PN: u8 = 0x20;
/// Remote Port Negotiation command type.
pub const RPN: u8 = 0x24;
/// Remote Line Status command type.
pub const RLS: u8 = 0x14;
/// Modem Status Command type.
pub const MSC: u8 = 0x38;
/// Flow Control On command type.
pub const FCON: u8 = 0x28;
/// Flow Control Off command type.
pub const FCOFF: u8 = 0x18;
/// Test command type.
pub const TEST: u8 = 0x08;
/// Non-Supported Command response type.
pub const NSC: u8 = 0x04;

/// The maximum MCC value length accepted by this implementation.
pub const MAX_VALUE_LEN: usize = 127;

/// The convergence-layer value used by a PN command to request credit-based
/// flow control.
pub const PN_FLOW_CONTROL_COMMAND: u8 = 0xf0;
/// The convergence-layer value used by a PN response that accepts
/// credit-based flow control.
pub const PN_FLOW_CONTROL_RESPONSE: u8 = 0xe0;

/// V.24 flow-control signal.
pub const V24_FC: u8 = 0x02;
/// V.24 ready-to-communicate signal.
pub const V24_RTC: u8 = 0x04;
/// V.24 ready-to-receive signal.
pub const V24_RTR: u8 = 0x08;
/// V.24 incoming-call signal.
pub const V24_IC: u8 = 0x40;
/// V.24 data-valid signal.
pub const V24_DV: u8 = 0x80;
/// The signals reported for an idle DLC (DV, RTC, and RTR).
pub const DEFAULT_V24: u8 = V24_DV | V24_RTC | V24_RTR;

/// The default RPN baud rate (9600 bit/s).
pub const RPN_BAUD_9600: u8 = 0x03;
/// The default RPN line settings (8 data bits, 1 stop bit, no parity).
pub const RPN_LINE_8N1: u8 = 0x03;
/// The default RPN flow-control setting.
pub const RPN_FLOW_NONE: u8 = 0x00;
/// The RPN XON character.
pub const RPN_XON: u8 = 0x11;
/// The RPN XOFF character.
pub const RPN_XOFF: u8 = 0x13;
/// The parameter mask covering all RPN parameters.
pub const RPN_PARAMETER_MASK: u16 = 0x3f7f;

/// An MCC command type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum MccType {
    /// Parameter Negotiation.
    #[display("PN")]
    Pn,
    /// Remote Port Negotiation.
    #[display("RPN")]
    Rpn,
    /// Remote Line Status.
    #[display("RLS")]
    Rls,
    /// Modem Status Command.
    #[display("MSC")]
    Msc,
    /// Flow Control On.
    #[display("FCON")]
    Fcon,
    /// Flow Control Off.
    #[display("FCOFF")]
    Fcoff,
    /// Test.
    #[display("TEST")]
    Test,
    /// Non-Supported Command.
    #[display("NSC")]
    Nsc,
    /// An unknown command type.
    #[display("unknown({_0:#04x})")]
    Unknown(u8),
}

impl MccType {
    /// Decodes the six-bit command type.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            PN => Self::Pn,
            RPN => Self::Rpn,
            RLS => Self::Rls,
            MSC => Self::Msc,
            FCON => Self::Fcon,
            FCOFF => Self::Fcoff,
            TEST => Self::Test,
            NSC => Self::Nsc,
            other => Self::Unknown(other),
        }
    }

    /// Returns the six-bit command type.
    #[must_use]
    pub const fn raw(self) -> u8 {
        match self {
            Self::Pn => PN,
            Self::Rpn => RPN,
            Self::Rls => RLS,
            Self::Msc => MSC,
            Self::Fcon => FCON,
            Self::Fcoff => FCOFF,
            Self::Test => TEST,
            Self::Nsc => NSC,
            Self::Unknown(other) => other,
        }
    }
}

/// A decoded MCC command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mcc<'a> {
    /// The command type.
    pub kind: MccType,
    /// Whether the command bit is set (a command rather than a response).
    pub command: bool,
    /// The raw type octet, including the EA and C/R bits.
    pub type_octet: u8,
    /// The command value.
    pub value: &'a [u8],
}

impl<'a> Mcc<'a> {
    /// Decodes an MCC command from the UIH information field.
    pub fn parse(info: &'a [u8]) -> Result<Self, FrameError> {
        let mut reader = Reader::new(info);
        let type_octet = reader.u8().map_err(|_| FrameError::InvalidMcc)?;
        if type_octet & 0x01 == 0 {
            return Err(FrameError::InvalidMcc);
        }
        let length_octet = reader.u8().map_err(|_| FrameError::InvalidMcc)?;
        if length_octet & 0x01 == 0 {
            return Err(FrameError::InvalidMcc);
        }
        let len = (length_octet >> 1) as usize;
        let value = reader.take(len).map_err(|_| FrameError::InvalidMcc)?;
        Ok(Self {
            kind: MccType::from_raw((type_octet >> 2) & 0x3f),
            command: type_octet & 0x02 != 0,
            type_octet,
            value,
        })
    }
}

/// Encodes an MCC command into its information field.
///
/// Returns the number of octets written.
pub fn encode_info(
    out: &mut [u8],
    kind: MccType,
    command: bool,
    value: &[u8],
) -> Result<usize, FrameError> {
    if value.len() > MAX_VALUE_LEN {
        return Err(FrameError::InvalidLength);
    }
    let total = 2 + value.len();
    if out.len() < total {
        return Err(FrameError::BufferTooSmall);
    }
    let mut writer = Writer::new(out);
    writer
        .u8(((kind.raw() & 0x3f) << 2) | ((command as u8) << 1) | 0x01)
        .map_err(|_| FrameError::BufferTooSmall)?;
    writer
        .u8(((value.len() as u8) << 1) | 0x01)
        .map_err(|_| FrameError::BufferTooSmall)?;
    writer
        .bytes(value)
        .map_err(|_| FrameError::BufferTooSmall)?;
    Ok(writer.written())
}

/// A Parameter Negotiation value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Pn {
    /// The DLCI being negotiated.
    pub dlci: u8,
    /// The convergence-layer flow-control value.
    pub flow_control: u8,
    /// The DLC priority.
    pub priority: u8,
    /// The acknowledgement timer, in units of 10 ms.
    pub ack_timer: u8,
    /// The maximum information-field size.
    pub max_frame_size: u16,
    /// The maximum number of retransmissions.
    pub max_retransmissions: u8,
    /// The initial credit grant.
    pub credits: u8,
}

impl Pn {
    /// The encoded value length.
    pub const LEN: usize = 8;

    /// Decodes a PN value.
    pub fn parse(value: &[u8]) -> Result<Self, FrameError> {
        let mut reader = Reader::new(value);
        let dlci = reader.u8().map_err(|_| FrameError::InvalidMcc)?;
        let flow_control = reader.u8().map_err(|_| FrameError::InvalidMcc)?;
        let priority = reader.u8().map_err(|_| FrameError::InvalidMcc)?;
        let ack_timer = reader.u8().map_err(|_| FrameError::InvalidMcc)?;
        let max_frame_size = reader.le_u16().map_err(|_| FrameError::InvalidMcc)?;
        let max_retransmissions = reader.u8().map_err(|_| FrameError::InvalidMcc)?;
        let credits = reader.u8().map_err(|_| FrameError::InvalidMcc)?;
        Ok(Self {
            dlci,
            flow_control,
            priority,
            ack_timer,
            max_frame_size,
            max_retransmissions,
            credits,
        })
    }

    /// Encodes a PN value.
    pub fn encode(self, out: &mut [u8; Self::LEN]) {
        out[0] = self.dlci;
        out[1] = self.flow_control;
        out[2] = self.priority;
        out[3] = self.ack_timer;
        out[4..6].copy_from_slice(&self.max_frame_size.to_le_bytes());
        out[6] = self.max_retransmissions;
        out[7] = self.credits;
    }

    /// Returns whether the value requests or accepts credit-based flow control.
    #[must_use]
    pub const fn credit_based(self) -> bool {
        self.flow_control == PN_FLOW_CONTROL_COMMAND
            || self.flow_control == PN_FLOW_CONTROL_RESPONSE
    }
}

/// A Remote Port Negotiation value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Rpn {
    /// The DLCI being configured.
    pub dlci: u8,
    /// The baud-rate code.
    pub baud_rate: u8,
    /// The data bits, stop bits, and parity.
    pub line_settings: u8,
    /// The flow-control setting.
    pub flow_control: u8,
    /// The XON character.
    pub xon: u8,
    /// The XOFF character.
    pub xoff: u8,
    /// Parameters that were changed.
    pub parameter_mask: u16,
}

impl Rpn {
    /// The encoded value length.
    pub const LEN: usize = 8;

    /// Returns the default 9600 8N1 configuration.
    #[must_use]
    pub const fn default_for(dlci: u8) -> Self {
        Self {
            dlci,
            baud_rate: RPN_BAUD_9600,
            line_settings: RPN_LINE_8N1,
            flow_control: RPN_FLOW_NONE,
            xon: RPN_XON,
            xoff: RPN_XOFF,
            parameter_mask: RPN_PARAMETER_MASK,
        }
    }

    /// Decodes an RPN value.
    pub fn parse(value: &[u8]) -> Result<Self, FrameError> {
        let mut reader = Reader::new(value);
        let dlci = reader.u8().map_err(|_| FrameError::InvalidMcc)?;
        let baud_rate = reader.u8().map_err(|_| FrameError::InvalidMcc)?;
        let line_settings = reader.u8().map_err(|_| FrameError::InvalidMcc)?;
        let flow_control = reader.u8().map_err(|_| FrameError::InvalidMcc)?;
        let xon = reader.u8().map_err(|_| FrameError::InvalidMcc)?;
        let xoff = reader.u8().map_err(|_| FrameError::InvalidMcc)?;
        let parameter_mask = reader.le_u16().map_err(|_| FrameError::InvalidMcc)?;
        Ok(Self {
            dlci: frame::dlci(dlci),
            baud_rate,
            line_settings,
            flow_control,
            xon,
            xoff,
            parameter_mask,
        })
    }

    /// Encodes an RPN value.
    pub fn encode(self, out: &mut [u8; Self::LEN]) {
        out[0] = frame::address(self.dlci, true);
        out[1] = self.baud_rate;
        out[2] = self.line_settings;
        out[3] = self.flow_control;
        out[4] = self.xon;
        out[5] = self.xoff;
        out[6..8].copy_from_slice(&self.parameter_mask.to_le_bytes());
    }
}

/// A Modem Status Command value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Msc {
    /// The DLCI the signals apply to.
    pub dlci: u8,
    /// The V.24 signals, without the address EA bit.
    pub signals: u8,
}

impl Msc {
    /// The encoded value length.
    pub const LEN: usize = 2;

    /// Decodes an MSC value.
    pub fn parse(value: &[u8]) -> Result<Self, FrameError> {
        let mut reader = Reader::new(value);
        let dlci = reader.u8().map_err(|_| FrameError::InvalidMcc)?;
        let signals = reader.u8().map_err(|_| FrameError::InvalidMcc)?;
        Ok(Self {
            dlci: frame::dlci(dlci),
            signals: signals & !0x01,
        })
    }

    /// Encodes an MSC value.
    pub fn encode(self, out: &mut [u8; Self::LEN]) {
        out[0] = frame::address(self.dlci, true);
        out[1] = self.signals | 0x01;
    }

    /// Returns whether flow control is asserted.
    #[must_use]
    pub const fn flow_control(self) -> bool {
        self.signals & V24_FC != 0
    }
}

/// A Remote Line Status value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Rls {
    /// The DLCI the status applies to.
    pub dlci: u8,
    /// The line status.
    pub status: u8,
}

impl Rls {
    /// The encoded value length.
    pub const LEN: usize = 2;

    /// Decodes an RLS value.
    pub fn parse(value: &[u8]) -> Result<Self, FrameError> {
        let mut reader = Reader::new(value);
        let dlci = reader.u8().map_err(|_| FrameError::InvalidMcc)?;
        let status = reader.u8().map_err(|_| FrameError::InvalidMcc)?;
        Ok(Self {
            dlci: frame::dlci(dlci),
            status,
        })
    }

    /// Encodes an RLS value.
    pub fn encode(self, out: &mut [u8; Self::LEN]) {
        out[0] = frame::address(self.dlci, true);
        out[1] = self.status;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pn_round_trips() {
        let pn = Pn {
            dlci: 2,
            flow_control: PN_FLOW_CONTROL_COMMAND,
            priority: 0,
            ack_timer: 0,
            max_frame_size: 127,
            max_retransmissions: 0,
            credits: 7,
        };
        let mut value = [0u8; Pn::LEN];
        pn.encode(&mut value);
        assert_eq!(value, [0x02, 0xf0, 0x00, 0x00, 0x7f, 0x00, 0x00, 0x07]);
        assert_eq!(Pn::parse(&value).unwrap(), pn);
        assert!(pn.credit_based());
    }

    #[test]
    fn pn_info_matches_the_independent_vector() {
        let pn = Pn {
            dlci: 2,
            flow_control: PN_FLOW_CONTROL_COMMAND,
            priority: 0,
            ack_timer: 0,
            max_frame_size: 127,
            max_retransmissions: 0,
            credits: 7,
        };
        let mut value = [0u8; Pn::LEN];
        pn.encode(&mut value);
        let mut info = [0u8; 16];
        let len = encode_info(&mut info, MccType::Pn, true, &value).unwrap();
        assert_eq!(
            &info[..len],
            &[0x83, 0x11, 0x02, 0xf0, 0x00, 0x00, 0x7f, 0x00, 0x00, 0x07]
        );
        let decoded = Mcc::parse(&info[..len]).unwrap();
        assert_eq!(decoded.kind, MccType::Pn);
        assert!(decoded.command);
        assert_eq!(Pn::parse(decoded.value).unwrap(), pn);
    }

    #[test]
    fn rpn_uses_the_default_serial_configuration() {
        let rpn = Rpn::default_for(2);
        assert_eq!(rpn.baud_rate, RPN_BAUD_9600);
        assert_eq!(rpn.line_settings, RPN_LINE_8N1);
        let mut value = [0u8; Rpn::LEN];
        rpn.encode(&mut value);
        assert_eq!(value[0], frame::address(2, true));
        assert_eq!(Rpn::parse(&value).unwrap(), rpn);
    }

    #[test]
    fn msc_round_trips_and_reports_flow_control() {
        let msc = Msc {
            dlci: 2,
            signals: DEFAULT_V24 | V24_FC,
        };
        let mut value = [0u8; Msc::LEN];
        msc.encode(&mut value);
        assert_eq!(value, [0x0b, 0x8f]);
        let decoded = Msc::parse(&value).unwrap();
        assert_eq!(decoded.dlci, 2);
        assert!(decoded.flow_control());
    }

    #[test]
    fn malformed_mcc_values_are_rejected() {
        assert_eq!(Mcc::parse(&[]).unwrap_err(), FrameError::InvalidMcc);
        assert_eq!(Mcc::parse(&[0x83]).unwrap_err(), FrameError::InvalidMcc);
        assert_eq!(
            Mcc::parse(&[0x82, 0x01]).unwrap_err(),
            FrameError::InvalidMcc
        );
        assert_eq!(
            Mcc::parse(&[0x83, 0x05, 0x00]).unwrap_err(),
            FrameError::InvalidMcc
        );
        assert_eq!(Pn::parse(&[0; 4]).unwrap_err(), FrameError::InvalidMcc);
    }

    #[test]
    fn encode_info_rejects_oversized_values() {
        let value = [0u8; MAX_VALUE_LEN + 1];
        let mut out = [0u8; 160];
        assert_eq!(
            encode_info(&mut out, MccType::Test, true, &value).unwrap_err(),
            FrameError::InvalidLength
        );
    }
}
