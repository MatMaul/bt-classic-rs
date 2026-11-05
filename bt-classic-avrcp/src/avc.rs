//! AV/C command framing used by AVRCP.
//!
//! An AV/C frame is:
//!
//! ```text
//! octet 0  ctype
//! octet 1  subunit type (bits 7..3) and subunit ID (bits 2..0)
//! octet 2  opcode
//! octet 3.. operands
//! ```
//!
//! AVRCP control messages use the vendor-dependent opcode with the Bluetooth
//! SIG company identifier, then the AVRCP PDU identifier and parameters.
//! Passthrough and unit/subunit information use their own AV/C opcodes.

use bt_classic_core::wire::{Reader, Writer};

/// The Bluetooth SIG company identifier used by AVRCP vendor-dependent frames.
pub const COMPANY_ID: u32 = 0x0000_1958;

/// The vendor-dependent AV/C opcode.
pub const OPCODE_VENDOR_DEPENDENT: u8 = 0x00;

/// The unit-info AV/C opcode.
pub const OPCODE_UNIT_INFO: u8 = 0x30;

/// The subunit-info AV/C opcode.
pub const OPCODE_SUBUNIT_INFO: u8 = 0x31;

/// The passthrough AV/C opcode.
pub const OPCODE_PASSTHROUGH: u8 = 0x7c;

/// The monitor subunit type.
pub const SUBUNIT_MONITOR: u8 = 0x00;

/// The panel subunit type.
pub const SUBUNIT_PANEL: u8 = 0x09;

/// The unit subunit type.
pub const SUBUNIT_UNIT: u8 = 0x1f;

/// The wildcard subunit identifier.
pub const SUBUNIT_ID_IGNORE: u8 = 0x07;

/// The panel subunit identifier used by AVRCP commands.
pub const SUBUNIT_ID: u8 = 0x00;

/// Encoded length of an AV/C frame header (ctype, address, opcode).
pub const AVC_HEADER_LEN: usize = 3;

/// An error produced while coding AV/C frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display, derive_more::Error)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum AvcError {
    /// The frame is shorter than its header requires.
    #[display("malformed AV/C frame")]
    Malformed,
    /// A vendor-dependent frame does not carry the Bluetooth SIG company ID.
    #[display("unsupported AV/C company identifier")]
    BadCompany,
    /// The output buffer cannot hold the encoded frame.
    #[display("AV/C output buffer too small")]
    BufferTooSmall,
}

/// The AV/C command type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
pub enum Ctype {
    /// Control command.
    Control = 0x00,
    /// Status command.
    Status = 0x01,
    /// Specific inquiry.
    SpecificInquiry = 0x02,
    /// Notify command.
    Notify = 0x03,
    /// General inquiry.
    GeneralInquiry = 0x04,
    /// Not implemented response.
    NotImplemented = 0x08,
    /// Accepted response.
    Accepted = 0x09,
    /// Rejected response.
    Rejected = 0x0a,
    /// In-transition response.
    InTransition = 0x0b,
    /// Implemented/stable response.
    ImplementedStable = 0x0c,
    /// Changed/stable response.
    ChangedStable = 0x0d,
    /// Interim response.
    Interim = 0x0f,
    /// A reserved command or response value.
    Reserved(u8),
}

impl Ctype {
    /// Decodes a four-bit command type.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw & 0x0f {
            0x00 => Self::Control,
            0x01 => Self::Status,
            0x02 => Self::SpecificInquiry,
            0x03 => Self::Notify,
            0x04 => Self::GeneralInquiry,
            0x08 => Self::NotImplemented,
            0x09 => Self::Accepted,
            0x0a => Self::Rejected,
            0x0b => Self::InTransition,
            0x0c => Self::ImplementedStable,
            0x0d => Self::ChangedStable,
            0x0f => Self::Interim,
            other => Self::Reserved(other),
        }
    }

    /// Returns the four-bit wire value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Control => 0x00,
            Self::Status => 0x01,
            Self::SpecificInquiry => 0x02,
            Self::Notify => 0x03,
            Self::GeneralInquiry => 0x04,
            Self::NotImplemented => 0x08,
            Self::Accepted => 0x09,
            Self::Rejected => 0x0a,
            Self::InTransition => 0x0b,
            Self::ImplementedStable => 0x0c,
            Self::ChangedStable => 0x0d,
            Self::Interim => 0x0f,
            Self::Reserved(raw) => raw & 0x0f,
        }
    }

    /// Returns whether this is a response command type.
    #[must_use]
    pub const fn is_response(self) -> bool {
        self.as_raw() >= 0x08
    }

    /// Returns whether this is a command type.
    #[must_use]
    pub const fn is_command(self) -> bool {
        !self.is_response()
    }
}

/// A borrowed AV/C frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    /// Command type.
    pub ctype: Ctype,
    /// Subunit type.
    pub subunit_type: u8,
    /// Subunit identifier.
    pub subunit_id: u8,
    /// AV/C opcode.
    pub opcode: u8,
    /// Opcode-specific operands.
    pub operands: &'a [u8],
}

impl<'a> Frame<'a> {
    /// Creates a frame addressed to the panel subunit.
    #[must_use]
    pub const fn panel(ctype: Ctype, opcode: u8, operands: &'a [u8]) -> Self {
        Self {
            ctype,
            subunit_type: SUBUNIT_PANEL,
            subunit_id: SUBUNIT_ID,
            opcode,
            operands,
        }
    }

    /// Returns the encoded subunit address octet.
    #[must_use]
    pub const fn address(&self) -> u8 {
        ((self.subunit_type & 0x1f) << 3) | (self.subunit_id & 0x07)
    }

    /// Decodes an AV/C frame.
    pub fn decode(data: &'a [u8]) -> Result<Self, AvcError> {
        let mut reader = Reader::new(data);
        let ctype = reader.u8().map_err(|_| AvcError::Malformed)?;
        let address = reader.u8().map_err(|_| AvcError::Malformed)?;
        let opcode = reader.u8().map_err(|_| AvcError::Malformed)?;
        Ok(Self {
            ctype: Ctype::from_raw(ctype),
            subunit_type: (address >> 3) & 0x1f,
            subunit_id: address & 0x07,
            opcode,
            operands: reader.rest(),
        })
    }

    /// Returns the encoded frame length.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        AVC_HEADER_LEN + self.operands.len()
    }

    /// Encodes the frame at the start of `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AvcError> {
        let mut writer = Writer::new(out);
        writer
            .u8(self.ctype.as_raw())
            .map_err(|_| AvcError::BufferTooSmall)?;
        writer
            .u8(self.address())
            .map_err(|_| AvcError::BufferTooSmall)?;
        writer
            .u8(self.opcode)
            .map_err(|_| AvcError::BufferTooSmall)?;
        writer
            .bytes(self.operands)
            .map_err(|_| AvcError::BufferTooSmall)?;
        Ok(writer.written())
    }
}

/// The decoded meaning of an AV/C frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message<'a> {
    /// Unit information.
    UnitInfo {
        /// Command type.
        ctype: Ctype,
        /// Operands.
        operands: &'a [u8],
    },
    /// Subunit information.
    SubunitInfo {
        /// Command type.
        ctype: Ctype,
        /// Operands.
        operands: &'a [u8],
    },
    /// Passthrough operation.
    Passthrough {
        /// Command type.
        ctype: Ctype,
        /// Operation identifier without the state bit.
        operation: u8,
        /// Whether the button is pressed.
        pressed: bool,
    },
    /// An AVRCP vendor-dependent PDU.
    VendorDependent {
        /// Command type.
        ctype: Ctype,
        /// AVRCP PDU identifier.
        pdu: u8,
        /// PDU parameters.
        params: &'a [u8],
    },
    /// An opcode this revision does not decode.
    Unknown {
        /// Command type.
        ctype: Ctype,
        /// AV/C opcode.
        opcode: u8,
        /// Operands.
        operands: &'a [u8],
    },
}

impl<'a> Message<'a> {
    /// Classifies an AV/C frame.
    pub fn parse(frame: &Frame<'a>) -> Result<Self, AvcError> {
        match frame.opcode {
            OPCODE_UNIT_INFO => Ok(Self::UnitInfo {
                ctype: frame.ctype,
                operands: frame.operands,
            }),
            OPCODE_SUBUNIT_INFO => Ok(Self::SubunitInfo {
                ctype: frame.ctype,
                operands: frame.operands,
            }),
            OPCODE_PASSTHROUGH => {
                let Some(&operation) = frame.operands.first() else {
                    return Err(AvcError::Malformed);
                };
                Ok(Self::Passthrough {
                    ctype: frame.ctype,
                    operation: operation & 0x7f,
                    pressed: operation & 0x80 == 0,
                })
            }
            OPCODE_VENDOR_DEPENDENT => {
                if frame.operands.len() < 7 {
                    return Err(AvcError::Malformed);
                }
                let mut reader = Reader::new(frame.operands);
                let vendor = reader.u8().map_err(|_| AvcError::Malformed)?;
                let company = (u32::from(vendor) << 16)
                    | u32::from(reader.be_u16().map_err(|_| AvcError::Malformed)?);
                if company != COMPANY_ID {
                    return Err(AvcError::BadCompany);
                }
                let pdu = reader.u8().map_err(|_| AvcError::Malformed)?;
                reader.u8().map_err(|_| AvcError::Malformed)?;
                let length = reader.be_u16().map_err(|_| AvcError::Malformed)? as usize;
                let params = reader.rest();
                if params.len() < length {
                    return Err(AvcError::Malformed);
                }
                Ok(Self::VendorDependent {
                    ctype: frame.ctype,
                    pdu,
                    params: &params[..length],
                })
            }
            opcode => Ok(Self::Unknown {
                ctype: frame.ctype,
                opcode,
                operands: frame.operands,
            }),
        }
    }
}

/// Encodes an AVRCP vendor-dependent AV/C frame into `out`.
///
/// The frame is addressed to the panel subunit. Returns the number of bytes
/// written.
pub fn encode_vendor_dependent(
    ctype: Ctype,
    pdu: u8,
    params: &[u8],
    out: &mut [u8],
) -> Result<usize, AvcError> {
    if params.len() > usize::from(u16::MAX) {
        return Err(AvcError::BufferTooSmall);
    }

    let mut writer = Writer::new(out);
    writer
        .u8(ctype.as_raw())
        .map_err(|_| AvcError::BufferTooSmall)?;
    writer
        .u8(((SUBUNIT_PANEL & 0x1f) << 3) | SUBUNIT_ID)
        .map_err(|_| AvcError::BufferTooSmall)?;
    writer
        .u8(OPCODE_VENDOR_DEPENDENT)
        .map_err(|_| AvcError::BufferTooSmall)?;
    // Company identifier is a 3-octet big-endian value.
    writer.u8(0x00).map_err(|_| AvcError::BufferTooSmall)?;
    writer.u8(0x19).map_err(|_| AvcError::BufferTooSmall)?;
    writer.u8(0x58).map_err(|_| AvcError::BufferTooSmall)?;
    writer.u8(pdu).map_err(|_| AvcError::BufferTooSmall)?;
    writer.u8(0).map_err(|_| AvcError::BufferTooSmall)?; // AVRCP 1.3+ carries the packet type in AVCTP; reserved here.
    writer
        .be_u16(params.len() as u16)
        .map_err(|_| AvcError::BufferTooSmall)?;
    writer.bytes(params).map_err(|_| AvcError::BufferTooSmall)?;
    Ok(writer.written())
}

/// Encodes a passthrough AV/C frame into `out`.
pub fn encode_passthrough(
    ctype: Ctype,
    operation: u8,
    pressed: bool,
    out: &mut [u8],
) -> Result<usize, AvcError> {
    let operation = (operation & 0x7f) | if pressed { 0 } else { 0x80 };
    let mut writer = Writer::new(out);
    writer
        .u8(ctype.as_raw())
        .map_err(|_| AvcError::BufferTooSmall)?;
    writer
        .u8(((SUBUNIT_PANEL & 0x1f) << 3) | SUBUNIT_ID)
        .map_err(|_| AvcError::BufferTooSmall)?;
    writer
        .u8(OPCODE_PASSTHROUGH)
        .map_err(|_| AvcError::BufferTooSmall)?;
    writer.u8(operation).map_err(|_| AvcError::BufferTooSmall)?;
    writer.u8(0).map_err(|_| AvcError::BufferTooSmall)?; // no additional operands
    Ok(writer.written())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendor_dependent_round_trips() {
        let params = [0x01, 0x02, 0x03];
        let mut encoded = [0u8; 32];
        let len = encode_vendor_dependent(Ctype::Status, 0x10, &params, &mut encoded).unwrap();
        assert_eq!(
            &encoded[..len],
            &[
                0x01, 0x48, 0x00, 0x00, 0x19, 0x58, 0x10, 0x00, 0x00, 0x03, 1, 2, 3
            ]
        );

        let frame = Frame::decode(&encoded[..len]).unwrap();
        assert_eq!(frame.ctype, Ctype::Status);
        assert_eq!(frame.subunit_type, SUBUNIT_PANEL);
        assert_eq!(frame.subunit_id, SUBUNIT_ID);
        assert_eq!(
            Message::parse(&frame).unwrap(),
            Message::VendorDependent {
                ctype: Ctype::Status,
                pdu: 0x10,
                params: &params,
            }
        );
    }

    #[test]
    fn passthrough_round_trips() {
        let mut encoded = [0u8; 8];
        let len = encode_passthrough(Ctype::Control, 0x44, true, &mut encoded).unwrap();
        assert_eq!(&encoded[..len], &[0x00, 0x48, 0x7c, 0x44, 0x00]);

        let frame = Frame::decode(&encoded[..len]).unwrap();
        assert_eq!(
            Message::parse(&frame).unwrap(),
            Message::Passthrough {
                ctype: Ctype::Control,
                operation: 0x44,
                pressed: true,
            }
        );
    }

    #[test]
    fn vendor_dependent_rejects_foreign_company() {
        let mut encoded = [0u8; 16];
        let len = encode_vendor_dependent(Ctype::Control, 0x10, &[], &mut encoded).unwrap();
        encoded[4] = 0x00;
        let frame = Frame::decode(&encoded[..len]).unwrap();
        assert_eq!(Message::parse(&frame), Err(AvcError::BadCompany));
    }

    #[test]
    fn vendor_dependent_rejects_short_parameters() {
        let mut encoded = [0u8; 16];
        let len = encode_vendor_dependent(Ctype::Control, 0x10, &[1, 2], &mut encoded).unwrap();
        let frame = Frame::decode(&encoded[..len - 1]).unwrap();
        assert_eq!(Message::parse(&frame), Err(AvcError::Malformed));
    }

    #[test]
    fn ctype_classification() {
        assert!(Ctype::Control.is_command());
        assert!(Ctype::Notify.is_command());
        assert!(Ctype::Accepted.is_response());
        assert!(Ctype::Interim.is_response());
        assert_eq!(Ctype::from_raw(0x0e), Ctype::Reserved(0x0e));
    }
}
