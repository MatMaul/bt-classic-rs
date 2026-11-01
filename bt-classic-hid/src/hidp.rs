//! The HIDP message codec.
//!
//! HIDP carries one message per L2CAP SDU. The first octet contains the
//! transaction type in the high nibble and a transaction-specific parameter in
//! the low nibble. Report transactions add a report type in the parameter,
//! followed by an optional report ID and the report bytes.
//!
//! Report IDs are not signalled on the wire. The peer knows whether they are
//! used from the HID report descriptor, so [`parse`] takes a `report_ids`
//! flag. Pass `false` in boot protocol and for report descriptors that do not
//! declare a `Report ID` item.
//!
//! HIDP does not fragment reports in the profile. A report larger than the
//! L2CAP MTU uses the deprecated `HID_DATC` transaction, which this codec
//! reports as [`Message::Unsupported`]; applications that need it should bound
//! their reports to the negotiated MTU.

use bt_classic_core::wire::Reader;

use crate::error::Error;

/// L2CAP PSM of the HID control channel.
pub const CONTROL_PSM: u16 = 0x0011;
/// L2CAP PSM of the HID interrupt channel.
pub const INTERRUPT_PSM: u16 = 0x0013;

/// The protocol ID advertised by a HID service record.
pub const HIDP_PROTOCOL: u16 = 0x0011;

/// The `HID_GET_REPORT` header flag that announces a two-octet host buffer
/// size after the report ID.
pub const GET_REPORT_BUFFER_SIZE: u8 = 0x08;

/// A HIDP transaction type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum TransactionType {
    /// A handshake response.
    Handshake,
    /// A HID_CONTROL operation.
    HidControl,
    /// A report request.
    GetReport,
    /// A report write.
    SetReport,
    /// A protocol request.
    GetProtocol,
    /// A protocol change.
    SetProtocol,
    /// An idle-rate request.
    GetIdle,
    /// An idle-rate change.
    SetIdle,
    /// Report data.
    Data,
    /// Deprecated report continuation.
    Datc,
    /// An unassigned transaction type.
    Reserved(u8),
}

impl TransactionType {
    /// Decodes a transaction type from the high nibble of a HIDP header.
    pub const fn from_raw(raw: u8) -> Self {
        match raw >> 4 {
            0x0 => Self::Handshake,
            0x1 => Self::HidControl,
            0x4 => Self::GetReport,
            0x5 => Self::SetReport,
            0x6 => Self::GetProtocol,
            0x7 => Self::SetProtocol,
            0x8 => Self::GetIdle,
            0x9 => Self::SetIdle,
            0xa => Self::Data,
            0xb => Self::Datc,
            other => Self::Reserved(other),
        }
    }

    /// Returns the transaction type's wire value.
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Handshake => 0x0,
            Self::HidControl => 0x1,
            Self::GetReport => 0x4,
            Self::SetReport => 0x5,
            Self::GetProtocol => 0x6,
            Self::SetProtocol => 0x7,
            Self::GetIdle => 0x8,
            Self::SetIdle => 0x9,
            Self::Data => 0xa,
            Self::Datc => 0xb,
            Self::Reserved(raw) => raw & 0x0f,
        }
    }
}

/// The report type carried by report transactions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ReportType {
    /// The report type carried by GET_PROTOCOL and GET_IDLE responses.
    Other,
    /// An input report.
    Input,
    /// An output report.
    Output,
    /// A feature report.
    Feature,
}

impl ReportType {
    /// Decodes a report type from the low two bits of a HIDP parameter.
    pub const fn from_raw(raw: u8) -> Self {
        match raw & 0x03 {
            0x0 => Self::Other,
            0x1 => Self::Input,
            0x2 => Self::Output,
            _ => Self::Feature,
        }
    }

    /// Returns the report type's wire value.
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Other => 0x0,
            Self::Input => 0x1,
            Self::Output => 0x2,
            Self::Feature => 0x3,
        }
    }

    /// Returns whether the type can be used in a GET_REPORT or SET_REPORT.
    pub const fn is_report(self) -> bool {
        !matches!(self, Self::Other)
    }
}

/// The HID protocol mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Protocol {
    /// The fixed boot keyboard/mouse reports.
    Boot,
    /// Reports described by the HID report descriptor.
    Report,
}

impl Protocol {
    /// Decodes a protocol byte.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Boot),
            1 => Some(Self::Report),
            _ => None,
        }
    }

    /// Returns the protocol's wire value.
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Boot => 0,
            Self::Report => 1,
        }
    }
}

/// A HIDP HANDSHAKE result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum HandshakeStatus {
    /// The request completed.
    Success,
    /// The device is too busy; retry later.
    NotReady,
    /// The report ID is not declared by the report descriptor.
    InvalidReportId,
    /// The transaction type is unsupported.
    UnsupportedRequest,
    /// A parameter is out of range or inappropriate.
    InvalidParameter,
    /// The peer could not identify the error.
    Unknown,
    /// The device needs a restart.
    Fatal,
    /// An unrecognised status code.
    Other(u8),
}

impl HandshakeStatus {
    /// Decodes a handshake status from the header parameter.
    pub const fn from_raw(raw: u8) -> Self {
        match raw & 0x0f {
            0x0 => Self::Success,
            0x1 => Self::NotReady,
            0x2 => Self::InvalidReportId,
            0x3 => Self::UnsupportedRequest,
            0x4 => Self::InvalidParameter,
            0x0e => Self::Unknown,
            0x0f => Self::Fatal,
            other => Self::Other(other),
        }
    }

    /// Returns the status's wire value.
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Success => 0x0,
            Self::NotReady => 0x1,
            Self::InvalidReportId => 0x2,
            Self::UnsupportedRequest => 0x3,
            Self::InvalidParameter => 0x4,
            Self::Unknown => 0x0e,
            Self::Fatal => 0x0f,
            Self::Other(raw) => raw & 0x0f,
        }
    }
}

/// Alias using the implementation-plan name.
pub type HidStatus = HandshakeStatus;

/// A HID_CONTROL operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ControlOperation {
    /// No operation.
    Nop,
    /// Perform a power-on self-test and reset the device.
    HardReset,
    /// Reset all internal variables.
    SoftReset,
    /// Enter a reduced-power mode.
    Suspend,
    /// Leave the reduced-power mode.
    ExitSuspend,
    /// Remove the virtual cable.
    VirtualCableUnplug,
    /// An unrecognised operation.
    Other(u8),
}

impl ControlOperation {
    /// Decodes a HID_CONTROL operation from the header parameter.
    pub const fn from_raw(raw: u8) -> Self {
        match raw & 0x0f {
            0x0 => Self::Nop,
            0x1 => Self::HardReset,
            0x2 => Self::SoftReset,
            0x3 => Self::Suspend,
            0x4 => Self::ExitSuspend,
            0x5 => Self::VirtualCableUnplug,
            other => Self::Other(other),
        }
    }

    /// Returns the operation's wire value.
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Nop => 0x0,
            Self::HardReset => 0x1,
            Self::SoftReset => 0x2,
            Self::Suspend => 0x3,
            Self::ExitSuspend => 0x4,
            Self::VirtualCableUnplug => 0x5,
            Self::Other(raw) => raw & 0x0f,
        }
    }
}

/// A decoded HIDP message borrowing its report bytes from the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Message<'a> {
    /// A HANDSHAKE response.
    Handshake(HandshakeStatus),
    /// A HID_CONTROL operation.
    Control(ControlOperation),
    /// A GET_REPORT request.
    GetReport {
        /// The requested report type.
        report_type: ReportType,
        /// The report ID, when the descriptor declares report IDs.
        report_id: Option<u8>,
        /// The host's report buffer size, when the header announced one.
        host_buffer: Option<u16>,
    },
    /// A SET_REPORT request carrying report bytes.
    SetReport {
        /// The report type.
        report_type: ReportType,
        /// The report ID, when the descriptor declares report IDs.
        report_id: Option<u8>,
        /// The report bytes, excluding the report ID.
        data: &'a [u8],
    },
    /// A GET_PROTOCOL request.
    GetProtocol,
    /// A SET_PROTOCOL request.
    SetProtocol(Protocol),
    /// A GET_IDLE request.
    GetIdle,
    /// A SET_IDLE request.
    SetIdle {
        /// The idle rate in 4 ms units; zero means infinite.
        idle: u8,
    },
    /// Report data.
    Data {
        /// The report type.
        report_type: ReportType,
        /// The report ID, when the descriptor declares report IDs.
        report_id: Option<u8>,
        /// The report bytes, excluding the report ID.
        data: &'a [u8],
    },
    /// A transaction this codec does not implement.
    Unsupported {
        /// The transaction type.
        transaction: TransactionType,
        /// The header parameter.
        parameter: u8,
    },
}

impl Message<'_> {
    /// Returns the number of bytes [`Self::encode`] writes.
    ///
    /// An unsupported message has no encoding and returns zero.
    pub const fn encoded_len(&self) -> usize {
        match self {
            Self::Handshake(_)
            | Self::Control(_)
            | Self::GetProtocol
            | Self::SetProtocol(_)
            | Self::GetIdle => 1,
            Self::SetIdle { .. } => 2,
            Self::GetReport {
                report_id,
                host_buffer,
                ..
            } => {
                1 + if report_id.is_some() { 1 } else { 0 }
                    + if host_buffer.is_some() { 2 } else { 0 }
            }
            Self::SetReport {
                report_id, data, ..
            } => 1 + if report_id.is_some() { 1 } else { 0 } + data.len(),
            Self::Data {
                report_type,
                report_id,
                data,
            } => {
                1 + if report_id.is_some() && !matches!(report_type, ReportType::Other) {
                    1
                } else {
                    0
                } + data.len()
            }
            Self::Unsupported { .. } => 0,
        }
    }

    /// Encodes the message at the start of `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Error> {
        let needed = self.encoded_len();
        if needed == 0 {
            return Err(Error::Unsupported);
        }
        if out.len() < needed {
            return Err(Error::NoResources);
        }

        let mut pos = 0;
        match self {
            Self::Handshake(status) => {
                out[pos] = header(TransactionType::Handshake, status.as_raw());
                pos += 1;
            }
            Self::Control(operation) => {
                out[pos] = header(TransactionType::HidControl, operation.as_raw());
                pos += 1;
            }
            Self::GetReport {
                report_type,
                report_id,
                host_buffer,
            } => {
                let mut parameter = report_type.as_raw();
                if host_buffer.is_some() {
                    parameter |= GET_REPORT_BUFFER_SIZE;
                }
                out[pos] = header(TransactionType::GetReport, parameter);
                pos += 1;
                if let Some(report_id) = report_id {
                    out[pos] = *report_id;
                    pos += 1;
                }
                if let Some(host_buffer) = host_buffer {
                    out[pos..pos + 2].copy_from_slice(&host_buffer.to_le_bytes());
                    pos += 2;
                }
            }
            Self::SetReport {
                report_type,
                report_id,
                data,
            } => {
                out[pos] = header(TransactionType::SetReport, report_type.as_raw());
                pos += 1;
                if let Some(report_id) = report_id {
                    out[pos] = *report_id;
                    pos += 1;
                }
                out[pos..pos + data.len()].copy_from_slice(data);
                pos += data.len();
            }
            Self::GetProtocol => {
                out[pos] = header(TransactionType::GetProtocol, 0);
                pos += 1;
            }
            Self::SetProtocol(protocol) => {
                out[pos] = header(TransactionType::SetProtocol, protocol.as_raw());
                pos += 1;
            }
            Self::GetIdle => {
                out[pos] = header(TransactionType::GetIdle, 0);
                pos += 1;
            }
            Self::SetIdle { idle } => {
                out[pos] = header(TransactionType::SetIdle, 0);
                out[pos + 1] = *idle;
                pos += 2;
            }
            Self::Data {
                report_type,
                report_id,
                data,
            } => {
                out[pos] = header(TransactionType::Data, report_type.as_raw());
                pos += 1;
                if !matches!(report_type, ReportType::Other) {
                    if let Some(report_id) = report_id {
                        out[pos] = *report_id;
                        pos += 1;
                    }
                }
                out[pos..pos + data.len()].copy_from_slice(data);
                pos += data.len();
            }
            Self::Unsupported { .. } => return Err(Error::Unsupported),
        }
        Ok(pos)
    }
}

/// Builds a HIDP header octet.
pub const fn header(transaction: TransactionType, parameter: u8) -> u8 {
    (transaction.as_raw() << 4) | (parameter & 0x0f)
}

/// Parses one HIDP message.
///
/// `report_ids` describes the peer's report descriptor: when it is `true`, a
/// report ID octet follows the header in SET_REPORT, DATA, and GET_REPORT
/// messages.
pub fn parse(packet: &[u8], report_ids: bool) -> Result<Message<'_>, Error> {
    let mut reader = Reader::new(packet);
    let first = reader.u8().map_err(|_| Error::Malformed)?;
    let transaction = TransactionType::from_raw(first);
    let parameter = first & 0x0f;

    match transaction {
        TransactionType::Handshake => {
            require_len(packet, 1)?;
            Ok(Message::Handshake(HandshakeStatus::from_raw(parameter)))
        }
        TransactionType::HidControl => {
            require_len(packet, 1)?;
            Ok(Message::Control(ControlOperation::from_raw(parameter)))
        }
        TransactionType::GetReport => {
            let report_type = ReportType::from_raw(parameter);
            if !report_type.is_report() {
                return Err(Error::InvalidParameter);
            }
            let report_id = if report_ids {
                Some(reader.u8().map_err(|_| Error::Malformed)?)
            } else {
                None
            };
            let host_buffer = if parameter & GET_REPORT_BUFFER_SIZE != 0 {
                Some(reader.le_u16().map_err(|_| Error::Malformed)?)
            } else {
                None
            };
            if !reader.is_empty() {
                return Err(Error::Malformed);
            }
            Ok(Message::GetReport {
                report_type,
                report_id,
                host_buffer,
            })
        }
        TransactionType::SetReport => {
            let report_type = ReportType::from_raw(parameter);
            if !report_type.is_report() {
                return Err(Error::InvalidParameter);
            }
            let (report_id, data) = split_report(packet, report_ids)?;
            Ok(Message::SetReport {
                report_type,
                report_id,
                data,
            })
        }
        TransactionType::GetProtocol => {
            require_len(packet, 1)?;
            if parameter != 0 {
                return Err(Error::InvalidParameter);
            }
            Ok(Message::GetProtocol)
        }
        TransactionType::SetProtocol => {
            require_len(packet, 1)?;
            if parameter & !0x01 != 0 {
                return Err(Error::InvalidParameter);
            }
            Ok(Message::SetProtocol(if parameter & 0x01 == 0 {
                Protocol::Boot
            } else {
                Protocol::Report
            }))
        }
        TransactionType::GetIdle => {
            require_len(packet, 1)?;
            if parameter != 0 {
                return Err(Error::InvalidParameter);
            }
            Ok(Message::GetIdle)
        }
        TransactionType::SetIdle => {
            require_len(packet, 2)?;
            let idle = reader.u8().map_err(|_| Error::Malformed)?;
            Ok(Message::SetIdle { idle })
        }
        TransactionType::Data => {
            let report_type = ReportType::from_raw(parameter);
            let (report_id, data) = if report_type == ReportType::Other {
                (None, reader.rest())
            } else {
                split_report(packet, report_ids)?
            };
            Ok(Message::Data {
                report_type,
                report_id,
                data,
            })
        }
        TransactionType::Datc | TransactionType::Reserved(_) => Ok(Message::Unsupported {
            transaction,
            parameter,
        }),
    }
}

fn require_len(packet: &[u8], expected: usize) -> Result<(), Error> {
    if packet.len() == expected {
        Ok(())
    } else {
        Err(Error::Malformed)
    }
}

fn split_report(packet: &[u8], report_ids: bool) -> Result<(Option<u8>, &[u8]), Error> {
    let mut reader = Reader::new(packet);
    // The header octet precedes the report; `parse` has already read it from
    // its own cursor, so skip it here.
    let _ = reader.take(1);
    let report_id = if report_ids {
        Some(reader.u8().map_err(|_| Error::Malformed)?)
    } else {
        None
    };
    Ok((report_id, reader.rest()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(message: Message<'_>, report_ids: bool) -> std::vec::Vec<u8> {
        let mut buffer = [0u8; 64];
        let len = message.encode(&mut buffer).unwrap();
        assert_eq!(len, message.encoded_len());
        let decoded = parse(&buffer[..len], report_ids).unwrap();
        assert_eq!(decoded, message);
        buffer[..len].to_vec()
    }

    #[test]
    fn control_and_handshake_vectors() {
        assert_eq!(
            round_trip(
                Message::Control(ControlOperation::VirtualCableUnplug),
                false
            ),
            [0x15]
        );
        assert_eq!(
            round_trip(Message::Control(ControlOperation::Suspend), false),
            [0x13]
        );
        assert_eq!(
            round_trip(Message::Handshake(HandshakeStatus::Success), false),
            [0x00]
        );
        assert_eq!(
            round_trip(
                Message::Handshake(HandshakeStatus::UnsupportedRequest),
                false
            ),
            [0x03]
        );
    }

    #[test]
    fn protocol_vectors() {
        assert_eq!(round_trip(Message::GetProtocol, false), [0x60]);
        assert_eq!(
            round_trip(Message::SetProtocol(Protocol::Boot), false),
            [0x70]
        );
        assert_eq!(
            round_trip(Message::SetProtocol(Protocol::Report), false),
            [0x71]
        );
        assert_eq!(round_trip(Message::GetIdle, false), [0x80]);
        assert_eq!(
            round_trip(Message::SetIdle { idle: 0x10 }, false),
            [0x90, 0x10]
        );
    }

    #[test]
    fn report_vectors() {
        assert_eq!(
            round_trip(
                Message::GetReport {
                    report_type: ReportType::Input,
                    report_id: None,
                    host_buffer: None,
                },
                false,
            ),
            [0x41]
        );
        assert_eq!(
            round_trip(
                Message::GetReport {
                    report_type: ReportType::Input,
                    report_id: Some(5),
                    host_buffer: Some(64),
                },
                true,
            ),
            [0x49, 0x05, 0x40, 0x00]
        );
        assert_eq!(
            round_trip(
                Message::SetReport {
                    report_type: ReportType::Output,
                    report_id: Some(2),
                    data: &[0xaa, 0xbb],
                },
                true,
            ),
            [0x52, 0x02, 0xaa, 0xbb]
        );
        assert_eq!(
            round_trip(
                Message::Data {
                    report_type: ReportType::Input,
                    report_id: Some(1),
                    data: &[0x01, 0x02],
                },
                true,
            ),
            [0xa1, 0x01, 0x01, 0x02]
        );
        assert_eq!(
            round_trip(
                Message::Data {
                    report_type: ReportType::Input,
                    report_id: None,
                    data: &[0x00, 0x00, 0x00],
                },
                false,
            ),
            [0xa1, 0x00, 0x00, 0x00]
        );
        // GET_PROTOCOL and GET_IDLE responses use report type OTHER and never
        // carry a report ID, even when report IDs are in use.
        let mut buffer = [0u8; 4];
        let message = Message::Data {
            report_type: ReportType::Other,
            report_id: Some(9),
            data: &[0x01],
        };
        let len = message.encode(&mut buffer).unwrap();
        assert_eq!(&buffer[..len], &[0xa0, 0x01]);
        assert_eq!(
            parse(&buffer[..len], true),
            Ok(Message::Data {
                report_type: ReportType::Other,
                report_id: None,
                data: &[0x01],
            })
        );
    }

    #[test]
    fn malformed_messages_are_rejected() {
        assert_eq!(parse(&[], false), Err(Error::Malformed));
        assert_eq!(parse(&[0x41], true), Err(Error::Malformed));
        assert_eq!(parse(&[0x49, 0x01], true), Err(Error::Malformed));
        assert_eq!(parse(&[0x90], false), Err(Error::Malformed));
        assert_eq!(parse(&[0x60, 0x00], false), Err(Error::Malformed));
        assert_eq!(parse(&[0x40], false), Err(Error::InvalidParameter));
        assert_eq!(parse(&[0x72], false), Err(Error::InvalidParameter));
    }

    #[test]
    fn deprecated_and_reserved_transactions_are_unsupported() {
        assert!(matches!(
            parse(&[0xb1, 0x00], false),
            Ok(Message::Unsupported {
                transaction: TransactionType::Datc,
                ..
            })
        ));
        assert!(matches!(
            parse(&[0xf0], false),
            Ok(Message::Unsupported {
                transaction: TransactionType::Reserved(0xf),
                ..
            })
        ));
    }
}
