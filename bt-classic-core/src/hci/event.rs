//! HCI event parsing.
//!
//! The parser receives the one-octet `Event_Code` and the already-delimited
//! `Event_Parameter` octets; it never sees the HCI Event packet header. Framing
//! is the transport's responsibility: the transport strips the packet type
//! indicator, reads `Parameter_Total_Length`, and passes exactly that many
//! parameter octets (Vol 4 Part E §5.4.4). [`parse`] does not read or validate a
//! length octet, so it cannot detect a `Parameter_Total_Length` that disagrees
//! with the delivered slice.
//!
//! Parsers are byte-oriented and bounds-checked. Unknown event codes are
//! ignored, as required by the HCI specification. Known events with too few
//! parameter bytes are rejected with [`Error::Malformed`]; extra trailing bytes
//! are accepted.
//!
//! Fixed-size tails are required in full: an Extended Inquiry Result carries
//! all 240 `Extended_Inquiry_Response` octets (Vol 4 Part E §7.7.38) and a
//! successful Remote Name Request Complete carries all 248 `Remote_Name`
//! octets (§7.7.7). A truncated tail is a framing error, not an empty value.
//!
//! Completion events that report a failure may carry only the parameters valid
//! for that failure (Vol 4 Part E §4.5.1, Table 4.1). The parser accepts those
//! shorter error forms and synthesizes neutral values for the omitted fields,
//! but still requires the full parameter set when `Status` is success. A failed
//! Remote Name Request Complete may therefore end after `BD_ADDR`; its name is
//! empty in that case.

use core::iter::FusedIterator;

use bt_core::addr::{
    AuthenticationRequirements, BdAddr, ClassOfDevice, ConnHandle, IoCapabilities, LinkKey,
    LinkKeyType, Role,
};
use bt_core::error::Error;
use bt_core::hci::codes::{self, Status};
use bt_core::wire::Reader;

/// The `Encryption_Enabled` value reported by the controller.
///
/// The parameter is a one-octet value whose table depends on the event that
/// reports it:
///
/// - `Connection Complete` (Vol 4 Part E §7.7.3) defines only `0x00` (disabled)
///   and `0x01` (enabled); use [`Self::from_connection_complete`].
/// - `Encryption Change` (Vol 4 Part E §7.7.8) defines `0x00` (off), `0x01`
///   (on with E0 for BR/EDR, or AES-CCM for LE), and `0x02` (on with AES-CCM
///   for BR/EDR); use [`Self::from_encryption_change`].
///
/// Reserved values are preserved in [`Self::Unknown`] so an otherwise
/// well-formed event is not rejected and the application still sees the raw
/// octet. They never report as enabled.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum EncryptionEnabled {
    /// Link-level encryption is off.
    #[default]
    Off,
    /// Link-level encryption is on; the event did not specify the cipher
    /// (`Connection Complete` `0x01`).
    On,
    /// Link-level encryption is on with the legacy E0 cipher for BR/EDR.
    OnE0,
    /// Link-level encryption is on with AES-CCM for BR/EDR.
    OnAesCcm,
    /// A reserved value this host does not define.
    Unknown(u8),
}

impl EncryptionEnabled {
    /// Decodes an `Encryption_Enabled` octet from a `Connection Complete` event
    /// (Vol 4 Part E §7.7.3).
    ///
    /// That event defines only `0x00` (disabled) and `0x01` (enabled), without
    /// naming a cipher. `0x02` and every other value are reserved and decode to
    /// [`Self::Unknown`], so they are not treated as enabled.
    #[must_use]
    pub const fn from_connection_complete(raw: u8) -> Self {
        match raw {
            0x00 => Self::Off,
            0x01 => Self::On,
            other => Self::Unknown(other),
        }
    }

    /// Decodes an `Encryption_Enabled` octet from an `Encryption Change` event
    /// (Vol 4 Part E §7.7.8).
    ///
    /// `0x01` is E0 for BR/EDR and AES-CCM for LE; `0x02` is AES-CCM for
    /// BR/EDR. The event carries no transport indicator, so `0x01` is reported
    /// as [`Self::OnE0`] (the BR/EDR meaning) while still counting as enabled.
    /// Every other value is reserved and decodes to [`Self::Unknown`].
    #[must_use]
    pub const fn from_encryption_change(raw: u8) -> Self {
        match raw {
            0x00 => Self::Off,
            0x01 => Self::OnE0,
            0x02 => Self::OnAesCcm,
            other => Self::Unknown(other),
        }
    }

    /// Returns the raw `Encryption_Enabled` octet.
    #[must_use]
    pub const fn raw(self) -> u8 {
        match self {
            Self::Off => 0x00,
            Self::On | Self::OnE0 => 0x01,
            Self::OnAesCcm => 0x02,
            Self::Unknown(raw) => raw,
        }
    }

    /// Returns whether encryption is positively known to be enabled.
    ///
    /// Reserved values are not known to mean "on", so they report `false` to
    /// keep security decisions conservative.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::On | Self::OnE0 | Self::OnAesCcm)
    }
}

/// Returns an encryption key size only when it is in the mandated octet range
/// `0x07..=0x10` (Vol 4 Part E §7.5.7, §7.7.8).
fn valid_encryption_key_size(raw: u8) -> Option<u8> {
    (0x07..=0x10).contains(&raw).then_some(raw)
}

/// The `Read Encryption Key Size` command complete return parameters.
///
/// Vol 4 Part E §7.5.7 defines the return parameters as `Status`,
/// `Connection_Handle`, and `Key_Size`. The key size is valid only when the
/// command succeeds and falls in the mandated `0x07..=0x10` range; anything
/// else is reported as unknown rather than trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ReadEncryptionKeySizeComplete {
    /// Completion status.
    pub status: Status,
    /// Connection handle, or the null handle when a failure omitted it.
    pub handle: ConnHandle,
    /// Encryption key size in octets, or `None` when unknown or out of range.
    pub key_size: Option<u8>,
}

impl ReadEncryptionKeySizeComplete {
    /// Decodes the `Command Complete` return parameters, including the leading
    /// status octet.
    ///
    /// Error completions may carry only the status (Vol 4 Part E §4.5.1), so a
    /// missing handle is mapped to the null handle and the key size stays
    /// unknown.
    pub fn parse(params: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(params);
        let status = reader.status()?;
        if !status.is_success() {
            return Ok(Self {
                status,
                handle: reader.handle().unwrap_or_else(|_| ConnHandle::from_bits(0)),
                key_size: None,
            });
        }

        let handle = reader.handle()?;
        let key_size = reader.u8()?;
        Ok(Self {
            status,
            handle,
            key_size: valid_encryption_key_size(key_size),
        })
    }
}

/// The `Read Local Extended Features` command complete return parameters.
///
/// Vol 4 Part E §7.4.4 defines the return parameters as `Status`,
/// `Page_Number`, `Max_Page_Number`, and the 8-octet `Extended_LMP_Features`
/// page. Error completions may carry only the status (§4.5.1), so the page
/// fields are zero and `features` is `None` when the command fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ReadLocalExtendedFeaturesComplete {
    /// Completion status.
    pub status: Status,
    /// Returned feature page number.
    pub page_number: u8,
    /// Highest feature page containing non-zero bits.
    pub max_page_number: u8,
    /// Feature bits for `page_number`, or `None` on failure.
    pub features: Option<[u8; 8]>,
}

impl ReadLocalExtendedFeaturesComplete {
    /// Decodes the `Command Complete` return parameters, including the leading
    /// status octet.
    ///
    /// A failed completion may carry only the status (Vol 4 Part E §4.5.1), so
    /// the page fields default to zero and the feature page stays unknown.
    pub fn parse(params: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(params);
        let status = reader.status()?;
        if !status.is_success() {
            return Ok(Self {
                status,
                page_number: 0,
                max_page_number: 0,
                features: None,
            });
        }

        let page_number = reader.u8()?;
        let max_page_number = reader.u8()?;
        let features = reader.array()?;
        Ok(Self {
            status,
            page_number,
            max_page_number,
            features: Some(features),
        })
    }
}

/// Size of the fixed `Extended_Inquiry_Response` tail of an Extended Inquiry
/// Result (Vol 4 Part E §7.7.38).
const EXTENDED_INQUIRY_RESPONSE_LEN: usize = 240;
/// Size of the fixed `Remote_Name` tail of a Remote Name Request Complete
/// (Vol 4 Part E §7.7.7).
const REMOTE_NAME_LEN: usize = 248;

/// A parsed HCI event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HciEvent<'a> {
    /// Inquiry completed.
    InquiryComplete {
        /// Completion status.
        status: Status,
    },
    /// One or more inquiry responses.
    InquiryResult {
        /// Parsed response records.
        results: InquiryResults<'a>,
    },
    /// One or more inquiry responses with RSSI.
    InquiryResultWithRssi {
        /// Parsed response records.
        results: InquiryResults<'a>,
    },
    /// Extended inquiry response with EIR data.
    ExtendedInquiryResult {
        /// Responding device address.
        addr: BdAddr,
        /// Page scan repetition mode.
        page_scan_repetition_mode: u8,
        /// Class of Device.
        class_of_device: ClassOfDevice,
        /// Clock offset.
        clock_offset: u16,
        /// Received signal strength.
        rssi: i8,
        /// Extended inquiry response bytes.
        eir: &'a [u8],
    },
    /// The remote device changed its page scan repetition mode.
    ///
    /// Vol 4 Part E §7.7.31. The new value must be used for later page
    /// operations directed at this device (§7.1.5, §7.1.19).
    PageScanRepetitionModeChange {
        /// Remote device address.
        addr: BdAddr,
        /// New page scan repetition mode.
        page_scan_repetition_mode: u8,
    },
    /// ACL connection completed (successfully or not).
    ConnectionComplete {
        /// Completion status.
        status: Status,
        /// Connection handle.
        handle: ConnHandle,
        /// Remote address.
        addr: BdAddr,
        /// Link type value.
        link_type: u8,
        /// Reported `Encryption_Enabled` value, decoded with the two-value
        /// table of Vol 4 Part E §7.7.3.
        encryption: EncryptionEnabled,
    },
    /// Synchronous connection completed (successfully or not).
    SynchronousConnectionComplete {
        /// Completion status.
        status: Status,
        /// SCO/eSCO connection handle.
        handle: ConnHandle,
        /// Remote address.
        addr: BdAddr,
        /// Link type value (`0x00` SCO, `0x02` eSCO).
        link_type: u8,
        /// Transmission interval in slots (eSCO only).
        transmission_interval: u8,
        /// Retransmission window in slots (eSCO only).
        retransmission_window: u8,
        /// Receive packet length in octets.
        rx_packet_length: u16,
        /// Transmit packet length in octets.
        tx_packet_length: u16,
        /// Air mode.
        air_mode: u8,
    },
    /// The parameters of a synchronous link changed.
    SynchronousConnectionChanged {
        /// Completion status.
        status: Status,
        /// SCO/eSCO connection handle.
        handle: ConnHandle,
        /// Transmission interval in slots.
        transmission_interval: u8,
        /// Retransmission window in slots.
        retransmission_window: u8,
        /// Receive packet length in octets.
        rx_packet_length: u16,
        /// Transmit packet length in octets.
        tx_packet_length: u16,
    },
    /// The connection packet types changed.
    ///
    /// Vol 4 Part E §7.7.29. Reports completion (or failure) of
    /// `HCI_Change_Connection_Packet_Type`.
    ConnectionPacketTypeChanged {
        /// Completion status.
        status: Status,
        /// Connection handle.
        handle: ConnHandle,
        /// Packet-type bitmask now permitted on the connection.
        packet_type: u16,
    },
    /// Incoming connection request.
    ConnectionRequest {
        /// Remote address.
        addr: BdAddr,
        /// Class of Device.
        class_of_device: ClassOfDevice,
        /// Link type value.
        link_type: u8,
    },
    /// ACL link disconnected.
    DisconnectionComplete {
        /// Completion status.
        status: Status,
        /// Connection handle.
        handle: ConnHandle,
        /// Disconnect reason.
        reason: Status,
    },
    /// Authentication completed.
    AuthenticationComplete {
        /// Completion status.
        status: Status,
        /// Connection handle.
        handle: ConnHandle,
    },
    /// Remote name request completed.
    RemoteNameRequestComplete {
        /// Completion status.
        status: Status,
        /// Remote address.
        addr: BdAddr,
        /// Name bytes, truncated at the first NUL; empty when a failed
        /// completion omits the name.
        name: &'a [u8],
    },
    /// Encryption changed.
    EncryptionChange {
        /// Completion status.
        status: Status,
        /// Connection handle.
        handle: ConnHandle,
        /// Reported `Encryption_Enabled` value, decoded with the table of
        /// Vol 4 Part E §7.7.8.
        encryption: EncryptionEnabled,
        /// Encryption key size for the v2 event, otherwise `None`.
        ///
        /// Only reported when the event succeeded and encryption is not off;
        /// values outside `0x07..=0x10` are reported as `None`.
        key_size: Option<u8>,
    },
    /// Remote supported features were read.
    ReadRemoteSupportedFeaturesComplete {
        /// Completion status.
        status: Status,
        /// Connection handle.
        handle: ConnHandle,
        /// LMP feature bits.
        features: [u8; 8],
    },
    /// Remote extended features were read.
    ReadRemoteExtendedFeaturesComplete {
        /// Completion status.
        status: Status,
        /// Connection handle.
        handle: ConnHandle,
        /// Feature page number.
        page_number: u8,
        /// Maximum feature page number.
        max_page_number: u8,
        /// Feature bits.
        features: [u8; 8],
    },
    /// Remote version information was read.
    ReadRemoteVersionInformationComplete {
        /// Completion status.
        status: Status,
        /// Connection handle.
        handle: ConnHandle,
        /// LMP version.
        version: u8,
        /// Manufacturer identifier.
        manufacturer: u16,
        /// LMP subversion.
        subversion: u16,
    },
    /// The local role for a link changed.
    RoleChange {
        /// Completion status.
        status: Status,
        /// Remote address.
        addr: BdAddr,
        /// New local role.
        new_role: Role,
    },
    /// A command completed.
    CommandComplete {
        /// Number of HCI command packets the controller can accept.
        num_hci_command_packets: u8,
        /// Completed command opcode.
        opcode: u16,
        /// Return parameters, including the status octet where present.
        return_params: &'a [u8],
    },
    /// A command was accepted and will complete asynchronously.
    CommandStatus {
        /// Command status.
        status: Status,
        /// Number of HCI command packets the controller can accept.
        num_hci_command_packets: u8,
        /// Command opcode.
        opcode: u16,
    },
    /// One or more ACL packets completed.
    NumberOfCompletedPackets {
        /// Per-handle completed packet counts.
        handles: CompletedPackets<'a>,
    },
    /// The controller requests a link key.
    LinkKeyRequest {
        /// Remote address.
        addr: BdAddr,
    },
    /// The controller reports a link key.
    LinkKeyNotification {
        /// Remote address.
        addr: BdAddr,
        /// Link key.
        key: LinkKey,
        /// Link key type.
        key_type: LinkKeyType,
    },
    /// The controller requests a PIN code.
    PinCodeRequest {
        /// Remote address.
        addr: BdAddr,
    },
    /// The controller requests IO capabilities.
    IoCapabilityRequest {
        /// Remote address.
        addr: BdAddr,
    },
    /// The peer's IO capabilities were received.
    IoCapabilityResponse {
        /// Remote address.
        addr: BdAddr,
        /// Peer IO capability value, kept raw so reserved values can be
        /// inspected.
        io_capability: u8,
        /// OOB data present flags.
        oob_data_present: u8,
        /// Authentication requirements.
        authentication_requirements: AuthenticationRequirements,
    },
    /// User confirmation is required.
    UserConfirmationRequest {
        /// Remote address.
        addr: BdAddr,
        /// Numeric comparison value.
        numeric_value: u32,
    },
    /// A passkey is required.
    UserPasskeyRequest {
        /// Remote address.
        addr: BdAddr,
    },
    /// A passkey should be displayed.
    UserPasskeyNotification {
        /// Remote address.
        addr: BdAddr,
        /// Passkey value.
        passkey: u32,
    },
    /// Remote OOB data is required.
    RemoteOobDataRequest {
        /// Remote address.
        addr: BdAddr,
    },
    /// Simple Pairing completed.
    SimplePairingComplete {
        /// Completion status.
        status: Status,
        /// Remote address.
        addr: BdAddr,
    },
    /// Keypress notification.
    KeypressNotification {
        /// Remote address.
        addr: BdAddr,
        /// Notification type.
        notification_type: u8,
    },
    /// Controller hardware error.
    HardwareError {
        /// Hardware error code.
        code: u8,
    },
    /// The controller's receive buffer overflowed.
    DataBufferOverflow {
        /// Link type value.
        link_type: u8,
    },
    /// An ACL packet was flushed.
    FlushOccurred {
        /// Connection handle.
        handle: ConnHandle,
    },
}

/// A single inquiry response record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InquiryResult {
    /// Responding device address.
    pub addr: BdAddr,
    /// Page scan repetition mode.
    pub page_scan_repetition_mode: u8,
    /// Class of Device.
    pub class_of_device: ClassOfDevice,
    /// Clock offset.
    pub clock_offset: u16,
    /// Received signal strength, when present.
    pub rssi: Option<i8>,
}

/// Iterator over the response records in an Inquiry Result event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InquiryResults<'a> {
    data: &'a [u8],
    count: u8,
    index: u8,
    with_rssi: bool,
}

impl<'a> InquiryResults<'a> {
    /// Size of one record in octets.
    ///
    /// A standard record carries two reserved octets after the page scan
    /// repetition mode; a record with RSSI carries one reserved octet and the
    /// RSSI octet after the clock offset. Both are 14 octets.
    const RECORD_LEN: usize = 14;

    /// Returns the offset of the class of device within a record.
    ///
    /// The second reserved octet in a standard record sits before the class of
    /// device, so every field after it is one octet later than in a record with
    /// RSSI.
    const fn class_of_device_offset(with_rssi: bool) -> usize {
        if with_rssi { 8 } else { 9 }
    }

    fn new(data: &'a [u8], count: u8, with_rssi: bool) -> Result<Self, Error> {
        let needed = usize::from(count) * Self::RECORD_LEN;
        if data.len() < needed {
            return Err(Error::Malformed);
        }

        Ok(Self {
            data,
            count,
            index: 0,
            with_rssi,
        })
    }

    /// Returns the number of records.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count as usize
    }

    /// Returns whether there are no records.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }
}

impl Iterator for InquiryResults<'_> {
    type Item = InquiryResult;

    fn next(&mut self) -> Option<Self::Item> {
        if self.index >= self.count {
            return None;
        }

        let offset = usize::from(self.index) * Self::RECORD_LEN;
        let record = &self.data[offset..offset + Self::RECORD_LEN];
        self.index += 1;

        let addr = BdAddr::new([
            record[0], record[1], record[2], record[3], record[4], record[5],
        ]);
        let cod = Self::class_of_device_offset(self.with_rssi);
        let class_of_device =
            ClassOfDevice::from_hci_bytes([record[cod], record[cod + 1], record[cod + 2]]);
        let clock_offset = u16::from_le_bytes([record[cod + 3], record[cod + 4]]);
        let rssi = self.with_rssi.then(|| record[cod + 5] as i8);

        Some(InquiryResult {
            addr,
            page_scan_repetition_mode: record[6],
            class_of_device,
            clock_offset,
            rssi,
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = usize::from(self.count - self.index);
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for InquiryResults<'_> {}
impl FusedIterator for InquiryResults<'_> {}

/// Iterator over the per-handle counts in a Number Of Completed Packets event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletedPackets<'a> {
    data: &'a [u8],
    count: u8,
    index: u8,
}

impl<'a> CompletedPackets<'a> {
    fn new(data: &'a [u8], count: u8) -> Result<Self, Error> {
        let needed = usize::from(count) * 4;
        if data.len() < needed {
            return Err(Error::Malformed);
        }

        Ok(Self {
            data,
            count,
            index: 0,
        })
    }

    /// Returns the number of handle/count pairs.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count as usize
    }

    /// Returns whether there are no pairs.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }
}

impl Iterator for CompletedPackets<'_> {
    type Item = (ConnHandle, u16);

    fn next(&mut self) -> Option<Self::Item> {
        if self.index >= self.count {
            return None;
        }

        let offset = usize::from(self.index) * 4;
        let record = &self.data[offset..offset + 4];
        self.index += 1;

        let handle = ConnHandle::from_bits(u16::from_le_bytes([record[0], record[1]]));
        let completed = u16::from_le_bytes([record[2], record[3]]);
        Some((handle, completed))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = usize::from(self.count - self.index);
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for CompletedPackets<'_> {}
impl FusedIterator for CompletedPackets<'_> {}

/// Returns whether an event's parameters carry secret material.
///
/// Logging redacts the parameters of these events instead of logging the link
/// key or passkey they carry.
#[must_use]
pub const fn carries_secret(code: u8) -> bool {
    matches!(
        code,
        codes::event_code::LINK_KEY_NOTIFICATION | codes::event_code::USER_PASSKEY_NOTIFICATION
    )
}

/// Remaining parameter length after `Status` in a full `Connection Complete`
/// event: `Connection_Handle`, `BD_ADDR`, `Link_Type`, `Encryption_Enabled`.
const CONNECTION_COMPLETE_AFTER_STATUS_LEN: usize = 2 + 6 + 1 + 1;

/// Remaining parameter length after `Status` in a full `Synchronous Connection
/// Complete` event: the `Connection Complete` fields plus the eSCO parameters.
const SYNCHRONOUS_CONNECTION_COMPLETE_AFTER_STATUS_LEN: usize = 2 + 6 + 1 + 1 + 1 + 2 + 2 + 1;

/// Reads the `Connection_Handle` and `BD_ADDR` of a failed connection
/// completion event.
///
/// Table 4.1 of Vol 4 Part E §4.5.1 allows only `BD_ADDR` after `Status`, and
/// §4.5.1 leaves any further parameters implementation specific. `reader` is
/// positioned just after `Status`. Some controllers keep the complete event's
/// full parameter body, including the leading `Connection_Handle`, even on
/// failure; accept that layout only when the remaining body has exactly
/// `full_after_status` octets. Shorter bodies always decode `BD_ADDR` directly
/// after `Status` and ignore trailing octets, so the address is never shifted.
fn short_connection_params(
    reader: &mut Reader<'_>,
    full_after_status: usize,
) -> Result<(ConnHandle, BdAddr), Error> {
    if reader.remaining() == full_after_status {
        Ok((reader.handle()?, reader.addr()?))
    } else if reader.remaining() >= 6 {
        Ok((ConnHandle::from_bits(0), reader.addr()?))
    } else {
        Err(Error::Malformed)
    }
}

/// Parses an HCI event from its code and `Event_Parameter` octets.
///
/// `params` is the already-framed parameter payload, excluding the HCI Event
/// packet header. The caller (normally the HCI transport) is responsible for
/// reading the packet type indicator and the one-octet `Parameter_Total_Length`
/// from the wire and passing exactly those parameter octets (Vol 4 Part E
/// §5.4.4). This function does not read a length octet, so it cannot detect a
/// `Parameter_Total_Length` that disagrees with `params`: a slice too short for
/// the event's fixed fields returns [`Error::Malformed`], while extra trailing
/// octets are ignored.
///
/// Returns `Ok(None)` for event codes that this core does not recognize.
pub fn parse(code: u8, params: &[u8]) -> Result<Option<HciEvent<'_>>, Error> {
    use codes::event_code as ev;

    let mut reader = Reader::new(params);
    let event = match code {
        ev::INQUIRY_COMPLETE => HciEvent::InquiryComplete {
            status: reader.status()?,
        },
        ev::INQUIRY_RESULT => {
            let count = reader.u8()?;
            HciEvent::InquiryResult {
                results: InquiryResults::new(reader.rest(), count, false)?,
            }
        }
        ev::INQUIRY_RESULT_WITH_RSSI => {
            let count = reader.u8()?;
            HciEvent::InquiryResultWithRssi {
                results: InquiryResults::new(reader.rest(), count, true)?,
            }
        }
        ev::EXTENDED_INQUIRY_RESULT => {
            let _num_responses = reader.u8()?;
            let addr = reader.addr()?;
            let page_scan_repetition_mode = reader.u8()?;
            let _reserved = reader.u8()?;
            let class_of_device = reader.class_of_device()?;
            let clock_offset = reader.le_u16()?;
            let rssi = reader.u8()? as i8;
            // The controller zero-fills this field when it did not receive an
            // extended inquiry response, so a short tail is never a legitimate
            // "empty" value.
            let eir = reader.take(EXTENDED_INQUIRY_RESPONSE_LEN)?;
            HciEvent::ExtendedInquiryResult {
                addr,
                page_scan_repetition_mode,
                class_of_device,
                clock_offset,
                rssi,
                eir,
            }
        }
        ev::PAGE_SCAN_REPETITION_MODE_CHANGE => HciEvent::PageScanRepetitionModeChange {
            addr: reader.addr()?,
            page_scan_repetition_mode: reader.u8()?,
        },
        ev::CONNECTION_COMPLETE => {
            let status = reader.status()?;
            if status.is_success() {
                HciEvent::ConnectionComplete {
                    status,
                    handle: reader.handle()?,
                    addr: reader.addr()?,
                    link_type: reader.u8()?,
                    encryption: EncryptionEnabled::from_connection_complete(reader.u8()?),
                }
            } else {
                let (handle, addr) =
                    short_connection_params(&mut reader, CONNECTION_COMPLETE_AFTER_STATUS_LEN)?;
                // Extra trailing fields are implementation specific. Keep them
                // when sent so a failure still carries the link type used for
                // synchronous routing.
                HciEvent::ConnectionComplete {
                    status,
                    handle,
                    addr,
                    link_type: reader.u8().unwrap_or(0),
                    encryption: reader.u8().map_or(
                        EncryptionEnabled::Off,
                        EncryptionEnabled::from_connection_complete,
                    ),
                }
            }
        }
        ev::CONNECTION_REQUEST => HciEvent::ConnectionRequest {
            addr: reader.addr()?,
            class_of_device: reader.class_of_device()?,
            link_type: reader.u8()?,
        },
        ev::SYNCHRONOUS_CONNECTION_COMPLETE => {
            let status = reader.status()?;
            if status.is_success() {
                HciEvent::SynchronousConnectionComplete {
                    status,
                    handle: reader.handle()?,
                    addr: reader.addr()?,
                    link_type: reader.u8()?,
                    transmission_interval: reader.u8()?,
                    retransmission_window: reader.u8()?,
                    rx_packet_length: reader.le_u16()?,
                    tx_packet_length: reader.le_u16()?,
                    air_mode: reader.u8()?,
                }
            } else {
                let (handle, addr) = short_connection_params(
                    &mut reader,
                    SYNCHRONOUS_CONNECTION_COMPLETE_AFTER_STATUS_LEN,
                )?;
                HciEvent::SynchronousConnectionComplete {
                    status,
                    handle,
                    addr,
                    link_type: 0,
                    transmission_interval: 0,
                    retransmission_window: 0,
                    rx_packet_length: 0,
                    tx_packet_length: 0,
                    air_mode: 0,
                }
            }
        }
        ev::CONNECTION_PACKET_TYPE_CHANGED => {
            let status = reader.status()?;
            let handle = reader.handle()?;
            let packet_type = if status.is_success() {
                reader.le_u16()?
            } else {
                // A failed event may stop after the handle; preserve the
                // reported mask when present and zero otherwise.
                reader.le_u16().unwrap_or(0)
            };
            HciEvent::ConnectionPacketTypeChanged {
                status,
                handle,
                packet_type,
            }
        }
        ev::SYNCHRONOUS_CONNECTION_CHANGED => {
            let status = reader.status()?;
            let handle = reader.handle()?;
            // Vol 4 Part E §4.5.1: a failed event may carry only Status and the
            // Connection_Handle; the eSCO parameters are implementation
            // specific. The full parameter set is still required on success.
            let (transmission_interval, retransmission_window, rx_packet_length, tx_packet_length) =
                if status.is_success() {
                    (
                        reader.u8()?,
                        reader.u8()?,
                        reader.le_u16()?,
                        reader.le_u16()?,
                    )
                } else {
                    (
                        reader.u8().unwrap_or(0),
                        reader.u8().unwrap_or(0),
                        reader.le_u16().unwrap_or(0),
                        reader.le_u16().unwrap_or(0),
                    )
                };
            HciEvent::SynchronousConnectionChanged {
                status,
                handle,
                transmission_interval,
                retransmission_window,
                rx_packet_length,
                tx_packet_length,
            }
        }
        ev::DISCONNECTION_COMPLETE => {
            let status = reader.status()?;
            // The handle is valid even on failure so the host can identify the
            // link; the reason is not valid for a failed event.
            let handle = reader.handle()?;
            let reason = if status.is_success() {
                reader.status()?
            } else {
                reader.status().unwrap_or(Status::SUCCESS)
            };
            HciEvent::DisconnectionComplete {
                status,
                handle,
                reason,
            }
        }
        ev::AUTHENTICATION_COMPLETE => HciEvent::AuthenticationComplete {
            status: reader.status()?,
            handle: reader.handle()?,
        },
        ev::REMOTE_NAME_REQUEST_COMPLETE => {
            let status = reader.status()?;
            let addr = reader.addr()?;
            // A successful completion always carries the fixed 248-octet name
            // field. §4.5.1 lets a failed completion stop after the parameters
            // that identify the command, so only accept a partial tail there.
            let raw = if status.is_success() {
                reader.take(REMOTE_NAME_LEN)?
            } else {
                let len = reader.remaining().min(REMOTE_NAME_LEN);
                reader.take(len)?
            };
            let name = match raw.iter().position(|byte| *byte == 0) {
                Some(end) => &raw[..end],
                None => raw,
            };
            HciEvent::RemoteNameRequestComplete { status, addr, name }
        }
        ev::ENCRYPTION_CHANGE => {
            let status = reader.status()?;
            let handle = reader.handle()?;
            // `Encryption_Enabled` is not valid on a failed event.
            let encryption = if status.is_success() {
                EncryptionEnabled::from_encryption_change(reader.u8()?)
            } else {
                reader.u8().map_or(
                    EncryptionEnabled::Off,
                    EncryptionEnabled::from_encryption_change,
                )
            };
            HciEvent::EncryptionChange {
                status,
                handle,
                encryption,
                key_size: None,
            }
        }
        ev::ENCRYPTION_CHANGE_V2 => {
            let status = reader.status()?;
            let handle = reader.handle()?;
            let encryption = if status.is_success() {
                EncryptionEnabled::from_encryption_change(reader.u8()?)
            } else {
                reader.u8().map_or(
                    EncryptionEnabled::Off,
                    EncryptionEnabled::from_encryption_change,
                )
            };
            // Only the v2 event carries a key size. §7.7.8 says it shall be
            // ignored when encryption is off, and it is not valid on failure;
            // out-of-range values are reported as unknown just like
            // `Read Encryption Key Size` (§7.5.7).
            let key_size = if status.is_success() {
                let raw = reader.u8()?;
                match encryption {
                    EncryptionEnabled::Off => None,
                    _ => valid_encryption_key_size(raw),
                }
            } else {
                None
            };
            HciEvent::EncryptionChange {
                status,
                handle,
                encryption,
                key_size,
            }
        }
        ev::READ_REMOTE_SUPPORTED_FEATURES_COMPLETE => {
            let status = reader.status()?;
            let handle = reader.handle()?;
            // LMP feature bits are not valid on a failed event.
            let features = if status.is_success() {
                reader.array()?
            } else {
                reader.array().unwrap_or([0u8; 8])
            };
            HciEvent::ReadRemoteSupportedFeaturesComplete {
                status,
                handle,
                features,
            }
        }
        ev::READ_REMOTE_EXTENDED_FEATURES_COMPLETE => {
            let status = reader.status()?;
            let handle = reader.handle()?;
            let (page_number, max_page_number, features) = if status.is_success() {
                (reader.u8()?, reader.u8()?, reader.array()?)
            } else {
                (
                    reader.u8().unwrap_or(0),
                    reader.u8().unwrap_or(0),
                    reader.array().unwrap_or([0u8; 8]),
                )
            };
            HciEvent::ReadRemoteExtendedFeaturesComplete {
                status,
                handle,
                page_number,
                max_page_number,
                features,
            }
        }
        ev::READ_REMOTE_VERSION_INFORMATION_COMPLETE => {
            let status = reader.status()?;
            let handle = reader.handle()?;
            let (version, manufacturer, subversion) = if status.is_success() {
                (reader.u8()?, reader.le_u16()?, reader.le_u16()?)
            } else {
                (
                    reader.u8().unwrap_or(0),
                    reader.le_u16().unwrap_or(0),
                    reader.le_u16().unwrap_or(0),
                )
            };
            HciEvent::ReadRemoteVersionInformationComplete {
                status,
                handle,
                version,
                manufacturer,
                subversion,
            }
        }
        ev::ROLE_CHANGE => {
            let status = reader.status()?;
            // The address is valid even on failure so the host can identify
            // the link; `New_Role` is not.
            let addr = reader.addr()?;
            let new_role = if status.is_success() {
                Role::from_hci(reader.u8()?)
            } else {
                reader.u8().map(Role::from_hci).unwrap_or(Role::Central)
            };
            HciEvent::RoleChange {
                status,
                addr,
                new_role,
            }
        }
        ev::COMMAND_COMPLETE => HciEvent::CommandComplete {
            num_hci_command_packets: reader.u8()?,
            opcode: reader.le_u16()?,
            return_params: reader.rest(),
        },
        ev::COMMAND_STATUS => HciEvent::CommandStatus {
            status: reader.status()?,
            num_hci_command_packets: reader.u8()?,
            opcode: reader.le_u16()?,
        },
        ev::NUMBER_OF_COMPLETED_PACKETS => {
            let count = reader.u8()?;
            HciEvent::NumberOfCompletedPackets {
                handles: CompletedPackets::new(reader.rest(), count)?,
            }
        }
        ev::LINK_KEY_REQUEST => HciEvent::LinkKeyRequest {
            addr: reader.addr()?,
        },
        ev::LINK_KEY_NOTIFICATION => {
            let addr = reader.addr()?;
            let key = LinkKey::new(reader.array()?);
            let raw_type = reader.u8()?;
            let key_type =
                LinkKeyType::from_hci(raw_type).unwrap_or(LinkKeyType::Unknown(raw_type));
            HciEvent::LinkKeyNotification {
                addr,
                key,
                key_type,
            }
        }
        ev::PIN_CODE_REQUEST => HciEvent::PinCodeRequest {
            addr: reader.addr()?,
        },
        ev::IO_CAPABILITY_REQUEST => HciEvent::IoCapabilityRequest {
            addr: reader.addr()?,
        },
        ev::IO_CAPABILITY_RESPONSE => HciEvent::IoCapabilityResponse {
            addr: reader.addr()?,
            io_capability: reader.u8()?,
            oob_data_present: reader.u8()?,
            authentication_requirements: AuthenticationRequirements::from_hci(reader.u8()?),
        },
        ev::USER_CONFIRMATION_REQUEST => HciEvent::UserConfirmationRequest {
            addr: reader.addr()?,
            numeric_value: reader.le_u32()?,
        },
        ev::USER_PASSKEY_REQUEST => HciEvent::UserPasskeyRequest {
            addr: reader.addr()?,
        },
        ev::REMOTE_OOB_DATA_REQUEST => HciEvent::RemoteOobDataRequest {
            addr: reader.addr()?,
        },
        ev::SIMPLE_PAIRING_COMPLETE => HciEvent::SimplePairingComplete {
            status: reader.status()?,
            addr: reader.addr()?,
        },
        ev::USER_PASSKEY_NOTIFICATION => HciEvent::UserPasskeyNotification {
            addr: reader.addr()?,
            passkey: reader.le_u32()?,
        },
        ev::KEYPRESS_NOTIFICATION => HciEvent::KeypressNotification {
            addr: reader.addr()?,
            notification_type: reader.u8()?,
        },
        ev::HARDWARE_ERROR => HciEvent::HardwareError { code: reader.u8()? },
        ev::DATA_BUFFER_OVERFLOW => HciEvent::DataBufferOverflow {
            link_type: reader.u8()?,
        },
        ev::FLUSH_OCCURRED => HciEvent::FlushOccurred {
            handle: reader.handle()?,
        },
        _ => return Ok(None),
    };

    Ok(Some(event))
}

/// HCI-typed accessors on the shared wire cursor.
trait HciReader {
    fn status(&mut self) -> Result<Status, Error>;
    fn handle(&mut self) -> Result<ConnHandle, Error>;
    fn addr(&mut self) -> Result<BdAddr, Error>;
    fn class_of_device(&mut self) -> Result<ClassOfDevice, Error>;
}

impl HciReader for Reader<'_> {
    fn status(&mut self) -> Result<Status, Error> {
        Ok(Status::new(self.u8()?))
    }

    fn handle(&mut self) -> Result<ConnHandle, Error> {
        Ok(ConnHandle::from_bits(self.le_u16()?))
    }

    fn addr(&mut self) -> Result<BdAddr, Error> {
        Ok(BdAddr::new(self.array()?))
    }

    fn class_of_device(&mut self) -> Result<ClassOfDevice, Error> {
        Ok(ClassOfDevice::from_hci_bytes(self.array()?))
    }
}

/// Returns whether an IO capability value is known to this core.
#[must_use]
pub const fn is_known_io_capability(value: u8) -> bool {
    IoCapabilities::from_hci(value).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_complete_parses_return_params() {
        let params = [0x01, 0x03, 0x0c, 0x00];
        let event = parse(codes::event_code::COMMAND_COMPLETE, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::CommandComplete {
                num_hci_command_packets: 1,
                opcode: codes::op::RESET,
                return_params: &[0x00],
            }
        );
    }

    #[test]
    fn command_complete_rejects_truncated_header() {
        let params = [0x01, 0x03];
        assert_eq!(
            parse(codes::event_code::COMMAND_COMPLETE, &params),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn read_encryption_key_size_complete_parses_key_size() {
        let complete = ReadEncryptionKeySizeComplete::parse(&[0x00, 0x23, 0x01, 0x10]).unwrap();
        assert_eq!(
            complete,
            ReadEncryptionKeySizeComplete {
                status: Status::SUCCESS,
                handle: ConnHandle::new(0x0123).unwrap(),
                key_size: Some(16),
            }
        );
    }

    #[test]
    fn read_encryption_key_size_complete_rejects_out_of_range_size() {
        // The mandated range is 0x07..=0x10; do not trust anything else.
        for key_size in [0x00, 0x06, 0x11, 0xff] {
            let complete =
                ReadEncryptionKeySizeComplete::parse(&[0x00, 0x23, 0x01, key_size]).unwrap();
            assert_eq!(complete.status, Status::SUCCESS);
            assert_eq!(complete.key_size, None, "key size {key_size:#04x}");
        }
    }

    #[test]
    fn read_encryption_key_size_complete_accepts_error_short_form() {
        let complete = ReadEncryptionKeySizeComplete::parse(&[0x2f]).unwrap();
        assert_eq!(complete.status, Status::INSUFFICIENT_SECURITY);
        assert_eq!(complete.handle, ConnHandle::from_bits(0));
        assert_eq!(complete.key_size, None);
        // A success still requires the handle and key size.
        assert_eq!(
            ReadEncryptionKeySizeComplete::parse(&[0x00, 0x23]),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn read_local_extended_features_complete_parses_page() {
        let complete = ReadLocalExtendedFeaturesComplete::parse(&[
            0x00, 0x02, 0x02, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        ])
        .unwrap();
        assert_eq!(
            complete,
            ReadLocalExtendedFeaturesComplete {
                status: Status::SUCCESS,
                page_number: 2,
                max_page_number: 2,
                features: Some([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]),
            }
        );
    }

    #[test]
    fn read_local_extended_features_complete_accepts_error_short_form() {
        let complete =
            ReadLocalExtendedFeaturesComplete::parse(&[Status::UNSUPPORTED_FEATURE.raw()]).unwrap();
        assert_eq!(complete.status, Status::UNSUPPORTED_FEATURE);
        assert_eq!(complete.page_number, 0);
        assert_eq!(complete.max_page_number, 0);
        assert_eq!(complete.features, None);
        // A success still requires the page fields and the 8-octet mask.
        assert_eq!(
            ReadLocalExtendedFeaturesComplete::parse(&[0x00, 0x02, 0x02]),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn io_capability_response_preserves_reserved_br_edr_values() {
        // Vol 4 Part E §7.7.41 defines 0x00-0x03 for BR/EDR. 0x04 is the
        // LE-only KeyboardDisplay value; it is reserved here but must not fail
        // the whole event parse.
        let params = [1, 2, 3, 4, 5, 6, 0x04, 0x00, 0x02];
        let event = parse(codes::event_code::IO_CAPABILITY_RESPONSE, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::IoCapabilityResponse {
                addr: BdAddr::new([1, 2, 3, 4, 5, 6]),
                io_capability: 0x04,
                oob_data_present: 0x00,
                authentication_requirements: AuthenticationRequirements::from_hci(0x02),
            }
        );

        for value in 0x00..=0x03 {
            assert!(is_known_io_capability(value), "value {value:#04x}");
        }
        for value in [0x04, 0x05, 0xff] {
            assert!(!is_known_io_capability(value), "value {value:#04x}");
        }
    }

    #[test]
    fn command_status_parses() {
        let params = [0x00, 0x01, 0x01, 0x04];
        let event = parse(codes::event_code::COMMAND_STATUS, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::CommandStatus {
                status: Status::SUCCESS,
                num_hci_command_packets: 1,
                opcode: codes::op::INQUIRY,
            }
        );
    }

    #[test]
    fn inquiry_result_iterates_records() {
        let params = [
            0x02, // count
            1, 2, 3, 4, 5, 6, 0x01, 0x00, 0x00, 0x34, 0x12, 0x00, 0x78, 0x56, //
            7, 8, 9, 10, 11, 12, 0x02, 0x00, 0x00, 0x78, 0x56, 0x00, 0x34, 0x12,
        ];
        let event = parse(codes::event_code::INQUIRY_RESULT, &params)
            .unwrap()
            .unwrap();
        let HciEvent::InquiryResult { mut results } = event else {
            panic!("wrong event");
        };
        assert_eq!(results.len(), 2);
        let first = results.next().unwrap();
        let second = results.next().unwrap();
        assert_eq!(first.addr, BdAddr::new([1, 2, 3, 4, 5, 6]));
        assert_eq!(first.class_of_device.raw(), 0x1234);
        assert_eq!(first.clock_offset, 0x5678);
        assert_eq!(second.addr, BdAddr::new([7, 8, 9, 10, 11, 12]));
        assert_eq!(second.class_of_device.raw(), 0x5678);
        assert_eq!(second.clock_offset, 0x1234);
        assert_eq!(second.rssi, None);
    }

    #[test]
    fn inquiry_result_with_rssi() {
        let params = [
            0x01, 1, 2, 3, 4, 5, 6, 0x01, 0x00, 0x34, 0x12, 0x00, 0x78, 0x56, 0xbc,
        ];
        let event = parse(codes::event_code::INQUIRY_RESULT_WITH_RSSI, &params)
            .unwrap()
            .unwrap();
        let HciEvent::InquiryResultWithRssi { results } = event else {
            panic!("wrong event");
        };
        let record = results.into_iter().next().unwrap();
        assert_eq!(record.class_of_device.raw(), 0x1234);
        assert_eq!(record.clock_offset, 0x5678);
        assert_eq!(record.rssi, Some(-68));
    }

    #[test]
    fn standard_inquiry_record_has_two_reserved_octets() {
        // A Bose QC35 report. The standard Inquiry Result event carries two
        // reserved octets after the page scan repetition mode, so the class of
        // device sits one octet later than in the with-RSSI event. Missing the
        // second octet shifts the class of device to `0x04_1800`.
        let params = [
            0x01, // count
            0x6b, 0xe1, 0x09, 0xc7, 0x52, 0x04, // address, HCI order
            0x00, // page scan repetition mode
            0x00, 0x00, // reserved
            0x18, 0x04, 0x24, // class of device: Audio/Video, headphones, audio
            0x00, 0x20, // clock offset
        ];
        let event = parse(codes::event_code::INQUIRY_RESULT, &params)
            .unwrap()
            .unwrap();
        let HciEvent::InquiryResult { results } = event else {
            panic!("wrong event");
        };
        let record = results.into_iter().next().unwrap();
        assert_eq!(
            record.addr,
            BdAddr::new([0x6b, 0xe1, 0x09, 0xc7, 0x52, 0x04])
        );
        assert_eq!(record.class_of_device.raw(), 0x24_0418);
        assert_eq!(record.clock_offset, 0x2000);
        assert_eq!(record.rssi, None);
    }

    #[test]
    fn inquiry_result_rejects_short_record() {
        // A 13-octet record omits the second reserved octet and is malformed.
        let params = [
            0x01, 1, 2, 3, 4, 5, 6, 0x01, 0x00, 0x34, 0x12, 0x00, 0x78, 0x56,
        ];
        assert_eq!(
            parse(codes::event_code::INQUIRY_RESULT, &params),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn extended_inquiry_result_parses_eir() {
        // Full event: 15 header octets plus the fixed 240-octet EIR field.
        let mut params = [0u8; 255];
        params[..15].copy_from_slice(&[
            0x01, 1, 2, 3, 4, 5, 6, 0x01, 0x00, 0x34, 0x12, 0x00, 0x78, 0x56, 0xbc,
        ]);
        params[15..18].copy_from_slice(&[0x02, 0x01, 0x06]);
        let event = parse(codes::event_code::EXTENDED_INQUIRY_RESULT, &params)
            .unwrap()
            .unwrap();
        let HciEvent::ExtendedInquiryResult { eir, rssi, .. } = event else {
            panic!("wrong event");
        };
        assert_eq!(rssi, -68);
        assert_eq!(eir.len(), 240);
        assert_eq!(&eir[..3], &[0x02, 0x01, 0x06]);
        assert!(eir[3..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn extended_inquiry_result_rejects_short_eir() {
        // One octet short of the fixed 240-octet EIR field. The controller
        // zero-fills an unreceived EIR, so this is a framing error.
        let params = [0u8; 254];
        assert_eq!(
            parse(codes::event_code::EXTENDED_INQUIRY_RESULT, &params),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn number_of_completed_packets_iterates() {
        let params = [0x02, 0x01, 0x00, 0x03, 0x00, 0x02, 0x00, 0x01, 0x00];
        let event = parse(codes::event_code::NUMBER_OF_COMPLETED_PACKETS, &params)
            .unwrap()
            .unwrap();
        let HciEvent::NumberOfCompletedPackets { mut handles } = event else {
            panic!("wrong event");
        };
        let first = handles.next().unwrap();
        let second = handles.next().unwrap();
        assert_eq!(first, (ConnHandle::new(1).unwrap(), 3));
        assert_eq!(second, (ConnHandle::new(2).unwrap(), 1));
    }

    #[test]
    fn remote_name_is_nul_terminated() {
        let mut params = [0u8; 255];
        params[..7].copy_from_slice(&[0x00, 1, 2, 3, 4, 5, 6]);
        params[7..12].copy_from_slice(b"phone");
        let event = parse(codes::event_code::REMOTE_NAME_REQUEST_COMPLETE, &params)
            .unwrap()
            .unwrap();
        let HciEvent::RemoteNameRequestComplete { name, .. } = event else {
            panic!("wrong event");
        };
        assert_eq!(name, b"phone");
    }

    #[test]
    fn remote_name_success_requires_full_name_field() {
        // 7 + 247 octets: the fixed 248-octet name field is one octet short.
        let mut params = [0u8; 254];
        params[..7].copy_from_slice(&[0x00, 1, 2, 3, 4, 5, 6]);
        assert_eq!(
            parse(codes::event_code::REMOTE_NAME_REQUEST_COMPLETE, &params),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn remote_name_failure_may_omit_name() {
        // Vol 4 Part E §4.5.1 permits a failed completion to carry only the
        // parameters that identify the command: Status + BD_ADDR.
        let params = [0x04, 1, 2, 3, 4, 5, 6];
        let event = parse(codes::event_code::REMOTE_NAME_REQUEST_COMPLETE, &params)
            .unwrap()
            .unwrap();
        let HciEvent::RemoteNameRequestComplete { status, name, .. } = event else {
            panic!("wrong event");
        };
        assert_eq!(status, Status::PAGE_TIMEOUT);
        assert_eq!(name, &[][..]);
    }

    #[test]
    fn unknown_events_are_ignored() {
        assert_eq!(parse(0xfe, &[1, 2, 3]), Ok(None));
    }

    #[test]
    fn extra_trailing_bytes_are_accepted() {
        let params = [0x00, 0x01, 0x01, 0x04, 0xff, 0xff];
        assert!(parse(codes::event_code::COMMAND_STATUS, &params).is_ok());
    }

    #[test]
    fn hardware_error_parses() {
        let event = parse(codes::event_code::HARDWARE_ERROR, &[0x42])
            .unwrap()
            .unwrap();
        assert_eq!(event, HciEvent::HardwareError { code: 0x42 });
    }

    #[test]
    fn synchronous_connection_complete_parses() {
        let params = [
            0x00, 0x23, 0x01, 0xf6, 0xe5, 0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x0c, 0x04, 0x3c, 0x00,
            0x3c, 0x00, 0x02,
        ];
        let event = parse(codes::event_code::SYNCHRONOUS_CONNECTION_COMPLETE, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::SynchronousConnectionComplete {
                status: Status::SUCCESS,
                handle: ConnHandle::new(0x0123).unwrap(),
                addr: BdAddr::new([0xf6, 0xe5, 0xd4, 0xc3, 0xb2, 0xa1]),
                link_type: 0x02,
                transmission_interval: 0x0c,
                retransmission_window: 0x04,
                rx_packet_length: 60,
                tx_packet_length: 60,
                air_mode: 0x02,
            }
        );
    }

    #[test]
    fn synchronous_connection_complete_rejects_truncation() {
        let params = [
            0x00, 0x23, 0x01, 0xf6, 0xe5, 0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x0c,
        ];
        assert_eq!(
            parse(codes::event_code::SYNCHRONOUS_CONNECTION_COMPLETE, &params),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn encryption_change_v1_preserves_e0() {
        let params = [0x00, 0x23, 0x01, 0x01];
        let event = parse(codes::event_code::ENCRYPTION_CHANGE, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::EncryptionChange {
                status: Status::SUCCESS,
                handle: ConnHandle::new(0x0123).unwrap(),
                encryption: EncryptionEnabled::OnE0,
                key_size: None,
            }
        );
    }

    #[test]
    fn encryption_change_v1_preserves_aes_ccm() {
        // A v1 event has no key-size octet but the parameter table still allows
        // the AES-CCM encoding, which must not be collapsed to a bool.
        let params = [0x00, 0x23, 0x01, 0x02];
        let event = parse(codes::event_code::ENCRYPTION_CHANGE, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::EncryptionChange {
                status: Status::SUCCESS,
                handle: ConnHandle::new(0x0123).unwrap(),
                encryption: EncryptionEnabled::OnAesCcm,
                key_size: None,
            }
        );
    }

    #[test]
    fn encryption_change_v2_carries_key_size() {
        let params = [0x00, 0x23, 0x01, 0x02, 0x10];
        let event = parse(codes::event_code::ENCRYPTION_CHANGE_V2, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::EncryptionChange {
                status: Status::SUCCESS,
                handle: ConnHandle::new(0x0123).unwrap(),
                encryption: EncryptionEnabled::OnAesCcm,
                key_size: Some(16),
            }
        );
    }

    #[test]
    fn encryption_change_v2_filters_key_size() {
        // §7.7.8: the key size is ignored when encryption is off and lies in
        // the mandated 0x07..=0x10 range when reported on an encrypted link.
        for raw in [0x00, 0x06, 0x07, 0x10, 0x11, 0xff] {
            let params = [0x00, 0x23, 0x01, 0x02, raw];
            let event = parse(codes::event_code::ENCRYPTION_CHANGE_V2, &params)
                .unwrap()
                .unwrap();
            let expected = (0x07..=0x10).contains(&raw).then_some(raw);
            assert_eq!(
                event,
                HciEvent::EncryptionChange {
                    status: Status::SUCCESS,
                    handle: ConnHandle::new(0x0123).unwrap(),
                    encryption: EncryptionEnabled::OnAesCcm,
                    key_size: expected,
                },
                "raw=0x{raw:02x}"
            );
        }

        let params = [0x00, 0x23, 0x01, 0x00, 0x10];
        let event = parse(codes::event_code::ENCRYPTION_CHANGE_V2, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::EncryptionChange {
                status: Status::SUCCESS,
                handle: ConnHandle::new(0x0123).unwrap(),
                encryption: EncryptionEnabled::Off,
                key_size: None,
            }
        );

        let params = [0x04, 0x23, 0x01, 0x02, 0x10];
        let event = parse(codes::event_code::ENCRYPTION_CHANGE_V2, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::EncryptionChange {
                status: Status::PAGE_TIMEOUT,
                handle: ConnHandle::new(0x0123).unwrap(),
                encryption: EncryptionEnabled::OnAesCcm,
                key_size: None,
            }
        );
    }

    #[test]
    fn encryption_change_preserves_reserved_values() {
        let params = [0x00, 0x23, 0x01, 0x7f];
        let event = parse(codes::event_code::ENCRYPTION_CHANGE, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::EncryptionChange {
                status: Status::SUCCESS,
                handle: ConnHandle::new(0x0123).unwrap(),
                encryption: EncryptionEnabled::Unknown(0x7f),
                key_size: None,
            }
        );
    }

    #[test]
    fn encryption_enabled_round_trips_and_reserved_is_not_enabled() {
        for raw in [0x00, 0x01, 0x02, 0x03, 0x7f, 0xff] {
            assert_eq!(EncryptionEnabled::from_encryption_change(raw).raw(), raw);
            assert_eq!(EncryptionEnabled::from_connection_complete(raw).raw(), raw);
        }
        assert_eq!(
            EncryptionEnabled::from_connection_complete(0x01),
            EncryptionEnabled::On
        );
        assert_eq!(
            EncryptionEnabled::from_connection_complete(0x02),
            EncryptionEnabled::Unknown(0x02)
        );
        assert_eq!(
            EncryptionEnabled::from_encryption_change(0x01),
            EncryptionEnabled::OnE0
        );
        assert_eq!(
            EncryptionEnabled::from_encryption_change(0x02),
            EncryptionEnabled::OnAesCcm
        );
        assert!(!EncryptionEnabled::Off.is_enabled());
        assert!(EncryptionEnabled::On.is_enabled());
        assert!(EncryptionEnabled::OnE0.is_enabled());
        assert!(EncryptionEnabled::OnAesCcm.is_enabled());
        assert!(!EncryptionEnabled::Unknown(0x02).is_enabled());
        assert!(!EncryptionEnabled::Unknown(0x03).is_enabled());
    }

    #[test]
    fn connection_complete_uses_the_two_value_encryption_table() {
        for (raw, expected) in [
            (0x00, EncryptionEnabled::Off),
            (0x01, EncryptionEnabled::On),
            (0x02, EncryptionEnabled::Unknown(0x02)),
            (0x7f, EncryptionEnabled::Unknown(0x7f)),
        ] {
            let params = [
                0x00, 0x23, 0x01, 0xf6, 0xe5, 0xd4, 0xc3, 0xb2, 0xa1, 0x01, raw,
            ];
            let event = parse(codes::event_code::CONNECTION_COMPLETE, &params)
                .unwrap()
                .unwrap();
            assert_eq!(
                event,
                HciEvent::ConnectionComplete {
                    status: Status::SUCCESS,
                    handle: ConnHandle::new(0x0123).unwrap(),
                    addr: BdAddr::new([0xf6, 0xe5, 0xd4, 0xc3, 0xb2, 0xa1]),
                    link_type: 0x01,
                    encryption: expected,
                },
                "raw=0x{raw:02x}"
            );
        }
    }

    #[test]
    fn connection_packet_type_changed_parses() {
        let params = [0x00, 0x23, 0x01, 0x60, 0x00];
        let event = parse(codes::event_code::CONNECTION_PACKET_TYPE_CHANGED, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::ConnectionPacketTypeChanged {
                status: Status::SUCCESS,
                handle: ConnHandle::new(0x0123).unwrap(),
                packet_type: 0x0060,
            }
        );

        // A failed event may stop after the status and handle.
        let params = [0x04, 0x23, 0x01];
        assert_eq!(
            parse(codes::event_code::CONNECTION_PACKET_TYPE_CHANGED, &params)
                .unwrap()
                .unwrap(),
            HciEvent::ConnectionPacketTypeChanged {
                status: Status::PAGE_TIMEOUT,
                handle: ConnHandle::new(0x0123).unwrap(),
                packet_type: 0,
            }
        );
        let params = [0x04, 0x23];
        assert_eq!(
            parse(codes::event_code::CONNECTION_PACKET_TYPE_CHANGED, &params),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn synchronous_connection_changed_parses() {
        let params = [0x00, 0x23, 0x01, 0x0c, 0x04, 0x3c, 0x00, 0x3c, 0x00];
        let event = parse(codes::event_code::SYNCHRONOUS_CONNECTION_CHANGED, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::SynchronousConnectionChanged {
                status: Status::SUCCESS,
                handle: ConnHandle::new(0x0123).unwrap(),
                transmission_interval: 0x0c,
                retransmission_window: 0x04,
                rx_packet_length: 60,
                tx_packet_length: 60,
            }
        );
    }

    #[test]
    fn synchronous_connection_changed_short_error_form() {
        // §4.5.1: a failed completion may carry only Status and the handle.
        let params = [0x04, 0x23, 0x01];
        let event = parse(codes::event_code::SYNCHRONOUS_CONNECTION_CHANGED, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::SynchronousConnectionChanged {
                status: Status::PAGE_TIMEOUT,
                handle: ConnHandle::new(0x0123).unwrap(),
                transmission_interval: 0,
                retransmission_window: 0,
                rx_packet_length: 0,
                tx_packet_length: 0,
            }
        );

        // Implementation-specific trailing fields are kept when present.
        let params = [0x04, 0x23, 0x01, 0x0c, 0x04, 0x3c, 0x00, 0x3c, 0x00];
        let event = parse(codes::event_code::SYNCHRONOUS_CONNECTION_CHANGED, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::SynchronousConnectionChanged {
                status: Status::PAGE_TIMEOUT,
                handle: ConnHandle::new(0x0123).unwrap(),
                transmission_interval: 0x0c,
                retransmission_window: 0x04,
                rx_packet_length: 60,
                tx_packet_length: 60,
            }
        );

        // Success still requires every parameter.
        let params = [0x00, 0x23, 0x01, 0x0c, 0x04];
        assert_eq!(
            parse(codes::event_code::SYNCHRONOUS_CONNECTION_CHANGED, &params),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn connection_complete_short_error_form() {
        // Table 4.1: a failed Connection Complete may carry only the status and
        // the BD_ADDR, with no handle or trailing fields.
        let params = [0x04, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44];
        let event = parse(codes::event_code::CONNECTION_COMPLETE, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::ConnectionComplete {
                status: Status::PAGE_TIMEOUT,
                handle: ConnHandle::from_bits(0),
                addr: BdAddr::new([0x99, 0x88, 0x77, 0x66, 0x55, 0x44]),
                link_type: 0,
                encryption: EncryptionEnabled::Off,
            }
        );
    }

    #[test]
    fn connection_complete_short_error_form_tolerates_one_trailing_octet() {
        // Table 4.1 layout (`Status + BD_ADDR`) plus one implementation-specific
        // trailing octet; the trailing octet is exposed as link_type and must
        // not shift the address.
        let params = [0x04, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x01];
        let event = parse(codes::event_code::CONNECTION_COMPLETE, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::ConnectionComplete {
                status: Status::PAGE_TIMEOUT,
                handle: ConnHandle::from_bits(0),
                addr: BdAddr::new([0x99, 0x88, 0x77, 0x66, 0x55, 0x44]),
                link_type: 0x01,
                encryption: EncryptionEnabled::Off,
            }
        );
    }

    #[test]
    fn connection_complete_short_error_form_tolerates_two_trailing_octets() {
        // Implementation-specific trailing octets after the Table 4.1
        // `Status + BD_ADDR` layout must not shift the address.
        let params = [0x04, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x01, 0x01];
        let event = parse(codes::event_code::CONNECTION_COMPLETE, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::ConnectionComplete {
                status: Status::PAGE_TIMEOUT,
                handle: ConnHandle::from_bits(0),
                addr: BdAddr::new([0x99, 0x88, 0x77, 0x66, 0x55, 0x44]),
                link_type: 0x01,
                encryption: EncryptionEnabled::On,
            }
        );
    }

    #[test]
    fn connection_complete_short_error_form_does_not_shift_handle_like_bytes() {
        // A body shorter than the full event keeps the Table 4.1 layout even
        // when its first two octets look like a handle.
        let params = [0x04, 0x23, 0x01, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44];
        let event = parse(codes::event_code::CONNECTION_COMPLETE, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::ConnectionComplete {
                status: Status::PAGE_TIMEOUT,
                handle: ConnHandle::from_bits(0),
                addr: BdAddr::new([0x23, 0x01, 0x99, 0x88, 0x77, 0x66]),
                link_type: 0x55,
                encryption: EncryptionEnabled::Unknown(0x44),
            }
        );
    }

    #[test]
    fn connection_complete_failed_full_layout_keeps_handle() {
        // Controllers that keep the complete event layout on failure send the
        // full parameter body; the handle precedes the address.
        let params = [
            0x04, 0x23, 0x01, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x01, 0x00,
        ];
        let event = parse(codes::event_code::CONNECTION_COMPLETE, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::ConnectionComplete {
                status: Status::PAGE_TIMEOUT,
                handle: ConnHandle::new(0x0123).unwrap(),
                addr: BdAddr::new([0x99, 0x88, 0x77, 0x66, 0x55, 0x44]),
                link_type: 0x01,
                encryption: EncryptionEnabled::Off,
            }
        );
    }

    #[test]
    fn connection_complete_short_error_form_rejects_truncation() {
        // Status + five address octets is shorter than any valid error form.
        let params = [0x04, 0x99, 0x88, 0x77, 0x66, 0x55];
        assert_eq!(
            parse(codes::event_code::CONNECTION_COMPLETE, &params),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn connection_complete_success_form_is_not_shortened() {
        // The same short body is malformed when the status is success.
        let params = [0x00, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44];
        assert_eq!(
            parse(codes::event_code::CONNECTION_COMPLETE, &params),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn synchronous_connection_complete_short_error_form() {
        let params = [0x04, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44];
        let event = parse(codes::event_code::SYNCHRONOUS_CONNECTION_COMPLETE, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::SynchronousConnectionComplete {
                status: Status::PAGE_TIMEOUT,
                handle: ConnHandle::from_bits(0),
                addr: BdAddr::new([0x99, 0x88, 0x77, 0x66, 0x55, 0x44]),
                link_type: 0,
                transmission_interval: 0,
                retransmission_window: 0,
                rx_packet_length: 0,
                tx_packet_length: 0,
                air_mode: 0,
            }
        );
    }

    #[test]
    fn synchronous_connection_complete_short_error_form_tolerates_trailing_octets() {
        let params = [0x04, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0xaa, 0xbb];
        let event = parse(codes::event_code::SYNCHRONOUS_CONNECTION_COMPLETE, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::SynchronousConnectionComplete {
                status: Status::PAGE_TIMEOUT,
                handle: ConnHandle::from_bits(0),
                addr: BdAddr::new([0x99, 0x88, 0x77, 0x66, 0x55, 0x44]),
                link_type: 0,
                transmission_interval: 0,
                retransmission_window: 0,
                rx_packet_length: 0,
                tx_packet_length: 0,
                air_mode: 0,
            }
        );
    }

    #[test]
    fn synchronous_connection_complete_failed_full_layout_keeps_handle() {
        let params = [
            0x04, 0x23, 0x01, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x02, 0x0c, 0x04, 0x3c, 0x00,
            0x3c, 0x00, 0x01,
        ];
        let event = parse(codes::event_code::SYNCHRONOUS_CONNECTION_COMPLETE, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::SynchronousConnectionComplete {
                status: Status::PAGE_TIMEOUT,
                handle: ConnHandle::new(0x0123).unwrap(),
                addr: BdAddr::new([0x99, 0x88, 0x77, 0x66, 0x55, 0x44]),
                link_type: 0,
                transmission_interval: 0,
                retransmission_window: 0,
                rx_packet_length: 0,
                tx_packet_length: 0,
                air_mode: 0,
            }
        );
    }

    #[test]
    fn disconnection_complete_short_error_form() {
        // Status + handle; the reason is not valid on failure.
        let params = [0x04, 0x23, 0x01];
        let event = parse(codes::event_code::DISCONNECTION_COMPLETE, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::DisconnectionComplete {
                status: Status::PAGE_TIMEOUT,
                handle: ConnHandle::new(0x0123).unwrap(),
                reason: Status::SUCCESS,
            }
        );
    }

    #[test]
    fn encryption_change_short_error_form() {
        // Status + handle; `Encryption_Enabled` is not valid on failure.
        let params = [0x04, 0x23, 0x01];
        let event = parse(codes::event_code::ENCRYPTION_CHANGE, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::EncryptionChange {
                status: Status::PAGE_TIMEOUT,
                handle: ConnHandle::new(0x0123).unwrap(),
                encryption: EncryptionEnabled::Off,
                key_size: None,
            }
        );
    }

    #[test]
    fn encryption_change_v2_short_error_form() {
        let params = [0x04, 0x23, 0x01];
        let event = parse(codes::event_code::ENCRYPTION_CHANGE_V2, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::EncryptionChange {
                status: Status::PAGE_TIMEOUT,
                handle: ConnHandle::new(0x0123).unwrap(),
                encryption: EncryptionEnabled::Off,
                key_size: None,
            }
        );
    }

    #[test]
    fn read_remote_supported_features_short_error_form() {
        let params = [0x04, 0x23, 0x01];
        let event = parse(
            codes::event_code::READ_REMOTE_SUPPORTED_FEATURES_COMPLETE,
            &params,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            event,
            HciEvent::ReadRemoteSupportedFeaturesComplete {
                status: Status::PAGE_TIMEOUT,
                handle: ConnHandle::new(0x0123).unwrap(),
                features: [0; 8],
            }
        );
    }

    #[test]
    fn read_remote_extended_features_short_error_form() {
        let params = [0x04, 0x23, 0x01];
        let event = parse(
            codes::event_code::READ_REMOTE_EXTENDED_FEATURES_COMPLETE,
            &params,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            event,
            HciEvent::ReadRemoteExtendedFeaturesComplete {
                status: Status::PAGE_TIMEOUT,
                handle: ConnHandle::new(0x0123).unwrap(),
                page_number: 0,
                max_page_number: 0,
                features: [0; 8],
            }
        );
    }

    #[test]
    fn read_remote_version_information_short_error_form() {
        let params = [0x04, 0x23, 0x01];
        let event = parse(
            codes::event_code::READ_REMOTE_VERSION_INFORMATION_COMPLETE,
            &params,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            event,
            HciEvent::ReadRemoteVersionInformationComplete {
                status: Status::PAGE_TIMEOUT,
                handle: ConnHandle::new(0x0123).unwrap(),
                version: 0,
                manufacturer: 0,
                subversion: 0,
            }
        );
    }

    #[test]
    fn role_change_short_error_form() {
        // Status + BD_ADDR; `New_Role` is not valid on failure.
        let params = [0x04, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44];
        let event = parse(codes::event_code::ROLE_CHANGE, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::RoleChange {
                status: Status::PAGE_TIMEOUT,
                addr: BdAddr::new([0x99, 0x88, 0x77, 0x66, 0x55, 0x44]),
                new_role: Role::Central,
            }
        );
    }

    #[test]
    fn role_change_reserved_new_role_is_preserved() {
        // A reserved `New_Role` value must not fail the event.
        let params = [0x00, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x05];
        let event = parse(codes::event_code::ROLE_CHANGE, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::RoleChange {
                status: Status::SUCCESS,
                addr: BdAddr::new([0x99, 0x88, 0x77, 0x66, 0x55, 0x44]),
                new_role: Role::Unknown(0x05),
            }
        );
    }

    #[test]
    fn link_key_notification_reserved_key_type_is_preserved() {
        // A reserved `Key_Type` value must not fail the event.
        let mut params = [0xaa; 23];
        params[..6].copy_from_slice(&[0x99, 0x88, 0x77, 0x66, 0x55, 0x44]);
        params[22] = 0x7f;
        let event = parse(codes::event_code::LINK_KEY_NOTIFICATION, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::LinkKeyNotification {
                addr: BdAddr::new([0x99, 0x88, 0x77, 0x66, 0x55, 0x44]),
                key: LinkKey::new([0xaa; 16]),
                key_type: LinkKeyType::Unknown(0x7f),
            }
        );
    }

    #[test]
    fn link_key_notification_removed_unit_key_types_are_preserved_as_unknown() {
        // Core 6.3 no longer assigns 0x01/0x02 to BR/EDR unit keys; they are
        // reserved and must not fail the event or be surfaced as a defined type.
        for raw in [0x01, 0x02] {
            let mut params = [0xaa; 23];
            params[..6].copy_from_slice(&[0x99, 0x88, 0x77, 0x66, 0x55, 0x44]);
            params[22] = raw;
            let event = parse(codes::event_code::LINK_KEY_NOTIFICATION, &params)
                .unwrap()
                .unwrap();
            assert_eq!(
                event,
                HciEvent::LinkKeyNotification {
                    addr: BdAddr::new([0x99, 0x88, 0x77, 0x66, 0x55, 0x44]),
                    key: LinkKey::new([0xaa; 16]),
                    key_type: LinkKeyType::Unknown(raw),
                }
            );
        }
    }

    #[test]
    fn page_scan_repetition_mode_change_parses() {
        // BD_ADDR followed by the new page scan repetition mode.
        let params = [0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x02];
        let event = parse(codes::event_code::PAGE_SCAN_REPETITION_MODE_CHANGE, &params)
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            HciEvent::PageScanRepetitionModeChange {
                addr: BdAddr::new([0x99, 0x88, 0x77, 0x66, 0x55, 0x44]),
                page_scan_repetition_mode: 0x02,
            }
        );
    }

    #[test]
    fn page_scan_repetition_mode_change_rejects_short_params() {
        // BD_ADDR without the mode octet is malformed.
        assert_eq!(
            parse(
                codes::event_code::PAGE_SCAN_REPETITION_MODE_CHANGE,
                &[0x99, 0x88, 0x77, 0x66, 0x55, 0x44],
            ),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn failed_completion_without_correlation_field_is_still_malformed() {
        // A bare status cannot identify the link, so it must not be accepted.
        assert_eq!(
            parse(codes::event_code::ENCRYPTION_CHANGE, &[0x04]),
            Err(Error::Malformed)
        );
        assert_eq!(
            parse(codes::event_code::DISCONNECTION_COMPLETE, &[0x04]),
            Err(Error::Malformed)
        );
        assert_eq!(
            parse(codes::event_code::ROLE_CHANGE, &[0x04]),
            Err(Error::Malformed)
        );
    }
}
