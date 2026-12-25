//! Independent golden-vector corpus for `bt-classic-core`.
//!
//! The crate embeds its JSONL files with [`include_str!`], so tests are
//! hermetic and never read the filesystem or contact a network. The loader
//! performs the schema validation that the corpus needs; there is deliberately
//! no runtime dependency on `bt-classic-core`.
//!
//! Vectors are grouped by family:
//!
//! - `hci_commands.jsonl`: one encoding vector per `hci::Command` variant.
//! - `hci_events.jsonl`: one decoding vector per `hci::HciEvent` variant, plus
//!   malformed, trailing-byte, and unknown-event cases.
//! - `acl.jsonl`: ACL header encoding and ACL packet decoding vectors.
//! - `eir.jsonl`: Extended Inquiry Response decoding vectors.
//! - `l2cap_signaling.jsonl`: L2CAP signaling codec vectors.
//! - `l2cap_ertm.jsonl`: L2CAP ERTM configuration options and frame codec vectors.
//! - `l2cap_stack.jsonl`: L2CAP signaling exchanges driven through the stack.
//! - `sdp_elements.jsonl`: SDP data-element encoding and decoding vectors.
//! - `sdp_pdus.jsonl`: SDP request, response, and error response vectors.
//! - `sdp_server.jsonl`: SDP server request/response exchanges.
//! - `sbc.jsonl`: SBC capability, configuration, and frame vectors.
//! - `msbc.jsonl`: mSBC frame encoding and H2 packet decoding vectors.
//! - `rtp.jsonl`: RTP header and A2DP media payload vectors.
//! - `a2dp_sdp.jsonl`: Audio Source and Audio Sink SDP record vectors.
//! - `eir_encode.jsonl`: Local EIR advertisement builder vectors.
//! - `profile_sdp.jsonl`: Profile service-class and record-handle-range vectors.
//! - `profile_uuid.jsonl`: Named profile UUID constants.
//!
//! See `README.md` for the schema and provenance rules.

#![deny(unsafe_code)]

pub mod json;

use std::collections::HashSet;

pub use json::Json;

const HCI_COMMANDS_JSONL: &str = include_str!("../vectors/hci_commands.jsonl");
const HCI_EVENTS_JSONL: &str = include_str!("../vectors/hci_events.jsonl");
const ACL_JSONL: &str = include_str!("../vectors/acl.jsonl");
const EIR_JSONL: &str = include_str!("../vectors/eir.jsonl");
const L2CAP_SIGNALING_JSONL: &str = include_str!("../vectors/l2cap_signaling.jsonl");
const L2CAP_ERTM_JSONL: &str = include_str!("../vectors/l2cap_ertm.jsonl");
const L2CAP_STACK_JSONL: &str = include_str!("../vectors/l2cap_stack.jsonl");
const SDP_ELEMENTS_JSONL: &str = include_str!("../vectors/sdp_elements.jsonl");
const SDP_PDUS_JSONL: &str = include_str!("../vectors/sdp_pdus.jsonl");
const SDP_SERVER_JSONL: &str = include_str!("../vectors/sdp_server.jsonl");
const AVDTP_JSONL: &str = include_str!("../vectors/avdtp.jsonl");
const SBC_JSONL: &str = include_str!("../vectors/sbc.jsonl");
const MSBC_JSONL: &str = include_str!("../vectors/msbc.jsonl");
const RTP_JSONL: &str = include_str!("../vectors/rtp.jsonl");
const A2DP_SDP_JSONL: &str = include_str!("../vectors/a2dp_sdp.jsonl");
const EIR_ENCODE_JSONL: &str = include_str!("../vectors/eir_encode.jsonl");
const PROFILE_SDP_JSONL: &str = include_str!("../vectors/profile_sdp.jsonl");
const PROFILE_UUID_JSONL: &str = include_str!("../vectors/profile_uuid.jsonl");
const RFCOMM_JSONL: &str = include_str!("../vectors/rfcomm.jsonl");

/// The validated, embedded vector corpus.
#[derive(Clone, Debug, Default)]
pub struct Corpus {
    /// HCI command encoding vectors.
    pub hci_commands: Vec<HciCommandVector>,
    /// HCI event decoding vectors.
    pub hci_events: Vec<HciEventVector>,
    /// ACL header encoding vectors.
    pub acl_headers: Vec<AclHeaderVector>,
    /// ACL packet decoding vectors.
    pub acl_packets: Vec<AclPacketVector>,
    /// EIR decoding vectors.
    pub eir: Vec<EirVector>,
    /// L2CAP signaling command encoding vectors.
    pub l2cap_signal_encode: Vec<L2capSignalEncodeVector>,
    /// L2CAP signaling PDU decoding vectors.
    pub l2cap_signal_decode: Vec<L2capSignalDecodeVector>,
    /// L2CAP configuration-option vectors.
    pub l2cap_config: Vec<L2capConfigVector>,
    /// ERTM frame codec vectors.
    pub l2cap_frames: Vec<L2capFrameVector>,
    /// L2CAP signaling exchanges driven through a scripted stack.
    pub l2cap_stack: Vec<L2capStackVector>,
    /// SDP data-element vectors.
    pub sdp_elements: Vec<SdpElementVector>,
    /// SDP request vectors.
    pub sdp_requests: Vec<SdpRequestVector>,
    /// SDP response vectors.
    pub sdp_responses: Vec<SdpResponseVector>,
    /// SDP server exchanges.
    pub sdp_server: Vec<SdpServerVector>,
    /// AVDTP signaling packet encoding vectors.
    pub avdtp_signal_encode: Vec<AvdtpSignalEncodeVector>,
    /// AVDTP signaling packet decoding vectors.
    pub avdtp_signal_decode: Vec<AvdtpSignalDecodeVector>,
    /// AVDTP service capability lists.
    pub avdtp_capabilities: Vec<AvdtpCapabilityVector>,
    /// AVDTP signal-specific body vectors.
    pub avdtp_signal_data: Vec<AvdtpSignalDataVector>,
    /// AVDTP SEP Information vectors.
    pub avdtp_sep_info: Vec<AvdtpSepInfoVector>,
    /// SBC Media Codec capability vectors.
    pub sbc_capabilities: Vec<SbcCapabilitiesVector>,
    /// SBC configuration and frame-length vectors.
    pub sbc_configs: Vec<SbcConfigVector>,
    /// SBC frame decoding vectors.
    pub sbc_frames: Vec<SbcFrameVector>,
    /// mSBC frame encoding vectors.
    pub msbc_frames: Vec<MsbcFrameEncodeVector>,
    /// mSBC H2 packet decoding vectors.
    pub msbc_packets: Vec<MsbcPacketDecodeVector>,
    /// RTP header and A2DP media packet vectors.
    pub rtp_headers: Vec<RtpHeaderVector>,
    /// RTP decoding vectors.
    pub rtp_decode: Vec<RtpDecodeVector>,
    /// A2DP SDP service-record vectors.
    pub a2dp_sdp: Vec<A2dpSdpVector>,
    /// Local EIR advertisement builder vectors.
    pub eir_encode: Vec<EirEncodeVector>,
    /// Profile SDP service-class and handle-range vectors.
    pub profile_sdp: Vec<ProfileSdpVector>,
    /// Named profile UUID constants.
    pub profile_uuids: Vec<ProfileUuidVector>,
    /// RFCOMM frame coding vectors.
    pub rfcomm_frames: Vec<RfcommFrameVector>,
    /// RFCOMM MCC command vectors.
    pub rfcomm_mcc: Vec<RfcommMccVector>,
}

/// A corpus loading or schema-validation error.
#[derive(Clone, Debug, PartialEq, Eq, derive_more::Display, derive_more::Error)]
#[display("{}:{}: {}", self.file, self.line, self.message)]
pub struct LoadError {
    /// Vector file name.
    pub file: &'static str,
    /// One-based line number.
    pub line: usize,
    /// Description of the problem.
    pub message: String,
}

/// Loads and validates the embedded corpus.
pub fn load() -> Result<Corpus, LoadError> {
    let mut loader = Loader::default();
    loader.load_file("hci_commands.jsonl", HCI_COMMANDS_JSONL)?;
    loader.load_file("hci_events.jsonl", HCI_EVENTS_JSONL)?;
    loader.load_file("acl.jsonl", ACL_JSONL)?;
    loader.load_file("eir.jsonl", EIR_JSONL)?;
    loader.load_file("l2cap_signaling.jsonl", L2CAP_SIGNALING_JSONL)?;
    loader.load_file("l2cap_ertm.jsonl", L2CAP_ERTM_JSONL)?;
    loader.load_file("l2cap_stack.jsonl", L2CAP_STACK_JSONL)?;
    loader.load_file("sdp_elements.jsonl", SDP_ELEMENTS_JSONL)?;
    loader.load_file("sdp_pdus.jsonl", SDP_PDUS_JSONL)?;
    loader.load_file("sdp_server.jsonl", SDP_SERVER_JSONL)?;
    loader.load_file("avdtp.jsonl", AVDTP_JSONL)?;
    loader.load_file("sbc.jsonl", SBC_JSONL)?;
    loader.load_file("msbc.jsonl", MSBC_JSONL)?;
    loader.load_file("rtp.jsonl", RTP_JSONL)?;
    loader.load_file("a2dp_sdp.jsonl", A2DP_SDP_JSONL)?;
    loader.load_file("eir_encode.jsonl", EIR_ENCODE_JSONL)?;
    loader.load_file("profile_sdp.jsonl", PROFILE_SDP_JSONL)?;
    loader.load_file("profile_uuid.jsonl", PROFILE_UUID_JSONL)?;
    loader.load_file("rfcomm.jsonl", RFCOMM_JSONL)?;
    Ok(loader.corpus)
}

/// An HCI command encoding vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HciCommandVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// `hci::Command` variant name.
    pub command: String,
    /// Expected 16-bit opcode.
    pub opcode: u16,
    /// Command arguments used to construct the typed value.
    pub arguments: Json,
    /// Expected raw parameter bytes.
    pub parameters: Vec<u8>,
    /// Expected complete HCI command packet.
    pub packet: Vec<u8>,
}

impl HciCommandVector {
    /// Returns an argument, panicking with the vector id when it is absent.
    pub fn argument(&self, key: &str) -> &Json {
        self.arguments
            .get(key)
            .unwrap_or_else(|| panic!("vector {} is missing argument `{key}`", self.id))
    }

    /// Returns an unsigned integer argument.
    pub fn arg_u64(&self, key: &str) -> u64 {
        value_u64(
            Ctx {
                file: "vector",
                line: 0,
            },
            self.argument(key),
            key,
        )
        .unwrap_or_else(|error| panic!("vector {}: {error}", self.id))
    }

    /// Returns an 8-bit unsigned integer argument.
    pub fn arg_u8(&self, key: &str) -> u8 {
        self.arg_u64(key)
            .try_into()
            .unwrap_or_else(|_| panic!("vector {}: argument `{key}` is not a u8", self.id))
    }

    /// Returns a 16-bit unsigned integer argument.
    pub fn arg_u16(&self, key: &str) -> u16 {
        self.arg_u64(key)
            .try_into()
            .unwrap_or_else(|_| panic!("vector {}: argument `{key}` is not a u16", self.id))
    }

    /// Returns a 32-bit unsigned integer argument.
    pub fn arg_u32(&self, key: &str) -> u32 {
        self.arg_u64(key)
            .try_into()
            .unwrap_or_else(|_| panic!("vector {}: argument `{key}` is not a u32", self.id))
    }

    /// Returns a boolean argument.
    pub fn arg_bool(&self, key: &str) -> bool {
        self.argument(key)
            .as_bool()
            .unwrap_or_else(|| panic!("vector {}: argument `{key}` is not a boolean", self.id))
    }

    /// Returns a string argument.
    pub fn arg_str(&self, key: &str) -> &str {
        self.argument(key)
            .as_str()
            .unwrap_or_else(|| panic!("vector {}: argument `{key}` is not a string", self.id))
    }

    /// Returns a hex-byte-string argument.
    pub fn arg_bytes(&self, key: &str) -> Vec<u8> {
        decode_hex(self.arg_str(key))
            .unwrap_or_else(|error| panic!("vector {}: argument `{key}`: {error}", self.id))
    }

    /// Returns a fixed-size hex-byte-string argument.
    pub fn arg_array<const N: usize>(&self, key: &str) -> [u8; N] {
        let bytes = self.arg_bytes(key);
        bytes.try_into().unwrap_or_else(|_| {
            panic!(
                "vector {}: argument `{key}` must contain {N} bytes",
                self.id
            )
        })
    }

    /// Returns a BD_ADDR argument in HCI wire order.
    pub fn arg_bd_addr(&self, key: &str) -> [u8; 6] {
        decode_bd_addr(self.arg_str(key))
            .unwrap_or_else(|error| panic!("vector {}: argument `{key}`: {error}", self.id))
    }
}

/// An HCI event decoding vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HciEventVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// `hci::HciEvent` variant name, or `Unknown` for an ignored event code.
    pub event: String,
    /// HCI event code.
    pub code: u8,
    /// Raw event parameter bytes.
    pub params: Vec<u8>,
    /// Expected parsing outcome.
    pub outcome: EventOutcome,
}

/// The expected result of parsing an event vector.
#[allow(clippy::large_enum_variant)] // Test-only corpus type; boxing would obscure the schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventOutcome {
    /// The event parses successfully with these fields.
    Parsed(EventExpect),
    /// The event code is unknown and parsing returns `Ok(None)`.
    Ignored,
    /// The event parameters are malformed and parsing returns `Malformed`.
    Malformed,
}

/// Expected decoded fields for an HCI event vector.
///
/// The event tag selects the variant; fields that do not apply to that variant
/// are absent. Loader validation ensures that the fields required by each
/// variant are present and that no unknown fields appear.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventExpect {
    /// Completion or command status.
    pub status: Option<u8>,
    /// Connection handle.
    pub handle: Option<u16>,
    /// BD_ADDR in HCI wire order.
    pub address: Option<[u8; 6]>,
    /// Class of Device.
    pub class_of_device: Option<u32>,
    /// HCI link type value.
    pub link_type: Option<u8>,
    /// Synchronous transmission interval in slots.
    pub transmission_interval: Option<u8>,
    /// Synchronous retransmission window in slots.
    pub retransmission_window: Option<u8>,
    /// Synchronous receive packet length in octets.
    pub rx_packet_length: Option<u16>,
    /// Synchronous transmit packet length in octets.
    pub tx_packet_length: Option<u16>,
    /// Synchronous air mode.
    pub air_mode: Option<u8>,
    /// Connection packet-type bitmask.
    pub packet_type: Option<u16>,
    /// Whether encryption is enabled.
    pub encryption_enabled: Option<bool>,
    /// Disconnect reason.
    pub reason: Option<u8>,
    /// Remote name bytes (truncated at the first NUL).
    pub name: Option<Vec<u8>>,
    /// Whether encryption is enabled after a change.
    pub enabled: Option<bool>,
    /// Encryption key size for the v2 event.
    pub key_size: Option<u8>,
    /// Eight LMP feature octets.
    pub features: Option<[u8; 8]>,
    /// Extended feature page number.
    pub page_number: Option<u8>,
    /// Maximum extended feature page number.
    pub max_page_number: Option<u8>,
    /// LMP version.
    pub version: Option<u8>,
    /// Manufacturer identifier.
    pub manufacturer: Option<u16>,
    /// LMP subversion.
    pub subversion: Option<u16>,
    /// Role value.
    pub role: Option<u8>,
    /// Number of HCI command packets the controller can accept.
    pub num_hci_command_packets: Option<u8>,
    /// Command opcode.
    pub opcode: Option<u16>,
    /// Command Complete return parameters.
    pub return_params: Option<Vec<u8>>,
    /// Inquiry response records.
    pub records: Option<Vec<InquiryRecordExpect>>,
    /// Per-handle completed packet counts.
    pub handles: Option<Vec<CompletedPacketExpect>>,
    /// Link key octets.
    pub key: Option<[u8; 16]>,
    /// Link key type.
    pub key_type: Option<u8>,
    /// Peer IO capability value.
    pub io_capability: Option<u8>,
    /// OOB data present flags.
    pub oob_data_present: Option<u8>,
    /// Authentication requirements.
    pub authentication_requirements: Option<u8>,
    /// Numeric comparison value.
    pub numeric_value: Option<u32>,
    /// Passkey value.
    pub passkey: Option<u32>,
    /// Keypress notification type.
    pub notification_type: Option<u8>,
    /// Hardware error code.
    pub error_code: Option<u8>,
    /// Page scan repetition mode.
    pub page_scan_repetition_mode: Option<u8>,
    /// Clock offset.
    pub clock_offset: Option<u16>,
    /// RSSI value.
    pub rssi: Option<i8>,
    /// Extended inquiry response bytes.
    pub eir: Option<Vec<u8>>,
}

/// Expected fields for one inquiry response record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InquiryRecordExpect {
    /// BD_ADDR in HCI wire order.
    pub address: [u8; 6],
    /// Page scan repetition mode.
    pub page_scan_repetition_mode: u8,
    /// Class of Device.
    pub class_of_device: u32,
    /// Clock offset.
    pub clock_offset: u16,
    /// RSSI, for `Inquiry Result with RSSI`.
    pub rssi: Option<i8>,
}

/// Expected fields for one completed-packet entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletedPacketExpect {
    /// Connection handle.
    pub handle: u16,
    /// Completed packet count.
    pub count: u16,
}

/// An ACL header encoding vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AclHeaderVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Connection handle.
    pub handle: u16,
    /// Packet-boundary flag.
    pub pb: PbName,
    /// Broadcast flag.
    pub bc: BcName,
    /// Declared payload length.
    pub data_len: u16,
    /// Expected four-byte header.
    pub packet: Vec<u8>,
}

/// The packet-boundary flag names used in the corpus.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PbName {
    /// First non-automatically-flushable fragment.
    FirstNonFlushable,
    /// Continuing fragment.
    Continuing,
    /// First automatically-flushable fragment.
    FirstFlushable,
    /// Complete L2CAP PDU.
    Complete,
}

impl PbName {
    /// Returns the two flag bits.
    pub const fn bits(self) -> u8 {
        match self {
            Self::FirstNonFlushable => 0b00,
            Self::Continuing => 0b01,
            Self::FirstFlushable => 0b10,
            Self::Complete => 0b11,
        }
    }

    /// Returns the two flag bits used when encoding a header with `bc`.
    ///
    /// `Complete` is a host-side convenience for an unfragmented PDU; it is
    /// written as the first-flushable value (`0b10`) for active-peripheral
    /// broadcast (APB-U), where `0b00` is not allowed, and as the
    /// first-non-flushable value (`0b00`) otherwise because `0b11` is reserved
    /// for ACL data packets.
    pub const fn wire_bits(self, bc: BcName) -> u8 {
        match (self, bc) {
            (Self::Complete, BcName::ActivePeripheral) => 0b10,
            (Self::Complete, _) => 0b00,
            (other, _) => other.bits(),
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "FirstNonFlushable" => Self::FirstNonFlushable,
            "Continuing" => Self::Continuing,
            "FirstFlushable" => Self::FirstFlushable,
            "Complete" => Self::Complete,
            _ => return None,
        })
    }
}

/// The broadcast flag names used in the corpus.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BcName {
    /// Point-to-point.
    PointToPoint,
    /// Active peripheral broadcast.
    ActivePeripheral,
    /// Piconet broadcast.
    Piconet,
    /// Reserved value.
    Reserved,
}

impl BcName {
    /// Returns the two flag bits.
    pub const fn bits(self) -> u8 {
        match self {
            Self::PointToPoint => 0b00,
            Self::ActivePeripheral => 0b01,
            Self::Piconet => 0b10,
            Self::Reserved => 0b11,
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "PointToPoint" => Self::PointToPoint,
            "ActivePeripheral" => Self::ActivePeripheral,
            "Piconet" => Self::Piconet,
            "Reserved" => Self::Reserved,
            _ => return None,
        })
    }
}

/// An ACL packet decoding vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AclPacketVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Complete packet bytes.
    pub packet: Vec<u8>,
    /// Expected parsing outcome.
    pub outcome: AclOutcome,
}

/// The expected result of parsing an ACL packet vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AclOutcome {
    /// The packet parses successfully.
    Parsed(AclPacketExpect),
    /// The packet is truncated or otherwise malformed.
    Malformed,
}

/// Expected fields for a parsed ACL packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AclPacketExpect {
    /// Connection handle.
    pub handle: u16,
    /// Packet-boundary flag.
    pub pb: PbName,
    /// Broadcast flag.
    pub bc: BcName,
    /// Declared payload bytes.
    pub data: Vec<u8>,
}

/// An EIR decoding vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EirVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Raw EIR bytes.
    pub raw: Vec<u8>,
    /// Expected decoding results.
    pub expect: EirExpect,
}

/// Expected EIR decoding results.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EirExpect {
    /// Complete list of parsed length-type-value records.
    pub records: Vec<EirRecordExpect>,
    /// Flags value.
    pub flags: Option<u8>,
    /// Complete or shortened local name bytes.
    pub local_name: Option<Vec<u8>>,
    /// Transmit power level.
    pub tx_power: Option<i8>,
    /// Class of Device.
    pub class_of_device: Option<u32>,
    /// 16-bit service UUIDs.
    pub service_uuids16: Vec<u16>,
    /// 32-bit service UUIDs.
    pub service_uuids32: Vec<u32>,
    /// 128-bit service UUIDs.
    pub service_uuids128: Vec<[u8; 16]>,
    /// First service-data entry.
    pub service_data: Option<(u16, Vec<u8>)>,
    /// First manufacturer-specific entry as `(company_id, data)`.
    pub manufacturer_data: Option<(u16, Vec<u8>)>,
}

/// One expected EIR length-type-value record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EirRecordExpect {
    /// Record data type.
    pub data_type: u8,
    /// Record payload bytes.
    pub data: Vec<u8>,
}

/// An L2CAP signaling command encoding vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L2capSignalEncodeVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Signaling command code.
    pub code: u8,
    /// Transaction identifier.
    pub identifier: u8,
    /// Command data bytes.
    pub data: Vec<u8>,
    /// Expected complete signaling PDU.
    pub packet: Vec<u8>,
}

/// An L2CAP signaling PDU decoding vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L2capSignalDecodeVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Complete signaling PDU bytes.
    pub packet: Vec<u8>,
    /// Expected decoding outcome.
    pub outcome: L2capDecodeOutcome,
}

/// The expected result of decoding an L2CAP signaling PDU.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum L2capDecodeOutcome {
    /// Every command in the PDU, in order.
    Parsed(Vec<L2capCommandExpect>),
    /// The PDU is truncated or otherwise malformed.
    Malformed,
}

/// One expected signaling command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L2capCommandExpect {
    /// Signaling command code.
    pub code: u8,
    /// Transaction identifier.
    pub identifier: u8,
    /// Command data bytes.
    pub data: Vec<u8>,
}

/// An L2CAP configuration-option decoding vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L2capConfigVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Raw configuration-option bytes.
    pub options: Vec<u8>,
    /// Expected decoding outcome.
    pub outcome: L2capConfigOutcome,
}

/// The expected result of decoding L2CAP configuration options.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum L2capConfigOutcome {
    /// The options were accepted, rejected, or ignored as described.
    Parsed {
        /// Peer receive MTU, when the MTU option was accepted.
        mtu: Option<u16>,
        /// Peer flush timeout, when the flush timeout option was accepted.
        flush_timeout: Option<u16>,
        /// Raw Retransmission and Flow Control mode value, when the option was
        /// present and valid (`0x00` basic, `0x03` enhanced retransmission).
        mode: Option<u8>,
        /// Decoded ERTM parameters, when the mode is enhanced retransmission.
        ertm: Option<L2capErtmExpect>,
        /// Configuration response result code.
        result: u16,
        /// Option bytes echoed in the response.
        echo: Vec<u8>,
    },
    /// The option list is structurally malformed.
    Malformed,
}

/// Expected ERTM parameters from a Retransmission and Flow Control option.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L2capErtmExpect {
    /// Transmit window size.
    pub tx_window: u8,
    /// Maximum transmit count.
    pub max_transmit: u8,
    /// Retransmission timeout in milliseconds.
    pub retransmission_timeout: u16,
    /// Monitor timeout in milliseconds.
    pub monitor_timeout: u16,
    /// Maximum PDU Size.
    pub mps: u16,
    /// FCS option value (`0` or `1`).
    pub fcs: u8,
}

/// An ERTM frame codec vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L2capFrameVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Whether the negotiated channel uses the FCS option.
    pub fcs: bool,
    /// The complete L2CAP PDU, including the basic header and optional FCS.
    pub packet: Vec<u8>,
    /// Expected decoding outcome.
    pub outcome: L2capFrameOutcome,
}

/// The expected result of decoding an ERTM frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum L2capFrameOutcome {
    /// The frame decoded successfully.
    Parsed(L2capFrameExpect),
    /// The frame is structurally invalid.
    Malformed,
    /// The frame is structurally valid but the FCS does not match.
    BadFcs,
}

/// The decoded fields of an ERTM frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L2capFrameExpect {
    /// Channel identifier from the basic header.
    pub cid: u16,
    /// Enhanced control field.
    pub control: L2capFrameControl,
    /// I-frame information payload.
    pub information: Vec<u8>,
}

/// The enhanced control field of an ERTM frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L2capFrameControl {
    /// An information frame.
    I {
        /// Segmentation and reassembly value.
        sar: L2capSar,
        /// Request sequence number.
        req_seq: u8,
        /// Transmit sequence number.
        tx_seq: u8,
        /// Final bit.
        final_bit: bool,
    },
    /// A supervisory frame.
    S {
        /// Supervisory function.
        function: L2capSupervisory,
        /// Request sequence number.
        req_seq: u8,
        /// Poll bit.
        poll: bool,
        /// Final bit.
        final_bit: bool,
    },
}

/// The ERTM Segmentation and Reassembly value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum L2capSar {
    /// A complete SDU.
    Complete,
    /// The first fragment of a segmented SDU.
    Start,
    /// The last fragment of a segmented SDU.
    End,
    /// A middle fragment of a segmented SDU.
    Continue,
}

impl L2capSar {
    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "complete" => Self::Complete,
            "start" => Self::Start,
            "end" => Self::End,
            "continue" => Self::Continue,
            _ => return None,
        })
    }

    const fn as_raw(self) -> u8 {
        match self {
            Self::Complete => 0b00,
            Self::Start => 0b01,
            Self::End => 0b10,
            Self::Continue => 0b11,
        }
    }
}

/// The ERTM supervisory frame function.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum L2capSupervisory {
    /// Receive Ready.
    Rr,
    /// Reject.
    Rej,
    /// Receive Not Ready.
    Rnr,
    /// Selective Reject.
    Srej,
}

impl L2capSupervisory {
    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "rr" => Self::Rr,
            "rej" => Self::Rej,
            "rnr" => Self::Rnr,
            "srej" => Self::Srej,
            _ => return None,
        })
    }

    const fn as_raw(self) -> u8 {
        match self {
            Self::Rr => 0b00,
            Self::Rej => 0b01,
            Self::Rnr => 0b10,
            Self::Srej => 0b11,
        }
    }
}

/// The preconditions used by an L2CAP stack vector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L2capScenario {
    /// An ACL link with no registered PSM and no channels.
    Connected,
    /// An ACL link with PSM `0x1001` registered for automatic acceptance.
    AutoAcceptPsm,
    /// An ACL link with PSM `0x1001` registered for manual acceptance.
    ManualAcceptPsm,
    /// An inbound channel in the configuration state whose PSM accepts Basic
    /// mode only.
    InboundChannel,
    /// An inbound channel in the configuration state whose PSM accepts either
    /// L2CAP mode.
    InboundChannelAnyMode,
    /// An inbound channel that has completed configuration.
    InboundOpen,
    /// An outbound channel waiting for a Connection Response.
    OutboundChannel,
}

impl L2capScenario {
    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "connected" => Self::Connected,
            "auto_accept_psm" => Self::AutoAcceptPsm,
            "manual_accept_psm" => Self::ManualAcceptPsm,
            "inbound_channel" => Self::InboundChannel,
            "inbound_channel_any_mode" => Self::InboundChannelAnyMode,
            "inbound_open" => Self::InboundOpen,
            "outbound_channel" => Self::OutboundChannel,
            _ => return None,
        })
    }
}

/// A stack-level L2CAP signaling exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L2capStackVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Preconditions applied before the injected PDU.
    pub scenario: L2capScenario,
    /// Complete L2CAP PDU delivered to the stack.
    pub inject: Vec<u8>,
    /// Expected stack behaviour.
    pub expect: L2capStackExpect,
}

/// Expected behaviour for a stack-level L2CAP vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L2capStackExpect {
    /// Outgoing L2CAP PDUs, in order.
    pub responses: Vec<Vec<u8>>,
    /// Whether ingress must report a malformed PDU.
    pub malformed: bool,
    /// Expected protocol-error count.
    pub protocol_errors: u32,
    /// Expected L2CAP event tags, in order.
    pub events: Vec<String>,
}

/// A declarative SDP data-element value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SdpValue {
    /// Null value.
    Nil,
    /// Unsigned integer.
    Uint(u64),
    /// Signed integer.
    Int(i64),
    /// Unsigned integer that does not fit in 64 bits, as 16 big-endian octets.
    Uint128([u8; 16]),
    /// Signed integer that does not fit in 64 bits, as 16 big-endian octets.
    Int128([u8; 16]),
    /// 16-bit UUID.
    Uuid16(u16),
    /// 32-bit UUID.
    Uuid32(u32),
    /// 128-bit UUID in big-endian byte order.
    Uuid128([u8; 16]),
    /// Text bytes.
    Text(Vec<u8>),
    /// Boolean.
    Bool(bool),
    /// Sequence of values.
    Sequence(Vec<SdpValue>),
    /// Alternative of values.
    Alternative(Vec<SdpValue>),
    /// URL bytes.
    Url(Vec<u8>),
}

impl SdpValue {
    /// Returns the SDP type name used by the corpus.
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::Nil => "Nil",
            Self::Uint(_) | Self::Uint128(_) => "Uint",
            Self::Int(_) | Self::Int128(_) => "Int",
            Self::Uuid16(_) | Self::Uuid32(_) | Self::Uuid128(_) => "Uuid",
            Self::Text(_) => "Text",
            Self::Bool(_) => "Bool",
            Self::Sequence(_) => "Sequence",
            Self::Alternative(_) => "Alternative",
            Self::Url(_) => "Url",
        }
    }
}

/// The optional traversal limits asserted for an element vector.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SdpElementLimits {
    /// Expected number of successful nested-sequence traversals.
    pub sequence_depth: Option<u8>,
    /// Expected number of elements yielded by the top-level sequence iterator.
    pub elements: Option<usize>,
}

/// An SDP data-element encoding or decoding vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SdpElementVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Expected or supplied encoding.
    pub bytes: Vec<u8>,
    /// Declarative value, absent for malformed vectors.
    pub value: Option<SdpValue>,
    /// Whether the value's canonical encoding must equal `bytes`.
    pub check_encode: bool,
    /// Whether decoding `bytes` must fail.
    pub malformed: bool,
    /// Optional traversal-limit assertions.
    pub limits: SdpElementLimits,
}

/// A compact or 128-bit UUID in an SDP request vector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdpUuid {
    /// 16-bit UUID.
    Uuid16(u16),
    /// 32-bit UUID.
    Uuid32(u32),
    /// 128-bit UUID in big-endian byte order.
    Uuid128([u8; 16]),
}

/// An attribute ID or range in an SDP request vector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SdpAttributeRange {
    /// First attribute ID.
    pub start: u16,
    /// Last attribute ID, inclusive.
    pub end: u16,
}

/// A declarative SDP request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SdpRequestExpect {
    /// Service Search request.
    ServiceSearch {
        /// Search pattern.
        pattern: Vec<SdpUuid>,
        /// Maximum number of records.
        max_records: u16,
        /// Continuation state.
        continuation: Vec<u8>,
    },
    /// Service Attribute request.
    ServiceAttribute {
        /// Service record handle.
        record_handle: u32,
        /// Maximum attribute byte count.
        max_bytes: u16,
        /// Requested attribute IDs and ranges.
        attributes: Vec<SdpAttributeRange>,
        /// Continuation state.
        continuation: Vec<u8>,
    },
    /// Service Search Attribute request.
    ServiceSearchAttribute {
        /// Search pattern.
        pattern: Vec<SdpUuid>,
        /// Maximum attribute byte count.
        max_bytes: u16,
        /// Requested attribute IDs and ranges.
        attributes: Vec<SdpAttributeRange>,
        /// Continuation state.
        continuation: Vec<u8>,
    },
}

impl SdpRequestExpect {
    /// Returns the SDP PDU identifier for this request.
    pub const fn pdu_id(&self) -> u8 {
        match self {
            Self::ServiceSearch { .. } => 0x02,
            Self::ServiceAttribute { .. } => 0x04,
            Self::ServiceSearchAttribute { .. } => 0x06,
        }
    }
}

/// An SDP request encoding vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SdpRequestVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Transaction identifier.
    pub transaction_id: u16,
    /// Declarative request.
    pub request: SdpRequestExpect,
    /// Expected complete PDU.
    pub bytes: Vec<u8>,
}

/// One attribute in an SDP response vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SdpAttributeExpect {
    /// Attribute ID.
    pub id: u16,
    /// Attribute value.
    pub value: SdpValue,
}

/// A declarative SDP response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SdpResponseExpect {
    /// Service Search response.
    ServiceSearch {
        /// Total number of matching records.
        total_records: u16,
        /// Record handles in this response.
        handles: Vec<u32>,
        /// Continuation state.
        continuation: Vec<u8>,
    },
    /// Service Attribute response.
    ServiceAttribute {
        /// Returned attributes.
        attributes: Vec<SdpAttributeExpect>,
        /// Continuation state.
        continuation: Vec<u8>,
    },
    /// Service Search Attribute response.
    ServiceSearchAttribute {
        /// Returned attribute lists, one per record.
        records: Vec<Vec<SdpAttributeExpect>>,
        /// Continuation state.
        continuation: Vec<u8>,
    },
    /// Error response.
    Error {
        /// Error variant name.
        error: String,
    },
}

impl SdpResponseExpect {
    /// Returns the SDP PDU identifier for this response.
    pub const fn pdu_id(&self) -> u8 {
        match self {
            Self::ServiceSearch { .. } => 0x03,
            Self::ServiceAttribute { .. } => 0x05,
            Self::ServiceSearchAttribute { .. } => 0x07,
            Self::Error { .. } => 0x01,
        }
    }
}

/// An SDP response encoding and decoding vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SdpResponseVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Transaction identifier.
    pub transaction_id: u16,
    /// Declarative response.
    pub response: SdpResponseExpect,
    /// Expected complete PDU.
    pub bytes: Vec<u8>,
}

/// A scripted SDP server exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SdpServerVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Request PDUs, in order.
    pub requests: Vec<Vec<u8>>,
    /// Expected response PDUs, one per request.
    pub responses: Vec<Vec<u8>>,
}

/// An AVDTP packet type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AvdtpPacketType {
    /// A complete message.
    Single,
    /// The first fragment.
    Start,
    /// A continuation fragment.
    Continue,
    /// The final fragment.
    End,
}

impl AvdtpPacketType {
    /// Returns the two-bit wire value.
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Single => 0,
            Self::Start => 1,
            Self::Continue => 2,
            Self::End => 3,
        }
    }

    fn parse(name: &str) -> Option<Self> {
        match name {
            "single" => Some(Self::Single),
            "start" => Some(Self::Start),
            "continue" => Some(Self::Continue),
            "end" => Some(Self::End),
            _ => None,
        }
    }
}

/// An AVDTP message type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AvdtpMessageType {
    /// A command.
    Command,
    /// A general reject.
    GeneralReject,
    /// A positive response.
    Accept,
    /// A negative response.
    Reject,
}

impl AvdtpMessageType {
    /// Returns the two-bit wire value.
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Command => 0,
            Self::GeneralReject => 1,
            Self::Accept => 2,
            Self::Reject => 3,
        }
    }

    fn parse(name: &str) -> Option<Self> {
        match name {
            "command" => Some(Self::Command),
            "general_reject" => Some(Self::GeneralReject),
            "accept" => Some(Self::Accept),
            "reject" => Some(Self::Reject),
            _ => None,
        }
    }
}

/// A known AVDTP signal identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AvdtpSignal {
    /// Discover.
    Discover,
    /// Get Capabilities.
    GetCapabilities,
    /// Set Configuration.
    SetConfiguration,
    /// Get Configuration.
    GetConfiguration,
    /// Reconfigure.
    Reconfigure,
    /// Open.
    Open,
    /// Start.
    Start,
    /// Close.
    Close,
    /// Suspend.
    Suspend,
    /// Abort.
    Abort,
    /// Security Control.
    SecurityControl,
    /// Get All Capabilities.
    GetAllCapabilities,
    /// Delay Reporting.
    DelayReporting,
}

impl AvdtpSignal {
    /// Returns the six-bit wire value.
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Discover => 0x01,
            Self::GetCapabilities => 0x02,
            Self::SetConfiguration => 0x03,
            Self::GetConfiguration => 0x04,
            Self::Reconfigure => 0x05,
            Self::Open => 0x06,
            Self::Start => 0x07,
            Self::Close => 0x08,
            Self::Suspend => 0x09,
            Self::Abort => 0x0a,
            Self::SecurityControl => 0x0b,
            Self::GetAllCapabilities => 0x0c,
            Self::DelayReporting => 0x0d,
        }
    }

    fn parse(name: &str) -> Option<Self> {
        match name {
            "discover" => Some(Self::Discover),
            "get_capabilities" => Some(Self::GetCapabilities),
            "set_configuration" => Some(Self::SetConfiguration),
            "get_configuration" => Some(Self::GetConfiguration),
            "reconfigure" => Some(Self::Reconfigure),
            "open" => Some(Self::Open),
            "start" => Some(Self::Start),
            "close" => Some(Self::Close),
            "suspend" => Some(Self::Suspend),
            "abort" => Some(Self::Abort),
            "security_control" => Some(Self::SecurityControl),
            "get_all_capabilities" => Some(Self::GetAllCapabilities),
            "delay_reporting" => Some(Self::DelayReporting),
            _ => None,
        }
    }
}

/// An AVDTP media type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AvdtpMediaType {
    /// Audio.
    Audio,
    /// Video.
    Video,
    /// Multimedia.
    Multimedia,
}

impl AvdtpMediaType {
    /// Returns the four-bit wire value.
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Audio => 0,
            Self::Video => 1,
            Self::Multimedia => 2,
        }
    }

    fn parse(name: &str) -> Option<Self> {
        match name {
            "audio" => Some(Self::Audio),
            "video" => Some(Self::Video),
            "multimedia" => Some(Self::Multimedia),
            _ => None,
        }
    }
}

/// An AVDTP stream endpoint type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AvdtpSepType {
    /// Source.
    Source,
    /// Sink.
    Sink,
}

impl AvdtpSepType {
    fn parse(name: &str) -> Option<Self> {
        match name {
            "source" => Some(Self::Source),
            "sink" => Some(Self::Sink),
            _ => None,
        }
    }
}

/// An AVDTP signaling packet encoding vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvdtpSignalEncodeVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Transaction label.
    pub transaction: u8,
    /// Packet type.
    pub packet_type: AvdtpPacketType,
    /// Message type.
    pub message_type: AvdtpMessageType,
    /// Signal identifier (absent for continue/end and general reject).
    pub signal: Option<u8>,
    /// Signal-specific data.
    pub data: Vec<u8>,
    /// Expected complete packet.
    pub packet: Vec<u8>,
}

/// Expected fields of a decoded AVDTP packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvdtpSignalExpect {
    /// Transaction label.
    pub transaction: u8,
    /// Packet type.
    pub packet_type: AvdtpPacketType,
    /// Message type.
    pub message_type: AvdtpMessageType,
    /// Signal identifier, when present.
    pub signal: Option<u8>,
    /// Signal-specific data.
    pub data: Vec<u8>,
    /// Number of signal structures announced by a Start packet.
    pub num_signal_structures: Option<u8>,
}

/// An AVDTP signaling packet decoding outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AvdtpDecodeOutcome {
    /// The packet decoded successfully.
    Parsed(AvdtpSignalExpect),
    /// The packet is malformed.
    Malformed,
}

/// An AVDTP signaling packet decoding vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvdtpSignalDecodeVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Complete packet.
    pub packet: Vec<u8>,
    /// Expected result.
    pub outcome: AvdtpDecodeOutcome,
}

/// One service capability in a capability-list vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvdtpCapabilityExpect {
    /// Service category.
    pub category: u8,
    /// Category-specific data.
    pub data: Vec<u8>,
}

/// An AVDTP capability-list vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvdtpCapabilityVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Encoded capability list.
    pub bytes: Vec<u8>,
    /// Parsed capabilities, or `None` when malformed.
    pub capabilities: Option<Vec<AvdtpCapabilityExpect>>,
}

/// The signal-specific body expected by an AVDTP body vector.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AvdtpBodyExpect {
    /// Acceptor endpoint identifier.
    pub acp_seid: Option<u8>,
    /// Initiator endpoint identifier.
    pub int_seid: Option<u8>,
    /// Service capability list.
    pub capabilities: Option<Vec<u8>>,
    /// Raw body data (Discover response or capability response).
    pub data: Option<Vec<u8>>,
    /// Reported delay.
    pub delay: Option<u16>,
    /// AVDTP error code (Reject response).
    pub error: Option<u8>,
    /// Invalid Signal Identifier (General Reject response).
    pub invalid_signal: Option<u8>,
}

/// An AVDTP signal-specific body vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvdtpSignalDataVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Signal identifier.
    pub signal: AvdtpSignal,
    /// Message type.
    pub message_type: AvdtpMessageType,
    /// Expected body fields.
    pub parameters: AvdtpBodyExpect,
    /// Encoded body.
    pub bytes: Vec<u8>,
}

/// An AVDTP SEP Information vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvdtpSepInfoVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Endpoint identifier.
    pub seid: u8,
    /// Whether the endpoint is in use.
    pub in_use: bool,
    /// Media type.
    pub media_type: AvdtpMediaType,
    /// Endpoint type.
    pub tsep: AvdtpSepType,
    /// Encoded two-octet SEP Information entry.
    pub bytes: Vec<u8>,
}

/// An SBC sampling frequency name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SbcFrequency {
    /// 16 kHz.
    Hz16000,
    /// 32 kHz.
    Hz32000,
    /// 44.1 kHz.
    Hz44100,
    /// 48 kHz.
    Hz48000,
}

impl SbcFrequency {
    /// The two-bit frame-header value.
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Hz16000 => 0,
            Self::Hz32000 => 1,
            Self::Hz44100 => 2,
            Self::Hz48000 => 3,
        }
    }

    fn parse(name: &str) -> Option<Self> {
        match name {
            "Hz16000" => Some(Self::Hz16000),
            "Hz32000" => Some(Self::Hz32000),
            "Hz44100" => Some(Self::Hz44100),
            "Hz48000" => Some(Self::Hz48000),
            _ => None,
        }
    }
}

/// An SBC channel-mode name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SbcChannelMode {
    /// Mono.
    Mono,
    /// Dual channel.
    DualChannel,
    /// Stereo.
    Stereo,
    /// Joint stereo.
    JointStereo,
}

impl SbcChannelMode {
    /// The two-bit frame-header value.
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Mono => 0,
            Self::DualChannel => 1,
            Self::Stereo => 2,
            Self::JointStereo => 3,
        }
    }

    /// The number of coded channels.
    pub const fn channels(self) -> usize {
        match self {
            Self::Mono => 1,
            Self::DualChannel | Self::Stereo | Self::JointStereo => 2,
        }
    }

    fn parse(name: &str) -> Option<Self> {
        match name {
            "Mono" => Some(Self::Mono),
            "DualChannel" => Some(Self::DualChannel),
            "Stereo" => Some(Self::Stereo),
            "JointStereo" => Some(Self::JointStereo),
            _ => None,
        }
    }
}

/// An SBC allocation-method name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SbcAllocation {
    /// SNR allocation.
    Snr,
    /// Loudness allocation.
    Loudness,
}

impl SbcAllocation {
    /// The one-bit frame-header value.
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Loudness => 0,
            Self::Snr => 1,
        }
    }

    fn parse(name: &str) -> Option<Self> {
        match name {
            "Snr" => Some(Self::Snr),
            "Loudness" => Some(Self::Loudness),
            _ => None,
        }
    }
}

/// Expected SBC Media Codec capability fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SbcCapabilitiesExpect {
    /// Sampling-frequency mask.
    pub sampling_frequencies: u8,
    /// Channel-mode mask.
    pub channel_modes: u8,
    /// Block-length mask.
    pub blocks: u8,
    /// Subband mask.
    pub subbands: u8,
    /// Allocation-method mask.
    pub allocation_methods: u8,
    /// Minimum bitpool.
    pub min_bitpool: u8,
    /// Maximum bitpool.
    pub max_bitpool: u8,
}

/// The outcome of an SBC capability vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SbcCapabilitiesOutcome {
    /// The capability element parses to these fields.
    Parsed(SbcCapabilitiesExpect),
    /// The capability element is malformed.
    Malformed,
}

/// An SBC Media Codec capability vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SbcCapabilitiesVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Encoded capability element.
    pub bytes: Vec<u8>,
    /// Expected parse result.
    pub outcome: SbcCapabilitiesOutcome,
}

/// Expected SBC configuration fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SbcConfigExpect {
    /// Sampling frequency.
    pub frequency: SbcFrequency,
    /// Channel mode.
    pub channel_mode: SbcChannelMode,
    /// Number of blocks.
    pub blocks: u8,
    /// Number of subbands.
    pub subbands: u8,
    /// Allocation method.
    pub allocation: SbcAllocation,
    /// Bitpool.
    pub bitpool: u8,
}

/// An SBC configuration validation vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SbcConfigVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Configuration fields.
    pub config: SbcConfigExpect,
    /// Expected frame length for a valid configuration.
    pub frame_len: Option<usize>,
    /// Whether the configuration is valid.
    pub valid: bool,
}

/// Expected decoded SBC frame output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SbcFrameExpect {
    /// Configuration of every frame in the vector.
    pub config: SbcConfigExpect,
    /// Expected interleaved PCM samples for every frame.
    pub pcm: Vec<i16>,
}

/// The outcome of an SBC frame vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SbcFrameOutcome {
    /// The frame sequence decodes to these samples.
    Parsed(SbcFrameExpect),
    /// The header CRC does not match.
    BadCrc,
    /// The frame is structurally invalid.
    Malformed,
}

/// An SBC frame decoding vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SbcFrameVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// One or more concatenated frames.
    pub bytes: Vec<u8>,
    /// Expected outcome.
    pub outcome: SbcFrameOutcome,
}

/// An mSBC frame encoding vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MsbcFrameEncodeVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Interleaved 16 kHz mono PCM samples, a whole number of frames.
    pub pcm: Vec<i16>,
    /// Concatenated raw 57-octet mSBC frames produced for `pcm`.
    pub frames: Vec<u8>,
}

/// Expected output of an mSBC H2 packet decode vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MsbcPacketExpect {
    /// Interleaved PCM for the decoded packets.
    pub pcm: Vec<i16>,
    /// H2 sequence number of every packet.
    pub sequences: Vec<u8>,
    /// Number of packets missing before each packet, in `0..=3`.
    pub lost: Vec<u8>,
}

/// An mSBC H2 packet decoding vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MsbcPacketDecodeVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Concatenated fixed 60-octet H2 packets.
    pub bytes: Vec<u8>,
    /// Expected decode result.
    pub expect: MsbcPacketExpect,
}

/// Expected RTP header fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtpHeaderExpect {
    /// Marker bit.
    pub marker: bool,
    /// Payload type.
    pub payload_type: u8,
    /// Sequence number.
    pub sequence: u16,
    /// Timestamp.
    pub timestamp: u32,
    /// Synchronization source.
    pub ssrc: u32,
}

/// An RTP header encoding vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RtpHeaderVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Header fields.
    pub header: RtpHeaderExpect,
    /// Expected complete packet.
    pub packet: Vec<u8>,
    /// Optional SBC frame count for a media packet vector.
    pub frame_count: Option<u8>,
    /// Optional concatenated SBC frames for a media packet vector.
    pub frames: Option<Vec<u8>>,
}

/// The outcome of an RTP decoding vector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RtpDecodeOutcome {
    /// The packet decodes to this header.
    Parsed(RtpHeaderExpect),
    /// The packet is structurally invalid.
    Malformed,
}

/// An RTP decoding vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RtpDecodeVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Packet bytes.
    pub packet: Vec<u8>,
    /// Expected outcome.
    pub outcome: RtpDecodeOutcome,
}

/// The A2DP role of a service record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum A2dpRole {
    /// Audio Source.
    Source,
    /// Audio Sink.
    Sink,
}

/// An A2DP SDP service-record vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct A2dpSdpVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Expected role.
    pub role: A2dpRole,
    /// Record handle.
    pub handle: u32,
    /// Supported features mask.
    pub features: u16,
    /// A2DP profile version.
    pub profile_version: u16,
    /// AVDTP PSM.
    pub avdtp_psm: u16,
    /// Service class UUIDs.
    pub service_class_ids: Vec<u16>,
}

/// One record-building operation in an EIR advertisement vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EirBuildOp {
    /// Flags record.
    Flags(u8),
    /// 16-bit service UUID list.
    ServiceUuids16 {
        /// Whether the list is complete.
        complete: bool,
        /// UUIDs in host order.
        uuids: Vec<u16>,
    },
    /// 32-bit service UUID list.
    ServiceUuids32 {
        /// Whether the list is complete.
        complete: bool,
        /// UUIDs in host order.
        uuids: Vec<u32>,
    },
    /// 128-bit service UUID list in EIR wire order.
    ServiceUuids128 {
        /// Whether the list is complete.
        complete: bool,
        /// UUIDs in EIR little-endian wire order.
        uuids: Vec<[u8; 16]>,
    },
    /// Complete local name.
    LocalName(String),
    /// Shortened local name.
    ShortenedLocalName(String),
    /// Class of Device.
    ClassOfDevice(u32),
    /// Transmit power in dBm.
    TxPower(i8),
    /// 16-bit service data.
    ServiceData {
        /// Service UUID.
        uuid: u16,
        /// Service data payload.
        data: Vec<u8>,
    },
    /// Manufacturer-specific data.
    ManufacturerData {
        /// Company identifier.
        company_id: u16,
        /// Manufacturer data payload.
        data: Vec<u8>,
    },
}

/// A local EIR advertisement builder vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EirEncodeVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// FEC-required flag written with the advertisement.
    pub fec_required: bool,
    /// Ordered record-building operations.
    pub build: Vec<EirBuildOp>,
    /// Expected encoded EIR bytes.
    pub raw: Vec<u8>,
}

/// A profile that owns an SDP record-handle range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProfileKind {
    /// Headset Profile.
    Hsp,
    /// Hands-Free Profile.
    Hfp,
    /// Audio/Video Remote Control Profile.
    Avrcp,
    /// Basic Imaging Profile.
    Bip,
    /// Advanced Audio Distribution Profile.
    A2dp,
}

/// A profile service-class and record-handle-range vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileSdpVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Owning profile.
    pub profile: ProfileKind,
    /// Role within the profile.
    pub role: String,
    /// Inclusive record-handle range.
    pub handle_range: (u32, u32),
    /// `ServiceClassIDList` UUIDs.
    pub service_class_ids: Vec<u16>,
    /// Protocol UUIDs used by the record's `ProtocolDescriptorList`.
    pub protocols: Vec<u16>,
    /// Profile identifier UUID, when it differs from a role UUID.
    pub profile_uuid: Option<u16>,
    /// Advertised profile version.
    pub profile_version: Option<u16>,
    /// 16-bit service UUIDs recommended for the local EIR.
    pub eir_uuids16: Vec<u16>,
}

/// A UUID value used by a profile vector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileUuid {
    /// A 16-bit UUID.
    Uuid16(u16),
    /// A 128-bit UUID in canonical big-endian order.
    Uuid128([u8; 16]),
}

/// A named profile UUID constant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileUuidVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Stable name matching a `well_known` constant.
    pub name: String,
    /// UUID value.
    pub uuid: ProfileUuid,
}

/// The expected contents of a parsed RFCOMM frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RfcommFrameExpect {
    /// Data-link connection identifier.
    pub dlci: u8,
    /// C/R bit.
    pub command: bool,
    /// Frame type name (`sabm`, `ua`, `dm`, `disc`, or `uih`).
    pub frame_type: String,
    /// P/F bit.
    pub pf: bool,
    /// Credit octet, present only on UIH frames with P/F set.
    pub credit: Option<u8>,
    /// Information field.
    pub info: Vec<u8>,
}

/// The expected outcome of decoding an RFCOMM frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RfcommFrameOutcome {
    /// The frame decodes to these fields.
    Parsed(RfcommFrameExpect),
    /// The frame is malformed or incomplete.
    Malformed,
}

/// An RFCOMM frame coding vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RfcommFrameVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Encoded frame bytes.
    pub packet: Vec<u8>,
    /// Expected outcome.
    pub outcome: RfcommFrameOutcome,
}

/// The expected contents of a parsed MCC command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RfcommMccExpect {
    /// Command type name (`pn`, `rpn`, `rls`, `msc`, `fcon`, `fcoff`, `test`, or `nsc`).
    pub kind: String,
    /// Whether the command bit is set.
    pub command: bool,
    /// Command value.
    pub value: Vec<u8>,
}

/// The expected outcome of decoding an MCC command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RfcommMccOutcome {
    /// The command decodes to these fields.
    Parsed(RfcommMccExpect),
    /// The command is malformed.
    Malformed,
}

/// An RFCOMM MCC command vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RfcommMccVector {
    /// Stable vector identifier.
    pub id: String,
    /// Provenance description.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// MCC information field.
    pub info: Vec<u8>,
    /// Expected outcome.
    pub outcome: RfcommMccOutcome,
}

#[derive(Default)]
struct Loader {
    corpus: Corpus,
    ids: HashSet<String>,
}

#[derive(Clone, Copy)]
struct Ctx {
    file: &'static str,
    line: usize,
}

impl Ctx {
    fn err(self, message: impl Into<String>) -> LoadError {
        LoadError {
            file: self.file,
            line: self.line,
            message: message.into(),
        }
    }
}

impl Loader {
    fn load_file(&mut self, file: &'static str, contents: &'static str) -> Result<(), LoadError> {
        for (index, line) in contents.lines().enumerate() {
            let ctx = Ctx {
                file,
                line: index + 1,
            };
            if line.trim().is_empty() {
                continue;
            }
            let value = json::parse(line).map_err(|error| ctx.err(error.to_string()))?;
            self.load_vector(ctx, &value)?;
        }
        Ok(())
    }

    fn load_vector(&mut self, ctx: Ctx, value: &Json) -> Result<(), LoadError> {
        let object = value
            .as_object()
            .ok_or_else(|| ctx.err("vector must be a JSON object"))?;
        let id = required_string(ctx, object, "id")?;
        if id.is_empty() {
            return Err(ctx.err("`id` must not be empty"));
        }
        if !self.ids.insert(id.clone()) {
            return Err(ctx.err(format!("duplicate vector id `{id}`")));
        }
        let source = required_string(ctx, object, "source")?;
        if source.is_empty() {
            return Err(ctx.err("`source` must not be empty"));
        }
        let description = optional_string(ctx, object, "description")?.unwrap_or_default();
        // Free-form verification note attached to a vector. It is not part of
        // the payload schema; `check_known_keys` accepts it on top-level
        // objects only.
        let _ = optional_string(ctx, object, "comment")?;
        let kind = required_string(ctx, object, "kind")?;

        match kind.as_str() {
            "hci_command_encode" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "command",
                        "opcode",
                        "arguments",
                        "parameters",
                        "packet",
                    ],
                )?;
                let command = required_string(ctx, object, "command")?;
                let opcode = required_u16(ctx, object, "opcode")?;
                let arguments = required(ctx, object, "arguments")?.clone();
                let arguments_object = arguments
                    .as_object()
                    .ok_or_else(|| ctx.err("`arguments` must be an object"))?;
                let argument_keys = command_argument_keys(&command)
                    .ok_or_else(|| ctx.err(format!("unknown command variant `{command}`")))?;
                check_known_keys(ctx, arguments_object, argument_keys)?;
                for key in argument_keys {
                    if !arguments_object.iter().any(|(name, _)| name == key) {
                        return Err(ctx.err(format!("missing command argument `{key}`")));
                    }
                }

                let parameters = required_bytes(ctx, object, "parameters")?;
                let packet = required_bytes(ctx, object, "packet")?;
                validate_command_packet(ctx, opcode, &parameters, &packet)?;

                self.corpus.hci_commands.push(HciCommandVector {
                    id,
                    source,
                    description,
                    command,
                    opcode,
                    arguments,
                    parameters,
                    packet,
                });
            }
            "hci_event_decode" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "event",
                        "code",
                        "params",
                        "outcome",
                        "expect",
                    ],
                )?;
                let event = required_string(ctx, object, "event")?;
                let code = required_u8(ctx, object, "code")?;
                let params = required_bytes(ctx, object, "params")?;
                let outcome_name =
                    optional_string(ctx, object, "outcome")?.unwrap_or_else(|| "parsed".into());
                let expect = optional(object, "expect");

                let outcome = match outcome_name.as_str() {
                    "parsed" => {
                        let schema = event_expect_schema(&event).ok_or_else(|| {
                            ctx.err(format!("unknown HCI event variant `{event}`"))
                        })?;
                        let expect = expect
                            .ok_or_else(|| ctx.err("parsed event vectors require `expect`"))?;
                        let expect_object = expect
                            .as_object()
                            .ok_or_else(|| ctx.err("`expect` must be an object"))?;
                        check_known_keys(ctx, expect_object, schema.allowed)?;
                        for key in schema.required {
                            if !expect_object.iter().any(|(name, _)| name == key) {
                                return Err(ctx.err(format!("missing expected field `{key}`")));
                            }
                        }
                        if event == "RemoteNameRequestComplete" {
                            let names = expect_object
                                .iter()
                                .filter(|(name, _)| name == "name" || name == "name_hex")
                                .count();
                            if names != 1 {
                                return Err(ctx.err(
                                    "RemoteNameRequestComplete requires exactly one of `name` or `name_hex`",
                                ));
                            }
                        }
                        EventOutcome::Parsed(EventExpect::parse(ctx, expect_object)?)
                    }
                    "malformed" => {
                        event_expect_schema(&event).ok_or_else(|| {
                            ctx.err(format!("unknown HCI event variant `{event}`"))
                        })?;
                        if expect.is_some() {
                            return Err(ctx.err("malformed vectors must not contain `expect`"));
                        }
                        EventOutcome::Malformed
                    }
                    "ignored" => {
                        if event != "Unknown" {
                            return Err(ctx.err("ignored vectors must use the event tag `Unknown`"));
                        }
                        if expect.is_some() {
                            return Err(ctx.err("ignored vectors must not contain `expect`"));
                        }
                        EventOutcome::Ignored
                    }
                    other => {
                        return Err(ctx.err(format!(
                            "unknown `outcome` value `{other}` (expected parsed, malformed, or ignored)"
                        )));
                    }
                };

                self.corpus.hci_events.push(HciEventVector {
                    id,
                    source,
                    description,
                    event,
                    code,
                    params,
                    outcome,
                });
            }
            "acl_header_encode" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "handle",
                        "pb",
                        "bc",
                        "data_len",
                        "packet",
                    ],
                )?;
                let handle = required_u16(ctx, object, "handle")?;
                if handle > 0x0eff {
                    return Err(ctx.err("`handle` must be in the 0x0000..=0x0eff range"));
                }
                let pb_name = required_string(ctx, object, "pb")?;
                let pb = PbName::parse(&pb_name)
                    .ok_or_else(|| ctx.err(format!("unknown packet-boundary flag `{pb_name}`")))?;
                let bc_name = required_string(ctx, object, "bc")?;
                let bc = BcName::parse(&bc_name)
                    .ok_or_else(|| ctx.err(format!("unknown broadcast flag `{bc_name}`")))?;
                let data_len = required_u16(ctx, object, "data_len")?;
                let packet = required_fixed::<4>(ctx, object, "packet")?;

                let raw =
                    handle | (u16::from(pb.wire_bits(bc)) << 12) | (u16::from(bc.bits()) << 14);
                if u16::from_le_bytes([packet[0], packet[1]]) != raw {
                    return Err(ctx.err("header packet does not match handle/pb/bc"));
                }
                if u16::from_le_bytes([packet[2], packet[3]]) != data_len {
                    return Err(ctx.err("header packet does not match data_len"));
                }

                self.corpus.acl_headers.push(AclHeaderVector {
                    id,
                    source,
                    description,
                    handle,
                    pb,
                    bc,
                    data_len,
                    packet: packet.to_vec(),
                });
            }
            "acl_packet_decode" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "packet",
                        "outcome",
                        "expect",
                    ],
                )?;
                let packet = required_bytes(ctx, object, "packet")?;
                let outcome_name =
                    optional_string(ctx, object, "outcome")?.unwrap_or_else(|| "parsed".into());
                let expect = optional(object, "expect");
                let outcome = match outcome_name.as_str() {
                    "parsed" => {
                        let expect =
                            expect.ok_or_else(|| ctx.err("parsed ACL vectors require `expect`"))?;
                        let expect_object = expect
                            .as_object()
                            .ok_or_else(|| ctx.err("`expect` must be an object"))?;
                        check_known_keys(ctx, expect_object, &["handle", "pb", "bc", "data"])?;
                        for key in ["handle", "pb", "bc", "data"] {
                            if !expect_object.iter().any(|(name, _)| name == key) {
                                return Err(ctx.err(format!("missing expected field `{key}`")));
                            }
                        }
                        let parsed = AclPacketExpect::parse(ctx, expect_object)?;
                        validate_acl_packet(ctx, &packet, &parsed)?;
                        AclOutcome::Parsed(parsed)
                    }
                    "malformed" => {
                        if expect.is_some() {
                            return Err(ctx.err("malformed vectors must not contain `expect`"));
                        }
                        AclOutcome::Malformed
                    }
                    other => {
                        return Err(ctx.err(format!(
                            "unknown `outcome` value `{other}` (expected parsed or malformed)"
                        )));
                    }
                };

                self.corpus.acl_packets.push(AclPacketVector {
                    id,
                    source,
                    description,
                    packet,
                    outcome,
                });
            }
            "eir_decode" => {
                check_known_keys(
                    ctx,
                    object,
                    &["id", "kind", "source", "description", "raw", "expect"],
                )?;
                let raw = required_bytes(ctx, object, "raw")?;
                let expect = required(ctx, object, "expect")?;
                let expect_object = expect
                    .as_object()
                    .ok_or_else(|| ctx.err("`expect` must be an object"))?;
                self.corpus.eir.push(EirVector {
                    id,
                    source,
                    description,
                    raw,
                    expect: EirExpect::parse(ctx, expect_object)?,
                });
            }
            "l2cap_signal_encode" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "code",
                        "identifier",
                        "data",
                        "packet",
                    ],
                )?;
                let code = required_u8(ctx, object, "code")?;
                let identifier = required_u8(ctx, object, "identifier")?;
                let data = required_bytes(ctx, object, "data")?;
                let packet = required_bytes(ctx, object, "packet")?;
                validate_signal_packet(ctx, code, identifier, &data, &packet)?;

                self.corpus
                    .l2cap_signal_encode
                    .push(L2capSignalEncodeVector {
                        id,
                        source,
                        description,
                        code,
                        identifier,
                        data,
                        packet,
                    });
            }
            "l2cap_signal_decode" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "packet",
                        "outcome",
                        "commands",
                    ],
                )?;
                let packet = required_bytes(ctx, object, "packet")?;
                let outcome_name =
                    optional_string(ctx, object, "outcome")?.unwrap_or_else(|| "parsed".into());
                let commands = optional(object, "commands");
                let outcome = match outcome_name.as_str() {
                    "parsed" => {
                        let commands = commands.ok_or_else(|| {
                            ctx.err("parsed signaling vectors require `commands`")
                        })?;
                        let commands = parse_signal_commands(ctx, &packet, commands)?;
                        L2capDecodeOutcome::Parsed(commands)
                    }
                    "malformed" => {
                        if commands.is_some() {
                            return Err(
                                ctx.err("malformed signaling vectors must not contain `commands`")
                            );
                        }
                        L2capDecodeOutcome::Malformed
                    }
                    other => {
                        return Err(ctx.err(format!(
                            "unknown `outcome` value `{other}` (expected parsed or malformed)"
                        )));
                    }
                };

                self.corpus
                    .l2cap_signal_decode
                    .push(L2capSignalDecodeVector {
                        id,
                        source,
                        description,
                        packet,
                        outcome,
                    });
            }
            "l2cap_config" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "options",
                        "outcome",
                        "expect",
                    ],
                )?;
                let options = required_bytes(ctx, object, "options")?;
                let outcome_name =
                    optional_string(ctx, object, "outcome")?.unwrap_or_else(|| "parsed".into());
                let expect = optional(object, "expect");
                let outcome = match outcome_name.as_str() {
                    "parsed" => {
                        let expect = expect.ok_or_else(|| {
                            ctx.err("parsed configuration vectors require `expect`")
                        })?;
                        let expect = expect
                            .as_object()
                            .ok_or_else(|| ctx.err("`expect` must be an object"))?;
                        check_known_keys(
                            ctx,
                            expect,
                            &["mtu", "flush_timeout", "mode", "ertm", "result", "echo"],
                        )?;
                        let mtu = optional(expect, "mtu")
                            .map(|value| u16_value(ctx, value, "mtu"))
                            .transpose()?;
                        let flush_timeout = optional(expect, "flush_timeout")
                            .map(|value| u16_value(ctx, value, "flush_timeout"))
                            .transpose()?;
                        let mode = optional(expect, "mode")
                            .map(|value| u8_value(ctx, value, "mode"))
                            .transpose()?;
                        let ertm = match optional(expect, "ertm") {
                            Some(value) => {
                                let object = value
                                    .as_object()
                                    .ok_or_else(|| ctx.err("`ertm` must be an object"))?;
                                check_known_keys(
                                    ctx,
                                    object,
                                    &[
                                        "tx_window",
                                        "max_transmit",
                                        "retransmission_timeout",
                                        "monitor_timeout",
                                        "mps",
                                        "fcs",
                                    ],
                                )?;
                                Some(L2capErtmExpect {
                                    tx_window: required_u8(ctx, object, "tx_window")?,
                                    max_transmit: required_u8(ctx, object, "max_transmit")?,
                                    retransmission_timeout: required_u16(
                                        ctx,
                                        object,
                                        "retransmission_timeout",
                                    )?,
                                    monitor_timeout: required_u16(ctx, object, "monitor_timeout")?,
                                    mps: required_u16(ctx, object, "mps")?,
                                    fcs: required_u8(ctx, object, "fcs")?,
                                })
                            }
                            None => None,
                        };
                        let result = required_u16(ctx, expect, "result")?;
                        let echo = optional(expect, "echo")
                            .map(|value| bytes_value(ctx, value, "echo"))
                            .transpose()?
                            .unwrap_or_default();
                        L2capConfigOutcome::Parsed {
                            mtu,
                            flush_timeout,
                            mode,
                            ertm,
                            result,
                            echo,
                        }
                    }
                    "malformed" => {
                        if expect.is_some() {
                            return Err(ctx
                                .err("malformed configuration vectors must not contain `expect`"));
                        }
                        L2capConfigOutcome::Malformed
                    }
                    other => {
                        return Err(ctx.err(format!(
                            "unknown `outcome` value `{other}` (expected parsed or malformed)"
                        )));
                    }
                };

                self.corpus.l2cap_config.push(L2capConfigVector {
                    id,
                    source,
                    description,
                    options,
                    outcome,
                });
            }
            "l2cap_frame" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "fcs",
                        "frame",
                        "packet",
                        "outcome",
                    ],
                )?;
                let fcs = optional(object, "fcs")
                    .map(|value| bool_value(ctx, value, "fcs"))
                    .transpose()?
                    .unwrap_or(true);
                let packet = required_bytes(ctx, object, "packet")?;
                let frame = optional(object, "frame");
                let outcome_name =
                    optional_string(ctx, object, "outcome")?.unwrap_or_else(|| "parsed".into());
                let outcome = match outcome_name.as_str() {
                    "parsed" => {
                        let frame =
                            frame.ok_or_else(|| ctx.err("parsed frame vectors require `frame`"))?;
                        let expected = parse_frame_expect(ctx, frame)?;
                        validate_frame_packet(ctx, &expected, fcs, &packet)?;
                        L2capFrameOutcome::Parsed(expected)
                    }
                    "malformed" => {
                        if frame.is_some() {
                            return Err(ctx.err("malformed frame vectors must not contain `frame`"));
                        }
                        L2capFrameOutcome::Malformed
                    }
                    "bad_fcs" => {
                        if frame.is_some() {
                            return Err(ctx.err("bad_fcs frame vectors must not contain `frame`"));
                        }
                        L2capFrameOutcome::BadFcs
                    }
                    other => {
                        return Err(ctx.err(format!(
                            "unknown `outcome` value `{other}` (expected parsed, malformed, or bad_fcs)"
                        )));
                    }
                };

                self.corpus.l2cap_frames.push(L2capFrameVector {
                    id,
                    source,
                    description,
                    fcs,
                    packet,
                    outcome,
                });
            }
            "l2cap_stack" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "scenario",
                        "inject",
                        "expect",
                    ],
                )?;
                let scenario_name = required_string(ctx, object, "scenario")?;
                let scenario = L2capScenario::parse(&scenario_name)
                    .ok_or_else(|| ctx.err(format!("unknown L2CAP scenario `{scenario_name}`")))?;
                let inject = required_bytes(ctx, object, "inject")?;
                let expect = required(ctx, object, "expect")?;
                let expect = expect
                    .as_object()
                    .ok_or_else(|| ctx.err("`expect` must be an object"))?;
                check_known_keys(
                    ctx,
                    expect,
                    &["responses", "outcome", "protocol_errors", "events"],
                )?;
                let responses = required(ctx, expect, "responses")?;
                let mut parsed_responses = Vec::new();
                for response in array_value(ctx, responses, "responses")? {
                    let bytes = bytes_value(ctx, response, "responses")?;
                    validate_l2cap_pdu(ctx, &bytes)?;
                    parsed_responses.push(bytes);
                }
                let outcome =
                    optional_string(ctx, expect, "outcome")?.unwrap_or_else(|| "ok".into());
                let malformed = match outcome.as_str() {
                    "ok" => false,
                    "malformed" => true,
                    other => {
                        return Err(ctx.err(format!(
                            "unknown `outcome` value `{other}` (expected ok or malformed)"
                        )));
                    }
                };
                let protocol_errors = optional(expect, "protocol_errors")
                    .map(|value| u32_value(ctx, value, "protocol_errors"))
                    .transpose()?
                    .unwrap_or(0);
                let mut events = Vec::new();
                if let Some(value) = optional(expect, "events") {
                    for event in array_value(ctx, value, "events")? {
                        let name = string_value(ctx, event, "events")?;
                        if !matches!(
                            name.as_str(),
                            "ChannelRequest"
                                | "ChannelOpened"
                                | "ChannelClosed"
                                | "L2capData"
                                | "L2capTxReady"
                                | "RxOverrun"
                                | "SecurityRequired"
                        ) {
                            return Err(ctx.err(format!("unknown L2CAP event tag `{name}`")));
                        }
                        events.push(name);
                    }
                }

                if !malformed {
                    validate_l2cap_pdu(ctx, &inject)?;
                }

                self.corpus.l2cap_stack.push(L2capStackVector {
                    id,
                    source,
                    description,
                    scenario,
                    inject,
                    expect: L2capStackExpect {
                        responses: parsed_responses,
                        malformed,
                        protocol_errors,
                        events,
                    },
                });
            }
            "sdp_element_encode" | "sdp_element_decode" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "bytes",
                        "value",
                        "outcome",
                        "limits",
                    ],
                )?;
                let bytes = required_bytes(ctx, object, "bytes")?;
                let check_encode = kind == "sdp_element_encode";
                let value = optional(object, "value")
                    .map(|value| parse_sdp_value(ctx, value))
                    .transpose()?;
                let limits = match optional(object, "limits") {
                    Some(value) => {
                        let limits = value
                            .as_object()
                            .ok_or_else(|| ctx.err("`limits` must be an object"))?;
                        check_known_keys(ctx, limits, &["sequence_depth", "elements"])?;
                        Some(SdpElementLimits {
                            sequence_depth: optional(limits, "sequence_depth")
                                .map(|value| u8_value(ctx, value, "sequence_depth"))
                                .transpose()?,
                            elements: optional(limits, "elements")
                                .map(|value| {
                                    usize::try_from(value_u64(ctx, value, "elements")?)
                                        .map_err(|_| ctx.err("`elements` is too large"))
                                })
                                .transpose()?,
                        })
                    }
                    None => None,
                };
                let outcome =
                    optional_string(ctx, object, "outcome")?.unwrap_or_else(|| "parsed".into());
                if outcome == "malformed" {
                    if value.is_some() {
                        return Err(ctx.err("malformed element vectors must not contain `value`"));
                    }
                    if check_encode {
                        return Err(ctx.err("encode element vectors cannot be malformed"));
                    }
                } else if outcome != "parsed" {
                    return Err(ctx.err(format!(
                        "unknown `outcome` value `{outcome}` (expected parsed or malformed)"
                    )));
                } else if value.is_none() && limits.is_none() {
                    return Err(ctx.err("parsed element vectors require `value` or `limits`"));
                }

                self.corpus.sdp_elements.push(SdpElementVector {
                    id,
                    source,
                    description,
                    bytes,
                    value,
                    check_encode,
                    malformed: outcome == "malformed",
                    limits: limits.unwrap_or_default(),
                });
            }
            "sdp_request" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "transaction_id",
                        "request",
                        "bytes",
                    ],
                )?;
                let transaction_id = required_u16(ctx, object, "transaction_id")?;
                let request = parse_sdp_request(ctx, required(ctx, object, "request")?)?;
                let bytes = required_bytes(ctx, object, "bytes")?;
                validate_sdp_pdu(ctx, &bytes, request.pdu_id(), transaction_id)?;
                self.corpus.sdp_requests.push(SdpRequestVector {
                    id,
                    source,
                    description,
                    transaction_id,
                    request,
                    bytes,
                });
            }
            "sdp_response" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "transaction_id",
                        "response",
                        "bytes",
                    ],
                )?;
                let transaction_id = required_u16(ctx, object, "transaction_id")?;
                let response = parse_sdp_response(ctx, required(ctx, object, "response")?)?;
                let bytes = required_bytes(ctx, object, "bytes")?;
                validate_sdp_pdu(ctx, &bytes, response.pdu_id(), transaction_id)?;
                self.corpus.sdp_responses.push(SdpResponseVector {
                    id,
                    source,
                    description,
                    transaction_id,
                    response,
                    bytes,
                });
            }
            "sdp_server" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "requests",
                        "responses",
                    ],
                )?;
                let requests = required_bytes_array(ctx, object, "requests")?;
                let responses = required_bytes_array(ctx, object, "responses")?;
                if requests.len() != responses.len() {
                    return Err(ctx.err("`requests` and `responses` must have the same length"));
                }
                if requests.is_empty() {
                    return Err(ctx.err("server vectors require at least one request"));
                }
                for request in &requests {
                    if request.len() < 5 {
                        return Err(ctx.err("SDP request PDU is shorter than the header"));
                    }
                }
                for response in &responses {
                    if response.len() < 5 {
                        return Err(ctx.err("SDP response PDU is shorter than the header"));
                    }
                }
                self.corpus.sdp_server.push(SdpServerVector {
                    id,
                    source,
                    description,
                    requests,
                    responses,
                });
            }
            "avdtp_signal_encode" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "transaction",
                        "packet_type",
                        "message_type",
                        "signal",
                        "data",
                        "packet",
                    ],
                )?;
                let transaction = required_u8(ctx, object, "transaction")?;
                if transaction > 0x0f {
                    return Err(ctx.err("`transaction` must fit in 4 bits"));
                }
                let packet_type_name = required_string(ctx, object, "packet_type")?;
                let packet_type = AvdtpPacketType::parse(&packet_type_name).ok_or_else(|| {
                    ctx.err(format!("unknown AVDTP packet type `{packet_type_name}`"))
                })?;
                let message_type_name = required_string(ctx, object, "message_type")?;
                let message_type =
                    AvdtpMessageType::parse(&message_type_name).ok_or_else(|| {
                        ctx.err(format!("unknown AVDTP message type `{message_type_name}`"))
                    })?;
                let signal = optional(object, "signal")
                    .map(|value| u8_value(ctx, value, "signal"))
                    .transpose()?;
                let data = required_bytes(ctx, object, "data")?;
                let packet = required_bytes(ctx, object, "packet")?;
                let expect = AvdtpSignalExpect {
                    transaction,
                    packet_type,
                    message_type,
                    signal,
                    data: data.clone(),
                    num_signal_structures: match packet_type {
                        AvdtpPacketType::Start => Some(packet.get(1).copied().unwrap_or(0)),
                        _ => None,
                    },
                };
                validate_avdtp_packet(ctx, &packet, &expect)?;
                self.corpus
                    .avdtp_signal_encode
                    .push(AvdtpSignalEncodeVector {
                        id,
                        source,
                        description,
                        transaction,
                        packet_type,
                        message_type,
                        signal,
                        data,
                        packet,
                    });
            }
            "avdtp_signal_decode" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "packet",
                        "outcome",
                        "expect",
                    ],
                )?;
                let packet = required_bytes(ctx, object, "packet")?;
                let outcome_name =
                    optional_string(ctx, object, "outcome")?.unwrap_or_else(|| "parsed".into());
                let expect = optional(object, "expect");
                let outcome = match outcome_name.as_str() {
                    "parsed" => {
                        let expect = expect
                            .ok_or_else(|| ctx.err("parsed AVDTP vectors require `expect`"))?;
                        let expect = expect
                            .as_object()
                            .ok_or_else(|| ctx.err("`expect` must be an object"))?;
                        check_known_keys(
                            ctx,
                            expect,
                            &[
                                "transaction",
                                "packet_type",
                                "message_type",
                                "signal",
                                "data",
                                "num_signal_structures",
                            ],
                        )?;
                        let transaction = required_u8(ctx, expect, "transaction")?;
                        if transaction > 0x0f {
                            return Err(ctx.err("`transaction` must fit in 4 bits"));
                        }
                        let packet_type_name = required_string(ctx, expect, "packet_type")?;
                        let packet_type =
                            AvdtpPacketType::parse(&packet_type_name).ok_or_else(|| {
                                ctx.err(format!("unknown AVDTP packet type `{packet_type_name}`"))
                            })?;
                        let message_type_name = required_string(ctx, expect, "message_type")?;
                        let message_type =
                            AvdtpMessageType::parse(&message_type_name).ok_or_else(|| {
                                ctx.err(format!("unknown AVDTP message type `{message_type_name}`"))
                            })?;
                        let signal = optional(expect, "signal")
                            .map(|value| u8_value(ctx, value, "signal"))
                            .transpose()?;
                        let data = required_bytes(ctx, expect, "data")?;
                        let num_signal_structures = optional(expect, "num_signal_structures")
                            .map(|value| u8_value(ctx, value, "num_signal_structures"))
                            .transpose()?;
                        let parsed = AvdtpSignalExpect {
                            transaction,
                            packet_type,
                            message_type,
                            signal,
                            data,
                            num_signal_structures,
                        };
                        validate_avdtp_packet(ctx, &packet, &parsed)?;
                        AvdtpDecodeOutcome::Parsed(parsed)
                    }
                    "malformed" => {
                        if expect.is_some() {
                            return Err(
                                ctx.err("malformed AVDTP vectors must not contain `expect`")
                            );
                        }
                        if avdtp_packet_well_formed(&packet) {
                            return Err(
                                ctx.err("malformed AVDTP vectors must not decode as well-formed")
                            );
                        }
                        AvdtpDecodeOutcome::Malformed
                    }
                    other => {
                        return Err(ctx.err(format!(
                            "unknown `outcome` value `{other}` (expected parsed or malformed)"
                        )));
                    }
                };
                self.corpus
                    .avdtp_signal_decode
                    .push(AvdtpSignalDecodeVector {
                        id,
                        source,
                        description,
                        packet,
                        outcome,
                    });
            }
            "avdtp_capabilities" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "bytes",
                        "outcome",
                        "capabilities",
                    ],
                )?;
                let bytes = required_bytes(ctx, object, "bytes")?;
                let outcome_name =
                    optional_string(ctx, object, "outcome")?.unwrap_or_else(|| "parsed".into());
                let parsed = parse_avdtp_capabilities(&bytes);
                let capabilities = match outcome_name.as_str() {
                    "parsed" => {
                        let parsed = parsed.map_err(|message| ctx.err(message))?;
                        let value = optional(object, "capabilities").ok_or_else(|| {
                            ctx.err("parsed capability vectors require `capabilities`")
                        })?;
                        let mut expected = Vec::new();
                        for capability in array_value(ctx, value, "capabilities")? {
                            let capability = capability
                                .as_object()
                                .ok_or_else(|| ctx.err("capability must be an object"))?;
                            check_known_keys(ctx, capability, &["category", "data"])?;
                            expected.push(AvdtpCapabilityExpect {
                                category: required_u8(ctx, capability, "category")?,
                                data: required_bytes(ctx, capability, "data")?,
                            });
                        }
                        if parsed != expected {
                            return Err(ctx
                                .err("`capabilities` does not match the encoded capability list"));
                        }
                        Some(expected)
                    }
                    "malformed" => {
                        if parsed.is_ok() {
                            return Err(ctx.err(
                                "malformed capability vectors must not decode as well-formed",
                            ));
                        }
                        if optional(object, "capabilities").is_some() {
                            return Err(ctx.err(
                                "malformed capability vectors must not contain `capabilities`",
                            ));
                        }
                        None
                    }
                    other => {
                        return Err(ctx.err(format!(
                            "unknown `outcome` value `{other}` (expected parsed or malformed)"
                        )));
                    }
                };
                self.corpus.avdtp_capabilities.push(AvdtpCapabilityVector {
                    id,
                    source,
                    description,
                    bytes,
                    capabilities,
                });
            }
            "avdtp_signal_data" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "signal",
                        "message_type",
                        "parameters",
                        "bytes",
                    ],
                )?;
                let signal_name = required_string(ctx, object, "signal")?;
                let signal = AvdtpSignal::parse(&signal_name)
                    .ok_or_else(|| ctx.err(format!("unknown AVDTP signal `{signal_name}`")))?;
                let message_type_name = required_string(ctx, object, "message_type")?;
                let message_type =
                    AvdtpMessageType::parse(&message_type_name).ok_or_else(|| {
                        ctx.err(format!("unknown AVDTP message type `{message_type_name}`"))
                    })?;
                let parameters = required(ctx, object, "parameters")?;
                let parameters = parameters
                    .as_object()
                    .ok_or_else(|| ctx.err("`parameters` must be an object"))?;
                check_known_keys(
                    ctx,
                    parameters,
                    &[
                        "acp_seid",
                        "int_seid",
                        "capabilities",
                        "data",
                        "delay",
                        "error",
                        "invalid_signal",
                    ],
                )?;
                let bytes = required_bytes(ctx, object, "bytes")?;
                let parameters = parse_avdtp_body(ctx, signal, message_type, parameters, &bytes)?;
                self.corpus.avdtp_signal_data.push(AvdtpSignalDataVector {
                    id,
                    source,
                    description,
                    signal,
                    message_type,
                    parameters,
                    bytes,
                });
            }
            "avdtp_sep_info" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "seid",
                        "in_use",
                        "media_type",
                        "tsep",
                        "bytes",
                    ],
                )?;
                let seid = required_u8(ctx, object, "seid")?;
                if seid == 0 || seid > 62 {
                    return Err(ctx.err("`seid` must be in 1..=62"));
                }
                let in_use = bool_value(ctx, required(ctx, object, "in_use")?, "in_use")?;
                let media_type_name = required_string(ctx, object, "media_type")?;
                let media_type = AvdtpMediaType::parse(&media_type_name).ok_or_else(|| {
                    ctx.err(format!("unknown AVDTP media type `{media_type_name}`"))
                })?;
                let tsep_name = required_string(ctx, object, "tsep")?;
                let tsep = AvdtpSepType::parse(&tsep_name)
                    .ok_or_else(|| ctx.err(format!("unknown AVDTP SEP type `{tsep_name}`")))?;
                let bytes = required_fixed::<2>(ctx, object, "bytes")?;
                let expected = [
                    (seid << 2) | if in_use { 0x02 } else { 0 },
                    (media_type.as_raw() << 4)
                        | match tsep {
                            AvdtpSepType::Source => 0,
                            AvdtpSepType::Sink => 0x08,
                        },
                ];
                if bytes != expected {
                    return Err(ctx.err("`bytes` does not match the SEP Information fields"));
                }
                self.corpus.avdtp_sep_info.push(AvdtpSepInfoVector {
                    id,
                    source,
                    description,
                    seid,
                    in_use,
                    media_type,
                    tsep,
                    bytes: bytes.to_vec(),
                });
            }
            "sbc_capabilities" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "bytes",
                        "outcome",
                        "expect",
                    ],
                )?;
                let bytes = required_bytes(ctx, object, "bytes")?;
                let outcome_name =
                    optional_string(ctx, object, "outcome")?.unwrap_or_else(|| "parsed".into());
                let outcome = match outcome_name.as_str() {
                    "parsed" => {
                        let expect = optional(object, "expect")
                            .ok_or_else(|| ctx.err("parsed capability vectors require `expect`"))?;
                        let expect = expect
                            .as_object()
                            .ok_or_else(|| ctx.err("`expect` must be an object"))?;
                        check_known_keys(
                            ctx,
                            expect,
                            &[
                                "sampling_frequencies",
                                "channel_modes",
                                "blocks",
                                "subbands",
                                "allocation_methods",
                                "min_bitpool",
                                "max_bitpool",
                            ],
                        )?;
                        let expect = SbcCapabilitiesExpect {
                            sampling_frequencies: required_u8(ctx, expect, "sampling_frequencies")?,
                            channel_modes: required_u8(ctx, expect, "channel_modes")?,
                            blocks: required_u8(ctx, expect, "blocks")?,
                            subbands: required_u8(ctx, expect, "subbands")?,
                            allocation_methods: required_u8(ctx, expect, "allocation_methods")?,
                            min_bitpool: required_u8(ctx, expect, "min_bitpool")?,
                            max_bitpool: required_u8(ctx, expect, "max_bitpool")?,
                        };
                        validate_sbc_capabilities(ctx, &bytes, &expect)?;
                        SbcCapabilitiesOutcome::Parsed(expect)
                    }
                    "malformed" => {
                        if optional(object, "expect").is_some() {
                            return Err(ctx.err("malformed vectors must not contain `expect`"));
                        }
                        SbcCapabilitiesOutcome::Malformed
                    }
                    other => {
                        return Err(ctx.err(format!(
                            "unknown `outcome` value `{other}` (expected parsed or malformed)"
                        )));
                    }
                };
                self.corpus.sbc_capabilities.push(SbcCapabilitiesVector {
                    id,
                    source,
                    description,
                    bytes,
                    outcome,
                });
            }
            "sbc_config" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "frequency",
                        "channel_mode",
                        "blocks",
                        "subbands",
                        "allocation",
                        "bitpool",
                        "outcome",
                        "frame_len",
                    ],
                )?;
                let config = sbc_config_expect(ctx, object)?;
                let outcome_name =
                    optional_string(ctx, object, "outcome")?.unwrap_or_else(|| "valid".into());
                let (valid, frame_len) = match outcome_name.as_str() {
                    "valid" => {
                        let frame_len = sbc_frame_len(ctx, &config)?;
                        let expected = optional(object, "frame_len")
                            .ok_or_else(|| ctx.err("valid config vectors require `frame_len`"))?;
                        let expected = value_u64(ctx, expected, "frame_len")? as usize;
                        if expected != frame_len {
                            return Err(ctx.err(format!(
                                "`frame_len` {expected} does not match the SBC formula {frame_len}"
                            )));
                        }
                        (true, Some(frame_len))
                    }
                    "invalid" => {
                        if optional(object, "frame_len").is_some() {
                            return Err(
                                ctx.err("invalid config vectors must not contain `frame_len`")
                            );
                        }
                        if sbc_frame_len(ctx, &config).is_ok() {
                            return Err(ctx.err(
                                "invalid config vector decodes as a supported configuration",
                            ));
                        }
                        (false, None)
                    }
                    other => {
                        return Err(ctx.err(format!(
                            "unknown `outcome` value `{other}` (expected valid or invalid)"
                        )));
                    }
                };
                self.corpus.sbc_configs.push(SbcConfigVector {
                    id,
                    source,
                    description,
                    config,
                    frame_len,
                    valid,
                });
            }
            "sbc_frame_decode" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "bytes",
                        "outcome",
                        "expect",
                    ],
                )?;
                let bytes = required_bytes(ctx, object, "bytes")?;
                let outcome_name =
                    optional_string(ctx, object, "outcome")?.unwrap_or_else(|| "parsed".into());
                let outcome = match outcome_name.as_str() {
                    "parsed" => {
                        let expect = optional(object, "expect")
                            .ok_or_else(|| ctx.err("parsed frame vectors require `expect`"))?;
                        let expect = expect
                            .as_object()
                            .ok_or_else(|| ctx.err("`expect` must be an object"))?;
                        check_known_keys(ctx, expect, &["config", "pcm"])?;
                        let config_value = required(ctx, expect, "config")?;
                        let config_object = config_value
                            .as_object()
                            .ok_or_else(|| ctx.err("`config` must be an object"))?;
                        let config = sbc_config_expect(ctx, config_object)?;
                        let frame_len = sbc_frame_len(ctx, &config)?;
                        if bytes.is_empty() || bytes.len() % frame_len != 0 {
                            return Err(
                                ctx.err("frame bytes must contain one or more complete frames")
                            );
                        }
                        let frames = bytes.len() / frame_len;
                        let header = (config.frequency.as_raw() << 6)
                            | (block_raw(config.blocks).map_err(|message| ctx.err(message))? << 4)
                            | (config.channel_mode.as_raw() << 2)
                            | (config.allocation.as_raw() << 1)
                            | u8::from(config.subbands == 8);
                        for frame in bytes.chunks(frame_len) {
                            if frame[0] != 0x9C || frame[1] != header || frame[2] != config.bitpool
                            {
                                return Err(ctx.err(
                                    "frame header does not match the expected configuration",
                                ));
                            }
                        }
                        let mut pcm = Vec::new();
                        for value in array_value(ctx, required(ctx, expect, "pcm")?, "pcm")? {
                            pcm.push(i16_value(ctx, value, "pcm")?);
                        }
                        let expected_samples = frames
                            * config.blocks as usize
                            * config.subbands as usize
                            * config.channel_mode.channels();
                        if pcm.len() != expected_samples {
                            return Err(ctx.err(format!(
                                "`pcm` contains {} samples, expected {expected_samples}",
                                pcm.len()
                            )));
                        }
                        SbcFrameOutcome::Parsed(SbcFrameExpect { config, pcm })
                    }
                    "bad_crc" => {
                        if optional(object, "expect").is_some() {
                            return Err(ctx.err("bad_crc vectors must not contain `expect`"));
                        }
                        SbcFrameOutcome::BadCrc
                    }
                    "malformed" => {
                        if optional(object, "expect").is_some() {
                            return Err(ctx.err("malformed vectors must not contain `expect`"));
                        }
                        SbcFrameOutcome::Malformed
                    }
                    other => {
                        return Err(ctx.err(format!(
                            "unknown `outcome` value `{other}` (expected parsed, bad_crc, or malformed)"
                        )));
                    }
                };
                self.corpus.sbc_frames.push(SbcFrameVector {
                    id,
                    source,
                    description,
                    bytes,
                    outcome,
                });
            }
            "msbc_frame_encode" => {
                check_known_keys(
                    ctx,
                    object,
                    &["id", "kind", "source", "description", "pcm", "frames"],
                )?;
                let pcm = array_value(ctx, required(ctx, object, "pcm")?, "pcm")?
                    .iter()
                    .map(|value| i16_value(ctx, value, "pcm"))
                    .collect::<Result<Vec<_>, _>>()?;
                let frames = required_bytes(ctx, object, "frames")?;
                validate_msbc_encode(ctx, &pcm, &frames)?;
                self.corpus.msbc_frames.push(MsbcFrameEncodeVector {
                    id,
                    source,
                    description,
                    pcm,
                    frames,
                });
            }
            "msbc_packet_decode" => {
                check_known_keys(
                    ctx,
                    object,
                    &["id", "kind", "source", "description", "bytes", "expect"],
                )?;
                let bytes = required_bytes(ctx, object, "bytes")?;
                let expect = optional(object, "expect")
                    .ok_or_else(|| ctx.err("mSBC packet vectors require `expect`"))?;
                let expect = expect
                    .as_object()
                    .ok_or_else(|| ctx.err("`expect` must be an object"))?;
                check_known_keys(ctx, expect, &["pcm", "sequences", "lost"])?;
                let pcm = array_value(ctx, required(ctx, expect, "pcm")?, "pcm")?
                    .iter()
                    .map(|value| i16_value(ctx, value, "pcm"))
                    .collect::<Result<Vec<_>, _>>()?;
                let sequences = u8_array(ctx, required(ctx, expect, "sequences")?, "sequences")?;
                let lost = u8_array(ctx, required(ctx, expect, "lost")?, "lost")?;
                validate_msbc_packets(ctx, &bytes, &pcm, &sequences, &lost)?;
                self.corpus.msbc_packets.push(MsbcPacketDecodeVector {
                    id,
                    source,
                    description,
                    bytes,
                    expect: MsbcPacketExpect {
                        pcm,
                        sequences,
                        lost,
                    },
                });
            }
            "rtp_header_encode" | "rtp_media_packet" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "header",
                        "packet",
                        "frame_count",
                        "frames",
                    ],
                )?;
                let header = rtp_header_expect(ctx, required(ctx, object, "header")?)?;
                let packet = required_bytes(ctx, object, "packet")?;
                let frame_count = optional(object, "frame_count")
                    .map(|value| u8_value(ctx, value, "frame_count"))
                    .transpose()?;
                let frames = optional(object, "frames")
                    .map(|value| bytes_value(ctx, value, "frames"))
                    .transpose()?;
                validate_rtp_packet(ctx, &header, &packet)?;
                match (frame_count, &frames) {
                    (Some(count), Some(frames)) => {
                        if count == 0 {
                            return Err(ctx.err("`frame_count` must be non-zero"));
                        }
                        if packet.len() < 13 || packet[12] != count {
                            return Err(ctx.err("packet does not carry the declared frame count"));
                        }
                        if packet[13..] != frames[..] {
                            return Err(ctx.err("packet frames do not match `frames`"));
                        }
                    }
                    (None, None) => {}
                    _ => {
                        return Err(ctx.err("`frame_count` and `frames` must appear together"));
                    }
                }
                self.corpus.rtp_headers.push(RtpHeaderVector {
                    id,
                    source,
                    description,
                    header,
                    packet,
                    frame_count,
                    frames,
                });
            }
            "rtp_header_decode" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "packet",
                        "outcome",
                        "header",
                    ],
                )?;
                let packet = required_bytes(ctx, object, "packet")?;
                let outcome_name =
                    optional_string(ctx, object, "outcome")?.unwrap_or_else(|| "parsed".into());
                let outcome = match outcome_name.as_str() {
                    "parsed" => {
                        let header = rtp_header_expect(ctx, required(ctx, object, "header")?)?;
                        validate_rtp_packet(ctx, &header, &packet)?;
                        RtpDecodeOutcome::Parsed(header)
                    }
                    "malformed" => {
                        if optional(object, "header").is_some() {
                            return Err(ctx.err("malformed vectors must not contain `header`"));
                        }
                        RtpDecodeOutcome::Malformed
                    }
                    other => {
                        return Err(ctx.err(format!(
                            "unknown `outcome` value `{other}` (expected parsed or malformed)"
                        )));
                    }
                };
                self.corpus.rtp_decode.push(RtpDecodeVector {
                    id,
                    source,
                    description,
                    packet,
                    outcome,
                });
            }
            "a2dp_sdp" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "role",
                        "handle",
                        "features",
                        "profile_version",
                        "avdtp_psm",
                        "service_class_ids",
                    ],
                )?;
                let role = match required_string(ctx, object, "role")?.as_str() {
                    "source" => A2dpRole::Source,
                    "sink" => A2dpRole::Sink,
                    other => {
                        return Err(ctx.err(format!(
                            "unknown `role` value `{other}` (expected source or sink)"
                        )));
                    }
                };
                let mut service_class_ids = Vec::new();
                for value in array_value(
                    ctx,
                    required(ctx, object, "service_class_ids")?,
                    "service_class_ids",
                )? {
                    service_class_ids.push(u16_value(ctx, value, "service_class_ids")?);
                }
                let expected = match role {
                    A2dpRole::Source => 0x110a,
                    A2dpRole::Sink => 0x110b,
                };
                if !service_class_ids.contains(&expected) || !service_class_ids.contains(&0x110d) {
                    return Err(ctx.err("service classes must contain the role and A2DP UUIDs"));
                }
                self.corpus.a2dp_sdp.push(A2dpSdpVector {
                    id,
                    source,
                    description,
                    role,
                    handle: value_u64(ctx, required(ctx, object, "handle")?, "handle")?
                        .try_into()
                        .map_err(|_| ctx.err("`handle` must fit in 32 bits"))?,
                    features: required_u16(ctx, object, "features")?,
                    profile_version: required_u16(ctx, object, "profile_version")?,
                    avdtp_psm: required_u16(ctx, object, "avdtp_psm")?,
                    service_class_ids,
                });
            }
            "eir_encode" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "fec_required",
                        "build",
                        "raw",
                    ],
                )?;
                let fec_required = match optional(object, "fec_required") {
                    Some(value) => bool_value(ctx, value, "fec_required")?,
                    None => false,
                };
                let mut build = Vec::new();
                for item in array_value(ctx, required(ctx, object, "build")?, "build")? {
                    build.push(parse_eir_build_op(ctx, item)?);
                }
                let raw = bytes_value(ctx, required(ctx, object, "raw")?, "raw")?;
                validate_eir_raw(ctx, &raw)?;
                self.corpus.eir_encode.push(EirEncodeVector {
                    id,
                    source,
                    description,
                    fec_required,
                    build,
                    raw,
                });
            }
            "profile_sdp" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "profile",
                        "role",
                        "handle_range",
                        "service_class_ids",
                        "protocols",
                        "profile_uuid",
                        "profile_version",
                        "eir_uuids16",
                    ],
                )?;
                let profile = match required_string(ctx, object, "profile")?.as_str() {
                    "hsp" => ProfileKind::Hsp,
                    "hfp" => ProfileKind::Hfp,
                    "avrcp" => ProfileKind::Avrcp,
                    "bip" => ProfileKind::Bip,
                    "a2dp" => ProfileKind::A2dp,
                    other => {
                        return Err(ctx.err(format!(
                            "unknown `profile` value `{other}` (expected hsp, hfp, avrcp, bip, or a2dp)"
                        )));
                    }
                };
                let role = required_string(ctx, object, "role")?;
                if role.trim().is_empty() {
                    return Err(ctx.err("`role` must not be empty"));
                }

                let range =
                    array_value(ctx, required(ctx, object, "handle_range")?, "handle_range")?;
                if range.len() != 2 {
                    return Err(ctx.err("`handle_range` must contain exactly two handles"));
                }
                let start = u32_value(ctx, &range[0], "handle_range")?;
                let end = u32_value(ctx, &range[1], "handle_range")?;
                if start > end {
                    return Err(ctx.err("`handle_range` start must not exceed end"));
                }
                if start >> 16 != end >> 16 {
                    return Err(ctx.err("`handle_range` must stay within one 16-bit page"));
                }

                let mut service_class_ids = Vec::new();
                for value in array_value(
                    ctx,
                    required(ctx, object, "service_class_ids")?,
                    "service_class_ids",
                )? {
                    let uuid = u16_value(ctx, value, "service_class_ids")?;
                    if service_class_ids.contains(&uuid) {
                        return Err(ctx.err("`service_class_ids` must not contain duplicates"));
                    }
                    service_class_ids.push(uuid);
                }
                if service_class_ids.is_empty() {
                    return Err(ctx.err("`service_class_ids` must not be empty"));
                }

                let mut protocols = Vec::new();
                for value in array_value(ctx, required(ctx, object, "protocols")?, "protocols")? {
                    let uuid = u16_value(ctx, value, "protocols")?;
                    if protocols.contains(&uuid) {
                        return Err(ctx.err("`protocols` must not contain duplicates"));
                    }
                    protocols.push(uuid);
                }
                if protocols.is_empty() {
                    return Err(ctx.err("`protocols` must not be empty"));
                }
                let profile_uuid = optional(object, "profile_uuid")
                    .map(|value| u16_value(ctx, value, "profile_uuid"))
                    .transpose()?;
                let profile_version = optional(object, "profile_version")
                    .map(|value| u16_value(ctx, value, "profile_version"))
                    .transpose()?;

                let mut eir_uuids16 = Vec::new();
                if let Some(value) = optional(object, "eir_uuids16") {
                    for item in array_value(ctx, value, "eir_uuids16")? {
                        eir_uuids16.push(u16_value(ctx, item, "eir_uuids16")?);
                    }
                }

                self.corpus.profile_sdp.push(ProfileSdpVector {
                    id,
                    source,
                    description,
                    profile,
                    role,
                    handle_range: (start, end),
                    service_class_ids,
                    protocols,
                    profile_uuid,
                    profile_version,
                    eir_uuids16,
                });
            }
            "profile_uuid" => {
                check_known_keys(
                    ctx,
                    object,
                    &["id", "kind", "source", "description", "name", "uuid"],
                )?;
                let name = required_string(ctx, object, "name")?;
                if name.trim().is_empty() {
                    return Err(ctx.err("`name` must not be empty"));
                }
                let text = required_string(ctx, object, "uuid")?;
                let bytes =
                    decode_hex(&text).map_err(|error| ctx.err(format!("field `uuid`: {error}")))?;
                let uuid = match bytes.len() {
                    2 => ProfileUuid::Uuid16(u16::from_be_bytes([bytes[0], bytes[1]])),
                    16 => {
                        let mut value = [0u8; 16];
                        value.copy_from_slice(&bytes);
                        ProfileUuid::Uuid128(value)
                    }
                    _ => {
                        return Err(ctx.err("`uuid` must be 2 or 16 octets"));
                    }
                };
                self.corpus.profile_uuids.push(ProfileUuidVector {
                    id,
                    source,
                    description,
                    name,
                    uuid,
                });
            }
            "rfcomm_frame" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "packet",
                        "outcome",
                        "expect",
                    ],
                )?;
                let packet = required_bytes(ctx, object, "packet")?;
                let outcome_name =
                    optional_string(ctx, object, "outcome")?.unwrap_or_else(|| "parsed".into());
                let outcome = match outcome_name.as_str() {
                    "parsed" => {
                        let expect = optional(object, "expect")
                            .ok_or_else(|| ctx.err("parsed RFCOMM vectors require `expect`"))?;
                        let expect = expect
                            .as_object()
                            .ok_or_else(|| ctx.err("`expect` must be an object"))?;
                        check_known_keys(
                            ctx,
                            expect,
                            &["dlci", "command", "frame_type", "pf", "credit", "info"],
                        )?;
                        let dlci = required_u8(ctx, expect, "dlci")?;
                        if dlci != 0 && !(2..=61).contains(&dlci) {
                            return Err(ctx.err("`dlci` must be 0 or 2 through 61"));
                        }
                        let command =
                            bool_value(ctx, required(ctx, expect, "command")?, "command")?;
                        let frame_type = required_string(ctx, expect, "frame_type")?;
                        if !matches!(frame_type.as_str(), "sabm" | "ua" | "dm" | "disc" | "uih") {
                            return Err(
                                ctx.err(format!("unknown RFCOMM frame type `{frame_type}`"))
                            );
                        }
                        let pf = bool_value(ctx, required(ctx, expect, "pf")?, "pf")?;
                        let credit = optional(expect, "credit")
                            .map(|value| u8_value(ctx, value, "credit"))
                            .transpose()?;
                        if credit.is_some() && frame_type != "uih" {
                            return Err(ctx.err("`credit` is only valid for UIH frames"));
                        }
                        let info = optional(expect, "info")
                            .map(|value| bytes_value(ctx, value, "info"))
                            .transpose()?
                            .unwrap_or_default();
                        RfcommFrameOutcome::Parsed(RfcommFrameExpect {
                            dlci,
                            command,
                            frame_type,
                            pf,
                            credit,
                            info,
                        })
                    }
                    "malformed" => {
                        if optional(object, "expect").is_some() {
                            return Err(
                                ctx.err("malformed RFCOMM vectors must not contain `expect`")
                            );
                        }
                        RfcommFrameOutcome::Malformed
                    }
                    other => {
                        return Err(ctx.err(format!(
                            "unknown `outcome` value `{other}` (expected parsed or malformed)"
                        )));
                    }
                };
                self.corpus.rfcomm_frames.push(RfcommFrameVector {
                    id,
                    source,
                    description,
                    packet,
                    outcome,
                });
            }
            "rfcomm_mcc" => {
                check_known_keys(
                    ctx,
                    object,
                    &[
                        "id",
                        "kind",
                        "source",
                        "description",
                        "info",
                        "outcome",
                        "expect",
                    ],
                )?;
                let info = required_bytes(ctx, object, "info")?;
                let outcome_name =
                    optional_string(ctx, object, "outcome")?.unwrap_or_else(|| "parsed".into());
                let outcome = match outcome_name.as_str() {
                    "parsed" => {
                        let expect = optional(object, "expect")
                            .ok_or_else(|| ctx.err("parsed MCC vectors require `expect`"))?;
                        let expect = expect
                            .as_object()
                            .ok_or_else(|| ctx.err("`expect` must be an object"))?;
                        check_known_keys(ctx, expect, &["kind", "command", "value"])?;
                        let kind = required_string(ctx, expect, "kind")?;
                        if !matches!(
                            kind.as_str(),
                            "pn" | "rpn" | "rls" | "msc" | "fcon" | "fcoff" | "test" | "nsc"
                        ) {
                            return Err(ctx.err(format!("unknown MCC kind `{kind}`")));
                        }
                        let command =
                            bool_value(ctx, required(ctx, expect, "command")?, "command")?;
                        let value = optional(expect, "value")
                            .map(|value| bytes_value(ctx, value, "value"))
                            .transpose()?
                            .unwrap_or_default();
                        RfcommMccOutcome::Parsed(RfcommMccExpect {
                            kind,
                            command,
                            value,
                        })
                    }
                    "malformed" => {
                        if optional(object, "expect").is_some() {
                            return Err(ctx.err("malformed MCC vectors must not contain `expect`"));
                        }
                        RfcommMccOutcome::Malformed
                    }
                    other => {
                        return Err(ctx.err(format!(
                            "unknown `outcome` value `{other}` (expected parsed or malformed)"
                        )));
                    }
                };
                self.corpus.rfcomm_mcc.push(RfcommMccVector {
                    id,
                    source,
                    description,
                    info,
                    outcome,
                });
            }
            other => return Err(ctx.err(format!("unknown vector kind `{other}`"))),
        }

        Ok(())
    }
}

fn sbc_frequency(
    ctx: Ctx,
    object: &[(String, Json)],
    key: &str,
) -> Result<SbcFrequency, LoadError> {
    let name = required_string(ctx, object, key)?;
    SbcFrequency::parse(&name).ok_or_else(|| ctx.err(format!("unknown SBC frequency `{name}`")))
}

fn sbc_channel_mode(
    ctx: Ctx,
    object: &[(String, Json)],
    key: &str,
) -> Result<SbcChannelMode, LoadError> {
    let name = required_string(ctx, object, key)?;
    SbcChannelMode::parse(&name)
        .ok_or_else(|| ctx.err(format!("unknown SBC channel mode `{name}`")))
}

fn sbc_allocation(
    ctx: Ctx,
    object: &[(String, Json)],
    key: &str,
) -> Result<SbcAllocation, LoadError> {
    let name = required_string(ctx, object, key)?;
    SbcAllocation::parse(&name)
        .ok_or_else(|| ctx.err(format!("unknown SBC allocation method `{name}`")))
}

fn sbc_config_expect(ctx: Ctx, object: &[(String, Json)]) -> Result<SbcConfigExpect, LoadError> {
    Ok(SbcConfigExpect {
        frequency: sbc_frequency(ctx, object, "frequency")?,
        channel_mode: sbc_channel_mode(ctx, object, "channel_mode")?,
        blocks: required_u8(ctx, object, "blocks")?,
        subbands: required_u8(ctx, object, "subbands")?,
        allocation: sbc_allocation(ctx, object, "allocation")?,
        bitpool: required_u8(ctx, object, "bitpool")?,
    })
}

fn block_raw(blocks: u8) -> Result<u8, &'static str> {
    match blocks {
        4 => Ok(0),
        8 => Ok(1),
        12 => Ok(2),
        16 => Ok(3),
        _ => Err("blocks must be 4, 8, 12, or 16"),
    }
}

fn sbc_frame_len(ctx: Ctx, config: &SbcConfigExpect) -> Result<usize, LoadError> {
    if config.blocks == MSBC_BLOCKS {
        if !is_msbc_config(config) {
            return Err(ctx.err(
                "15 blocks are only valid for the fixed mSBC configuration (16 kHz, mono, 8 subbands, loudness, bitpool 26)",
            ));
        }
        return Ok(MSBC_FRAME_LEN);
    }
    if config.subbands != 4 && config.subbands != 8 {
        return Err(ctx.err("subbands must be 4 or 8"));
    }
    if !(2..=53).contains(&config.bitpool) {
        return Err(ctx.err("bitpool must be in 2..=53"));
    }
    block_raw(config.blocks).map_err(|message| ctx.err(message))?;
    let channels = config.channel_mode.channels();
    let dual = usize::from(matches!(config.channel_mode, SbcChannelMode::DualChannel));
    let joint = usize::from(matches!(config.channel_mode, SbcChannelMode::JointStereo));
    let frame_len = 4
        + (4 * config.subbands as usize * channels) / 8
        + (config.blocks as usize * config.bitpool as usize * (1 + dual)
            + joint * config.subbands as usize)
            .div_ceil(8);
    if frame_len > 224 {
        return Err(ctx.err("frame length exceeds the supported maximum"));
    }
    Ok(frame_len)
}

const MSBC_BLOCKS: u8 = 15;
const MSBC_FRAME_LEN: usize = 57;
const MSBC_PCM_SAMPLES: usize = 120;
const MSBC_PACKET_LEN: usize = 60;

fn is_msbc_config(config: &SbcConfigExpect) -> bool {
    config.blocks == MSBC_BLOCKS
        && config.frequency == SbcFrequency::Hz16000
        && config.channel_mode == SbcChannelMode::Mono
        && config.subbands == 8
        && config.allocation == SbcAllocation::Loudness
        && config.bitpool == 26
}

fn u8_array(ctx: Ctx, value: &Json, field: &str) -> Result<Vec<u8>, LoadError> {
    array_value(ctx, value, field)?
        .iter()
        .map(|value| {
            u8::try_from(value_u64(ctx, value, field)?)
                .map_err(|_| ctx.err(format!("`{field}` values must fit in an octet")))
        })
        .collect()
}

fn msbc_h2_sequence(second: u8) -> Option<u8> {
    if second & 0x0F != 0x08 {
        return None;
    }
    let high = second >> 4;
    if ((high >> 1) & 0x05) != (high & 0x05) {
        return None;
    }
    Some(((high & 0x04) >> 1) | (high & 0x01))
}

fn validate_msbc_encode(ctx: Ctx, pcm: &[i16], frames: &[u8]) -> Result<(), LoadError> {
    if frames.is_empty() || !frames.len().is_multiple_of(MSBC_FRAME_LEN) {
        return Err(ctx.err("`frames` must contain one or more complete mSBC frames"));
    }
    let count = frames.len() / MSBC_FRAME_LEN;
    if pcm.len() != count * MSBC_PCM_SAMPLES {
        return Err(ctx.err(format!(
            "`pcm` contains {} samples, expected {}",
            pcm.len(),
            count * MSBC_PCM_SAMPLES
        )));
    }
    for frame in frames.as_chunks::<MSBC_FRAME_LEN>().0 {
        if frame[0] != 0xAD || frame[1] != 0 || frame[2] != 0 {
            return Err(ctx.err("mSBC frames must start with `AD 00 00`"));
        }
    }
    Ok(())
}

fn validate_msbc_packets(
    ctx: Ctx,
    bytes: &[u8],
    pcm: &[i16],
    sequences: &[u8],
    lost: &[u8],
) -> Result<(), LoadError> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(MSBC_PACKET_LEN) {
        return Err(ctx.err("`bytes` must contain one or more complete 60-octet H2 packets"));
    }
    let count = bytes.len() / MSBC_PACKET_LEN;
    if pcm.len() != count * MSBC_PCM_SAMPLES {
        return Err(ctx.err(format!(
            "`pcm` contains {} samples, expected {}",
            pcm.len(),
            count * MSBC_PCM_SAMPLES
        )));
    }
    if sequences.len() != count {
        return Err(ctx.err("`sequences` must have one entry per packet"));
    }
    if lost.len() != count {
        return Err(ctx.err("`lost` must have one entry per packet"));
    }
    for (index, packet) in bytes.as_chunks::<MSBC_PACKET_LEN>().0.iter().enumerate() {
        if packet[0] != 0x01 {
            return Err(ctx.err("H2 packets must start with the `0x01` sync octet"));
        }
        let sequence =
            msbc_h2_sequence(packet[1]).ok_or_else(|| ctx.err("invalid H2 sequence octet"))?;
        if sequence != sequences[index] {
            return Err(ctx.err(format!(
                "packet {index} declares sequence {sequence}, expected {}",
                sequences[index]
            )));
        }
        if packet[2] != 0xAD || packet[3] != 0 || packet[4] != 0 {
            return Err(ctx.err("H2 packet payload must start with `AD 00 00`"));
        }
        if packet[MSBC_PACKET_LEN - 1] != 0 {
            return Err(ctx.err("H2 packets must end with a zero pad octet"));
        }
        let expected_lost = if index == 0 {
            0
        } else {
            (sequence + 4 - (sequences[index - 1] + 1)) & 0x03
        };
        if lost[index] != expected_lost {
            return Err(ctx.err(format!(
                "packet {index} reports {} lost, expected {expected_lost}",
                lost[index]
            )));
        }
    }
    Ok(())
}

fn rtp_header_expect(ctx: Ctx, value: &Json) -> Result<RtpHeaderExpect, LoadError> {
    let object = value
        .as_object()
        .ok_or_else(|| ctx.err("`header` must be an object"))?;
    check_known_keys(
        ctx,
        object,
        &["marker", "payload_type", "sequence", "timestamp", "ssrc"],
    )?;
    Ok(RtpHeaderExpect {
        marker: bool_value(ctx, required(ctx, object, "marker")?, "marker")?,
        payload_type: required_u8(ctx, object, "payload_type")?,
        sequence: required_u16(ctx, object, "sequence")?,
        timestamp: u32_value(ctx, required(ctx, object, "timestamp")?, "timestamp")?,
        ssrc: u32_value(ctx, required(ctx, object, "ssrc")?, "ssrc")?,
    })
}

fn validate_rtp_packet(ctx: Ctx, header: &RtpHeaderExpect, packet: &[u8]) -> Result<(), LoadError> {
    if packet.len() < 12 {
        return Err(ctx.err("RTP packet must be at least 12 octets"));
    }
    if packet[0] != 0x80 {
        return Err(ctx.err("RTP version 2 without padding/extension/CSRC is required"));
    }
    if header.payload_type > 0x7f {
        return Err(ctx.err("`payload_type` must fit in 7 bits"));
    }
    let expected_first = (u8::from(header.marker) << 7) | header.payload_type;
    if packet[1] != expected_first {
        return Err(ctx.err("RTP marker/payload type does not match the header"));
    }
    if packet[2..4] != header.sequence.to_be_bytes() {
        return Err(ctx.err("RTP sequence does not match the header"));
    }
    if packet[4..8] != header.timestamp.to_be_bytes() {
        return Err(ctx.err("RTP timestamp does not match the header"));
    }
    if packet[8..12] != header.ssrc.to_be_bytes() {
        return Err(ctx.err("RTP SSRC does not match the header"));
    }
    Ok(())
}

fn validate_sbc_capabilities(
    ctx: Ctx,
    bytes: &[u8],
    expect: &SbcCapabilitiesExpect,
) -> Result<(), LoadError> {
    if bytes.len() != 6 {
        return Err(ctx.err("SBC capabilities must be six octets"));
    }
    if bytes[0] != 0 || bytes[1] != 0 {
        return Err(ctx.err("SBC capabilities must use audio media and the SBC codec type"));
    }
    if bytes[2] & 0xF0 != expect.sampling_frequencies
        || bytes[2] & 0x0F != expect.channel_modes
        || bytes[3] & 0xF0 != expect.blocks
        || bytes[3] & 0x0C != expect.subbands
        || bytes[3] & 0x03 != expect.allocation_methods
        || bytes[4] != expect.min_bitpool
        || bytes[5] != expect.max_bitpool
    {
        return Err(ctx.err("`expect` does not match the capability bytes"));
    }
    if expect.min_bitpool < 2 || expect.max_bitpool > 53 || expect.min_bitpool > expect.max_bitpool
    {
        return Err(ctx.err("capability bitpool range must be inside 2..=53"));
    }
    Ok(())
}

fn i16_value(ctx: Ctx, value: &Json, field: &str) -> Result<i16, LoadError> {
    value
        .as_i64()
        .ok_or_else(|| ctx.err(format!("field `{field}` must be an integer")))?
        .try_into()
        .map_err(|_| ctx.err(format!("field `{field}` does not fit in i16")))
}

fn avdtp_packet_well_formed(packet: &[u8]) -> bool {
    let Some(first) = packet.first() else {
        return false;
    };
    let packet_type = (first >> 2) & 0x03;
    let message_type = first & 0x03;
    match packet_type {
        0 => {
            if message_type == 1 {
                true
            } else {
                packet.len() >= 2
            }
        }
        1 => message_type != 1 && packet.len() >= 3 && packet[1] != 0,
        _ => true,
    }
}

fn validate_avdtp_packet(
    ctx: Ctx,
    packet: &[u8],
    expect: &AvdtpSignalExpect,
) -> Result<(), LoadError> {
    if packet.is_empty() {
        return Err(ctx.err("packet must not be empty"));
    }
    let first = packet[0];
    if first >> 4 != expect.transaction {
        return Err(ctx.err("packet transaction does not match `transaction`"));
    }
    if (first >> 2) & 0x03 != expect.packet_type.as_raw() {
        return Err(ctx.err("packet type does not match `packet_type`"));
    }
    if first & 0x03 != expect.message_type.as_raw() {
        return Err(ctx.err("message type does not match `message_type`"));
    }

    match expect.packet_type {
        AvdtpPacketType::Single => {
            if expect.message_type == AvdtpMessageType::GeneralReject {
                if expect.signal.is_some() {
                    return Err(ctx.err("general reject packets must not declare `signal`"));
                }
                if packet[1..] != expect.data[..] {
                    return Err(ctx.err("packet data does not match `data`"));
                }
            } else {
                if packet.len() < 2 {
                    return Err(ctx.err("single packet is shorter than its header"));
                }
                let signal = packet[1] & 0x3f;
                if expect.signal != Some(signal) {
                    return Err(ctx.err("packet signal does not match `signal`"));
                }
                if packet[2..] != expect.data[..] {
                    return Err(ctx.err("packet data does not match `data`"));
                }
            }
        }
        AvdtpPacketType::Start => {
            if expect.message_type == AvdtpMessageType::GeneralReject {
                return Err(ctx.err("general reject packets cannot use the start type"));
            }
            if packet.len() < 3 {
                return Err(ctx.err("start packet is shorter than its header"));
            }
            let count = packet[1];
            if count == 0 {
                return Err(ctx.err("start packet must announce at least one packet"));
            }
            let signal = packet[2] & 0x3f;
            if expect.signal != Some(signal) {
                return Err(ctx.err("packet signal does not match `signal`"));
            }
            if expect.num_signal_structures != Some(count) {
                return Err(ctx.err("`num_signal_structures` must match the packet-count octet"));
            }
            if packet[3..] != expect.data[..] {
                return Err(ctx.err("packet data does not match `data`"));
            }
        }
        AvdtpPacketType::Continue | AvdtpPacketType::End => {
            if expect.signal.is_some() {
                return Err(ctx.err("continue/end packets must not declare `signal`"));
            }
            if expect.num_signal_structures.is_some() {
                return Err(
                    ctx.err("continue/end packets must not declare `num_signal_structures`")
                );
            }
            if packet[1..] != expect.data[..] {
                return Err(ctx.err("packet data does not match `data`"));
            }
        }
    }
    Ok(())
}

fn parse_avdtp_capabilities(bytes: &[u8]) -> Result<Vec<AvdtpCapabilityExpect>, String> {
    let mut capabilities = Vec::new();
    let mut offset = 0;
    while offset < bytes.len() {
        if bytes.len() - offset < 2 {
            return Err("capability list ends inside a header".into());
        }
        let category = bytes[offset];
        if category == 0 {
            return Err("service category zero is reserved".into());
        }
        let length = usize::from(bytes[offset + 1]);
        if bytes.len() - offset - 2 < length {
            return Err("capability data is truncated".into());
        }
        capabilities.push(AvdtpCapabilityExpect {
            category,
            data: bytes[offset + 2..offset + 2 + length].to_vec(),
        });
        offset += 2 + length;
    }
    Ok(capabilities)
}

fn parse_avdtp_body(
    ctx: Ctx,
    signal: AvdtpSignal,
    message_type: AvdtpMessageType,
    object: &[(String, Json)],
    bytes: &[u8],
) -> Result<AvdtpBodyExpect, LoadError> {
    let acp_seid = optional(object, "acp_seid")
        .map(|value| u8_value(ctx, value, "acp_seid"))
        .transpose()?;
    let int_seid = optional(object, "int_seid")
        .map(|value| u8_value(ctx, value, "int_seid"))
        .transpose()?;
    let capabilities = optional(object, "capabilities")
        .map(|value| bytes_value(ctx, value, "capabilities"))
        .transpose()?;
    let data = optional(object, "data")
        .map(|value| bytes_value(ctx, value, "data"))
        .transpose()?;
    let delay = optional(object, "delay")
        .map(|value| u16_value(ctx, value, "delay"))
        .transpose()?;
    let error = optional(object, "error")
        .map(|value| u8_value(ctx, value, "error"))
        .transpose()?;
    let invalid_signal = optional(object, "invalid_signal")
        .map(|value| u8_value(ctx, value, "invalid_signal"))
        .transpose()?;

    let expect = AvdtpBodyExpect {
        acp_seid,
        int_seid,
        capabilities: capabilities.clone(),
        data: data.clone(),
        delay,
        error,
        invalid_signal,
    };

    let no_extra = |fields: &[&str], ctx: Ctx| -> Result<(), LoadError> {
        if let Some(acp) = acp_seid
            && !fields.contains(&"acp_seid")
        {
            return Err(ctx.err(format!("unexpected `acp_seid` ({acp})")));
        }
        if int_seid.is_some() && !fields.contains(&"int_seid") {
            return Err(ctx.err("unexpected `int_seid`"));
        }
        if capabilities.is_some() && !fields.contains(&"capabilities") {
            return Err(ctx.err("unexpected `capabilities`"));
        }
        if data.is_some() && !fields.contains(&"data") {
            return Err(ctx.err("unexpected `data`"));
        }
        if delay.is_some() && !fields.contains(&"delay") {
            return Err(ctx.err("unexpected `delay`"));
        }
        if error.is_some() && !fields.contains(&"error") {
            return Err(ctx.err("unexpected `error`"));
        }
        if invalid_signal.is_some() && !fields.contains(&"invalid_signal") {
            return Err(ctx.err("unexpected `invalid_signal`"));
        }
        Ok(())
    };

    match message_type {
        AvdtpMessageType::GeneralReject => {
            no_extra(&["invalid_signal"], ctx)?;
            let invalid_signal = invalid_signal
                .ok_or_else(|| ctx.err("general reject vectors require `invalid_signal`"))?;
            if bytes != [invalid_signal] {
                return Err(ctx.err("`bytes` does not match `invalid_signal`"));
            }
            return Ok(expect);
        }
        AvdtpMessageType::Reject => {
            no_extra(&["error"], ctx)?;
            let error = error.ok_or_else(|| ctx.err("reject vectors require `error`"))?;
            if bytes != [error] {
                return Err(ctx.err("`bytes` does not match `error`"));
            }
            return Ok(expect);
        }
        AvdtpMessageType::Command => match signal {
            AvdtpSignal::Discover => {
                no_extra(&[], ctx)?;
                if !bytes.is_empty() {
                    return Err(ctx.err("Discover commands have an empty body"));
                }
            }
            AvdtpSignal::GetCapabilities
            | AvdtpSignal::GetAllCapabilities
            | AvdtpSignal::GetConfiguration
            | AvdtpSignal::Open
            | AvdtpSignal::Start
            | AvdtpSignal::Close
            | AvdtpSignal::Suspend
            | AvdtpSignal::Abort => {
                no_extra(&["acp_seid"], ctx)?;
                let acp = acp_seid.ok_or_else(|| ctx.err("command requires `acp_seid`"))?;
                if bytes != [(acp << 2)] {
                    return Err(ctx.err("`bytes` does not match `acp_seid`"));
                }
            }
            AvdtpSignal::SetConfiguration => {
                no_extra(&["acp_seid", "int_seid", "capabilities"], ctx)?;
                let acp = acp_seid.ok_or_else(|| ctx.err("command requires `acp_seid`"))?;
                let int = int_seid.ok_or_else(|| ctx.err("command requires `int_seid`"))?;
                let capabilities =
                    capabilities.ok_or_else(|| ctx.err("command requires `capabilities`"))?;
                parse_avdtp_capabilities(&capabilities).map_err(|message| ctx.err(message))?;
                let mut expected = vec![acp << 2, int << 2];
                expected.extend_from_slice(&capabilities);
                if bytes != expected {
                    return Err(
                        ctx.err("`bytes` does not match `acp_seid`/`int_seid`/`capabilities`")
                    );
                }
            }
            AvdtpSignal::Reconfigure => {
                no_extra(&["acp_seid", "capabilities"], ctx)?;
                let acp = acp_seid.ok_or_else(|| ctx.err("command requires `acp_seid`"))?;
                let capabilities =
                    capabilities.ok_or_else(|| ctx.err("command requires `capabilities`"))?;
                parse_avdtp_capabilities(&capabilities).map_err(|message| ctx.err(message))?;
                let mut expected = vec![acp << 2];
                expected.extend_from_slice(&capabilities);
                if bytes != expected {
                    return Err(ctx.err("`bytes` does not match `acp_seid`/`capabilities`"));
                }
            }
            AvdtpSignal::SecurityControl => {
                no_extra(&["acp_seid", "data"], ctx)?;
                let acp = acp_seid.ok_or_else(|| ctx.err("command requires `acp_seid`"))?;
                let data = data.ok_or_else(|| ctx.err("command requires `data`"))?;
                let mut expected = vec![acp << 2];
                expected.extend_from_slice(&data);
                if bytes != expected {
                    return Err(ctx.err("`bytes` does not match `acp_seid`/`data`"));
                }
            }
            AvdtpSignal::DelayReporting => {
                no_extra(&["acp_seid", "delay"], ctx)?;
                let acp = acp_seid.ok_or_else(|| ctx.err("command requires `acp_seid`"))?;
                let delay = delay.ok_or_else(|| ctx.err("command requires `delay`"))?;
                let expected = [acp << 2, (delay >> 8) as u8, delay as u8];
                if bytes != expected {
                    return Err(ctx.err("`bytes` does not match `acp_seid`/`delay`"));
                }
            }
        },
        AvdtpMessageType::Accept => match signal {
            AvdtpSignal::Discover => {
                no_extra(&["data"], ctx)?;
                let data = data.ok_or_else(|| ctx.err("response requires `data`"))?;
                if data.len() % 2 != 0 {
                    return Err(ctx.err("Discover response data must contain SEP entries"));
                }
                if bytes != data {
                    return Err(ctx.err("`bytes` does not match `data`"));
                }
            }
            AvdtpSignal::GetCapabilities | AvdtpSignal::GetAllCapabilities => {
                no_extra(&["data"], ctx)?;
                let data = data.ok_or_else(|| ctx.err("response requires `data`"))?;
                parse_avdtp_capabilities(&data).map_err(|message| ctx.err(message))?;
                if bytes != data {
                    return Err(ctx.err("`bytes` does not match `data`"));
                }
            }
            AvdtpSignal::GetConfiguration => {
                no_extra(&["capabilities"], ctx)?;
                let capabilities =
                    capabilities.ok_or_else(|| ctx.err("response requires `capabilities`"))?;
                parse_avdtp_capabilities(&capabilities).map_err(|message| ctx.err(message))?;
                if bytes != capabilities {
                    return Err(ctx.err("`bytes` does not match `capabilities`"));
                }
            }
            AvdtpSignal::SetConfiguration
            | AvdtpSignal::Reconfigure
            | AvdtpSignal::Open
            | AvdtpSignal::Start
            | AvdtpSignal::Close
            | AvdtpSignal::Suspend
            | AvdtpSignal::Abort
            | AvdtpSignal::SecurityControl
            | AvdtpSignal::DelayReporting => {
                no_extra(&[], ctx)?;
                if !bytes.is_empty() {
                    return Err(ctx.err("accept response has an empty body"));
                }
            }
        },
    }
    Ok(expect)
}

impl EventExpect {
    fn parse(ctx: Ctx, object: &[(String, Json)]) -> Result<Self, LoadError> {
        let mut expect = Self::default();
        for (key, value) in object {
            match key.as_str() {
                "status" => expect.status = Some(u8_value(ctx, value, key)?),
                "handle" => expect.handle = Some(u16_value(ctx, value, key)?),
                "address" => expect.address = Some(bd_addr_value(ctx, value, key)?),
                "class_of_device" => {
                    expect.class_of_device = Some(u32_value(ctx, value, key)?);
                }
                "link_type" => expect.link_type = Some(u8_value(ctx, value, key)?),
                "transmission_interval" => {
                    expect.transmission_interval = Some(u8_value(ctx, value, key)?);
                }
                "retransmission_window" => {
                    expect.retransmission_window = Some(u8_value(ctx, value, key)?);
                }
                "rx_packet_length" => {
                    expect.rx_packet_length = Some(u16_value(ctx, value, key)?);
                }
                "tx_packet_length" => {
                    expect.tx_packet_length = Some(u16_value(ctx, value, key)?);
                }
                "air_mode" => expect.air_mode = Some(u8_value(ctx, value, key)?),
                "packet_type" => expect.packet_type = Some(u16_value(ctx, value, key)?),
                "encryption_enabled" => {
                    expect.encryption_enabled = Some(bool_value(ctx, value, key)?);
                }
                "reason" => expect.reason = Some(u8_value(ctx, value, key)?),
                "name" => expect.name = Some(string_value(ctx, value, key)?.into_bytes()),
                "name_hex" => expect.name = Some(bytes_value(ctx, value, key)?),
                "enabled" => expect.enabled = Some(bool_value(ctx, value, key)?),
                "key_size" => expect.key_size = Some(u8_value(ctx, value, key)?),
                "features" => expect.features = Some(fixed_value::<8>(ctx, value, key)?),
                "page_number" => expect.page_number = Some(u8_value(ctx, value, key)?),
                "max_page_number" => expect.max_page_number = Some(u8_value(ctx, value, key)?),
                "version" => expect.version = Some(u8_value(ctx, value, key)?),
                "manufacturer" => expect.manufacturer = Some(u16_value(ctx, value, key)?),
                "subversion" => expect.subversion = Some(u16_value(ctx, value, key)?),
                "role" => expect.role = Some(u8_value(ctx, value, key)?),
                "num_hci_command_packets" => {
                    expect.num_hci_command_packets = Some(u8_value(ctx, value, key)?);
                }
                "opcode" => expect.opcode = Some(u16_value(ctx, value, key)?),
                "return_params" => {
                    expect.return_params = Some(bytes_value(ctx, value, key)?);
                }
                "records" => {
                    expect.records = Some(
                        array_value(ctx, value, key)?
                            .iter()
                            .map(|record| InquiryRecordExpect::parse(ctx, record))
                            .collect::<Result<Vec<_>, _>>()?,
                    );
                }
                "handles" => {
                    expect.handles = Some(
                        array_value(ctx, value, key)?
                            .iter()
                            .map(|record| CompletedPacketExpect::parse(ctx, record))
                            .collect::<Result<Vec<_>, _>>()?,
                    );
                }
                "key" => expect.key = Some(fixed_value::<16>(ctx, value, key)?),
                "key_type" => expect.key_type = Some(u8_value(ctx, value, key)?),
                "io_capability" => expect.io_capability = Some(u8_value(ctx, value, key)?),
                "oob_data_present" => {
                    expect.oob_data_present = Some(u8_value(ctx, value, key)?);
                }
                "authentication_requirements" => {
                    expect.authentication_requirements = Some(u8_value(ctx, value, key)?);
                }
                "numeric_value" => expect.numeric_value = Some(u32_value(ctx, value, key)?),
                "passkey" => expect.passkey = Some(u32_value(ctx, value, key)?),
                "notification_type" => {
                    expect.notification_type = Some(u8_value(ctx, value, key)?);
                }
                "error_code" => expect.error_code = Some(u8_value(ctx, value, key)?),
                "page_scan_repetition_mode" => {
                    expect.page_scan_repetition_mode = Some(u8_value(ctx, value, key)?);
                }
                "clock_offset" => expect.clock_offset = Some(u16_value(ctx, value, key)?),
                "rssi" => expect.rssi = Some(i8_value(ctx, value, key)?),
                "eir" => expect.eir = Some(bytes_value(ctx, value, key)?),
                other => return Err(ctx.err(format!("unhandled expectation field `{other}`"))),
            }
        }
        Ok(expect)
    }
}

impl InquiryRecordExpect {
    fn parse(ctx: Ctx, value: &Json) -> Result<Self, LoadError> {
        let object = value
            .as_object()
            .ok_or_else(|| ctx.err("inquiry record must be an object"))?;
        check_known_keys(
            ctx,
            object,
            &[
                "address",
                "page_scan_repetition_mode",
                "class_of_device",
                "clock_offset",
                "rssi",
            ],
        )?;
        for key in [
            "address",
            "page_scan_repetition_mode",
            "class_of_device",
            "clock_offset",
        ] {
            if !object.iter().any(|(name, _)| name == key) {
                return Err(ctx.err(format!("missing inquiry record field `{key}`")));
            }
        }

        Ok(Self {
            address: bd_addr_value(ctx, required(ctx, object, "address")?, "address")?,
            page_scan_repetition_mode: u8_value(
                ctx,
                required(ctx, object, "page_scan_repetition_mode")?,
                "page_scan_repetition_mode",
            )?,
            class_of_device: u32_value(
                ctx,
                required(ctx, object, "class_of_device")?,
                "class_of_device",
            )?,
            clock_offset: u16_value(ctx, required(ctx, object, "clock_offset")?, "clock_offset")?,
            rssi: optional(object, "rssi")
                .map(|value| i8_value(ctx, value, "rssi"))
                .transpose()?,
        })
    }
}

impl CompletedPacketExpect {
    fn parse(ctx: Ctx, value: &Json) -> Result<Self, LoadError> {
        let object = value
            .as_object()
            .ok_or_else(|| ctx.err("completed-packet entry must be an object"))?;
        check_known_keys(ctx, object, &["handle", "count"])?;
        Ok(Self {
            handle: u16_value(ctx, required(ctx, object, "handle")?, "handle")?,
            count: u16_value(ctx, required(ctx, object, "count")?, "count")?,
        })
    }
}

impl AclPacketExpect {
    fn parse(ctx: Ctx, object: &[(String, Json)]) -> Result<Self, LoadError> {
        let pb_name = required_string(ctx, object, "pb")?;
        let pb = PbName::parse(&pb_name)
            .ok_or_else(|| ctx.err(format!("unknown packet-boundary flag `{pb_name}`")))?;
        let bc_name = required_string(ctx, object, "bc")?;
        let bc = BcName::parse(&bc_name)
            .ok_or_else(|| ctx.err(format!("unknown broadcast flag `{bc_name}`")))?;
        let handle = required_u16(ctx, object, "handle")?;
        if handle > 0x0fff {
            return Err(ctx.err("`handle` must fit in 12 bits"));
        }
        Ok(Self {
            handle,
            pb,
            bc,
            data: required_bytes(ctx, object, "data")?,
        })
    }
}

impl EirExpect {
    fn parse(ctx: Ctx, object: &[(String, Json)]) -> Result<Self, LoadError> {
        check_known_keys(
            ctx,
            object,
            &[
                "records",
                "flags",
                "local_name",
                "local_name_hex",
                "tx_power",
                "class_of_device",
                "service_uuids16",
                "service_uuids32",
                "service_uuids128",
                "service_data",
                "manufacturer_data",
            ],
        )?;

        let name_fields = object
            .iter()
            .filter(|(key, _)| key == "local_name" || key == "local_name_hex")
            .count();
        if name_fields > 1 {
            return Err(ctx.err("use at most one of `local_name` or `local_name_hex`"));
        }

        let mut expect = Self::default();
        for (key, value) in object {
            match key.as_str() {
                "records" => {
                    expect.records = array_value(ctx, value, key)?
                        .iter()
                        .map(|record| EirRecordExpect::parse(ctx, record))
                        .collect::<Result<Vec<_>, _>>()?;
                }
                "flags" => expect.flags = Some(u8_value(ctx, value, key)?),
                "local_name" => {
                    expect.local_name = Some(string_value(ctx, value, key)?.into_bytes())
                }
                "local_name_hex" => expect.local_name = Some(bytes_value(ctx, value, key)?),
                "tx_power" => expect.tx_power = Some(i8_value(ctx, value, key)?),
                "class_of_device" => {
                    expect.class_of_device = Some(u32_value(ctx, value, key)?);
                }
                "service_uuids16" => {
                    expect.service_uuids16 = array_value(ctx, value, key)?
                        .iter()
                        .map(|uuid| u16_value(ctx, uuid, key))
                        .collect::<Result<Vec<_>, _>>()?;
                }
                "service_uuids32" => {
                    expect.service_uuids32 = array_value(ctx, value, key)?
                        .iter()
                        .map(|uuid| u32_value(ctx, uuid, key))
                        .collect::<Result<Vec<_>, _>>()?;
                }
                "service_uuids128" => {
                    expect.service_uuids128 = array_value(ctx, value, key)?
                        .iter()
                        .map(|uuid| fixed_value::<16>(ctx, uuid, key))
                        .collect::<Result<Vec<_>, _>>()?;
                }
                "service_data" => {
                    let service = value
                        .as_object()
                        .ok_or_else(|| ctx.err("`service_data` must be an object"))?;
                    check_known_keys(ctx, service, &["uuid", "data"])?;
                    expect.service_data = Some((
                        u16_value(ctx, required(ctx, service, "uuid")?, "uuid")?,
                        bytes_value(ctx, required(ctx, service, "data")?, "data")?,
                    ));
                }
                "manufacturer_data" => {
                    let manufacturer = value
                        .as_object()
                        .ok_or_else(|| ctx.err("`manufacturer_data` must be an object"))?;
                    check_known_keys(ctx, manufacturer, &["company_id", "data"])?;
                    expect.manufacturer_data = Some((
                        u16_value(
                            ctx,
                            required(ctx, manufacturer, "company_id")?,
                            "company_id",
                        )?,
                        bytes_value(ctx, required(ctx, manufacturer, "data")?, "data")?,
                    ));
                }
                other => return Err(ctx.err(format!("unhandled EIR expectation field `{other}`"))),
            }
        }

        if !object.iter().any(|(key, _)| key == "records") {
            return Err(ctx.err("EIR expectations require `records`"));
        }

        Ok(expect)
    }
}

impl EirRecordExpect {
    fn parse(ctx: Ctx, value: &Json) -> Result<Self, LoadError> {
        let object = value
            .as_object()
            .ok_or_else(|| ctx.err("EIR record must be an object"))?;
        check_known_keys(ctx, object, &["type", "data"])?;
        Ok(Self {
            data_type: u8_value(ctx, required(ctx, object, "type")?, "type")?,
            data: bytes_value(ctx, required(ctx, object, "data")?, "data")?,
        })
    }
}

struct EventSchema {
    required: &'static [&'static str],
    allowed: &'static [&'static str],
}

const NO_FIELDS: &[&str] = &[];

fn event_expect_schema(event: &str) -> Option<EventSchema> {
    Some(match event {
        "InquiryComplete" => EventSchema {
            required: &["status"],
            allowed: &["status"],
        },
        "InquiryResult" | "InquiryResultWithRssi" => EventSchema {
            required: &["records"],
            allowed: &["records"],
        },
        "ExtendedInquiryResult" => EventSchema {
            required: &[
                "address",
                "page_scan_repetition_mode",
                "class_of_device",
                "clock_offset",
                "rssi",
                "eir",
            ],
            allowed: &[
                "address",
                "page_scan_repetition_mode",
                "class_of_device",
                "clock_offset",
                "rssi",
                "eir",
            ],
        },
        "PageScanRepetitionModeChange" => EventSchema {
            required: &["address", "page_scan_repetition_mode"],
            allowed: &["address", "page_scan_repetition_mode"],
        },
        "ConnectionComplete" => EventSchema {
            required: &[
                "status",
                "handle",
                "address",
                "link_type",
                "encryption_enabled",
            ],
            allowed: &[
                "status",
                "handle",
                "address",
                "link_type",
                "encryption_enabled",
            ],
        },
        "ConnectionRequest" => EventSchema {
            required: &["address", "class_of_device", "link_type"],
            allowed: &["address", "class_of_device", "link_type"],
        },
        "SynchronousConnectionComplete" => EventSchema {
            required: &[
                "status",
                "handle",
                "address",
                "link_type",
                "transmission_interval",
                "retransmission_window",
                "rx_packet_length",
                "tx_packet_length",
                "air_mode",
            ],
            allowed: &[
                "status",
                "handle",
                "address",
                "link_type",
                "transmission_interval",
                "retransmission_window",
                "rx_packet_length",
                "tx_packet_length",
                "air_mode",
            ],
        },
        "SynchronousConnectionChanged" => EventSchema {
            required: &[
                "status",
                "handle",
                "transmission_interval",
                "retransmission_window",
                "rx_packet_length",
                "tx_packet_length",
            ],
            allowed: &[
                "status",
                "handle",
                "transmission_interval",
                "retransmission_window",
                "rx_packet_length",
                "tx_packet_length",
            ],
        },
        "ConnectionPacketTypeChanged" => EventSchema {
            required: &["status", "handle", "packet_type"],
            allowed: &["status", "handle", "packet_type"],
        },
        "DisconnectionComplete" => EventSchema {
            required: &["status", "handle", "reason"],
            allowed: &["status", "handle", "reason"],
        },
        "AuthenticationComplete" => EventSchema {
            required: &["status", "handle"],
            allowed: &["status", "handle"],
        },
        "RemoteNameRequestComplete" => EventSchema {
            required: &["status", "address"],
            allowed: &["status", "address", "name", "name_hex"],
        },
        "EncryptionChange" => EventSchema {
            required: &["status", "handle", "enabled"],
            allowed: &["status", "handle", "enabled", "key_size"],
        },
        "ReadRemoteSupportedFeaturesComplete" => EventSchema {
            required: &["status", "handle", "features"],
            allowed: &["status", "handle", "features"],
        },
        "ReadRemoteExtendedFeaturesComplete" => EventSchema {
            required: &[
                "status",
                "handle",
                "page_number",
                "max_page_number",
                "features",
            ],
            allowed: &[
                "status",
                "handle",
                "page_number",
                "max_page_number",
                "features",
            ],
        },
        "ReadRemoteVersionInformationComplete" => EventSchema {
            required: &["status", "handle", "version", "manufacturer", "subversion"],
            allowed: &["status", "handle", "version", "manufacturer", "subversion"],
        },
        "RoleChange" => EventSchema {
            required: &["status", "address", "role"],
            allowed: &["status", "address", "role"],
        },
        "CommandComplete" => EventSchema {
            required: &["num_hci_command_packets", "opcode", "return_params"],
            allowed: &["num_hci_command_packets", "opcode", "return_params"],
        },
        "CommandStatus" => EventSchema {
            required: &["status", "num_hci_command_packets", "opcode"],
            allowed: &["status", "num_hci_command_packets", "opcode"],
        },
        "NumberOfCompletedPackets" => EventSchema {
            required: &["handles"],
            allowed: &["handles"],
        },
        "LinkKeyRequest"
        | "PinCodeRequest"
        | "IoCapabilityRequest"
        | "UserPasskeyRequest"
        | "RemoteOobDataRequest" => EventSchema {
            required: &["address"],
            allowed: &["address"],
        },
        "LinkKeyNotification" => EventSchema {
            required: &["address", "key", "key_type"],
            allowed: &["address", "key", "key_type"],
        },
        "IoCapabilityResponse" => EventSchema {
            required: &[
                "address",
                "io_capability",
                "oob_data_present",
                "authentication_requirements",
            ],
            allowed: &[
                "address",
                "io_capability",
                "oob_data_present",
                "authentication_requirements",
            ],
        },
        "UserConfirmationRequest" => EventSchema {
            required: &["address", "numeric_value"],
            allowed: &["address", "numeric_value"],
        },
        "UserPasskeyNotification" => EventSchema {
            required: &["address", "passkey"],
            allowed: &["address", "passkey"],
        },
        "SimplePairingComplete" => EventSchema {
            required: &["status", "address"],
            allowed: &["status", "address"],
        },
        "KeypressNotification" => EventSchema {
            required: &["address", "notification_type"],
            allowed: &["address", "notification_type"],
        },
        "HardwareError" => EventSchema {
            required: &["error_code"],
            allowed: &["error_code"],
        },
        "DataBufferOverflow" => EventSchema {
            required: &["link_type"],
            allowed: &["link_type"],
        },
        "FlushOccurred" => EventSchema {
            required: &["handle"],
            allowed: &["handle"],
        },
        _ => return None,
    })
}

fn command_argument_keys(command: &str) -> Option<&'static [&'static str]> {
    Some(match command {
        "Reset"
        | "ReadLocalVersionInformation"
        | "ReadBdAddr"
        | "ReadBufferSize"
        | "ReadLocalSupportedFeatures"
        | "ReadLocalSupportedCommands"
        | "InquiryCancel" => NO_FIELDS,
        "ReadLocalExtendedFeatures" => &["page_number"],
        "SetEventMask" | "SetEventMaskPage2" => &["mask"],
        "WriteLocalName" => &["name"],
        "WriteClassOfDevice" => &["class_of_device"],
        "WriteExtendedInquiryResponse" => &["fec_required", "data"],
        "WriteInquiryMode" => &["inquiry_mode"],
        "WriteScanEnable" => &["scan_enable"],
        "WriteInquiryScanActivity" | "WritePageScanActivity" => &["interval", "window"],
        "WriteInquiryScanType" | "WritePageScanType" => &["scan_type"],
        "WritePageTimeout" | "WriteConnectionAcceptTimeout" => &["timeout"],
        "WriteLinkSupervisionTimeout" => &["handle", "timeout"],
        "WriteSimplePairingMode"
        | "WriteSecureConnectionsHostSupport"
        | "WriteAuthenticationEnable" => &["enabled"],
        "SetControllerToHostFlowControl" => &["mode"],
        "HostBufferSize" => &["acl_mtu", "sco_mtu", "acl_packets", "sco_packets"],
        "HostNumberOfCompletedPackets" => &["handle", "count"],
        "WriteSynchronousFlowControlEnable" => &["enabled"],
        "WriteScoPcmIntParam" => &[
            "routing",
            "pcm_interface_rate",
            "frame_type",
            "sync_mode",
            "clock_mode",
        ],
        "ChangeConnectionPacketType" => &["handle", "packet_type"],
        "SetupSynchronousConnection" => &[
            "handle",
            "transmit_bandwidth",
            "receive_bandwidth",
            "max_latency",
            "voice_setting",
            "retransmission_effort",
            "packet_type",
        ],
        "AcceptSynchronousConnectionRequest" => &[
            "address",
            "transmit_bandwidth",
            "receive_bandwidth",
            "max_latency",
            "voice_setting",
            "retransmission_effort",
            "packet_type",
        ],
        "RejectSynchronousConnectionRequest" => &["address", "reason"],
        "EnhancedSetupSynchronousConnection" => &[
            "handle",
            "link_type",
            "packet_type",
            "voice_setting",
            "esco_parameters",
        ],
        "EnhancedAcceptSynchronousConnectionRequest" => &[
            "address",
            "link_type",
            "packet_type",
            "voice_setting",
            "esco_parameters",
        ],
        "ReadVoiceSetting" => NO_FIELDS,
        "WriteVoiceSetting" => &["voice_setting"],
        "Inquiry" => &["lap", "duration", "max_responses"],
        "RemoteNameRequest" => &["address", "page_scan_repetition_mode", "clock_offset"],
        "RemoteNameRequestCancel" | "CreateConnectionCancel" => &["address"],
        "CreateConnection" => &[
            "address",
            "packet_type",
            "page_scan_repetition_mode",
            "clock_offset",
            "allow_role_switch",
        ],
        "AcceptConnectionRequest" => &["address", "role"],
        "RejectConnectionRequest" => &["address", "reason"],
        "Disconnect" => &["handle", "reason"],
        "ReadRemoteSupportedFeatures"
        | "ReadRemoteVersionInformation"
        | "ReadClockOffset"
        | "RoleDiscovery"
        | "AuthenticationRequested"
        | "ReadEncryptionKeySize" => &["handle"],
        "ReadRemoteExtendedFeatures" => &["handle", "page_number"],
        "SetConnectionEncryption" => &["handle", "enable"],
        "LinkKeyRequestReply" => &["address", "key"],
        "LinkKeyRequestNegativeReply" => &["address"],
        "PinCodeRequestReply" => &["address", "pin"],
        "PinCodeRequestNegativeReply" => &["address"],
        "IoCapabilityRequestReply" => &[
            "address",
            "io_capability",
            "oob_data_present",
            "authentication_requirements",
        ],
        "IoCapabilityRequestNegativeReply" => &["address", "reason"],
        "UserConfirmationRequestReply"
        | "UserConfirmationRequestNegativeReply"
        | "UserPasskeyRequestNegativeReply"
        | "RemoteOobDataRequestNegativeReply" => &["address"],
        "UserPasskeyRequestReply" => &["address", "passkey"],
        "RemoteOobDataRequestReply" => &["address", "c", "r"],
        "RemoteOobExtendedDataRequestReply" => &["address", "c_192", "r_192", "c_256", "r_256"],
        _ => return None,
    })
}

fn validate_command_packet(
    ctx: Ctx,
    opcode: u16,
    parameters: &[u8],
    packet: &[u8],
) -> Result<(), LoadError> {
    if packet.len() < 3 {
        return Err(ctx.err("command packet is shorter than the HCI header"));
    }
    let packet_opcode = u16::from_le_bytes([packet[0], packet[1]]);
    if packet_opcode != opcode {
        return Err(ctx.err(format!(
            "packet opcode 0x{packet_opcode:04x} does not match `opcode`"
        )));
    }
    if usize::from(packet[2]) != parameters.len() {
        return Err(ctx.err("packet parameter length does not match `parameters`"));
    }
    if packet[3..] != *parameters {
        return Err(ctx.err("packet parameters do not match `parameters`"));
    }
    Ok(())
}

fn validate_acl_packet(
    ctx: Ctx,
    packet: &[u8],
    expected: &AclPacketExpect,
) -> Result<(), LoadError> {
    if packet.len() < 4 {
        return Err(ctx.err("parsed ACL packet is shorter than the header"));
    }
    let raw = u16::from_le_bytes([packet[0], packet[1]]);
    if raw & 0x0fff != expected.handle {
        return Err(ctx.err("ACL packet handle does not match `expect.handle`"));
    }
    if ((raw >> 12) & 0b11) as u8 != expected.pb.bits() {
        return Err(ctx.err("ACL packet PB flag does not match `expect.pb`"));
    }
    if ((raw >> 14) & 0b11) as u8 != expected.bc.bits() {
        return Err(ctx.err("ACL packet BC flag does not match `expect.bc`"));
    }
    let data_len = usize::from(u16::from_le_bytes([packet[2], packet[3]]));
    let data = packet
        .get(4..4 + data_len)
        .ok_or_else(|| ctx.err("parsed ACL packet payload is truncated"))?;
    if data != expected.data.as_slice() {
        return Err(ctx.err("ACL packet payload does not match `expect.data`"));
    }
    Ok(())
}

fn validate_signal_packet(
    ctx: Ctx,
    code: u8,
    identifier: u8,
    data: &[u8],
    packet: &[u8],
) -> Result<(), LoadError> {
    if packet.len() < 4 {
        return Err(ctx.err("signaling packet is shorter than the command header"));
    }
    if packet[0] != code {
        return Err(ctx.err("packet code does not match `code`"));
    }
    if packet[1] != identifier {
        return Err(ctx.err("packet identifier does not match `identifier`"));
    }
    let length = usize::from(u16::from_le_bytes([packet[2], packet[3]]));
    if length != data.len() {
        return Err(ctx.err("packet length does not match `data`"));
    }
    if packet.len() != 4 + data.len() || packet[4..] != *data {
        return Err(ctx.err("packet data does not match `data`"));
    }
    Ok(())
}

fn parse_signal_commands(
    ctx: Ctx,
    packet: &[u8],
    value: &Json,
) -> Result<Vec<L2capCommandExpect>, LoadError> {
    let entries = array_value(ctx, value, "commands")?;
    if entries.is_empty() {
        return Err(ctx.err("`commands` must not be empty"));
    }

    let mut commands = Vec::new();
    let mut offset = 0usize;
    for entry in entries {
        let object = entry
            .as_object()
            .ok_or_else(|| ctx.err("each command must be an object"))?;
        check_known_keys(ctx, object, &["code", "identifier", "data"])?;
        let code = required_u8(ctx, object, "code")?;
        let identifier = required_u8(ctx, object, "identifier")?;
        let data = required_bytes(ctx, object, "data")?;

        let end = offset
            .checked_add(4 + data.len())
            .ok_or_else(|| ctx.err("command length overflow"))?;
        let encoded = packet
            .get(offset..end)
            .ok_or_else(|| ctx.err("`commands` exceed the packet length"))?;
        if encoded[0] != code || encoded[1] != identifier {
            return Err(ctx.err("packet command header does not match `commands`"));
        }
        if usize::from(u16::from_le_bytes([encoded[2], encoded[3]])) != data.len()
            || encoded[4..] != *data
        {
            return Err(ctx.err("packet command data does not match `commands`"));
        }
        offset = end;
        commands.push(L2capCommandExpect {
            code,
            identifier,
            data,
        });
    }

    if offset != packet.len() {
        return Err(ctx.err("`commands` do not cover the whole packet"));
    }
    Ok(commands)
}

fn validate_l2cap_pdu(ctx: Ctx, pdu: &[u8]) -> Result<(), LoadError> {
    if pdu.len() < 4 {
        return Err(ctx.err("L2CAP PDU is shorter than the header"));
    }
    let length = usize::from(u16::from_le_bytes([pdu[0], pdu[1]]));
    if length != pdu.len() - 4 {
        return Err(ctx.err("L2CAP PDU length does not match its payload"));
    }
    Ok(())
}

fn parse_frame_expect(ctx: Ctx, value: &Json) -> Result<L2capFrameExpect, LoadError> {
    let object = value
        .as_object()
        .ok_or_else(|| ctx.err("`frame` must be an object"))?;
    let frame_type = required_string(ctx, object, "type")?;
    let cid = required_u16(ctx, object, "cid")?;
    let req_seq = required_u8(ctx, object, "req_seq")?;
    if req_seq > 63 {
        return Err(ctx.err("`req_seq` must be at most 63"));
    }
    let poll = optional(object, "poll")
        .map(|value| bool_value(ctx, value, "poll"))
        .transpose()?
        .unwrap_or(false);
    let final_bit = optional(object, "final")
        .map(|value| bool_value(ctx, value, "final"))
        .transpose()?
        .unwrap_or(false);

    match frame_type.as_str() {
        "i" => {
            check_known_keys(
                ctx,
                object,
                &[
                    "cid",
                    "type",
                    "sar",
                    "req_seq",
                    "tx_seq",
                    "final",
                    "information",
                ],
            )?;
            let sar_name = required_string(ctx, object, "sar")?;
            let sar = L2capSar::parse(&sar_name)
                .ok_or_else(|| ctx.err(format!("unknown SAR value `{sar_name}`")))?;
            let tx_seq = required_u8(ctx, object, "tx_seq")?;
            if tx_seq > 63 {
                return Err(ctx.err("`tx_seq` must be at most 63"));
            }
            let information = optional(object, "information")
                .map(|value| bytes_value(ctx, value, "information"))
                .transpose()?
                .unwrap_or_default();
            Ok(L2capFrameExpect {
                cid,
                control: L2capFrameControl::I {
                    sar,
                    req_seq,
                    tx_seq,
                    final_bit,
                },
                information,
            })
        }
        "s" => {
            check_known_keys(
                ctx,
                object,
                &["cid", "type", "function", "req_seq", "poll", "final"],
            )?;
            let function_name = required_string(ctx, object, "function")?;
            let function = L2capSupervisory::parse(&function_name).ok_or_else(|| {
                ctx.err(format!("unknown supervisory function `{function_name}`"))
            })?;
            Ok(L2capFrameExpect {
                cid,
                control: L2capFrameControl::S {
                    function,
                    req_seq,
                    poll,
                    final_bit,
                },
                information: Vec::new(),
            })
        }
        other => Err(ctx.err(format!("unknown frame type `{other}` (expected i or s)"))),
    }
}

fn validate_frame_packet(
    ctx: Ctx,
    expected: &L2capFrameExpect,
    fcs: bool,
    packet: &[u8],
) -> Result<(), LoadError> {
    if packet.len() < 6 {
        return Err(ctx.err("ERTM frame is shorter than the basic header and control field"));
    }
    let length = usize::from(u16::from_le_bytes([packet[0], packet[1]]));
    if length != packet.len() - 4 {
        return Err(ctx.err("ERTM frame length does not match its payload"));
    }
    if u16::from_le_bytes([packet[2], packet[3]]) != expected.cid {
        return Err(ctx.err("packet CID does not match `frame.cid`"));
    }
    let fcs_len = if fcs { 2 } else { 0 };
    let Some(information_len) = length.checked_sub(2 + fcs_len) else {
        return Err(ctx.err("ERTM frame is shorter than its control field and FCS"));
    };
    if information_len != expected.information.len() {
        return Err(ctx.err("packet information length does not match `frame.information`"));
    }
    let control = match expected.control {
        L2capFrameControl::I {
            sar,
            req_seq,
            tx_seq,
            final_bit,
        } => {
            (u16::from(sar.as_raw()) << 14)
                | (u16::from(req_seq) << 8)
                | (u16::from(final_bit) << 7)
                | (u16::from(tx_seq) << 1)
        }
        L2capFrameControl::S {
            function,
            req_seq,
            poll,
            final_bit,
        } => {
            0x0001
                | (u16::from(function.as_raw()) << 2)
                | (u16::from(poll) << 4)
                | (u16::from(final_bit) << 7)
                | (u16::from(req_seq) << 8)
        }
    };
    if u16::from_le_bytes([packet[4], packet[5]]) != control {
        return Err(ctx.err("packet control field does not match `frame`"));
    }
    if &packet[6..6 + information_len] != expected.information.as_slice() {
        return Err(ctx.err("packet information does not match `frame.information`"));
    }
    Ok(())
}

fn parse_eir_build_op(ctx: Ctx, value: &Json) -> Result<EirBuildOp, LoadError> {
    let object = value
        .as_object()
        .ok_or_else(|| ctx.err("EIR build operation must be an object"))?;
    let op = required_string(ctx, object, "op")?;
    match op.as_str() {
        "flags" => {
            check_known_keys(ctx, object, &["op", "value"])?;
            Ok(EirBuildOp::Flags(required_u8(ctx, object, "value")?))
        }
        "service_uuids16" => {
            check_known_keys(ctx, object, &["op", "complete", "uuids"])?;
            let complete = match optional(object, "complete") {
                Some(value) => bool_value(ctx, value, "complete")?,
                None => true,
            };
            let mut uuids = Vec::new();
            for item in array_value(ctx, required(ctx, object, "uuids")?, "uuids")? {
                uuids.push(u16_value(ctx, item, "uuids")?);
            }
            if uuids.is_empty() {
                return Err(ctx.err("`uuids` must not be empty"));
            }
            Ok(EirBuildOp::ServiceUuids16 { complete, uuids })
        }
        "service_uuids32" => {
            check_known_keys(ctx, object, &["op", "complete", "uuids"])?;
            let complete = match optional(object, "complete") {
                Some(value) => bool_value(ctx, value, "complete")?,
                None => true,
            };
            let mut uuids = Vec::new();
            for item in array_value(ctx, required(ctx, object, "uuids")?, "uuids")? {
                uuids.push(u32_value(ctx, item, "uuids")?);
            }
            if uuids.is_empty() {
                return Err(ctx.err("`uuids` must not be empty"));
            }
            Ok(EirBuildOp::ServiceUuids32 { complete, uuids })
        }
        "service_uuids128" => {
            check_known_keys(ctx, object, &["op", "complete", "uuids"])?;
            let complete = match optional(object, "complete") {
                Some(value) => bool_value(ctx, value, "complete")?,
                None => true,
            };
            let mut uuids = Vec::new();
            for item in array_value(ctx, required(ctx, object, "uuids")?, "uuids")? {
                uuids.push(fixed_value::<16>(ctx, item, "uuids")?);
            }
            if uuids.is_empty() {
                return Err(ctx.err("`uuids` must not be empty"));
            }
            Ok(EirBuildOp::ServiceUuids128 { complete, uuids })
        }
        "local_name" => {
            check_known_keys(ctx, object, &["op", "value"])?;
            Ok(EirBuildOp::LocalName(required_string(
                ctx, object, "value",
            )?))
        }
        "shortened_local_name" => {
            check_known_keys(ctx, object, &["op", "value"])?;
            Ok(EirBuildOp::ShortenedLocalName(required_string(
                ctx, object, "value",
            )?))
        }
        "class_of_device" => {
            check_known_keys(ctx, object, &["op", "value"])?;
            Ok(EirBuildOp::ClassOfDevice(u32_value(
                ctx,
                required(ctx, object, "value")?,
                "value",
            )?))
        }
        "tx_power" => {
            check_known_keys(ctx, object, &["op", "value"])?;
            Ok(EirBuildOp::TxPower(i8_value(
                ctx,
                required(ctx, object, "value")?,
                "value",
            )?))
        }
        "service_data" => {
            check_known_keys(ctx, object, &["op", "uuid", "data"])?;
            Ok(EirBuildOp::ServiceData {
                uuid: required_u16(ctx, object, "uuid")?,
                data: bytes_value(ctx, required(ctx, object, "data")?, "data")?,
            })
        }
        "manufacturer_data" => {
            check_known_keys(ctx, object, &["op", "company_id", "data"])?;
            Ok(EirBuildOp::ManufacturerData {
                company_id: required_u16(ctx, object, "company_id")?,
                data: bytes_value(ctx, required(ctx, object, "data")?, "data")?,
            })
        }
        other => Err(ctx.err(format!("unknown EIR build operation `{other}`"))),
    }
}

fn validate_eir_raw(ctx: Ctx, raw: &[u8]) -> Result<(), LoadError> {
    if raw.len() > 240 {
        return Err(ctx.err("`raw` exceeds the 240-octet EIR limit"));
    }

    let mut offset = 0;
    while offset < raw.len() {
        let length = usize::from(raw[offset]);
        if length == 0 {
            break;
        }
        let end = offset
            .checked_add(length + 1)
            .ok_or_else(|| ctx.err("EIR record length overflows"))?;
        if end > raw.len() {
            return Err(ctx.err("EIR record exceeds `raw`"));
        }
        offset = end;
    }
    Ok(())
}

fn parse_sdp_value(ctx: Ctx, value: &Json) -> Result<SdpValue, LoadError> {
    let object = value
        .as_object()
        .ok_or_else(|| ctx.err("SDP value must be an object"))?;
    let kind = required_string(ctx, object, "type")?;
    match kind.as_str() {
        "Nil" => {
            check_known_keys(ctx, object, &["type"])?;
            Ok(SdpValue::Nil)
        }
        "Uint" => {
            check_known_keys(ctx, object, &["type", "value"])?;
            Ok(SdpValue::Uint(value_u64(
                ctx,
                required(ctx, object, "value")?,
                "value",
            )?))
        }
        "Int" => {
            check_known_keys(ctx, object, &["type", "value"])?;
            let value = required(ctx, object, "value")?
                .as_i64()
                .ok_or_else(|| ctx.err("field `value` must be an integer"))?;
            Ok(SdpValue::Int(value))
        }
        "Uint128" => {
            check_known_keys(ctx, object, &["type", "value"])?;
            Ok(SdpValue::Uint128(required_fixed::<16>(
                ctx, object, "value",
            )?))
        }
        "Int128" => {
            check_known_keys(ctx, object, &["type", "value"])?;
            Ok(SdpValue::Int128(required_fixed::<16>(
                ctx, object, "value",
            )?))
        }
        "Uuid16" => {
            check_known_keys(ctx, object, &["type", "value"])?;
            Ok(SdpValue::Uuid16(u16_value(
                ctx,
                required(ctx, object, "value")?,
                "value",
            )?))
        }
        "Uuid32" => {
            check_known_keys(ctx, object, &["type", "value"])?;
            Ok(SdpValue::Uuid32(u32_value(
                ctx,
                required(ctx, object, "value")?,
                "value",
            )?))
        }
        "Uuid128" => {
            check_known_keys(ctx, object, &["type", "value"])?;
            Ok(SdpValue::Uuid128(required_fixed::<16>(
                ctx, object, "value",
            )?))
        }
        "Text" | "Url" => {
            check_known_keys(ctx, object, &["type", "value", "hex"])?;
            let value = optional(object, "value");
            let hex = optional(object, "hex");
            if value.is_some() == hex.is_some() {
                return Err(ctx.err("text values require exactly one of `value` or `hex`"));
            }
            let bytes = if let Some(value) = value {
                string_value(ctx, value, "value")?.into_bytes()
            } else {
                bytes_value(ctx, hex.expect("checked above"), "hex")?
            };
            if kind == "Text" {
                Ok(SdpValue::Text(bytes))
            } else {
                Ok(SdpValue::Url(bytes))
            }
        }
        "Bool" => {
            check_known_keys(ctx, object, &["type", "value"])?;
            Ok(SdpValue::Bool(bool_value(
                ctx,
                required(ctx, object, "value")?,
                "value",
            )?))
        }
        "Sequence" | "Alternative" => {
            check_known_keys(ctx, object, &["type", "items"])?;
            let mut items = Vec::new();
            for item in array_value(ctx, required(ctx, object, "items")?, "items")? {
                items.push(parse_sdp_value(ctx, item)?);
            }
            if kind == "Sequence" {
                Ok(SdpValue::Sequence(items))
            } else {
                Ok(SdpValue::Alternative(items))
            }
        }
        other => Err(ctx.err(format!("unknown SDP value type `{other}`"))),
    }
}

fn parse_sdp_uuid(ctx: Ctx, value: &Json) -> Result<SdpUuid, LoadError> {
    let text = value
        .as_str()
        .ok_or_else(|| ctx.err("UUIDs must be hex strings"))?;
    let mut cleaned: String = text
        .chars()
        .filter(|character| !matches!(character, '_' | ':' | '-'))
        .collect();
    if cleaned.starts_with("0x") || cleaned.starts_with("0X") {
        cleaned.drain(..2);
    }
    if cleaned.is_empty() || !cleaned.len().is_multiple_of(2) {
        return Err(ctx.err("UUID must be an even number of hex digits"));
    }
    let bytes = decode_hex(&cleaned).map_err(|error| ctx.err(format!("UUID: {error}")))?;
    match bytes.len() {
        2 => Ok(SdpUuid::Uuid16(u16::from_be_bytes([bytes[0], bytes[1]]))),
        4 => Ok(SdpUuid::Uuid32(u32::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3],
        ]))),
        16 => {
            let mut uuid = [0u8; 16];
            uuid.copy_from_slice(&bytes);
            Ok(SdpUuid::Uuid128(uuid))
        }
        _ => Err(ctx.err("UUID must be 2, 4, or 16 bytes")),
    }
}

fn parse_sdp_pattern(ctx: Ctx, value: &Json) -> Result<Vec<SdpUuid>, LoadError> {
    let mut pattern = Vec::new();
    for item in array_value(ctx, value, "pattern")? {
        pattern.push(parse_sdp_uuid(ctx, item)?);
    }
    if pattern.is_empty() {
        return Err(ctx.err("`pattern` must not be empty"));
    }
    Ok(pattern)
}

fn parse_sdp_ranges(ctx: Ctx, value: &Json) -> Result<Vec<SdpAttributeRange>, LoadError> {
    let mut ranges = Vec::new();
    for item in array_value(ctx, value, "attributes")? {
        let range = if let Some(start) = item.as_u64() {
            let start =
                u16::try_from(start).map_err(|_| ctx.err("attribute ID does not fit in u16"))?;
            SdpAttributeRange { start, end: start }
        } else {
            let object = item
                .as_object()
                .ok_or_else(|| ctx.err("attribute entries must be numbers or objects"))?;
            check_known_keys(ctx, object, &["start", "end"])?;
            let start = required_u16(ctx, object, "start")?;
            let end = required_u16(ctx, object, "end")?;
            if start > end {
                return Err(ctx.err("attribute range start must not exceed end"));
            }
            SdpAttributeRange { start, end }
        };
        ranges.push(range);
    }
    if ranges.is_empty() {
        return Err(ctx.err("`attributes` must not be empty"));
    }
    Ok(ranges)
}

fn parse_sdp_attribute(ctx: Ctx, value: &Json) -> Result<SdpAttributeExpect, LoadError> {
    let object = value
        .as_object()
        .ok_or_else(|| ctx.err("attribute must be an object"))?;
    check_known_keys(ctx, object, &["id", "value"])?;
    Ok(SdpAttributeExpect {
        id: required_u16(ctx, object, "id")?,
        value: parse_sdp_value(ctx, required(ctx, object, "value")?)?,
    })
}

fn parse_sdp_request(ctx: Ctx, value: &Json) -> Result<SdpRequestExpect, LoadError> {
    let object = value
        .as_object()
        .ok_or_else(|| ctx.err("`request` must be an object"))?;
    let kind = required_string(ctx, object, "type")?;
    let continuation = optional(object, "continuation")
        .map(|value| bytes_value(ctx, value, "continuation"))
        .transpose()?
        .unwrap_or_default();
    match kind.as_str() {
        "ServiceSearch" => {
            check_known_keys(
                ctx,
                object,
                &["type", "pattern", "max_records", "continuation"],
            )?;
            Ok(SdpRequestExpect::ServiceSearch {
                pattern: parse_sdp_pattern(ctx, required(ctx, object, "pattern")?)?,
                max_records: required_u16(ctx, object, "max_records")?,
                continuation,
            })
        }
        "ServiceAttribute" => {
            check_known_keys(
                ctx,
                object,
                &[
                    "type",
                    "record_handle",
                    "max_bytes",
                    "attributes",
                    "continuation",
                ],
            )?;
            Ok(SdpRequestExpect::ServiceAttribute {
                record_handle: u32_value(
                    ctx,
                    required(ctx, object, "record_handle")?,
                    "record_handle",
                )?,
                max_bytes: required_u16(ctx, object, "max_bytes")?,
                attributes: parse_sdp_ranges(ctx, required(ctx, object, "attributes")?)?,
                continuation,
            })
        }
        "ServiceSearchAttribute" => {
            check_known_keys(
                ctx,
                object,
                &["type", "pattern", "max_bytes", "attributes", "continuation"],
            )?;
            Ok(SdpRequestExpect::ServiceSearchAttribute {
                pattern: parse_sdp_pattern(ctx, required(ctx, object, "pattern")?)?,
                max_bytes: required_u16(ctx, object, "max_bytes")?,
                attributes: parse_sdp_ranges(ctx, required(ctx, object, "attributes")?)?,
                continuation,
            })
        }
        other => Err(ctx.err(format!("unknown SDP request type `{other}`"))),
    }
}

fn parse_sdp_response(ctx: Ctx, value: &Json) -> Result<SdpResponseExpect, LoadError> {
    let object = value
        .as_object()
        .ok_or_else(|| ctx.err("`response` must be an object"))?;
    let kind = required_string(ctx, object, "type")?;
    match kind.as_str() {
        "ServiceSearch" => {
            check_known_keys(
                ctx,
                object,
                &["type", "total_records", "handles", "continuation"],
            )?;
            let mut handles = Vec::new();
            for handle in array_value(ctx, required(ctx, object, "handles")?, "handles")? {
                handles.push(u32_value(ctx, handle, "handles")?);
            }
            Ok(SdpResponseExpect::ServiceSearch {
                total_records: required_u16(ctx, object, "total_records")?,
                handles,
                continuation: optional(object, "continuation")
                    .map(|value| bytes_value(ctx, value, "continuation"))
                    .transpose()?
                    .unwrap_or_default(),
            })
        }
        "ServiceAttribute" => {
            check_known_keys(ctx, object, &["type", "attributes", "continuation"])?;
            let mut attributes = Vec::new();
            for attribute in array_value(ctx, required(ctx, object, "attributes")?, "attributes")? {
                attributes.push(parse_sdp_attribute(ctx, attribute)?);
            }
            Ok(SdpResponseExpect::ServiceAttribute {
                attributes,
                continuation: optional(object, "continuation")
                    .map(|value| bytes_value(ctx, value, "continuation"))
                    .transpose()?
                    .unwrap_or_default(),
            })
        }
        "ServiceSearchAttribute" => {
            check_known_keys(ctx, object, &["type", "records", "continuation"])?;
            let mut records = Vec::new();
            for record in array_value(ctx, required(ctx, object, "records")?, "records")? {
                let mut attributes = Vec::new();
                for attribute in array_value(ctx, record, "records")? {
                    attributes.push(parse_sdp_attribute(ctx, attribute)?);
                }
                records.push(attributes);
            }
            if records.is_empty() {
                return Err(ctx.err("`records` must not be empty"));
            }
            Ok(SdpResponseExpect::ServiceSearchAttribute {
                records,
                continuation: optional(object, "continuation")
                    .map(|value| bytes_value(ctx, value, "continuation"))
                    .transpose()?
                    .unwrap_or_default(),
            })
        }
        "Error" => {
            check_known_keys(ctx, object, &["type", "error"])?;
            let error = required_string(ctx, object, "error")?;
            if sdp_error_from_name(&error).is_none() {
                return Err(ctx.err(format!("unknown SDP error `{error}`")));
            }
            Ok(SdpResponseExpect::Error { error })
        }
        other => Err(ctx.err(format!("unknown SDP response type `{other}`"))),
    }
}

/// Returns the protocol-error code for an SDP error variant name.
pub fn sdp_error_code(name: &str) -> Option<u16> {
    Some(match name {
        "InvalidSdpVersion" => 0x0001,
        "InvalidServiceRecordHandle" => 0x0002,
        "InvalidRequestSyntax" => 0x0003,
        "InvalidPduSize" => 0x0004,
        "InvalidContinuationState" => 0x0005,
        "InsufficientResources" => 0x0006,
        _ => return None,
    })
}

fn sdp_error_from_name(name: &str) -> Option<u16> {
    sdp_error_code(name)
}

fn validate_sdp_pdu(
    ctx: Ctx,
    pdu: &[u8],
    expected_id: u8,
    expected_transaction: u16,
) -> Result<(), LoadError> {
    if pdu.len() < 5 {
        return Err(ctx.err("SDP PDU is shorter than the header"));
    }
    if pdu[0] != expected_id {
        return Err(ctx.err("SDP PDU id does not match the declared message"));
    }
    let transaction = u16::from_be_bytes([pdu[1], pdu[2]]);
    if transaction != expected_transaction {
        return Err(ctx.err("SDP transaction id does not match `transaction_id`"));
    }
    let length = usize::from(u16::from_be_bytes([pdu[3], pdu[4]]));
    if length != pdu.len() - 5 {
        return Err(ctx.err("SDP PDU parameter length does not match its payload"));
    }
    Ok(())
}

fn required_bytes_array(
    ctx: Ctx,
    object: &[(String, Json)],
    key: &str,
) -> Result<Vec<Vec<u8>>, LoadError> {
    let mut arrays = Vec::new();
    for value in array_value(ctx, required(ctx, object, key)?, key)? {
        arrays.push(bytes_value(ctx, value, key)?);
    }
    Ok(arrays)
}

fn check_known_keys(
    ctx: Ctx,
    object: &[(String, Json)],
    allowed: &[&str],
) -> Result<(), LoadError> {
    // Top-level vector objects are the only ones that carry `id`; allow the
    // optional `comment` note there while keeping nested objects strict.
    let top_level = allowed.contains(&"id");
    for (key, _) in object {
        if !allowed.contains(&key.as_str()) && !(top_level && key == "comment") {
            return Err(ctx.err(format!("unknown field `{key}`")));
        }
    }
    Ok(())
}

fn required<'a>(ctx: Ctx, object: &'a [(String, Json)], key: &str) -> Result<&'a Json, LoadError> {
    object
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
        .ok_or_else(|| ctx.err(format!("missing field `{key}`")))
}

fn optional<'a>(object: &'a [(String, Json)], key: &str) -> Option<&'a Json> {
    object
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

fn required_string(ctx: Ctx, object: &[(String, Json)], key: &str) -> Result<String, LoadError> {
    string_value(ctx, required(ctx, object, key)?, key)
}

fn optional_string(
    ctx: Ctx,
    object: &[(String, Json)],
    key: &str,
) -> Result<Option<String>, LoadError> {
    optional(object, key)
        .map(|value| string_value(ctx, value, key))
        .transpose()
}

fn required_u8(ctx: Ctx, object: &[(String, Json)], key: &str) -> Result<u8, LoadError> {
    u8_value(ctx, required(ctx, object, key)?, key)
}

fn required_u16(ctx: Ctx, object: &[(String, Json)], key: &str) -> Result<u16, LoadError> {
    u16_value(ctx, required(ctx, object, key)?, key)
}

fn required_bytes(ctx: Ctx, object: &[(String, Json)], key: &str) -> Result<Vec<u8>, LoadError> {
    bytes_value(ctx, required(ctx, object, key)?, key)
}

fn required_fixed<const N: usize>(
    ctx: Ctx,
    object: &[(String, Json)],
    key: &str,
) -> Result<[u8; N], LoadError> {
    fixed_value::<N>(ctx, required(ctx, object, key)?, key)
}

fn string_value(ctx: Ctx, value: &Json, field: &str) -> Result<String, LoadError> {
    value
        .as_str()
        .map(String::from)
        .ok_or_else(|| ctx.err(format!("field `{field}` must be a string")))
}

fn array_value<'a>(ctx: Ctx, value: &'a Json, field: &str) -> Result<&'a [Json], LoadError> {
    value
        .as_array()
        .ok_or_else(|| ctx.err(format!("field `{field}` must be an array")))
}

fn bool_value(ctx: Ctx, value: &Json, field: &str) -> Result<bool, LoadError> {
    value
        .as_bool()
        .ok_or_else(|| ctx.err(format!("field `{field}` must be a boolean")))
}

fn value_u64(ctx: Ctx, value: &Json, field: &str) -> Result<u64, LoadError> {
    match value {
        Json::Number(number) if *number >= 0 => Ok(*number as u64),
        Json::String(text) => parse_hex_u64(text).map_err(|error| {
            ctx.err(format!(
                "field `{field}` is not a valid hex integer: {error}"
            ))
        }),
        _ => Err(ctx.err(format!(
            "field `{field}` must be a non-negative integer or a hex string"
        ))),
    }
}

fn u8_value(ctx: Ctx, value: &Json, field: &str) -> Result<u8, LoadError> {
    value_u64(ctx, value, field)?
        .try_into()
        .map_err(|_| ctx.err(format!("field `{field}` does not fit in u8")))
}

fn u16_value(ctx: Ctx, value: &Json, field: &str) -> Result<u16, LoadError> {
    value_u64(ctx, value, field)?
        .try_into()
        .map_err(|_| ctx.err(format!("field `{field}` does not fit in u16")))
}

fn u32_value(ctx: Ctx, value: &Json, field: &str) -> Result<u32, LoadError> {
    value_u64(ctx, value, field)?
        .try_into()
        .map_err(|_| ctx.err(format!("field `{field}` does not fit in u32")))
}

fn i8_value(ctx: Ctx, value: &Json, field: &str) -> Result<i8, LoadError> {
    value
        .as_i64()
        .ok_or_else(|| ctx.err(format!("field `{field}` must be an integer")))?
        .try_into()
        .map_err(|_| ctx.err(format!("field `{field}` does not fit in i8")))
}

fn bytes_value(ctx: Ctx, value: &Json, field: &str) -> Result<Vec<u8>, LoadError> {
    let text = value
        .as_str()
        .ok_or_else(|| ctx.err(format!("field `{field}` must be a hex string")))?;
    decode_hex(text).map_err(|error| ctx.err(format!("field `{field}`: {error}")))
}

fn fixed_value<const N: usize>(ctx: Ctx, value: &Json, field: &str) -> Result<[u8; N], LoadError> {
    let bytes = bytes_value(ctx, value, field)?;
    bytes
        .try_into()
        .map_err(|_| ctx.err(format!("field `{field}` must contain {N} bytes")))
}

fn bd_addr_value(ctx: Ctx, value: &Json, field: &str) -> Result<[u8; 6], LoadError> {
    let text = value
        .as_str()
        .ok_or_else(|| ctx.err(format!("field `{field}` must be a BD_ADDR string")))?;
    decode_bd_addr(text).map_err(|error| ctx.err(format!("field `{field}`: {error}")))
}

/// Decodes a hex byte string, ignoring whitespace and `:`, `-`, and `_`
/// separators. An optional `0x` prefix is accepted.
pub(crate) fn decode_hex(input: &str) -> Result<Vec<u8>, String> {
    let mut cleaned = String::with_capacity(input.len());
    for character in input.chars() {
        match character {
            ' ' | '\t' | '\r' | '\n' | ':' | '-' | '_' => {}
            other => cleaned.push(other),
        }
    }
    if cleaned.starts_with("0x") || cleaned.starts_with("0X") {
        cleaned.drain(..2);
    }
    if !cleaned.len().is_multiple_of(2) {
        return Err("hex string has an odd number of digits".into());
    }

    let mut bytes = Vec::with_capacity(cleaned.len() / 2);
    for index in (0..cleaned.len()).step_by(2) {
        let byte = u8::from_str_radix(&cleaned[index..index + 2], 16)
            .map_err(|_| format!("invalid hex digit at offset {index}"))?;
        bytes.push(byte);
    }
    Ok(bytes)
}

fn parse_hex_u64(input: &str) -> Result<u64, String> {
    let mut cleaned = String::with_capacity(input.len());
    for character in input.chars() {
        match character {
            '_' => {}
            other => cleaned.push(other),
        }
    }
    if cleaned.starts_with("0x") || cleaned.starts_with("0X") {
        cleaned.drain(..2);
    }
    if cleaned.is_empty() {
        return Err("empty hex integer".into());
    }
    u64::from_str_radix(&cleaned, 16).map_err(|_| "invalid hex integer".into())
}

/// Decodes a BD_ADDR.
///
/// A string with `:` or `-` separators is interpreted in conventional display
/// order (`AA:BB:CC:DD:EE:FF`) and reversed into HCI wire order. A plain
/// twelve-digit hex string is interpreted as already being in wire order.
pub(crate) fn decode_bd_addr(input: &str) -> Result<[u8; 6], String> {
    let wire: Vec<u8> = if input.contains(':') || input.contains('-') {
        let separator = if input.contains(':') { ':' } else { '-' };
        let octets: Vec<&str> = input.split(separator).collect();
        if octets.len() != 6 {
            return Err("BD_ADDR must contain six octets".into());
        }
        let mut wire = Vec::with_capacity(6);
        for octet in octets.iter().rev() {
            if octet.len() != 2 {
                return Err("each BD_ADDR octet must be two hex digits".into());
            }
            wire.push(
                u8::from_str_radix(octet, 16)
                    .map_err(|_| "invalid BD_ADDR hex digit".to_string())?,
            );
        }
        wire
    } else {
        let bytes = decode_hex(input)?;
        if bytes.len() != 6 {
            return Err("BD_ADDR must contain six octets".into());
        }
        bytes
    };

    wire.try_into()
        .map_err(|_| "BD_ADDR must contain six octets".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_addresses_in_display_order() {
        assert_eq!(
            decode_bd_addr("11:22:33:44:55:66").unwrap(),
            [0x66, 0x55, 0x44, 0x33, 0x22, 0x11]
        );
    }

    #[test]
    fn decodes_addresses_in_wire_order() {
        assert_eq!(
            decode_bd_addr("665544332211").unwrap(),
            [0x66, 0x55, 0x44, 0x33, 0x22, 0x11]
        );
    }

    #[test]
    fn decodes_hex_with_separators() {
        assert_eq!(
            decode_hex("0x00:01-02_03").unwrap(),
            vec![0x00, 0x01, 0x02, 0x03]
        );
    }
}
