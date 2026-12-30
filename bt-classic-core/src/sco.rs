//! Synchronous audio (SCO/eSCO) value types and bounded link state.
//!
//! The stack owns the HCI-side synchronous transport: command scheduling,
//! the bounded link table, packet credits, and the TX/RX buffers. Audio codecs
//! (CVSD in the controller, mSBC in the host) and PCM pacing belong to the
//! profile crates.

use bt_core::collections::{Deque, Vec};

use crate::hci::{PacketStatusFlag, ScoHeader};
use bt_core::addr::{BdAddr, ConnHandle};
use bt_core::error::Error;
use bt_core::time::Instant;

/// The HCI link type value for an SCO link.
pub const SCO_LINK_TYPE: u8 = 0x00;

/// The HCI link type value for an eSCO link.
pub const ESCO_LINK_TYPE: u8 = 0x02;

/// The kind of synchronous link to establish.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ScoLinkType {
    /// SCO (Synchronous Connection Oriented).
    Sco,
    /// eSCO (Extended Synchronous Connection Oriented).
    Esco,
}

impl ScoLinkType {
    /// Decodes an HCI link type value.
    pub const fn from_hci(value: u8) -> Option<Self> {
        match value {
            SCO_LINK_TYPE => Some(Self::Sco),
            ESCO_LINK_TYPE => Some(Self::Esco),
            _ => None,
        }
    }

    /// Returns the HCI link type value.
    #[must_use]
    pub const fn to_hci(self) -> u8 {
        match self {
            Self::Sco => SCO_LINK_TYPE,
            Self::Esco => ESCO_LINK_TYPE,
        }
    }
}

/// The `Retransmission_Effort` value of the synchronous setup commands
/// (Vol 4 Part E §7.1.26/§7.1.27).
///
/// Only `0x00`, `0x01`, `0x02`, and `0xFF` are defined; the other values are
/// reserved for future use.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
pub enum RetransmissionEffort {
    /// No retransmissions (SCO or eSCO connection allowed).
    #[default]
    None = 0x00,
    /// At least one retransmission, optimized for power consumption.
    OptimizePower = 0x01,
    /// At least one retransmission, optimized for link quality.
    OptimizeLinkQuality = 0x02,
    /// Don't care (SCO or eSCO connection allowed).
    DontCare = 0xFF,
}

impl RetransmissionEffort {
    /// Decodes a defined HCI retransmission effort value.
    pub const fn from_hci(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::None),
            0x01 => Some(Self::OptimizePower),
            0x02 => Some(Self::OptimizeLinkQuality),
            0xFF => Some(Self::DontCare),
            _ => None,
        }
    }

    /// Returns the HCI retransmission effort value.
    #[must_use]
    pub const fn to_hci(self) -> u8 {
        self as u8
    }
}

/// An HCI `Voice_Setting` value.
///
/// Vol 4 Part E §6.12 defines the 10 meaningful bits:
///
/// | Bits | Field |
/// |---|---|
/// | 0–1 | Air coding format (0 CVSD, 1 µ-law, 2 A-law, 3 transparent) |
/// | 2–4 | Linear PCM bit position |
/// | 5 | Input sample size (0: 8 bits, 1: 16 bits) |
/// | 6–7 | Input data format (0 one's complement, 1 two's complement, 2 sign and magnitude, 3 unsigned) |
/// | 8–9 | Input coding format (0 linear, 1 µ-law, 2 A-law, 3 reserved) |
///
/// The raw 16-bit field is preserved so applications can express any
/// controller-supported combination of input coding, sample size, and air
/// coding. [`Self::CVSD`] is the controller default for narrowband speech and
/// [`Self::TRANSPARENT`] is the value commonly used for host-side codecs such
/// as mSBC.
#[derive(Clone, Copy, PartialEq, Eq, Hash, derive_more::Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[debug("VoiceSetting(0x{:04x})", _0)]
pub struct VoiceSetting(u16);

impl VoiceSetting {
    /// The controller default for CVSD narrowband speech (`0x0060`).
    ///
    /// CVSD air coding (bits 0–1 = 0), linear PCM input (bits 8–9 = 0), and
    /// 16-bit two's-complement samples (bit 5 = 1, bits 6–7 = 1).
    pub const CVSD: Self = Self(0x0060);

    /// The value used for transparent host-side codecs such as mSBC
    /// (`0x0063`).
    ///
    /// Transparent air coding (bits 0–1 = 3), linear PCM input (bits 8–9 = 0),
    /// and 16-bit two's-complement samples (bit 5 = 1, bits 6–7 = 1).
    pub const TRANSPARENT: Self = Self(0x0063);

    /// Creates a voice setting from its raw 16-bit value.
    #[must_use]
    pub const fn new(raw: u16) -> Self {
        Self(raw)
    }

    /// Returns the raw 16-bit value.
    #[must_use]
    pub const fn raw(self) -> u16 {
        self.0
    }

    /// Returns the air coding format (bits 0–1).
    ///
    /// 0 CVSD, 1 µ-law, 2 A-law, 3 transparent.
    #[must_use]
    pub const fn air_coding_format(self) -> u8 {
        (self.0 & 0x0003) as u8
    }

    /// Returns the input coding format (bits 8–9).
    ///
    /// 0 linear, 1 µ-law, 2 A-law, 3 reserved.
    #[must_use]
    pub const fn input_coding_format(self) -> u8 {
        ((self.0 >> 8) & 0x0003) as u8
    }

    /// Returns the input data format (bits 6–7).
    ///
    /// 0 one's complement, 1 two's complement, 2 sign and magnitude,
    /// 3 unsigned.
    #[must_use]
    pub const fn input_data_format(self) -> u8 {
        ((self.0 >> 6) & 0x0003) as u8
    }

    /// Returns whether linear PCM input samples are 16 bits (bit 5).
    ///
    /// `false` means 8-bit samples.
    #[must_use]
    pub const fn input_sample_size_16(self) -> bool {
        self.0 & 0x0020 != 0
    }

    /// Returns whether this value avoids the reserved fields of Vol 4 Part E
    /// §6.12.
    ///
    /// Bits 10–15 are reserved for future use and input coding format `3` is
    /// reserved, so both must be clear.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        let raw = self.0;
        (raw & 0xfc00) == 0 && (raw & 0x0300) != 0x0300
    }

    /// Rejects reserved fields in the Voice_Setting value (Vol 4 Part E
    /// §6.12).
    pub const fn validate(self) -> Result<(), Error> {
        if self.is_valid() {
            Ok(())
        } else {
            Err(Error::InvalidParameter)
        }
    }
}

impl Default for VoiceSetting {
    fn default() -> Self {
        Self::CVSD
    }
}

/// An HCI `Coding_Format` value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct CodingFormat {
    /// Coding format identifier.
    pub coding_format: u8,
    /// Company identifier for vendor-specific formats.
    ///
    /// Ignored when `coding_format` is not [`CodingFormat::VENDOR_SPECIFIC`]
    /// (Vol 4 Part E §7.1.45/§7.1.46).
    pub company_id: u16,
    /// Vendor-specific codec identifier.
    ///
    /// Ignored when `coding_format` is not [`CodingFormat::VENDOR_SPECIFIC`]
    /// (Vol 4 Part E §7.1.45/§7.1.46).
    pub vendor_specific_codec_id: u16,
}

impl CodingFormat {
    /// µ-law log.
    pub const MU_LAW: Self = Self::new(0x00);
    /// A-law log.
    pub const A_LAW: Self = Self::new(0x01);
    /// CVSD.
    pub const CVSD: Self = Self::new(0x02);
    /// Transparent (host-side codec).
    pub const TRANSPARENT: Self = Self::new(0x03);
    /// Linear PCM.
    pub const LINEAR_PCM: Self = Self::new(0x04);
    /// mSBC.
    pub const MSBC: Self = Self::new(0x05);
    /// Vendor-specific coding format code (`0xFF`).
    ///
    /// Octets 1-4 (company and vendor codec identifiers) are meaningful only
    /// for this format; Vol 4 Part E §7.1.45/§7.1.46 require the receiver to
    /// ignore them for every other format.
    pub const VENDOR_SPECIFIC: Self = Self::new(0xff);

    /// Creates a format with a zero company and vendor codec identifier.
    #[must_use]
    pub const fn new(coding_format: u8) -> Self {
        Self {
            coding_format,
            company_id: 0,
            vendor_specific_codec_id: 0,
        }
    }

    /// Returns the five HCI octets.
    #[must_use]
    pub const fn to_hci_bytes(self) -> [u8; 5] {
        let company = self.company_id.to_le_bytes();
        let codec = self.vendor_specific_codec_id.to_le_bytes();
        [
            self.coding_format,
            company[0],
            company[1],
            codec[0],
            codec[1],
        ]
    }

    /// Returns whether this is the transparent coding format (`0x03`).
    #[must_use]
    pub const fn is_transparent(self) -> bool {
        self.coding_format == Self::TRANSPARENT.coding_format
    }

    /// Returns whether this is the CVSD coding format (`0x02`).
    #[must_use]
    pub const fn is_cvsd(self) -> bool {
        self.coding_format == Self::CVSD.coding_format
    }

    /// Returns whether two coding formats are equal per Vol 4 Part E
    /// §7.1.45/§7.1.46.
    ///
    /// Octets 1-4 carrying the company and vendor codec identifiers "shall be
    /// ignored" when octet 0 is not `0xFF`, so only the coding-format octet is
    /// compared for non-vendor formats. The full five-octet value is compared
    /// for [`Self::VENDOR_SPECIFIC`].
    const fn same(self, other: Self) -> bool {
        self.coding_format == other.coding_format
            && (self.coding_format != Self::VENDOR_SPECIFIC.coding_format
                || (self.company_id == other.company_id
                    && self.vendor_specific_codec_id == other.vendor_specific_codec_id))
    }
}

/// An HCI `Data_Path` value.
///
/// Only [`Self::HCI`] is meaningful for a host-side codec. The newtype keeps
/// controller- or vendor-specific paths representable.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, derive_more::Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[debug("DataPath(0x{:02x})", _0)]
pub struct DataPath(u8);

impl DataPath {
    /// Audio data is transported over HCI.
    pub const HCI: Self = Self(0x00);

    /// Creates a data path from its raw value.
    #[must_use]
    pub const fn new(raw: u8) -> Self {
        Self(raw)
    }

    /// Returns the raw value.
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }

    /// Returns whether this is the HCI data path.
    #[must_use]
    pub const fn is_hci(self) -> bool {
        self.0 == Self::HCI.0
    }
}

/// The enhanced (eSCO) parameters of `Enhanced Setup Synchronous Connection`.
///
/// The defaults describe the common host-side-codec configuration: transparent
/// coding over the HCI data path with 16-bit linear PCM input. Use
/// [`Self::transparent`] to fill in the bandwidth, frame size, latency, and
/// retransmission fields. Vol 4 Part E §7.1.45/§7.1.46 require the transport
/// unit sizes to be zero for the HCI data path, so both default to `0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct EscoParams {
    /// Transmit bandwidth in bytes per second.
    pub transmit_bandwidth: u32,
    /// Receive bandwidth in bytes per second.
    pub receive_bandwidth: u32,
    /// Transmit coding format.
    pub transmit_coding_format: CodingFormat,
    /// Receive coding format.
    pub receive_coding_format: CodingFormat,
    /// Transmit codec frame size in octets.
    pub transmit_codec_frame_size: u16,
    /// Receive codec frame size in octets.
    pub receive_codec_frame_size: u16,
    /// Input bandwidth in bytes per second.
    pub input_bandwidth: u32,
    /// Output bandwidth in bytes per second.
    pub output_bandwidth: u32,
    /// Input coding format.
    pub input_coding_format: CodingFormat,
    /// Output coding format.
    pub output_coding_format: CodingFormat,
    /// Input coded data size in bits (sample or frame size).
    ///
    /// For CVSD input coding this shall be `8` (Vol 4 Part E §7.1.45/§7.1.46).
    pub input_coded_data_size: u16,
    /// Output coded data size in bits (sample or frame size).
    ///
    /// For CVSD output coding this shall be `8` (Vol 4 Part E §7.1.45/§7.1.46).
    pub output_coded_data_size: u16,
    /// Input PCM data format.
    pub input_pcm_data_format: u8,
    /// Output PCM data format.
    pub output_pcm_data_format: u8,
    /// Input PCM sample payload MSB position.
    pub input_pcm_sample_payload_msb_position: u8,
    /// Output PCM sample payload MSB position.
    pub output_pcm_sample_payload_msb_position: u8,
    /// Input data path.
    pub input_data_path: DataPath,
    /// Output data path.
    pub output_data_path: DataPath,
    /// Input transport unit size in bits, or `0` for the HCI data path.
    pub input_transport_unit_size: u8,
    /// Output transport unit size in bits, or `0` for the HCI data path.
    pub output_transport_unit_size: u8,
    /// Maximum latency in milliseconds.
    pub max_latency: u16,
    /// Retransmission effort value.
    pub retransmission_effort: RetransmissionEffort,
}

impl EscoParams {
    /// Builds transparent eSCO parameters for a host-side codec.
    ///
    /// `bandwidth` is used for both directions in bytes per second. The codec
    /// frame size is used for both directions, and the coded data is carried
    /// over the HCI data path. The input/output coding formats are transparent
    /// as well: the host supplies already-coded frames, so the controller must
    /// not try to interpret them as PCM. Because the data path is HCI, both
    /// transport unit sizes are `0` ("not applicable") as required by Vol 4
    /// Part E §7.1.45/§7.1.46. A linear-PCM block (coding format `0x04`) is a
    /// different configuration and is not what this helper describes.
    #[must_use]
    pub const fn transparent(
        bandwidth: u32,
        codec_frame_size: u16,
        max_latency: u16,
        retransmission_effort: RetransmissionEffort,
    ) -> Self {
        Self {
            transmit_bandwidth: bandwidth,
            receive_bandwidth: bandwidth,
            transmit_coding_format: CodingFormat::TRANSPARENT,
            receive_coding_format: CodingFormat::TRANSPARENT,
            transmit_codec_frame_size: codec_frame_size,
            receive_codec_frame_size: codec_frame_size,
            input_bandwidth: bandwidth,
            output_bandwidth: bandwidth,
            input_coding_format: CodingFormat::TRANSPARENT,
            output_coding_format: CodingFormat::TRANSPARENT,
            input_coded_data_size: 16,
            output_coded_data_size: 16,
            input_pcm_data_format: 2,
            output_pcm_data_format: 2,
            input_pcm_sample_payload_msb_position: 0,
            output_pcm_sample_payload_msb_position: 0,
            input_data_path: DataPath::HCI,
            output_data_path: DataPath::HCI,
            input_transport_unit_size: 0,
            output_transport_unit_size: 0,
            max_latency,
            retransmission_effort,
        }
    }

    /// Builds eSCO parameters for a controller-coded narrowband CVSD link.
    ///
    /// Some peers request an eSCO transport even for CVSD, for example an
    /// Audio Gateway that always uses `Enhanced Setup Synchronous Connection`.
    /// The controller performs the CVSD coding, so the air coding formats are
    /// [`CodingFormat::CVSD`] while the HCI data path carries linear PCM. Both
    /// transport unit sizes are `0` because the data path is HCI (Vol 4 Part E
    /// §7.1.45/§7.1.46).
    #[must_use]
    pub const fn cvsd(
        bandwidth: u32,
        codec_frame_size: u16,
        max_latency: u16,
        retransmission_effort: RetransmissionEffort,
    ) -> Self {
        Self {
            transmit_bandwidth: bandwidth,
            receive_bandwidth: bandwidth,
            transmit_coding_format: CodingFormat::CVSD,
            receive_coding_format: CodingFormat::CVSD,
            transmit_codec_frame_size: codec_frame_size,
            receive_codec_frame_size: codec_frame_size,
            input_bandwidth: 16_000,
            output_bandwidth: 16_000,
            input_coding_format: CodingFormat::LINEAR_PCM,
            output_coding_format: CodingFormat::LINEAR_PCM,
            input_coded_data_size: 16,
            output_coded_data_size: 16,
            input_pcm_data_format: 2,
            output_pcm_data_format: 2,
            input_pcm_sample_payload_msb_position: 0,
            output_pcm_sample_payload_msb_position: 0,
            input_data_path: DataPath::HCI,
            output_data_path: DataPath::HCI,
            input_transport_unit_size: 0,
            output_transport_unit_size: 0,
            max_latency,
            retransmission_effort,
        }
    }

    /// Returns whether the transport-unit-size fields obey Vol 4 Part E
    /// §7.1.45/§7.1.46.
    ///
    /// The two sizes "shall" be equal. For an HCI data path both must be `0`
    /// ("not applicable"); for any other data path they carry the number of
    /// bits in each unit and must be non-zero.
    #[must_use]
    pub const fn transport_unit_sizes_valid(&self) -> bool {
        let size = self.input_transport_unit_size;
        if size != self.output_transport_unit_size {
            return false;
        }
        if self.input_data_path.is_hci() || self.output_data_path.is_hci() {
            size == 0
        } else {
            size != 0
        }
    }

    /// Rejects enhanced-parameter combinations the controller must refuse.
    ///
    /// Enforces the Vol 4 Part E §7.1.45/§7.1.46 constraints: transport unit
    /// sizes, non-zero codec frame sizes, 8-bit coded data sizes when the
    /// input or output coding format is CVSD, equal-or-one-zero bandwidth
    /// pairs, matching coding formats, matching transparency of the
    /// transmit/input and receive/output pairs (with equal bandwidths when
    /// transparent), and a non-reserved `max_latency`. Callers that build an
    /// [`EscoParams`] by
    /// hand use this before queuing an enhanced setup, accept, or `Command`
    /// encoding; the HCI encoder and the host setup/accept paths enforce the
    /// same rules.
    pub const fn validate(&self) -> Result<(), Error> {
        if !self.transport_unit_sizes_valid()
            || self.transmit_codec_frame_size == 0
            || self.receive_codec_frame_size == 0
            || (self.input_coding_format.is_cvsd() && self.input_coded_data_size != 8)
            || (self.output_coding_format.is_cvsd() && self.output_coded_data_size != 8)
            || !bandwidth_pair_valid(self.transmit_bandwidth, self.receive_bandwidth)
            || !bandwidth_pair_valid(self.input_bandwidth, self.output_bandwidth)
            || !self.transmit_coding_format.same(self.receive_coding_format)
            || !self.input_coding_format.same(self.output_coding_format)
            || !transparent_pair_valid(
                self.transmit_coding_format,
                self.transmit_bandwidth,
                self.input_coding_format,
                self.input_bandwidth,
            )
            || !transparent_pair_valid(
                self.receive_coding_format,
                self.receive_bandwidth,
                self.output_coding_format,
                self.output_bandwidth,
            )
            || !ScoParams::max_latency_valid(self.max_latency)
        {
            return Err(Error::InvalidParameter);
        }
        Ok(())
    }
}

const fn bandwidth_pair_valid(first: u32, second: u32) -> bool {
    first == second || first == 0 || second == 0
}

const fn transparent_pair_valid(
    air_coding_format: CodingFormat,
    air_bandwidth: u32,
    transport_coding_format: CodingFormat,
    transport_bandwidth: u32,
) -> bool {
    let transparent = air_coding_format.is_transparent();
    transparent == transport_coding_format.is_transparent()
        && (!transparent || air_bandwidth == transport_bandwidth)
}

/// Parameters for setting up or accepting a synchronous link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ScoParams {
    /// SCO or eSCO.
    pub link_type: ScoLinkType,
    /// Packet-type bitmask offered to the controller.
    pub packet_type: u16,
    /// Voice setting for the basic setup/accept command.
    ///
    /// Only the basic `Setup Synchronous Connection` and `Accept
    /// Synchronous Connection Request` commands carry a `Voice_Setting`; the
    /// enhanced commands carry coding formats in [`Self::esco`] instead. When
    /// `esco` is `Some`, this value is not transmitted and has no meaning for
    /// the resulting link.
    pub voice_setting: VoiceSetting,
    /// Maximum latency for the basic setup command, in milliseconds.
    ///
    /// Only used by `Setup Synchronous Connection`; the enhanced command
    /// carries its own latency in [`Self::esco`].
    pub max_latency: u16,
    /// Retransmission effort for the basic setup command.
    ///
    /// Only used by `Setup Synchronous Connection`; the enhanced command
    /// carries its own value in [`Self::esco`].
    pub retransmission_effort: RetransmissionEffort,
    /// Enhanced eSCO parameters.
    ///
    /// When present, the stack sends `Enhanced Setup Synchronous Connection`
    /// (or `Enhanced Accept Synchronous Connection Request`) instead of the
    /// basic command.
    pub esco: Option<EscoParams>,
}

impl ScoParams {
    /// The HV3 SCO packet-type bit.
    ///
    /// `Packet_Type` is a bitmask: HV1, HV2, and HV3 are bits 0, 1, and 2,
    /// while EV3, EV4, and EV5 are bits 3, 4, and 5. Do not confuse the HV3 bit
    /// (`0x0004`) with the EV5 bit (`0x0020`): a legacy setup command carrying
    /// an EV5 bit asks the controller for an eSCO link instead.
    pub const SCO_PACKET_HV3: u16 = 0x0004;

    /// The default EV3 eSCO packet-type bit.
    pub const ESCO_PACKET_EV3: u16 = 0x0008;

    /// The eSCO packet-type mask used by the mSBC setup.
    ///
    /// `Packet_Type` bits 0-5 positively select packet types, while bits 6-9
    /// are negative "shall not be used" flags. HFP's wideband T1/T2 settings
    /// use EV3 and 2-EV3, so this mask selects EV3 and leaves the 2-EV3 flag
    /// clear; bits 7-9 exclude 3-EV3, 2-EV5, and 3-EV5.
    ///
    /// Both enhanced setup commands carry this mask as `Packet_Type` between
    /// `Max_Latency` and `Retransmission_Effort`; the legacy `Setup Synchronous
    /// Connection` fallback built by [`Self::transparent_basic`] carries it in
    /// its own `Packet_Type` field.
    pub const ESCO_PACKET_MASK: u16 = Self::ESCO_PACKET_EV3 | 0x0080 | 0x0100 | 0x0200;

    /// The packet-type bits defined by Vol 4 Part E §7.1.26/§7.1.27/§7.1.45/
    /// §7.1.46.
    ///
    /// Bits 0–5 select packet types and bits 6–9 are the "shall not be used"
    /// flags for the EDR variants. Bits 10–15 are reserved for future use and
    /// shall be transmitted as zero (Vol 1 Part E §2.4.1).
    pub const PACKET_TYPE_DEFINED_MASK: u16 = 0x03ff;

    /// Returns whether `packet_type` leaves all reserved bits clear.
    #[must_use]
    pub const fn packet_type_bits_valid(packet_type: u16) -> bool {
        packet_type & !Self::PACKET_TYPE_DEFINED_MASK == 0
    }

    /// The packet-type bits that select an SCO packet type (HV1, HV2, HV3)
    /// for `Setup Synchronous Connection` and the accept commands.
    ///
    /// Vol 4 Part E §7.1.26/§7.1.27 define bits 0–2 as the SCO packet types
    /// that "may be used"; a link of the other transport ignores them.
    pub const SCO_PACKET_VALID_MASK: u16 = 0x0007;

    /// The packet-type bits that select an eSCO packet type (EV3, EV4, EV5).
    ///
    /// Bits 6–9 are the negative "shall not be used" flags for the EDR
    /// variants, so they do not select an eSCO packet type on their own.
    pub const ESCO_PACKET_VALID_MASK: u16 = 0x0038;

    /// Returns the packet-type bits that select at least one packet type for
    /// `link_type`.
    ///
    /// Vol 4 Part E §7.1.27/§7.1.46 require an accept command to include at
    /// least one packet type for the transport named in the incoming request;
    /// the controller ignores the bits for the other transport.
    #[must_use]
    pub const fn packet_type_mask(link_type: ScoLinkType) -> u16 {
        match link_type {
            ScoLinkType::Sco => Self::SCO_PACKET_VALID_MASK,
            ScoLinkType::Esco => Self::ESCO_PACKET_VALID_MASK,
        }
    }

    /// Packet-type bits defined for `Change Connection Packet Type` on an SCO
    /// link (Vol 4 Part E §7.1.14).
    ///
    /// That command uses the connection's `Link_Type` table rather than the
    /// `Setup Synchronous Connection` layout: for SCO links bits 5–7 select
    /// HV1/HV2/HV3 (`0x0020`, `0x0040`, `0x0080`). All other bits are
    /// reserved for future use. Do not confuse this mask with
    /// [`Self::SCO_PACKET_VALID_MASK`], whose SCO bits are 0–2.
    pub const SCO_CHANGE_PACKET_TYPE_MASK: u16 = 0x00e0;

    /// Packet-type bits defined for `Change Connection Packet Type` across
    /// the ACL and SCO link-type tables (Vol 4 Part E §7.1.14).
    ///
    /// Bit 0 is reserved for future use in every link-type table.
    pub const CHANGE_PACKET_TYPE_DEFINED_MASK: u16 = 0xfffe;

    /// Returns whether `packet_type` is a valid `Change Connection Packet
    /// Type` mask for an SCO link.
    ///
    /// The command is only valid for SCO links; eSCO links are reconfigured
    /// with [`Self`]'s setup command and `Synchronous Connection Changed`
    /// (Vol 4 Part E §7.1.14 note). At least one SCO packet type and no
    /// reserved bits must be selected.
    #[must_use]
    pub const fn sco_change_packet_type_valid(packet_type: u16) -> bool {
        packet_type & !Self::SCO_CHANGE_PACKET_TYPE_MASK == 0
            && packet_type & Self::SCO_CHANGE_PACKET_TYPE_MASK != 0
    }

    /// Creates SCO parameters for a narrowband CVSD link.
    #[must_use]
    pub const fn cvsd() -> Self {
        Self {
            link_type: ScoLinkType::Sco,
            packet_type: Self::SCO_PACKET_HV3,
            voice_setting: VoiceSetting::CVSD,
            max_latency: 0xffff,
            retransmission_effort: RetransmissionEffort::None,
            esco: None,
        }
    }

    /// Creates eSCO parameters for a controller-coded narrowband CVSD link.
    ///
    /// Used when accepting an incoming eSCO request for CVSD: a basic SCO
    /// parameter set selects only SCO packet types and cannot accept the
    /// request (Vol 4 Part E §7.1.46).
    #[must_use]
    pub const fn cvsd_esco(esco: EscoParams) -> Self {
        Self {
            link_type: ScoLinkType::Esco,
            packet_type: Self::ESCO_PACKET_MASK,
            voice_setting: VoiceSetting::CVSD,
            max_latency: esco.max_latency,
            retransmission_effort: esco.retransmission_effort,
            esco: Some(esco),
        }
    }

    /// Creates eSCO parameters for a transparent host-side codec such as mSBC.
    #[must_use]
    pub const fn transparent_esco(esco: EscoParams) -> Self {
        Self {
            link_type: ScoLinkType::Esco,
            packet_type: Self::ESCO_PACKET_MASK,
            voice_setting: VoiceSetting::TRANSPARENT,
            max_latency: esco.max_latency,
            retransmission_effort: esco.retransmission_effort,
            esco: Some(esco),
        }
    }

    /// Creates basic-setup parameters for a transparent host-side codec.
    ///
    /// Some controllers reject `Enhanced Setup Synchronous Connection` with
    /// `Invalid HCI Command Parameters` but still accept an eSCO link through
    /// the basic command: the packet-type mask carries the eSCO types and the
    /// voice setting selects transparent air coding with linear 16-bit input.
    /// This mirrors the Linux kernel's fallback and the path BTstack and Zephyr
    /// use for mSBC.
    #[must_use]
    pub const fn transparent_basic(esco: EscoParams) -> Self {
        Self {
            link_type: ScoLinkType::Esco,
            packet_type: Self::ESCO_PACKET_MASK,
            voice_setting: VoiceSetting::TRANSPARENT,
            max_latency: esco.max_latency,
            retransmission_effort: esco.retransmission_effort,
            esco: None,
        }
    }

    /// Returns the octets of one linear PCM sample in the host input format.
    ///
    /// The controller codes these samples for a CVSD link, so the HCI payload has
    /// to match them. A transparent link carries host-coded octets instead.
    #[must_use]
    pub const fn pcm_sample_octets(&self) -> usize {
        let wide = match self.esco {
            Some(esco) => esco.input_coded_data_size > 8,
            None => self.voice_setting.input_sample_size_16(),
        };
        if wide { 2 } else { 1 }
    }

    /// Returns whether `max_latency` is outside the reserved `0x0000..=0x0003`
    /// range (Vol 4 Part E §7.1.26/§7.1.45; `0xFFFF` means don't care).
    #[must_use]
    pub const fn max_latency_valid(max_latency: u16) -> bool {
        max_latency >= 0x0004
    }

    /// Rejects parameter combinations the controller must refuse.
    ///
    /// Requires `packet_type` to leave the reserved bits clear and to select
    /// at least one packet type for `link_type` (Vol 4 Part E
    /// §7.1.26/§7.1.27/§7.1.45/§7.1.46, Vol 1 Part E §2.4.1). Enhanced
    /// parameters require [`ScoLinkType::Esco`] and are checked by
    /// [`EscoParams::validate`]; basic parameters check the `Voice_Setting`
    /// reserved fields and the `Max_Latency` reserved range.
    pub const fn validate(&self) -> Result<(), Error> {
        if !Self::packet_type_bits_valid(self.packet_type)
            || self.packet_type & Self::packet_type_mask(self.link_type) == 0
        {
            return Err(Error::InvalidParameter);
        }
        if let Some(esco) = self.esco {
            if !matches!(self.link_type, ScoLinkType::Esco) {
                return Err(Error::InvalidParameter);
            }
            return esco.validate();
        }
        if !self.voice_setting.is_valid() || !Self::max_latency_valid(self.max_latency) {
            return Err(Error::InvalidParameter);
        }
        Ok(())
    }
}

impl Default for ScoParams {
    fn default() -> Self {
        Self::cvsd()
    }
}

/// A snapshot of an established synchronous link.
///
/// The negotiated fields come from the `Synchronous Connection Complete`
/// event. That event reports the link type, timing, packet lengths, and air
/// mode, but not which packet type the controller selected, and the enhanced
/// setup commands carry coding formats instead of a `Voice_Setting`. The
/// `requested_*` fields therefore describe the host's offer, not the on-air
/// result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ScoInfo {
    /// SCO/eSCO connection handle.
    pub handle: ConnHandle,
    /// Owning ACL connection handle.
    pub acl_handle: ConnHandle,
    /// Remote address.
    pub addr: BdAddr,
    /// SCO or eSCO.
    pub link_type: ScoLinkType,
    /// Packet-type mask offered to the controller, when the host issued the
    /// setup or accept command for this link.
    ///
    /// This is the requested mask, not the negotiated on-air packet type: the
    /// `Synchronous Connection Complete` event does not report the selected
    /// packet type.
    pub requested_packet_type: Option<u16>,
    /// `Voice_Setting` sent with a basic setup or accept command.
    ///
    /// `None` for enhanced links, whose command carries coding formats
    /// instead, and when the host did not issue a command for the link.
    pub requested_voice_setting: Option<VoiceSetting>,
    /// Transmission interval in slots (eSCO only).
    pub transmission_interval: u8,
    /// Retransmission window in slots (eSCO only).
    pub retransmission_window: u8,
    /// Receive packet length in octets.
    ///
    /// Zero for SCO links (Vol 4 Part E §7.7.35); the profile owns SCO packet
    /// sizing because the selected HV1/HV2/HV3 packet type is not reported.
    pub rx_packet_length: u16,
    /// Transmit packet length in octets.
    ///
    /// Zero for SCO links (Vol 4 Part E §7.7.35); the profile owns SCO packet
    /// sizing because the selected HV1/HV2/HV3 packet type is not reported.
    pub tx_packet_length: u16,
    /// Air mode reported by the controller.
    pub air_mode: u8,
    /// Synchronous packets awaiting a completion event.
    pub outstanding: u16,
}

/// An outbound synchronous packet.
#[derive(Debug)]
pub struct ScoTx<'a> {
    /// Synchronous packet header.
    ///
    /// Host-originated packets always carry
    /// [`crate::hci::PacketStatusFlag::CorrectlyReceived`]; the transport writes
    /// these three octets before the payload.
    pub header: ScoHeader,
    /// Payload bytes, borrowed from the caller's output buffer.
    pub data: &'a [u8],
}

/// The maximum number of queued synchronous packets per link.
pub(crate) const MAX_SCO_TX_PACKETS: usize = 2;

/// An outbound setup procedure.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PendingScoSetup {
    /// Owning ACL connection handle.
    pub acl_handle: ConnHandle,
    /// Remote address.
    pub addr: BdAddr,
    /// Requested parameters.
    pub params: ScoParams,
    /// Host-side safety deadline.
    pub deadline: Instant,
}

/// An incoming synchronous connection request awaiting a decision.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PendingScoIncoming {
    /// Owning ACL connection handle.
    pub acl_handle: ConnHandle,
    /// Remote address.
    pub addr: BdAddr,
    /// Requested link type.
    pub link_type: ScoLinkType,
    /// Parameters supplied by `accept_sco`, if any.
    ///
    /// `Some` means the accept command was already queued; the request can no
    /// longer be rejected and the deadline is a host setup safety timeout
    /// rather than the `Connection_Accept_Timeout` decision timer.
    pub params: Option<ScoParams>,
    /// Decision or setup-completion deadline.
    pub deadline: Instant,
}

/// What kind of reconfiguration is outstanding on an established link.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ScoChangeKind {
    /// `Setup Synchronous Connection` on an existing eSCO handle.
    Setup(ScoParams),
    /// `Change Connection Packet Type` on an established SCO link.
    PacketType,
}

/// A synchronous-link reconfiguration awaiting its completion event.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PendingScoChange {
    /// Reconfiguration that was submitted.
    pub kind: ScoChangeKind,
    /// Host safety deadline after the controller accepted the command.
    ///
    /// `None` while the command is still queued or in flight; the command
    /// scheduler's own deadline covers that phase.
    pub deadline: Option<Instant>,
}

/// An established synchronous link and its bounded buffers.
pub(crate) struct ScoLink<const SCO_MTU: usize> {
    pub handle: ConnHandle,
    pub acl_handle: ConnHandle,
    pub addr: BdAddr,
    pub link_type: ScoLinkType,
    /// Parameters the host requested when it set up or accepted this link.
    ///
    /// `None` when the controller reported a link the host never issued a
    /// command for.
    pub requested: Option<ScoParams>,
    pub transmission_interval: u8,
    pub retransmission_window: u8,
    pub rx_packet_length: u16,
    pub tx_packet_length: u16,
    pub air_mode: u8,
    pub outstanding: u16,
    /// Reconfiguration command awaiting its completion event.
    pub pending_change: Option<PendingScoChange>,
    /// Set once the controller reports a completion for this link.
    ///
    /// Some controllers accept the synchronous flow-control bit in
    /// `Set Controller To Host Flow Control` but never send
    /// `NumberOfCompletedPackets` for SCO/eSCO packets. Their advertised buffer
    /// count would then stop submission after a few packets and silence the
    /// audio link, so it only gates submission once a completion proves that
    /// the controller accounts for this link.
    pub credits_reported: bool,
    /// Inbound synchronous packets whose controller-to-host buffers have not
    /// been returned yet. A `Host Number Of Completed Packets` command drains
    /// this.
    pub host_completions: u16,
    pub disconnecting: bool,
    /// Deadline for the `Disconnection Complete` event once the controller has
    /// accepted a `Disconnect` for this synchronous link.
    ///
    /// `Disconnect` uses the two-event model: the controller answers with
    /// `Command Status` and later sends the completion event (Vol 4 Part E
    /// §4.4). The command deadline only covers the status, so this bounds the
    /// wait for the completion. `None` while no completion is outstanding.
    pub disconnect_deadline: Option<Instant>,
    pub tx: Deque<Vec<u8, SCO_MTU>, MAX_SCO_TX_PACKETS>,
    pub rx: Option<Vec<u8, SCO_MTU>>,
    pub delivered: Option<Vec<u8, SCO_MTU>>,
    pub rx_status: PacketStatusFlag,
    pub rx_queued: bool,
}

impl<const SCO_MTU: usize> ScoLink<SCO_MTU> {
    #[must_use]
    pub fn info(&self) -> ScoInfo {
        let (requested_packet_type, requested_voice_setting) = match self.requested {
            Some(params) => (
                Some(params.packet_type),
                // The enhanced commands carry coding formats instead of a
                // `Voice_Setting`, so there is nothing to report for them.
                params.esco.is_none().then_some(params.voice_setting),
            ),
            None => (None, None),
        };
        ScoInfo {
            handle: self.handle,
            acl_handle: self.acl_handle,
            addr: self.addr,
            link_type: self.link_type,
            requested_packet_type,
            requested_voice_setting,
            transmission_interval: self.transmission_interval,
            retransmission_window: self.retransmission_window,
            rx_packet_length: self.rx_packet_length,
            tx_packet_length: self.tx_packet_length,
            air_mode: self.air_mode,
            outstanding: self.outstanding,
        }
    }
}

/// Bounded synchronous-link state.
pub(crate) struct ScoState<const MAX_LINKS: usize, const SCO_MTU: usize> {
    pub links: Vec<Option<ScoLink<SCO_MTU>>, MAX_LINKS>,
    pub pending_setups: Vec<PendingScoSetup, MAX_LINKS>,
    pub pending_incoming: Vec<PendingScoIncoming, MAX_LINKS>,
    pub next_link: usize,
    pub rx_overruns: u32,
    pub protocol_errors: u32,
    pub accept_incoming: bool,
}

impl<const MAX_LINKS: usize, const SCO_MTU: usize> ScoState<MAX_LINKS, SCO_MTU> {
    #[must_use]
    pub fn new(accept_incoming: bool) -> Self {
        Self {
            links: Vec::new(),
            pending_setups: Vec::new(),
            pending_incoming: Vec::new(),
            next_link: 0,
            rx_overruns: 0,
            protocol_errors: 0,
            accept_incoming,
        }
    }

    pub fn link(&self, handle: ConnHandle) -> Option<&ScoLink<SCO_MTU>> {
        self.links
            .iter()
            .flatten()
            .find(|link| link.handle == handle)
    }

    pub fn link_mut(&mut self, handle: ConnHandle) -> Option<&mut ScoLink<SCO_MTU>> {
        self.links
            .iter_mut()
            .flatten()
            .find(|link| link.handle == handle)
    }

    pub fn link_for_acl(&self, acl_handle: ConnHandle) -> Option<&ScoLink<SCO_MTU>> {
        self.links
            .iter()
            .flatten()
            .find(|link| link.acl_handle == acl_handle)
    }

    #[must_use]
    pub fn has_free_slot(&self) -> bool {
        self.links.iter().any(Option::is_none) || self.links.len() < MAX_LINKS
    }

    pub fn insert(&mut self, link: ScoLink<SCO_MTU>) -> Option<ConnHandle> {
        let handle = link.handle;
        let index = if let Some(index) = self.links.iter().position(Option::is_none) {
            index
        } else if self.links.len() < MAX_LINKS {
            let index = self.links.len();
            self.links.push(None).ok()?;
            index
        } else {
            return None;
        };
        self.links[index] = Some(link);
        Some(handle)
    }

    pub fn remove(&mut self, handle: ConnHandle) -> Option<ScoLink<SCO_MTU>> {
        let slot = self
            .links
            .iter_mut()
            .find(|slot| slot.as_ref().is_some_and(|link| link.handle == handle))?;
        slot.take()
    }

    pub fn remove_for_acl(&mut self, acl_handle: ConnHandle) -> Option<ScoLink<SCO_MTU>> {
        let slot = self.links.iter_mut().find(|slot| {
            slot.as_ref()
                .is_some_and(|link| link.acl_handle == acl_handle)
        })?;
        slot.take()
    }

    pub fn pending_setup_for_acl(&self, acl_handle: ConnHandle) -> Option<usize> {
        self.pending_setups
            .iter()
            .position(|pending| pending.acl_handle == acl_handle)
    }

    pub fn pending_setup_for_addr(&self, addr: BdAddr) -> Option<usize> {
        self.pending_setups
            .iter()
            .position(|pending| pending.addr == addr)
    }

    pub fn pending_incoming_for_acl(&self, acl_handle: ConnHandle) -> Option<usize> {
        self.pending_incoming
            .iter()
            .position(|pending| pending.acl_handle == acl_handle)
    }

    pub fn pending_incoming_for_addr(&self, addr: BdAddr) -> Option<usize> {
        self.pending_incoming
            .iter()
            .position(|pending| pending.addr == addr)
    }

    pub fn infos(&self) -> impl Iterator<Item = ScoInfo> + '_ {
        self.links.iter().flatten().map(ScoLink::info)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_types_round_trip_hci_values() {
        assert_eq!(ScoLinkType::Sco.to_hci(), 0x00);
        assert_eq!(ScoLinkType::Esco.to_hci(), 0x02);
        assert_eq!(ScoLinkType::from_hci(0x00), Some(ScoLinkType::Sco));
        assert_eq!(ScoLinkType::from_hci(0x02), Some(ScoLinkType::Esco));
        assert_eq!(ScoLinkType::from_hci(0x01), None);
    }

    #[test]
    fn retransmission_effort_accepts_only_defined_values() {
        // Core Vol 4 Part E §7.1.26/§7.1.27 define 0x00/0x01/0x02/0xFF.
        for (raw, effort) in [
            (0x00, RetransmissionEffort::None),
            (0x01, RetransmissionEffort::OptimizePower),
            (0x02, RetransmissionEffort::OptimizeLinkQuality),
            (0xFF, RetransmissionEffort::DontCare),
        ] {
            assert_eq!(RetransmissionEffort::from_hci(raw), Some(effort));
            assert_eq!(effort.to_hci(), raw);
        }
        for raw in [0x03, 0x04, 0xfe] {
            assert_eq!(
                RetransmissionEffort::from_hci(raw),
                None,
                "value {raw:#04x}"
            );
        }
    }

    #[test]
    fn packet_type_bits_match_hci() {
        // Packet_Type is a bitmask, not an index.
        assert_eq!(ScoParams::SCO_PACKET_HV3, 0x0004);
        assert_eq!(ScoParams::ESCO_PACKET_EV3, 0x0008);
    }

    #[test]
    fn packet_type_masks_select_the_transport_bits() {
        // Bits 0-2 are the SCO types and bits 3-5 the eSCO types; the
        // "shall not be used" flags in bits 6-9 do not select a type.
        assert_eq!(ScoParams::packet_type_mask(ScoLinkType::Sco), 0x0007);
        assert_eq!(ScoParams::packet_type_mask(ScoLinkType::Esco), 0x0038);
        assert_eq!(
            ScoParams::SCO_PACKET_HV3 & ScoParams::packet_type_mask(ScoLinkType::Sco),
            ScoParams::SCO_PACKET_HV3
        );
        assert_eq!(
            ScoParams::SCO_PACKET_HV3 & ScoParams::packet_type_mask(ScoLinkType::Esco),
            0
        );
        assert_eq!(
            ScoParams::ESCO_PACKET_MASK & ScoParams::packet_type_mask(ScoLinkType::Esco),
            ScoParams::ESCO_PACKET_EV3
        );
    }

    #[test]
    fn transparent_esco_matches_the_controller_valid_block() {
        // The Linux kernel sends this block for a transparent host-side codec.
        // The data path is HCI, so Vol 4 Part E 7.1.45 requires both transport
        // unit sizes to be zero ("not applicable").
        let esco = EscoParams::transparent(8_000, 60, 8, RetransmissionEffort::OptimizeLinkQuality);
        assert_eq!(esco.receive_coding_format, CodingFormat::TRANSPARENT);
        assert_eq!(esco.input_coding_format, CodingFormat::TRANSPARENT);
        assert_eq!(esco.output_coding_format, CodingFormat::TRANSPARENT);
        assert_eq!(esco.input_pcm_data_format, 2);
        assert_eq!(esco.output_pcm_data_format, 2);
        assert_eq!(esco.input_data_path, DataPath::HCI);
        assert_eq!(esco.output_data_path, DataPath::HCI);
        assert_eq!(esco.input_transport_unit_size, 0);
        assert_eq!(esco.output_transport_unit_size, 0);
        assert_eq!(esco.max_latency, 8);
        assert_eq!(
            esco.retransmission_effort,
            RetransmissionEffort::OptimizeLinkQuality
        );
        assert_eq!(esco.validate(), Ok(()));
    }

    #[test]
    fn cvsd_esco_carries_controller_coded_audio() {
        let esco = EscoParams::cvsd(8_000, 60, 0xffff, RetransmissionEffort::None);
        // The controller codes CVSD, so the air coding is CVSD and the HCI
        // data path carries linear PCM.
        assert_eq!(esco.transmit_coding_format, CodingFormat::CVSD);
        assert_eq!(esco.receive_coding_format, CodingFormat::CVSD);
        assert_eq!(esco.input_coding_format, CodingFormat::LINEAR_PCM);
        assert_eq!(esco.output_coding_format, CodingFormat::LINEAR_PCM);
        assert_eq!(esco.input_coded_data_size, 16);
        assert_eq!(esco.output_coded_data_size, 16);
        assert_eq!(esco.input_data_path, DataPath::HCI);
        assert_eq!(esco.output_data_path, DataPath::HCI);
        assert_eq!(esco.input_transport_unit_size, 0);
        assert_eq!(esco.output_transport_unit_size, 0);
        assert_eq!(esco.validate(), Ok(()));

        let params = ScoParams::cvsd_esco(esco);
        assert_eq!(params.link_type, ScoLinkType::Esco);
        assert_eq!(
            params.packet_type & ScoParams::packet_type_mask(ScoLinkType::Esco),
            ScoParams::ESCO_PACKET_EV3
        );
        assert_eq!(params.esco, Some(esco));
        assert_eq!(params.voice_setting, VoiceSetting::CVSD);
    }

    #[test]
    fn transport_unit_sizes_follow_the_data_path() {
        let mut esco =
            EscoParams::transparent(8_000, 60, 8, RetransmissionEffort::OptimizeLinkQuality);
        assert!(esco.transport_unit_sizes_valid());

        // A non-HCI transport carries a bit count; 16 is the common PCM value.
        esco.input_data_path = DataPath::new(0x01);
        esco.output_data_path = DataPath::new(0x01);
        esco.input_transport_unit_size = 16;
        esco.output_transport_unit_size = 16;
        assert!(esco.transport_unit_sizes_valid());
        assert_eq!(esco.validate(), Ok(()));

        // Zero means "not applicable" and only applies to the HCI path.
        esco.input_transport_unit_size = 0;
        esco.output_transport_unit_size = 0;
        assert!(!esco.transport_unit_sizes_valid());
        assert_eq!(esco.validate(), Err(Error::InvalidParameter));

        // HCI requires zero, not a bit count.
        esco.input_data_path = DataPath::HCI;
        esco.output_data_path = DataPath::HCI;
        esco.input_transport_unit_size = 1;
        esco.output_transport_unit_size = 1;
        assert!(!esco.transport_unit_sizes_valid());
        assert_eq!(esco.validate(), Err(Error::InvalidParameter));

        // The two sizes "shall" be equal.
        esco.input_data_path = DataPath::new(0x01);
        esco.output_data_path = DataPath::new(0x01);
        esco.input_transport_unit_size = 16;
        esco.output_transport_unit_size = 8;
        assert!(!esco.transport_unit_sizes_valid());
        assert_eq!(esco.validate(), Err(Error::InvalidParameter));
    }

    #[test]
    fn transparent_esco_offers_the_hfp_wideband_packet_types() {
        // Packet_Type bits 0-5 select types; bits 6-9 forbid them. HFP T1/T2
        // use EV3 and 2-EV3, so EV3 is selected and the 2-EV3 forbid bit stays
        // clear; 3-EV3, 2-EV5 and 3-EV5 are forbidden.
        let params = ScoParams::transparent_esco(EscoParams::transparent(
            8_000,
            60,
            8,
            RetransmissionEffort::OptimizeLinkQuality,
        ));
        assert_eq!(params.packet_type, ScoParams::ESCO_PACKET_MASK);
        assert_eq!(ScoParams::ESCO_PACKET_MASK, 0x0388);
        assert_eq!(ScoParams::ESCO_PACKET_MASK & 0x0008, 0x0008);
        assert_eq!(ScoParams::ESCO_PACKET_MASK & 0x0040, 0x0000);
    }

    #[test]
    fn transparent_basic_uses_the_legacy_command_fields() {
        // The basic setup carries the eSCO packet types and the transparent
        // voice setting; the controller still creates an eSCO link, so the
        // intended transport is eSCO even though the command is the legacy one.
        let params = ScoParams::transparent_basic(EscoParams::transparent(
            8_000,
            60,
            8,
            RetransmissionEffort::OptimizeLinkQuality,
        ));
        assert_eq!(params.link_type, ScoLinkType::Esco);
        assert_eq!(params.packet_type, ScoParams::ESCO_PACKET_MASK);
        assert_eq!(params.voice_setting, VoiceSetting::TRANSPARENT);
        assert_eq!(params.max_latency, 8);
        assert_eq!(
            params.retransmission_effort,
            RetransmissionEffort::OptimizeLinkQuality
        );
        assert!(params.esco.is_none());
        assert_eq!(params.validate(), Ok(()));
    }

    #[test]
    fn esco_validation_rejects_spec_violations() {
        let valid =
            || EscoParams::transparent(8_000, 60, 8, RetransmissionEffort::OptimizeLinkQuality);
        assert_eq!(valid().validate(), Ok(()));

        let mut esco = valid();
        esco.transmit_codec_frame_size = 0;
        assert_eq!(esco.validate(), Err(Error::InvalidParameter));

        let mut esco = valid();
        esco.receive_codec_frame_size = 0;
        assert_eq!(esco.validate(), Err(Error::InvalidParameter));

        // Bandwidth pairs shall be equal or one zero and the other non-zero.
        // Both sides are transparent here, so the air/transport pairs must
        // still match even when a direction is disabled.
        let mut esco = valid();
        esco.receive_bandwidth = 16_000;
        assert_eq!(esco.validate(), Err(Error::InvalidParameter));
        esco.receive_bandwidth = 0;
        esco.output_bandwidth = 0;
        assert_eq!(esco.validate(), Ok(()));
        esco.transmit_bandwidth = 0;
        esco.input_bandwidth = 0;
        assert_eq!(esco.validate(), Ok(()));

        let mut esco = valid();
        esco.output_bandwidth = 16_000;
        assert_eq!(esco.validate(), Err(Error::InvalidParameter));

        // Transmit/Receive and Input/Output coding formats shall match.
        let mut esco = valid();
        esco.receive_coding_format = CodingFormat::CVSD;
        assert_eq!(esco.validate(), Err(Error::InvalidParameter));

        let mut esco = valid();
        esco.output_coding_format = CodingFormat::MSBC;
        assert_eq!(esco.validate(), Err(Error::InvalidParameter));

        // Transmit/Input and Receive/Output transparency shall match.
        let mut esco = valid();
        esco.input_coding_format = CodingFormat::LINEAR_PCM;
        assert_eq!(esco.validate(), Err(Error::InvalidParameter));

        let mut esco = valid();
        esco.output_coding_format = CodingFormat::LINEAR_PCM;
        assert_eq!(esco.validate(), Err(Error::InvalidParameter));

        // Both transparent requires matching bandwidths across the pair.
        let mut esco = valid();
        esco.input_bandwidth = 16_000;
        esco.output_bandwidth = 16_000;
        assert_eq!(esco.validate(), Err(Error::InvalidParameter));

        // Max_Latency 0x0000..=0x0003 is reserved; 0xFFFF means don't care.
        for latency in 0..=3 {
            let mut esco = valid();
            esco.max_latency = latency;
            assert_eq!(esco.validate(), Err(Error::InvalidParameter));
        }
        let mut esco = valid();
        esco.max_latency = 4;
        assert_eq!(esco.validate(), Ok(()));
        esco.max_latency = 0xffff;
        assert_eq!(esco.validate(), Ok(()));
    }

    #[test]
    fn sco_parameter_validation_rejects_invalid_values() {
        let esco =
            || EscoParams::transparent(8_000, 60, 8, RetransmissionEffort::OptimizeLinkQuality);
        assert_eq!(ScoParams::cvsd().validate(), Ok(()));
        assert_eq!(ScoParams::transparent_esco(esco()).validate(), Ok(()));
        assert_eq!(ScoParams::transparent_basic(esco()).validate(), Ok(()));

        let mut params = ScoParams::cvsd();
        params.packet_type = 0;
        assert_eq!(params.validate(), Err(Error::InvalidParameter));

        let mut params = ScoParams::cvsd();
        params.packet_type = ScoParams::ESCO_PACKET_EV3;
        assert_eq!(params.validate(), Err(Error::InvalidParameter));

        // Packet_Type bits 10-15 are reserved for future use.
        assert!(ScoParams::packet_type_bits_valid(0x03ff));
        assert!(!ScoParams::packet_type_bits_valid(0x0400));
        let mut params = ScoParams::cvsd();
        params.packet_type = ScoParams::SCO_PACKET_HV3 | 0x0400;
        assert_eq!(params.validate(), Err(Error::InvalidParameter));
        let mut params = ScoParams::transparent_esco(esco());
        params.packet_type = ScoParams::ESCO_PACKET_MASK | 0x8000;
        assert_eq!(params.validate(), Err(Error::InvalidParameter));

        let mut params = ScoParams::cvsd();
        params.voice_setting = VoiceSetting::new(0x0400);
        assert_eq!(params.validate(), Err(Error::InvalidParameter));

        let mut params = ScoParams::cvsd();
        params.voice_setting = VoiceSetting::new(0x0300);
        assert_eq!(params.validate(), Err(Error::InvalidParameter));

        let mut params = ScoParams::cvsd();
        params.max_latency = 3;
        assert_eq!(params.validate(), Err(Error::InvalidParameter));
        params.max_latency = 4;
        assert_eq!(params.validate(), Ok(()));

        let mut invalid_esco = esco();
        invalid_esco.transmit_codec_frame_size = 0;
        assert_eq!(
            ScoParams::transparent_esco(invalid_esco).validate(),
            Err(Error::InvalidParameter)
        );

        let mut params = ScoParams::transparent_esco(esco());
        params.link_type = ScoLinkType::Sco;
        assert_eq!(params.validate(), Err(Error::InvalidParameter));
    }

    #[test]
    fn voice_setting_validation_rejects_reserved_fields() {
        assert!(VoiceSetting::CVSD.is_valid());
        assert!(VoiceSetting::TRANSPARENT.is_valid());
        assert_eq!(VoiceSetting::CVSD.validate(), Ok(()));
        // Bits 10-15 are reserved.
        assert_eq!(
            VoiceSetting::new(0x0400).validate(),
            Err(Error::InvalidParameter)
        );
        // Input coding format 3 is reserved.
        assert_eq!(
            VoiceSetting::new(0x0300).validate(),
            Err(Error::InvalidParameter)
        );
        assert_eq!(VoiceSetting::new(0x0200).validate(), Ok(()));
    }

    #[test]
    fn transparent_basic_sends_a_spec_valid_voice_setting() {
        use crate::hci::Command;

        // Vol 4 Part E 6.12: bits 0-1 are the air coding format and bits 8-9
        // the input coding format. Transparent air coding is 3, but input
        // coding 3 is reserved, so the legacy command must keep linear input.
        let params = ScoParams::transparent_basic(EscoParams::transparent(
            8_000,
            60,
            8,
            RetransmissionEffort::OptimizeLinkQuality,
        ));
        assert_eq!(params.voice_setting.air_coding_format(), 3);
        assert_eq!(params.voice_setting.input_coding_format(), 0);

        let command = Command::SetupSynchronousConnection {
            handle: ConnHandle::new(0x0001).unwrap(),
            transmit_bandwidth: 8_000,
            receive_bandwidth: 8_000,
            max_latency: params.max_latency,
            voice_setting: params.voice_setting,
            retransmission_effort: params.retransmission_effort,
            packet_type: params.packet_type,
        };
        let mut packet = [0u8; 32];
        let len = command.encode(&mut packet).unwrap();
        assert_eq!(len, 20);
        // Handle, bandwidths, and latency occupy 3..15, then the 2-octet
        // Voice_Setting.
        assert_eq!(&packet[15..17], &[0x63, 0x00], "wire voice setting");
    }

    #[test]
    fn voice_setting_bit_groups_match_the_spec() {
        // CVSD narrowband speech: CVSD air coding, linear input, 16-bit
        // two's-complement samples.
        assert_eq!(VoiceSetting::CVSD.air_coding_format(), 0);
        assert_eq!(VoiceSetting::CVSD.input_coding_format(), 0);
        assert_eq!(VoiceSetting::CVSD.input_data_format(), 1);
        assert!(VoiceSetting::CVSD.input_sample_size_16());
        assert_eq!(VoiceSetting::CVSD.raw(), 0x0060);

        // Transparent host-side codec: transparent air coding with linear
        // 16-bit input. The legacy and enhanced paths share the encoding.
        let setting = VoiceSetting::TRANSPARENT;
        assert_eq!(setting.air_coding_format(), 3);
        assert_eq!(setting.input_coding_format(), 0);
        assert_eq!(setting.input_data_format(), 1);
        assert!(setting.input_sample_size_16());
        assert_eq!(setting.raw(), 0x0063);
    }

    #[test]
    fn voice_setting_preserves_raw_value() {
        assert_eq!(VoiceSetting::new(0x1234).raw(), 0x1234);
        assert_eq!(VoiceSetting::CVSD.raw(), 0x0060);
        assert_eq!(VoiceSetting::TRANSPARENT.raw(), 0x0063);
    }

    #[test]
    fn coding_format_encodes_five_octets() {
        let format = CodingFormat {
            coding_format: 0xff,
            company_id: 0x1234,
            vendor_specific_codec_id: 0xabcd,
        };
        assert_eq!(format.to_hci_bytes(), [0xff, 0x34, 0x12, 0xcd, 0xab]);
    }

    #[test]
    fn coding_format_equality_ignores_octets_for_non_vendor_formats() {
        // Vol 4 Part E §7.1.45/§7.1.46: octets 1-4 are ignored unless octet 0
        // is 0xFF, so the same non-vendor coding format compares equal even
        // with stray Company/Codec values.
        let mut first = CodingFormat::CVSD;
        let mut second = CodingFormat::CVSD;
        second.company_id = 0x1234;
        second.vendor_specific_codec_id = 0xabcd;
        assert!(first.same(second));
        first.coding_format = CodingFormat::LINEAR_PCM.coding_format;
        assert!(!first.same(second));

        let vendor = CodingFormat {
            coding_format: 0xff,
            company_id: 0x0001,
            vendor_specific_codec_id: 0x0002,
        };
        let vendor_same = CodingFormat {
            coding_format: 0xff,
            company_id: 0x0001,
            vendor_specific_codec_id: 0x0002,
        };
        let vendor_other = CodingFormat {
            coding_format: 0xff,
            company_id: 0x0001,
            vendor_specific_codec_id: 0x0003,
        };
        assert!(vendor.same(vendor_same));
        assert!(!vendor.same(vendor_other));
    }

    #[test]
    fn esco_validation_ignores_non_vendor_company_and_codec_octets() {
        let mut esco =
            EscoParams::transparent(8_000, 60, 8, RetransmissionEffort::OptimizeLinkQuality);
        esco.receive_coding_format.company_id = 0x1234;
        esco.receive_coding_format.vendor_specific_codec_id = 0xabcd;
        esco.input_coding_format.company_id = 0x5678;
        esco.output_coding_format.vendor_specific_codec_id = 0x9abc;
        assert_eq!(esco.validate(), Ok(()));
    }

    #[test]
    fn esco_validation_requires_eight_bit_cvsd_coded_data() {
        let mut esco = EscoParams::cvsd(8_000, 60, 0xffff, RetransmissionEffort::None);
        esco.input_coding_format = CodingFormat::CVSD;
        esco.output_coding_format = CodingFormat::CVSD;
        esco.input_coded_data_size = 8;
        esco.output_coded_data_size = 8;
        assert_eq!(esco.validate(), Ok(()));

        esco.input_coded_data_size = 16;
        assert_eq!(esco.validate(), Err(Error::InvalidParameter));
        esco.input_coded_data_size = 8;
        esco.output_coded_data_size = 16;
        assert_eq!(esco.validate(), Err(Error::InvalidParameter));
    }

    #[test]
    fn change_connection_packet_type_sco_mask_uses_bits_five_to_seven() {
        // Vol 4 Part E §7.1.14 uses the connection's Link_Type table: SCO
        // links carry HV1/HV2/HV3 in bits 5-7, not in the setup bits 0-2.
        assert_eq!(ScoParams::SCO_CHANGE_PACKET_TYPE_MASK, 0x00e0);
        assert!(ScoParams::sco_change_packet_type_valid(0x0020));
        assert!(ScoParams::sco_change_packet_type_valid(0x0060));
        assert!(!ScoParams::sco_change_packet_type_valid(0));
        assert!(!ScoParams::sco_change_packet_type_valid(
            ScoParams::SCO_PACKET_HV3
        ));
        assert!(!ScoParams::sco_change_packet_type_valid(0x0021));
        assert!(!ScoParams::sco_change_packet_type_valid(0x0120));
    }

    #[test]
    fn sco_table_is_bounded() {
        let mut state = ScoState::<1, 8>::new(true);
        let link = ScoLink {
            handle: ConnHandle::new(1).unwrap(),
            acl_handle: ConnHandle::new(2).unwrap(),
            addr: BdAddr::NULL,
            link_type: ScoLinkType::Sco,
            requested: Some(ScoParams::default()),
            transmission_interval: 0,
            retransmission_window: 0,
            rx_packet_length: 0,
            tx_packet_length: 0,
            air_mode: 0,
            outstanding: 0,
            pending_change: None,
            credits_reported: false,
            host_completions: 0,
            disconnecting: false,
            disconnect_deadline: None,
            tx: Deque::new(),
            rx: None,
            delivered: None,
            rx_status: PacketStatusFlag::CorrectlyReceived,
            rx_queued: false,
        };
        assert_eq!(state.insert(link), Some(ConnHandle::new(1).unwrap()));
        assert!(!state.has_free_slot());

        let link = ScoLink {
            handle: ConnHandle::new(3).unwrap(),
            acl_handle: ConnHandle::new(4).unwrap(),
            addr: BdAddr::NULL,
            link_type: ScoLinkType::Esco,
            requested: Some(ScoParams::default()),
            transmission_interval: 0,
            retransmission_window: 0,
            rx_packet_length: 0,
            tx_packet_length: 0,
            air_mode: 0,
            outstanding: 0,
            pending_change: None,
            credits_reported: false,
            host_completions: 0,
            disconnecting: false,
            disconnect_deadline: None,
            tx: Deque::new(),
            rx: None,
            delivered: None,
            rx_status: PacketStatusFlag::CorrectlyReceived,
            rx_queued: false,
        };
        assert_eq!(state.insert(link), None);
    }
}
