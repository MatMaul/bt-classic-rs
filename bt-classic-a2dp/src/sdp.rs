//! A2DP service records for the core SDP server.
//!
//! The core SDP server is profile-agnostic: it serves a
//! [`ServiceSet`](bt_classic_core::ServiceSet) supplied through
//! [`bt_classic_core::SdpConfig`]. This module provides the Audio Source and
//! Audio Sink records recommended by the A2DP specification.
//!
//! Register the services for the role a device implements:
//!
//! ```no_run
//! use bt_classic_a2dp::sdp;
//! use bt_classic_core::{SdpConfig, HostConfig, sdp_services};
//!
//! let config = HostConfig {
//!     sdp: SdpConfig {
//!         services: sdp_services![sdp::AUDIO_SOURCE_SERVICE, sdp::AUDIO_SINK_SERVICE],
//!         ..SdpConfig::default()
//!     },
//!     ..HostConfig::default()
//! };
//! # let _ = config;
//! ```
//!
//! The records advertise the AVDTP PSM (`0x0019`), the AVDTP protocol version
//! 1.3 (`0x0103`), and the A2DP profile version 1.4 (`0x0104`). Codec
//! capabilities are deliberately *not* part of the record: they are discovered
//! with AVDTP `Get Capabilities` after the signaling channel opens.
//!
//! # Class of Device and EIR
//!
//! A device that implements A2DP should also advertise the Audio/Video major
//! device class. For a source use the Headphones, Loudspeaker, or Portable
//! Audio minor class; for a sink use the same classes plus the Audio service
//! bit. The recommended 16-bit EIR service UUIDs are `0x110A` (Audio Source)
//! or `0x110B` (Audio Sink), together with `0x110D` (Advanced Audio
//! Distribution). Add them to an [`bt_core::EirAdvertisement`] and set it
//! through [`bt_classic_core::HostConfig::eir`] or
//! [`bt_classic_core::Host::set_eir`].

use bt_classic_core::{
    AttributeList, AttributeRange, Service, ServiceRecord, sdp::DiscoveryError, sdp::RecordView,
    sdp::SdpProbe, sdp::SdpProbeDescriptor,
};
use bt_core::{Uuid, well_known};

pub use bt_classic_core::{
    sdp::PROVIDER_NAME, sdp::SERVICE_NAME, sdp::SUPPORTED_FEATURES, sdp::Value,
};

use crate::avdtp::signal::{AVDTP_PSM, category};
use crate::error::Error;

/// The Advanced Audio Distribution profile UUID.
pub const A2DP_PROFILE: Uuid = Uuid::Uuid16(0x110d);

/// The A2DP Audio Source service-class UUID.
pub const A2DP_SOURCE: Uuid = well_known::A2DP_SOURCE;

/// The A2DP Audio Sink service-class UUID.
pub const A2DP_SINK: Uuid = well_known::A2DP_SINK;

/// The L2CAP protocol UUID used in the AVDTP protocol descriptor.
pub const L2CAP_UUID: Uuid = well_known::L2CAP;

/// The AVDTP protocol UUID.
pub const AVDTP_PROTOCOL: Uuid = Uuid::Uuid16(0x0019);

/// The A2DP profile version advertised by the default records (A2DP 1.4).
pub const A2DP_PROFILE_VERSION: u16 = 0x0104;

/// The AVDTP protocol version advertised by the default records (1.3).
pub const AVDTP_VERSION: u16 = 0x0103;

/// Audio Source feature bits.
pub mod source_features {
    /// The device can play audio.
    pub const PLAYER: u16 = 0x0001;
    /// The device has a microphone.
    pub const MICROPHONE: u16 = 0x0002;
    /// The device has a tuner.
    pub const TUNER: u16 = 0x0004;
    /// The device has a mixer.
    pub const MIXER: u16 = 0x0008;

    /// All feature bits defined for an Audio Source.
    ///
    /// Bits 4 to 15 are RFU and shall be zero.
    pub const DEFINED: u16 = PLAYER | MICROPHONE | TUNER | MIXER;

    /// The default feature mask for this crate's Audio Source facade.
    ///
    /// The facade plays a single encoded stream and does not implement the
    /// microphone, tuner, or mixer functions, so it advertises only [`PLAYER`].
    /// Callers building records for devices with those features should combine
    /// the relevant feature bits explicitly.
    pub const DEFAULT: u16 = PLAYER;
}

/// Audio Sink feature bits.
pub mod sink_features {
    /// The device is a headphone.
    pub const HEADPHONE: u16 = 0x0001;
    /// The device is a loudspeaker.
    pub const SPEAKER: u16 = 0x0002;
    /// The device is a recorder.
    pub const RECORDER: u16 = 0x0004;
    /// The device is an amplifier.
    pub const AMPLIFIER: u16 = 0x0008;

    /// All feature bits defined for an Audio Sink.
    ///
    /// Bits 4 to 15 are RFU and shall be zero.
    pub const DEFINED: u16 = HEADPHONE | SPEAKER | RECORDER | AMPLIFIER;

    /// The default feature mask for this crate's Audio Sink facade.
    ///
    /// The facade decodes and renders one stream, so it advertises
    /// [`HEADPHONE`] as the generic sink class. Callers building records for
    /// other sink types should combine the relevant feature bits explicitly.
    pub const DEFAULT: u16 = HEADPHONE;
}

/// Builds an A2DP Audio Source service record with `features` in
/// `SupportedFeatures`.
///
/// The macro expands to a [`ServiceRecord`] value, so it composes with
/// `sdp_services_from_records!` or [`Service`](bt_classic_core::Service). The
/// caller owns the feature mask and typically passes
/// `sdp::source_features::DEFAULT`. Pass `name: b"..."` to override the
/// default service name.
#[macro_export]
macro_rules! a2dp_audio_source_record {
    (name: $name:expr, $features:expr $(,)?) => {
        $crate::__a2dp_audio_source_record!($name, $features)
    };
    ($features:expr $(,)?) => {
        $crate::__a2dp_audio_source_record!(b"Audio Source", $features)
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __a2dp_audio_source_record {
    ($name:expr, $features:expr) => {{
        $crate::sdp_record_value! {
            handle: $crate::sdp::AUDIO_SOURCE_HANDLE,
            classes: [$crate::sdp::A2DP_SOURCE, $crate::sdp::A2DP_PROFILE],
            protocols: [
                [
                    $crate::sdp::Value::Uuid($crate::sdp::L2CAP_UUID),
                    $crate::sdp::Value::Uint16($crate::AVDTP_PSM),
                ],
                [
                    $crate::sdp::Value::Uuid($crate::sdp::AVDTP_PROTOCOL),
                    $crate::sdp::Value::Uint16($crate::sdp::AVDTP_VERSION),
                ],
            ],
            profile: [
                $crate::sdp::A2DP_PROFILE,
                $crate::sdp::Value::Uint16($crate::sdp::A2DP_PROFILE_VERSION),
            ],
            name: $name,
            attributes: [(
                $crate::sdp::SUPPORTED_FEATURES,
                $crate::sdp::Value::Uint16($features),
            )],
        }
    }};
}

/// Builds an A2DP Audio Sink service record with `features` in
/// `SupportedFeatures`.
///
/// The macro expands to a [`ServiceRecord`] value; the caller typically passes
/// `sdp::sink_features::DEFAULT`. Pass `name: b"..."` to override the
/// default service name.
#[macro_export]
macro_rules! a2dp_audio_sink_record {
    (name: $name:expr, $features:expr $(,)?) => {
        $crate::__a2dp_audio_sink_record!($name, $features)
    };
    ($features:expr $(,)?) => {
        $crate::__a2dp_audio_sink_record!(b"Audio Sink", $features)
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __a2dp_audio_sink_record {
    ($name:expr, $features:expr) => {{
        $crate::sdp_record_value! {
            handle: $crate::sdp::AUDIO_SINK_HANDLE,
            classes: [$crate::sdp::A2DP_SINK, $crate::sdp::A2DP_PROFILE],
            protocols: [
                [
                    $crate::sdp::Value::Uuid($crate::sdp::L2CAP_UUID),
                    $crate::sdp::Value::Uint16($crate::AVDTP_PSM),
                ],
                [
                    $crate::sdp::Value::Uuid($crate::sdp::AVDTP_PROTOCOL),
                    $crate::sdp::Value::Uint16($crate::sdp::AVDTP_VERSION),
                ],
            ],
            profile: [
                $crate::sdp::A2DP_PROFILE,
                $crate::sdp::Value::Uint16($crate::sdp::A2DP_PROFILE_VERSION),
            ],
            name: $name,
            attributes: [(
                $crate::sdp::SUPPORTED_FEATURES,
                $crate::sdp::Value::Uint16($features),
            )],
        }
    }};
}

/// The record handle of the default Audio Source record.
pub const AUDIO_SOURCE_HANDLE: u32 = 0x0001_0001;

/// The record handle of the default Audio Sink record.
pub const AUDIO_SINK_HANDLE: u32 = 0x0001_0002;

// The L2CAP PSM and AVDTP version are 16-bit protocol parameters. Keep them
// as `Value::Uint16` even when the value fits in one octet, because strict SDP
// clients (for example BTstack's) read them with a 16-bit accessor.
const AUDIO_SOURCE: ServiceRecord = crate::sdp_record_value! {
    handle: AUDIO_SOURCE_HANDLE,
    classes: [well_known::A2DP_SOURCE, A2DP_PROFILE],
    protocols: [
        [Value::Uuid(well_known::L2CAP), Value::Uint16(AVDTP_PSM)],
        [
            Value::Uuid(AVDTP_PROTOCOL),
            Value::Uint16(AVDTP_VERSION),
        ],
    ],
    profile: [A2DP_PROFILE, Value::Uint16(A2DP_PROFILE_VERSION)],
    name: b"Audio Source",
    attributes: [(
        SUPPORTED_FEATURES,
        Value::Uint16(source_features::DEFAULT),
    )],
};

const AUDIO_SINK: ServiceRecord = crate::sdp_record_value! {
    handle: AUDIO_SINK_HANDLE,
    classes: [well_known::A2DP_SINK, A2DP_PROFILE],
    protocols: [
        [Value::Uuid(well_known::L2CAP), Value::Uint16(AVDTP_PSM)],
        [
            Value::Uuid(AVDTP_PROTOCOL),
            Value::Uint16(AVDTP_VERSION),
        ],
    ],
    profile: [A2DP_PROFILE, Value::Uint16(A2DP_PROFILE_VERSION)],
    name: b"Audio Sink",
    attributes: [(
        SUPPORTED_FEATURES,
        Value::Uint16(sink_features::DEFAULT),
    )],
};

/// The default Audio Source service record.
pub static AUDIO_SOURCE_RECORD: ServiceRecord = AUDIO_SOURCE;

/// The default Audio Sink service record.
pub static AUDIO_SINK_RECORD: ServiceRecord = AUDIO_SINK;

/// Both default A2DP service records, suitable for a device that implements
/// both roles.
pub static A2DP_RECORDS: [ServiceRecord; 2] = [AUDIO_SOURCE, AUDIO_SINK];

/// The default Audio Source service.
pub static AUDIO_SOURCE_SERVICE: Service = Service::new(&AUDIO_SOURCE_RECORD);

/// The default Audio Sink service.
pub static AUDIO_SINK_SERVICE: Service = Service::new(&AUDIO_SINK_RECORD);

/// Both default A2DP services, suitable for a device that implements both
/// roles.
pub static A2DP_SERVICES: [Service; 2] = [
    Service::new(&AUDIO_SOURCE_RECORD),
    Service::new(&AUDIO_SINK_RECORD),
];

/// A validated summary of an A2DP service record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecordInfo {
    /// The record advertises the Audio Source service class.
    pub source: bool,
    /// The record advertises the Audio Sink service class.
    pub sink: bool,
    /// The A2DP profile version from `BluetoothProfileDescriptorList`.
    pub profile_version: u16,
    /// The AVDTP PSM from `ProtocolDescriptorList`.
    pub avdtp_psm: u16,
    /// The `SupportedFeatures` mask, or zero when absent.
    pub features: u16,
}

impl RecordInfo {
    /// Returns whether the advertised A2DP profile version is a compatible 1.x
    /// version (or `0` when a buggy peer omitted/malformed the version).
    #[must_use]
    pub const fn has_compatible_profile_version(&self) -> bool {
        self.profile_version == 0 || self.profile_version & 0xFF00 == 0x0100
    }

    /// Returns whether the record is usable for `is_source`.
    ///
    /// A usable record advertises the opposite role, the AVDTP PSM, and a
    /// compatible A2DP 1.x profile version.
    #[must_use]
    pub const fn usable_for(&self, is_source: bool) -> bool {
        let has_role = if is_source { self.sink } else { self.source };
        has_role && self.avdtp_psm == AVDTP_PSM && self.has_compatible_profile_version()
    }
}

/// Parses an attribute list returned by SDP discovery.
///
/// The function accepts records that contain the A2DP profile and returns the
/// information needed to validate a peer. A missing A2DP profile descriptor or
/// an A2DP PSM other than `0x0019` is rejected with [`Error::NotFound`]; a
/// structurally malformed record is rejected with [`Error::Malformed`]. A
/// missing or malformed A2DP version parameter is tolerated as version `0` for
/// interoperability with buggy peers.
pub fn parse_record(attributes: AttributeList<'_>) -> Result<RecordInfo, Error> {
    let view = RecordView::new(attributes);
    if view
        .attribute(bt_classic_core::sdp::SERVICE_CLASS_ID_LIST)
        .and_then(|element| element.sequence())
        .is_none()
    {
        return Err(Error::Malformed(
            crate::avdtp::signal::ProtocolError::BadPayloadFormat,
        ));
    }

    let mut info = RecordInfo::default();
    for class in view.classes() {
        if class.matches(well_known::A2DP_SOURCE) {
            info.source = true;
        } else if class.matches(well_known::A2DP_SINK) {
            info.sink = true;
        }
    }

    // The A2DP profile UUID normally appears in both the service class list and
    // the profile descriptor list, but some stacks (including Bumble) only put
    // it in the latter. The profile descriptor below is authoritative.
    // Some buggy stacks omit the version or encode it malformed; tolerate it
    // as unknown (0) instead of rejecting an otherwise usable record.
    info.profile_version = view.profile_version(A2DP_PROFILE).unwrap_or(0);

    let Some(avdtp_psm) = view.l2cap_psm() else {
        return Err(Error::NotFound);
    };
    if avdtp_psm != AVDTP_PSM {
        return Err(Error::NotFound);
    }
    info.avdtp_psm = avdtp_psm;

    info.features = view.uint16(SUPPORTED_FEATURES).unwrap_or(0);
    Ok(info)
}

/// Inspects a static service record without re-encoding it.
///
/// This is primarily useful for tests and configuration validation. It applies
/// the same checks as [`parse_record`] by encoding the record into a bounded
/// scratch buffer and decoding it through the shared [`RecordView`] path.
pub fn inspect_record(record: &ServiceRecord) -> Result<RecordInfo, Error> {
    let mut encoded = [0u8; 512];
    let mut len = 0;
    for attribute in record.attributes {
        len += Value::Uint16(attribute.id)
            .encode(&mut encoded[len..])
            .map_err(|_| Error::Malformed(crate::avdtp::signal::ProtocolError::BadPayloadFormat))?;
        len += attribute
            .value
            .encode(&mut encoded[len..])
            .map_err(|_| Error::Malformed(crate::avdtp::signal::ProtocolError::BadPayloadFormat))?;
    }
    parse_record(AttributeList::new(&encoded[..len]))
}

static DISCOVERY_ATTRIBUTES: &[AttributeRange] = bt_classic_core::sdp_discovery_attributes![];

fn decode_for_source(
    attributes: AttributeList<'_>,
    _context: &(),
) -> Result<Option<RecordInfo>, DiscoveryError> {
    decode_record(attributes, true)
}

fn decode_for_sink(
    attributes: AttributeList<'_>,
    _context: &(),
) -> Result<Option<RecordInfo>, DiscoveryError> {
    decode_record(attributes, false)
}

fn decode_record(
    attributes: AttributeList<'_>,
    is_source: bool,
) -> Result<Option<RecordInfo>, DiscoveryError> {
    parse_record(attributes)
        .map(|info| info.usable_for(is_source).then_some(info))
        .map_err(|error| match error {
            Error::Sdp(error) => DiscoveryError::Sdp(error),
            Error::Malformed(_) => DiscoveryError::Malformed,
            _ => DiscoveryError::NotFound,
        })
}

/// Declarative A2DP Source probe descriptor: searches for an Audio Sink and
/// validates that the record is usable by a source.
pub(crate) const SOURCE_PROBE: SdpProbeDescriptor<RecordInfo> =
    SdpProbeDescriptor::new(&[A2DP_SINK], DISCOVERY_ATTRIBUTES, 672, decode_for_source);

/// Declarative A2DP Sink probe descriptor: searches for an Audio Source and
/// validates that the record is usable by a sink.
pub(crate) const SINK_PROBE: SdpProbeDescriptor<RecordInfo> =
    SdpProbeDescriptor::new(&[A2DP_SOURCE], DISCOVERY_ATTRIBUTES, 672, decode_for_sink);

/// Creates an idle A2DP Source discovery probe.
#[must_use]
pub(crate) const fn source_probe() -> SdpProbe<RecordInfo> {
    SdpProbe::new(SOURCE_PROBE)
}

/// Creates an idle A2DP Sink discovery probe.
#[must_use]
pub(crate) const fn sink_probe() -> SdpProbe<RecordInfo> {
    SdpProbe::new(SINK_PROBE)
}

/// Returns the media-codec service category of an AVDTP capability list, if
/// present, and validates that it is SBC.
pub fn sbc_capability(capabilities: &[u8]) -> Result<&[u8], Error> {
    let data = crate::avdtp::signal::find_capability(capabilities, category::MEDIA_CODEC)
        .ok_or(Error::NotFound)?;
    if data.len() != bt_classic_sbc::CAPABILITY_LEN
        || data[0] != bt_classic_sbc::capabilities::MEDIA_TYPE_AUDIO
        || data[1] != bt_classic_sbc::capabilities::CODEC_TYPE_SBC
    {
        return Err(Error::Unsupported);
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_classic_core::{
        sdp::BLUETOOTH_PROFILE_DESCRIPTOR_LIST, sdp::PROTOCOL_DESCRIPTOR_LIST,
        sdp::SERVICE_CLASS_ID_LIST,
    };

    #[test]
    fn avdtp_psm_uses_a_fixed_16_bit_encoding() {
        let Some(Value::Sequence(protocols)) = AUDIO_SOURCE_RECORD
            .attribute(PROTOCOL_DESCRIPTOR_LIST)
            .map(|attribute| attribute.value)
        else {
            panic!("missing protocol descriptor list");
        };
        let Some(Value::Sequence(l2cap)) = protocols.first() else {
            panic!("missing L2CAP protocol descriptor");
        };
        let mut bytes = [0u8; 8];
        let len = l2cap[1].encode(&mut bytes).unwrap();
        assert_eq!(len, 3);
        assert_eq!(&bytes[..len], &[0x09, 0x00, 0x19]);
    }

    #[test]
    fn default_records_are_valid() {
        for (record, source) in [(&AUDIO_SOURCE_RECORD, true), (&AUDIO_SINK_RECORD, false)] {
            let info = inspect_record(record).unwrap();
            assert_eq!(info.source, source);
            assert_eq!(info.sink, !source);
            assert_eq!(info.profile_version, A2DP_PROFILE_VERSION);
            assert_eq!(info.profile_version, 0x0104);
            assert_eq!(info.avdtp_psm, AVDTP_PSM);
            let expected_features = if source {
                source_features::DEFAULT
            } else {
                sink_features::DEFAULT
            };
            assert_eq!(info.features, expected_features);
            assert!(info.usable_for(!source));
        }
    }

    #[test]
    fn feature_masks_only_cover_defined_bits() {
        assert_eq!(source_features::DEFINED, 0x000F);
        assert_eq!(source_features::DEFAULT, source_features::PLAYER);
        assert_eq!(source_features::DEFINED & 0x0010, 0);
        assert_eq!(sink_features::DEFINED, 0x000F);
        assert_eq!(sink_features::DEFAULT, sink_features::HEADPHONE);
    }

    #[test]
    fn record_without_profile_uuid_in_class_list_is_accepted() {
        // Bumble (and some other stacks) list only the role UUID in
        // ServiceClassIDList and advertise A2DP solely through
        // BluetoothProfileDescriptorList.
        let class_ids = [Value::Uuid(well_known::A2DP_SINK)];
        let l2cap = [
            Value::Uuid(well_known::L2CAP),
            Value::Uint(AVDTP_PSM as u64),
        ];
        let avdtp = [
            Value::Uuid(AVDTP_PROTOCOL),
            Value::Uint(AVDTP_VERSION as u64),
        ];
        let protocols = [Value::Sequence(&l2cap), Value::Sequence(&avdtp)];
        let profile = [
            Value::Uuid(A2DP_PROFILE),
            Value::Uint(A2DP_PROFILE_VERSION as u64),
        ];
        let profiles = [Value::Sequence(&profile)];

        let mut buffer = [0u8; 256];
        let mut len = 0;
        for (id, value) in [
            (SERVICE_CLASS_ID_LIST, Value::Sequence(&class_ids)),
            (PROTOCOL_DESCRIPTOR_LIST, Value::Sequence(&protocols)),
            (
                BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
                Value::Sequence(&profiles),
            ),
        ] {
            // Attribute IDs are encoded as 16-bit unsigned integers.
            buffer[len] = 0x09;
            buffer[len + 1..len + 3].copy_from_slice(&id.to_be_bytes());
            len += 3;
            len += value.encode(&mut buffer[len..]).unwrap();
        }

        let info = parse_record(AttributeList::new(&buffer[..len])).unwrap();
        assert!(info.sink);
        assert_eq!(info.profile_version, A2DP_PROFILE_VERSION);
        assert_eq!(info.avdtp_psm, AVDTP_PSM);
        assert!(info.usable_for(true));
    }

    #[test]
    fn peer_profile_version_tolerates_missing_and_validates_major() {
        fn encode_source_record(profile_descriptor: &[Value<'_>]) -> ([u8; 256], usize) {
            let class_ids = [Value::Uuid(well_known::A2DP_SOURCE)];
            let l2cap = [Value::Uuid(well_known::L2CAP), Value::Uint16(AVDTP_PSM)];
            let protocols = [Value::Sequence(&l2cap)];
            let profiles = [Value::Sequence(profile_descriptor)];
            let mut buffer = [0u8; 256];
            let mut len = 0;
            for (id, value) in [
                (SERVICE_CLASS_ID_LIST, Value::Sequence(&class_ids)),
                (PROTOCOL_DESCRIPTOR_LIST, Value::Sequence(&protocols)),
                (
                    BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
                    Value::Sequence(&profiles),
                ),
            ] {
                len += Value::Uint16(id).encode(&mut buffer[len..]).unwrap();
                len += value.encode(&mut buffer[len..]).unwrap();
            }
            (buffer, len)
        }

        let current = [Value::Uuid(A2DP_PROFILE), Value::Uint16(0x0104)];
        let (buffer, len) = encode_source_record(&current);
        let info = parse_record(AttributeList::new(&buffer[..len])).unwrap();
        assert!(info.has_compatible_profile_version());
        assert!(info.usable_for(false));

        // Older 1.x peers remain compatible.
        let older = [Value::Uuid(A2DP_PROFILE), Value::Uint16(0x0103)];
        let (buffer, len) = encode_source_record(&older);
        let info = parse_record(AttributeList::new(&buffer[..len])).unwrap();
        assert!(info.has_compatible_profile_version());
        assert!(info.usable_for(false));

        // Another major version is parsed but not compatible.
        let future_major = [Value::Uuid(A2DP_PROFILE), Value::Uint16(0x0200)];
        let (buffer, len) = encode_source_record(&future_major);
        let info = parse_record(AttributeList::new(&buffer[..len])).unwrap();
        assert!(!info.has_compatible_profile_version());
        assert!(!info.usable_for(false));

        // A profile descriptor without a readable version is tolerated as
        // unknown version 0 for leniency.
        let missing_version = [Value::Uuid(A2DP_PROFILE)];
        let (buffer, len) = encode_source_record(&missing_version);
        let info = parse_record(AttributeList::new(&buffer[..len])).unwrap();
        assert_eq!(info.profile_version, 0);
        assert!(info.has_compatible_profile_version());
        assert!(info.usable_for(false));
    }

    #[test]
    fn record_macros_build_valid_records() {
        let source = crate::a2dp_audio_source_record!(source_features::DEFAULT);
        let sink = crate::a2dp_audio_sink_record!(sink_features::DEFAULT);
        assert_eq!(source.handle, AUDIO_SOURCE_HANDLE);
        assert_eq!(sink.handle, AUDIO_SINK_HANDLE);
        bt_classic_core::sdp::server::validate_records(&[source, sink]).unwrap();
        let source_info = inspect_record(&source).unwrap();
        let sink_info = inspect_record(&sink).unwrap();
        assert_eq!(source_info.features, source_features::DEFAULT);
        assert_eq!(sink_info.features, sink_features::DEFAULT);
        assert!(source_info.source);
        assert!(sink_info.sink);
    }
}
