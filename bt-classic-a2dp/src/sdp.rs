//! A2DP service records for the core SDP server.
//!
//! The core SDP server is profile-agnostic: it serves a `&'static
//! [ServiceRecord]` supplied through [`bt_classic_core::SdpConfig`]. This module
//! provides the Audio Source and Audio Sink records recommended by the A2DP
//! specification.
//!
//! Register the records for the role a device implements:
//!
//! ```no_run
//! use bt_classic_a2dp::sdp;
//! use bt_classic_core::{SdpConfig, StackConfig};
//!
//! let config = StackConfig {
//!     sdp: SdpConfig {
//!         server: Some(&sdp::A2DP_RECORDS),
//!         ..SdpConfig::default()
//!     },
//!     ..StackConfig::default()
//! };
//! # let _ = config;
//! ```
//!
//! The records advertise the AVDTP PSM (`0x0019`) and the A2DP profile version
//! 1.3. Codec capabilities are deliberately *not* part of the record: they are
//! discovered with AVDTP `Get Capabilities` after the signaling channel opens.
//!
//! # Class of Device and EIR
//!
//! A device that implements A2DP should also advertise the Audio/Video major
//! device class. For a source use the Headphones, Loudspeaker, or Portable
//! Audio minor class; for a sink use the same classes plus the Audio service
//! bit. The recommended 16-bit EIR service UUIDs are `0x110A` (Audio Source)
//! or `0x110B` (Audio Sink), together with `0x110D` (Advanced Audio
//! Distribution). Add them to an [`bt_classic_core::EirAdvertisement`] and set it
//! through [`bt_classic_core::StackConfig::eir`] or
//! [`bt_classic_core::Stack::set_eir`].

use bt_classic_core::{
    Attribute, AttributeList, ServiceRecord, Uuid, Value,
    sdp::{
        BLUETOOTH_PROFILE_DESCRIPTOR_LIST, BROWSE_GROUP_LIST, PROTOCOL_DESCRIPTOR_LIST,
        SERVICE_CLASS_ID_LIST, SERVICE_RECORD_HANDLE, well_known,
    },
};

use crate::avdtp::signal::{AVDTP_PSM, category};
use crate::error::Error;

/// The Advanced Audio Distribution profile UUID.
pub const A2DP_PROFILE: Uuid = Uuid::Uuid16(0x110d);

/// The AVDTP protocol UUID.
pub const AVDTP_PROTOCOL: Uuid = Uuid::Uuid16(0x0019);

/// The A2DP profile version advertised by the default records (1.3).
pub const A2DP_PROFILE_VERSION: u16 = 0x0103;

/// The AVDTP protocol version advertised by the default records (1.3).
pub const AVDTP_VERSION: u16 = 0x0103;

/// The SupportedFeatures attribute ID.
pub const SUPPORTED_FEATURES: u16 = 0x0311;

/// The ServiceName attribute ID (base language).
pub const SERVICE_NAME: u16 = 0x0100;

/// The ProviderName attribute ID (base language).
pub const PROVIDER_NAME: u16 = 0x0102;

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
    /// The device is a recorder.
    pub const RECORDER: u16 = 0x0010;

    /// The default source feature set.
    pub const DEFAULT: u16 = PLAYER | MICROPHONE | TUNER | MIXER;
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

    /// The default sink feature set.
    pub const DEFAULT: u16 = HEADPHONE | SPEAKER | RECORDER | AMPLIFIER;
}

/// The record handle of the default Audio Source record.
pub const AUDIO_SOURCE_HANDLE: u32 = 0x0001_0001;

/// The record handle of the default Audio Sink record.
pub const AUDIO_SINK_HANDLE: u32 = 0x0001_0002;

static SOURCE_CLASS_IDS: [Value<'static>; 2] = [
    Value::Uuid(well_known::A2DP_SOURCE),
    Value::Uuid(A2DP_PROFILE),
];

static SINK_CLASS_IDS: [Value<'static>; 2] = [
    Value::Uuid(well_known::A2DP_SINK),
    Value::Uuid(A2DP_PROFILE),
];

// The L2CAP PSM and AVDTP version are 16-bit protocol parameters. They must
// keep a fixed width even when their value fits in one octet, because strict
// SDP clients (for example BTstack's) read them with a 16-bit accessor.
static L2CAP_PROTOCOL: [Value<'static>; 2] =
    [Value::Uuid(well_known::L2CAP), Value::Uint16(AVDTP_PSM)];

static AVDTP_PROTOCOL_DESCRIPTOR: [Value<'static>; 2] =
    [Value::Uuid(AVDTP_PROTOCOL), Value::Uint16(AVDTP_VERSION)];

static PROTOCOL_DESCRIPTORS: [Value<'static>; 2] = [
    Value::Sequence(&L2CAP_PROTOCOL),
    Value::Sequence(&AVDTP_PROTOCOL_DESCRIPTOR),
];

static PROFILE_DESCRIPTOR: [Value<'static>; 2] = [
    Value::Uuid(A2DP_PROFILE),
    Value::Uint16(A2DP_PROFILE_VERSION),
];

static PROFILE_DESCRIPTORS: [Value<'static>; 1] = [Value::Sequence(&PROFILE_DESCRIPTOR)];

static BROWSE_GROUPS: [Value<'static>; 1] = [Value::Uuid(well_known::PUBLIC_BROWSE_GROUP)];

static SOURCE_ATTRIBUTES: [Attribute; 7] = [
    Attribute {
        id: SERVICE_RECORD_HANDLE,
        value: Value::Uint(AUDIO_SOURCE_HANDLE as u64),
    },
    Attribute {
        id: SERVICE_CLASS_ID_LIST,
        value: Value::Sequence(&SOURCE_CLASS_IDS),
    },
    Attribute {
        id: PROTOCOL_DESCRIPTOR_LIST,
        value: Value::Sequence(&PROTOCOL_DESCRIPTORS),
    },
    Attribute {
        id: BROWSE_GROUP_LIST,
        value: Value::Sequence(&BROWSE_GROUPS),
    },
    Attribute {
        id: BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
        value: Value::Sequence(&PROFILE_DESCRIPTORS),
    },
    Attribute {
        id: SERVICE_NAME,
        value: Value::Text(b"Audio Source"),
    },
    Attribute {
        id: SUPPORTED_FEATURES,
        value: Value::Uint16(source_features::DEFAULT),
    },
];

static SINK_ATTRIBUTES: [Attribute; 7] = [
    Attribute {
        id: SERVICE_RECORD_HANDLE,
        value: Value::Uint(AUDIO_SINK_HANDLE as u64),
    },
    Attribute {
        id: SERVICE_CLASS_ID_LIST,
        value: Value::Sequence(&SINK_CLASS_IDS),
    },
    Attribute {
        id: PROTOCOL_DESCRIPTOR_LIST,
        value: Value::Sequence(&PROTOCOL_DESCRIPTORS),
    },
    Attribute {
        id: BROWSE_GROUP_LIST,
        value: Value::Sequence(&BROWSE_GROUPS),
    },
    Attribute {
        id: BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
        value: Value::Sequence(&PROFILE_DESCRIPTORS),
    },
    Attribute {
        id: SERVICE_NAME,
        value: Value::Text(b"Audio Sink"),
    },
    Attribute {
        id: SUPPORTED_FEATURES,
        value: Value::Uint16(sink_features::DEFAULT),
    },
];

/// The default Audio Source service record.
pub static AUDIO_SOURCE_RECORD: ServiceRecord = ServiceRecord {
    handle: AUDIO_SOURCE_HANDLE,
    attributes: &SOURCE_ATTRIBUTES,
};

/// The default Audio Sink service record.
pub static AUDIO_SINK_RECORD: ServiceRecord = ServiceRecord {
    handle: AUDIO_SINK_HANDLE,
    attributes: &SINK_ATTRIBUTES,
};

/// Both default A2DP service records, suitable for a device that implements
/// both roles.
pub static A2DP_RECORDS: [ServiceRecord; 2] = [
    ServiceRecord {
        handle: AUDIO_SOURCE_HANDLE,
        attributes: &SOURCE_ATTRIBUTES,
    },
    ServiceRecord {
        handle: AUDIO_SINK_HANDLE,
        attributes: &SINK_ATTRIBUTES,
    },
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
    /// Returns whether the record is usable for `is_source`.
    pub const fn usable_for(&self, is_source: bool) -> bool {
        let has_role = if is_source { self.sink } else { self.source };
        has_role && self.avdtp_psm == AVDTP_PSM
    }
}

/// Parses an attribute list returned by SDP discovery.
///
/// The function accepts records that contain the A2DP profile and returns the
/// information needed to validate a peer. A missing AVDTP protocol descriptor
/// or an A2DP PSM other than `0x0019` is rejected with [`Error::NotFound`]; a
/// structurally malformed record is rejected with [`Error::Malformed`].
pub fn parse_record(attributes: AttributeList<'_>) -> Result<RecordInfo, Error> {
    let classes = attributes
        .get(SERVICE_CLASS_ID_LIST)
        .and_then(|element| element.sequence())
        .ok_or(Error::Malformed(
            crate::avdtp::signal::ProtocolError::BadPayloadFormat,
        ))?;

    let mut info = RecordInfo::default();
    for class in classes {
        let Some(uuid) = class.as_uuid() else {
            return Err(Error::Malformed(
                crate::avdtp::signal::ProtocolError::BadPayloadFormat,
            ));
        };
        if uuid.matches(well_known::A2DP_SOURCE) {
            info.source = true;
        } else if uuid.matches(well_known::A2DP_SINK) {
            info.sink = true;
        }
    }

    // The A2DP profile UUID normally appears in both the service class list and
    // the profile descriptor list, but some stacks (including Bumble) only put
    // it in the latter. The profile descriptor below is authoritative.
    let descriptors = attributes
        .get(BLUETOOTH_PROFILE_DESCRIPTOR_LIST)
        .and_then(|element| element.sequence())
        .ok_or(Error::NotFound)?;
    let mut has_profile = false;
    for descriptor in descriptors {
        let Some(mut fields) = descriptor.sequence() else {
            continue;
        };
        let Some(uuid) = fields.next().and_then(|field| field.as_uuid()) else {
            continue;
        };
        if uuid.matches(A2DP_PROFILE) {
            info.profile_version = fields
                .next()
                .and_then(|field| field.as_uint())
                .and_then(|version| u16::try_from(version).ok())
                .unwrap_or(0);
            has_profile = true;
        }
    }
    if !has_profile {
        return Err(Error::NotFound);
    }

    let protocols = attributes
        .get(PROTOCOL_DESCRIPTOR_LIST)
        .and_then(|element| element.sequence())
        .ok_or(Error::NotFound)?;
    let mut avdtp_psm = 0;
    for descriptor in protocols {
        let Some(mut fields) = descriptor.sequence() else {
            continue;
        };
        let Some(uuid) = fields.next().and_then(|field| field.as_uuid()) else {
            continue;
        };
        if uuid.matches(well_known::L2CAP) {
            avdtp_psm = fields
                .next()
                .and_then(|field| field.as_uint())
                .and_then(|psm| u16::try_from(psm).ok())
                .unwrap_or(0);
        }
    }
    if avdtp_psm != AVDTP_PSM {
        return Err(Error::NotFound);
    }
    info.avdtp_psm = avdtp_psm;

    info.features = attributes
        .get(SUPPORTED_FEATURES)
        .and_then(|element| element.as_uint())
        .and_then(|features| u16::try_from(features).ok())
        .unwrap_or(0);
    Ok(info)
}

/// Inspects a static service record without re-encoding it.
///
/// This is primarily useful for tests and configuration validation. It applies
/// the same checks as [`parse_record`].
pub fn inspect_record(record: &ServiceRecord) -> Result<RecordInfo, Error> {
    let mut info = RecordInfo::default();
    let mut has_profile = false;

    for attribute in record.attributes {
        match attribute.id {
            SERVICE_CLASS_ID_LIST => {
                let Value::Sequence(class_ids) = attribute.value else {
                    return Err(Error::NotFound);
                };
                for class in class_ids {
                    let Value::Uuid(uuid) = class else {
                        return Err(Error::NotFound);
                    };
                    if uuid.matches(well_known::A2DP_SOURCE) {
                        info.source = true;
                    } else if uuid.matches(well_known::A2DP_SINK) {
                        info.sink = true;
                    }
                }
            }
            BLUETOOTH_PROFILE_DESCRIPTOR_LIST => {
                let Value::Sequence(descriptors) = attribute.value else {
                    continue;
                };
                for descriptor in descriptors {
                    let Value::Sequence(fields) = descriptor else {
                        continue;
                    };
                    let Some(Value::Uuid(uuid)) = fields.first() else {
                        continue;
                    };
                    if uuid.matches(A2DP_PROFILE) {
                        has_profile = true;
                        info.profile_version = fields
                            .get(1)
                            .and_then(|value| match value {
                                Value::Uint(version) => u16::try_from(*version).ok(),
                                Value::Uint16(version) => Some(*version),
                                _ => None,
                            })
                            .unwrap_or(0);
                    }
                }
            }
            PROTOCOL_DESCRIPTOR_LIST => {
                let Value::Sequence(descriptors) = attribute.value else {
                    continue;
                };
                for descriptor in descriptors {
                    let Value::Sequence(fields) = descriptor else {
                        continue;
                    };
                    let Some(Value::Uuid(uuid)) = fields.first() else {
                        continue;
                    };
                    if uuid.matches(well_known::L2CAP) {
                        info.avdtp_psm = fields
                            .get(1)
                            .and_then(|value| match value {
                                Value::Uint(psm) => u16::try_from(*psm).ok(),
                                Value::Uint16(psm) => Some(*psm),
                                _ => None,
                            })
                            .unwrap_or(0);
                    }
                }
            }
            SUPPORTED_FEATURES => match attribute.value {
                Value::Uint(features) => info.features = u16::try_from(features).unwrap_or(0),
                Value::Uint16(features) => info.features = features,
                _ => {}
            },
            _ => {}
        }
    }

    if !has_profile || info.avdtp_psm != AVDTP_PSM {
        return Err(Error::NotFound);
    }
    Ok(info)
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

    #[test]
    fn avdtp_psm_uses_a_fixed_16_bit_encoding() {
        let mut bytes = [0u8; 8];
        let len = L2CAP_PROTOCOL[1].encode(&mut bytes).unwrap();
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
            assert_eq!(info.avdtp_psm, AVDTP_PSM);
            assert!(info.usable_for(!source));
        }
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
}
