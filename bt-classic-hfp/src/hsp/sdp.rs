//! HSP service records and client-side discovery.
//!
//! Both HSP roles advertise the Headset profile UUID (`0x1108`) and version
//! 1.2 in `BluetoothProfileDescriptorList`. The Headset record uses the
//! Headset service class (`0x1108`); the Audio Gateway record uses the Headset
//! Audio Gateway service class (`0x1112`). Both include the RFCOMM server
//! channel and the `RemoteAudioVolumeControl` attribute (`0x0302`).

use bt_classic_core::{
    AttributeList, AttributeRange, Event, L2capEvent, SdpEvent, Uuid,
    sdp::{
        Discovery as CoreDiscovery, DiscoveryError, profile_version, service_class_ids, well_known,
    },
};
use bt_classic_rfcomm::sdp::server_channel_from_protocols;

pub use bt_classic_core::sdp::{
    Attribute, BLUETOOTH_PROFILE_DESCRIPTOR_LIST, BROWSE_GROUP_LIST, PROTOCOL_DESCRIPTOR_LIST,
    SERVICE_CLASS_ID_LIST, SERVICE_RECORD_HANDLE, ServiceRecord, Value,
    well_known as sdp_well_known,
};
pub use bt_classic_rfcomm::sdp::{l2cap_protocol, rfcomm_protocol};

use super::HspRole;
use crate::error::Error;

/// The Headset profile UUID.
pub const HSP_PROFILE: Uuid = well_known::HEADSET;

/// The Headset profile version advertised by HSP 1.2.
pub const HSP_VERSION: u16 = 0x0102;

/// The `RemoteAudioVolumeControl` attribute ID.
pub const REMOTE_AUDIO_VOLUME_CONTROL: u16 = 0x0302;

/// The `ServiceName` attribute ID (base language offset zero).
pub const SERVICE_NAME: u16 = 0x0100;

/// Record handle of the Headset service record.
pub const HEADSET_HANDLE: u32 = bt_classic_core::HSP_HANDLE_RANGE.0;

/// Record handle of the Audio Gateway service record.
pub const AUDIO_GATEWAY_HANDLE: u32 = bt_classic_core::HSP_HANDLE_RANGE.0 + 1;

/// Builds a Headset service record for `server_channel`.
///
/// The macro expands to a `&'static [ServiceRecord; 1]` and can be used in a
/// `static` initializer. It includes the `RemoteAudioVolumeControl`
/// attribute.
#[macro_export]
macro_rules! hsp_headset_record {
    ($server_channel:expr) => {{
        const CHANNEL: u8 = $server_channel;
        const _: () = assert!(
            CHANNEL >= 1 && CHANNEL <= 30,
            "RFCOMM server channel must be between 1 and 30"
        );
        $crate::sdp_record! {
            handle: $crate::hsp::sdp::HEADSET_HANDLE,
            classes: [$crate::hsp::sdp::sdp_well_known::HEADSET],
            protocols: [
                $crate::hsp::sdp::l2cap_protocol(),
                $crate::hsp::sdp::rfcomm_protocol(CHANNEL),
            ],
            profile: [
                $crate::hsp::sdp::HSP_PROFILE,
                $crate::hsp::sdp::Value::Uint16($crate::hsp::sdp::HSP_VERSION),
            ],
            name: b"Headset",
            attributes: [
                (
                    $crate::hsp::sdp::REMOTE_AUDIO_VOLUME_CONTROL,
                    $crate::hsp::sdp::Value::Bool(true),
                ),
            ],
        }
    }};
}

/// Builds an Audio Gateway service record for `server_channel`.
///
/// The macro expands to a `&'static [ServiceRecord; 1]` and can be used in a
/// `static` initializer. It includes the `RemoteAudioVolumeControl`
/// attribute.
#[macro_export]
macro_rules! hsp_audio_gateway_record {
    ($server_channel:expr) => {{
        const CHANNEL: u8 = $server_channel;
        const _: () = assert!(
            CHANNEL >= 1 && CHANNEL <= 30,
            "RFCOMM server channel must be between 1 and 30"
        );
        $crate::sdp_record! {
            handle: $crate::hsp::sdp::AUDIO_GATEWAY_HANDLE,
            classes: [$crate::hsp::sdp::sdp_well_known::HEADSET_AUDIO_GATEWAY],
            protocols: [
                $crate::hsp::sdp::l2cap_protocol(),
                $crate::hsp::sdp::rfcomm_protocol(CHANNEL),
            ],
            profile: [
                $crate::hsp::sdp::HSP_PROFILE,
                $crate::hsp::sdp::Value::Uint16($crate::hsp::sdp::HSP_VERSION),
            ],
            name: b"Headset Audio Gateway",
            attributes: [
                (
                    $crate::hsp::sdp::REMOTE_AUDIO_VOLUME_CONTROL,
                    $crate::hsp::sdp::Value::Bool(true),
                ),
            ],
        }
    }};
}

/// Builds both HSP service records for `server_channel`.
#[macro_export]
macro_rules! hsp_records {
    ($server_channel:expr) => {{
        static HEADSET_RECORDS: [$crate::hsp::sdp::ServiceRecord; 1] =
            *$crate::hsp_headset_record!($server_channel);
        static GATEWAY_RECORDS: [$crate::hsp::sdp::ServiceRecord; 1] =
            *$crate::hsp_audio_gateway_record!($server_channel);
        static RECORDS: [$crate::hsp::sdp::ServiceRecord; 2] =
            [HEADSET_RECORDS[0], GATEWAY_RECORDS[0]];
        &RECORDS
    }};
}

/// A validated summary of an HSP service record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct RecordInfo {
    /// The record advertises the Headset service class.
    pub headset: bool,
    /// The record advertises the Headset Audio Gateway service class.
    pub audio_gateway: bool,
    /// The RFCOMM server channel, when present.
    pub server_channel: Option<u8>,
    /// The Headset profile version (1.2 is `0x0102`).
    pub profile_version: u16,
    /// The peer advertises `RemoteAudioVolumeControl`.
    pub volume_control: bool,
}

impl RecordInfo {
    /// Returns whether the record can be used by a Headset.
    #[must_use]
    pub const fn usable_for_headset(&self) -> bool {
        self.audio_gateway && self.server_channel.is_some()
    }

    /// Returns whether the record can be used by an Audio Gateway.
    #[must_use]
    pub const fn usable_for_audio_gateway(&self) -> bool {
        self.headset && self.server_channel.is_some()
    }
}

/// Parses a decoded HSP attribute list.
pub fn parse_record(attributes: AttributeList<'_>) -> Result<RecordInfo, Error> {
    let mut info = RecordInfo::default();

    for uuid in service_class_ids(attributes) {
        info.headset |= uuid.matches(well_known::HEADSET);
        info.audio_gateway |= uuid.matches(well_known::HEADSET_AUDIO_GATEWAY);
    }

    info.server_channel = attributes
        .get(PROTOCOL_DESCRIPTOR_LIST)
        .and_then(server_channel_from_protocols);

    if let Some(element) = attributes.get(REMOTE_AUDIO_VOLUME_CONTROL) {
        info.volume_control = element
            .as_bool()
            .or_else(|| element.as_uint().map(|value| value != 0))
            .unwrap_or(false);
    }

    info.profile_version = profile_version(attributes, HSP_PROFILE).unwrap_or(0);

    if info.server_channel.is_none() {
        return Err(Error::NotFound);
    }
    Ok(info)
}

/// The profile's specialization of the shared SDP discovery machine.
pub(crate) type Discovery = CoreDiscovery<RecordInfo>;

pub(crate) use bt_classic_core::sdp::DiscoveryAction as SdpAction;

static DISCOVERY_ATTRIBUTES: [AttributeRange; 4] = [
    AttributeRange::single(SERVICE_CLASS_ID_LIST),
    AttributeRange::single(PROTOCOL_DESCRIPTOR_LIST),
    AttributeRange::single(BLUETOOTH_PROFILE_DESCRIPTOR_LIST),
    AttributeRange::single(REMOTE_AUDIO_VOLUME_CONTROL),
];

/// Creates an idle Headset-side discovery.
#[must_use]
pub(crate) const fn discovery() -> Discovery {
    Discovery::new(well_known::HEADSET_AUDIO_GATEWAY, &DISCOVERY_ATTRIBUTES)
}

/// Creates an idle Audio-Gateway-side discovery (the peer's Headset record).
#[must_use]
pub(crate) const fn discovery_for_audio_gateway() -> Discovery {
    Discovery::new(well_known::HEADSET, &DISCOVERY_ATTRIBUTES)
}

/// Feeds one core event to `discovery`.
pub(crate) fn handle_input(
    discovery: &mut Discovery,
    event: &Event<'_>,
    role: HspRole,
) -> Result<Option<RecordInfo>, Error> {
    if let Some(l2cap) = event.l2cap() {
        return match l2cap {
            L2capEvent::Opened {
                handle,
                cid,
                psm,
                direction,
                ..
            } => {
                discovery.on_channel_opened(handle, cid, psm, direction);
                Ok(None)
            }
            L2capEvent::Closed { cid, .. } => {
                discovery.on_channel_closed(cid)?;
                Ok(None)
            }
            _ => Ok(None),
        };
    }
    let Some(sdp) = event.sdp() else {
        return Ok(None);
    };
    match sdp {
        SdpEvent::ServiceRecord { attributes, .. } => {
            let usable = match role {
                HspRole::Headset => RecordInfo::usable_for_headset,
                HspRole::AudioGateway => RecordInfo::usable_for_audio_gateway,
            };
            discovery.on_record(
                parse_record(attributes)
                    .map(|info| usable(&info).then_some(info))
                    .map_err(|_| DiscoveryError::NotFound),
            );
            Ok(None)
        }
        SdpEvent::Complete { handle, .. } => {
            if !discovery.is_active() {
                return Ok(None);
            }
            discovery.on_complete(handle).map(Some).map_err(Error::from)
        }
        SdpEvent::More { handle } => {
            discovery.on_more(handle);
            Ok(None)
        }
        SdpEvent::Error { handle, error } => {
            if !discovery.is_active() {
                return Ok(None);
            }
            Err(Error::from(discovery.on_error(handle, error)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_classic_core::sdp::{Attribute, ServiceRecord, Value};

    #[test]
    fn records_have_the_expected_shape() {
        static HEADSET_RECORDS: [ServiceRecord; 1] = *crate::hsp_headset_record!(7);
        static GATEWAY_RECORDS: [ServiceRecord; 1] = *crate::hsp_audio_gateway_record!(7);
        let headset = &HEADSET_RECORDS[0];
        let gateway = &GATEWAY_RECORDS[0];

        assert_eq!(headset.handle, HEADSET_HANDLE);
        assert_eq!(gateway.handle, AUDIO_GATEWAY_HANDLE);
        assert_eq!(
            headset.attribute(REMOTE_AUDIO_VOLUME_CONTROL),
            Some(&Attribute {
                id: REMOTE_AUDIO_VOLUME_CONTROL,
                value: Value::Bool(true),
            })
        );

        let mut encoded = [0u8; 256];
        let len = gateway.attributes[2].value.encode(&mut encoded).unwrap();
        let (element, _) = bt_classic_core::Element::decode(&encoded[..len]).unwrap();
        assert_eq!(server_channel_from_protocols(element), Some(7));
    }
}
