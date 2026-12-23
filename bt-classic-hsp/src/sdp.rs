//! HSP service records and client-side discovery.
//!
//! Both HSP roles advertise the Headset profile UUID (`0x1108`) and version
//! 1.2 in `BluetoothProfileDescriptorList`. The Headset record uses the
//! Headset service class (`0x1108`); the Audio Gateway record uses the Headset
//! Audio Gateway service class (`0x1112`). Both include the RFCOMM server
//! channel and the `RemoteAudioVolumeControl` attribute (`0x0302`).

use bt_classic_core::{
    AttributeList, sdp::DiscoveryError, sdp::RecordView, sdp::SdpProbe, sdp::SdpProbeDescriptor,
};
use bt_core::{Uuid, well_known};

pub use bt_classic_core::{
    sdp::Attribute, sdp::BLUETOOTH_PROFILE_DESCRIPTOR_LIST, sdp::BROWSE_GROUP_LIST,
    sdp::PROTOCOL_DESCRIPTOR_LIST, sdp::SERVICE_CLASS_ID_LIST, sdp::SERVICE_NAME,
    sdp::SERVICE_RECORD_HANDLE, sdp::Service, sdp::ServiceRecord, sdp::Value,
};
pub use bt_classic_rfcomm::ServerChannel;
pub use bt_classic_rfcomm::sdp::{l2cap_protocol, rfcomm_protocol};
pub use bt_core::well_known as sdp_well_known;

use crate::error::Error;

/// The Headset profile UUID.
pub const HSP_PROFILE: Uuid = well_known::HEADSET;

/// The Headset profile version advertised by HSP 1.2.
pub const HSP_VERSION: u16 = 0x0102;

/// The `RemoteAudioVolumeControl` attribute ID.
pub const REMOTE_AUDIO_VOLUME_CONTROL: u16 = 0x0302;

/// Record handle of the Headset service record.
pub const HEADSET_HANDLE: u32 = bt_classic_core::HSP_HANDLE_RANGE.0;

/// Record handle of the Audio Gateway service record.
pub const AUDIO_GATEWAY_HANDLE: u32 = bt_classic_core::HSP_HANDLE_RANGE.0 + 1;

/// Builds a Headset service record for `server_channel`.
///
/// The macro expands to a [`ServiceRecord`] value and can be used in a
/// `static` initializer. It includes the `RemoteAudioVolumeControl` attribute.
/// Pass `name: b"..."` to override the default service name.
#[macro_export]
macro_rules! hsp_headset_record {
    (name: $name:expr, $server_channel:expr $(,)?) => {
        $crate::__hsp_headset_record!($name, $server_channel)
    };
    ($server_channel:expr $(,)?) => {
        $crate::__hsp_headset_record!(b"Headset", $server_channel)
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __hsp_headset_record {
    ($name:expr, $server_channel:expr) => {{
        const CHANNEL: u8 = $server_channel;
        const _: () = assert!(
            CHANNEL >= 1 && CHANNEL <= 30,
            "RFCOMM server channel must be between 1 and 30"
        );
        $crate::sdp_record_value! {
            handle: $crate::sdp::HEADSET_HANDLE,
            classes: [$crate::sdp::sdp_well_known::HEADSET],
            protocols: [
                $crate::sdp::l2cap_protocol(),
                $crate::sdp::rfcomm_protocol($crate::sdp::ServerChannel::new(CHANNEL).unwrap()),
            ],
            profile: [
                $crate::sdp::HSP_PROFILE,
                $crate::sdp::Value::Uint16($crate::sdp::HSP_VERSION),
            ],
            name: $name,
            attributes: [
                (
                    $crate::sdp::REMOTE_AUDIO_VOLUME_CONTROL,
                    $crate::sdp::Value::Bool(true),
                ),
            ],
        }
    }};
}

/// Builds an Audio Gateway service record for `server_channel`.
///
/// The macro expands to a [`ServiceRecord`] value and can be used in a
/// `static` initializer. It includes the `RemoteAudioVolumeControl` attribute.
/// Pass `name: b"..."` to override the default service name.
#[macro_export]
macro_rules! hsp_audio_gateway_record {
    (name: $name:expr, $server_channel:expr $(,)?) => {
        $crate::__hsp_audio_gateway_record!($name, $server_channel)
    };
    ($server_channel:expr $(,)?) => {
        $crate::__hsp_audio_gateway_record!(b"Headset Audio Gateway", $server_channel)
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __hsp_audio_gateway_record {
    ($name:expr, $server_channel:expr) => {{
        const CHANNEL: u8 = $server_channel;
        const _: () = assert!(
            CHANNEL >= 1 && CHANNEL <= 30,
            "RFCOMM server channel must be between 1 and 30"
        );
        $crate::sdp_record_value! {
            handle: $crate::sdp::AUDIO_GATEWAY_HANDLE,
            classes: [$crate::sdp::sdp_well_known::HEADSET_AUDIO_GATEWAY],
            protocols: [
                $crate::sdp::l2cap_protocol(),
                $crate::sdp::rfcomm_protocol($crate::sdp::ServerChannel::new(CHANNEL).unwrap()),
            ],
            profile: [
                $crate::sdp::HSP_PROFILE,
                $crate::sdp::Value::Uint16($crate::sdp::HSP_VERSION),
            ],
            name: $name,
            attributes: [
                (
                    $crate::sdp::REMOTE_AUDIO_VOLUME_CONTROL,
                    $crate::sdp::Value::Bool(true),
                ),
            ],
        }
    }};
}

/// Builds both HSP service records for `server_channel`.
#[macro_export]
macro_rules! hsp_records {
    ($server_channel:expr) => {{
        static RECORDS: [$crate::ServiceRecord; 2] = [
            $crate::hsp_headset_record!($server_channel),
            $crate::hsp_audio_gateway_record!($server_channel),
        ];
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
    pub server_channel: Option<ServerChannel>,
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
    let view = RecordView::new(attributes);
    let mut info = RecordInfo::default();

    for uuid in view.classes() {
        info.headset |= uuid.matches(well_known::HEADSET);
        info.audio_gateway |= uuid.matches(well_known::HEADSET_AUDIO_GATEWAY);
    }

    info.server_channel = view.rfcomm_channel().and_then(ServerChannel::new);

    info.volume_control = view
        .attribute(REMOTE_AUDIO_VOLUME_CONTROL)
        .and_then(|element| {
            element
                .as_bool()
                .or_else(|| element.as_uint().map(|value| value != 0))
        })
        .unwrap_or(false);

    info.profile_version = view.profile_version(HSP_PROFILE).unwrap_or(0);

    if info.server_channel.is_none() {
        return Err(Error::NotFound);
    }
    Ok(info)
}

static DISCOVERY_ATTRIBUTES: &[bt_classic_core::sdp::AttributeRange] =
    bt_classic_core::sdp_discovery_attributes![bt_classic_core::sdp::AttributeRange::single(
        REMOTE_AUDIO_VOLUME_CONTROL
    )];

fn decode_headset(
    attributes: AttributeList<'_>,
    _context: &(),
) -> Result<Option<RecordInfo>, DiscoveryError> {
    parse_record(attributes)
        .map(|info| info.usable_for_headset().then_some(info))
        .map_err(|_| DiscoveryError::NotFound)
}

fn decode_audio_gateway(
    attributes: AttributeList<'_>,
    _context: &(),
) -> Result<Option<RecordInfo>, DiscoveryError> {
    parse_record(attributes)
        .map(|info| info.usable_for_audio_gateway().then_some(info))
        .map_err(|_| DiscoveryError::NotFound)
}

/// Declarative Headset client-side SDP probe descriptor.
pub(crate) const HEADSET_DESCRIPTOR: SdpProbeDescriptor<RecordInfo> = SdpProbeDescriptor::new(
    &[well_known::HEADSET_AUDIO_GATEWAY],
    DISCOVERY_ATTRIBUTES,
    672,
    decode_headset,
);

/// Declarative Audio Gateway client-side SDP probe descriptor.
pub(crate) const AUDIO_GATEWAY_DESCRIPTOR: SdpProbeDescriptor<RecordInfo> = SdpProbeDescriptor::new(
    &[well_known::HEADSET],
    DISCOVERY_ATTRIBUTES,
    672,
    decode_audio_gateway,
);

/// Creates an idle Headset-side discovery probe.
#[must_use]
pub(crate) const fn discovery() -> SdpProbe<RecordInfo> {
    SdpProbe::new(HEADSET_DESCRIPTOR)
}

/// Creates an idle Audio-Gateway-side discovery probe (the peer's Headset
/// record).
#[must_use]
pub(crate) const fn discovery_for_audio_gateway() -> SdpProbe<RecordInfo> {
    SdpProbe::new(AUDIO_GATEWAY_DESCRIPTOR)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_classic_core::{sdp::Attribute, sdp::ServiceRecord, sdp::Value};
    use bt_classic_rfcomm::sdp::server_channel_from_protocols;

    #[test]
    fn records_have_the_expected_shape() {
        static HEADSET_RECORDS: [ServiceRecord; 1] = [crate::hsp_headset_record!(7)];
        static GATEWAY_RECORDS: [ServiceRecord; 1] = [crate::hsp_audio_gateway_record!(7)];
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
        assert_eq!(
            server_channel_from_protocols(element),
            ServerChannel::new(7)
        );
    }
}
