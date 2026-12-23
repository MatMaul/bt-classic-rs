//! HFP service records and client-side discovery.
//!
//! Both roles advertise the Hands-Free profile UUID (`0x111E`) in
//! `BluetoothProfileDescriptorList`. A Hands-Free unit uses the Hands-Free
//! service class (`0x111E`); an Audio Gateway uses the Hands-Free Audio Gateway
//! service class (`0x111F`). Both records carry the RFCOMM server channel and a
//! `SupportedFeatures` (`0x0311`) attribute.
//!
//! The baseline profile version is 1.5 (`0x0105`). A configuration that enables
//! mSBC advertises 1.6 (`0x0106`) and the codec-negotiation feature bit.

use bt_classic_core::{
    AttributeList, Event, L2capEvent, SdpEvent, sdp::Discovery as CoreDiscovery,
    sdp::DiscoveryError, sdp::RecordView,
};
use bt_core::{Uuid, well_known};

pub use bt_classic_core::{
    sdp::Attribute, sdp::BLUETOOTH_PROFILE_DESCRIPTOR_LIST, sdp::BROWSE_GROUP_LIST,
    sdp::PROTOCOL_DESCRIPTOR_LIST, sdp::SERVICE_CLASS_ID_LIST, sdp::SERVICE_NAME,
    sdp::SERVICE_RECORD_HANDLE, sdp::SUPPORTED_FEATURES, sdp::Service, sdp::ServiceRecord,
    sdp::Value,
};
pub use bt_classic_rfcomm::ServerChannel;
pub use bt_classic_rfcomm::sdp::{l2cap_protocol, rfcomm_protocol};
pub use bt_core::well_known as sdp_well_known;

use super::HfpRole;
use crate::error::Error;

/// The Hands-Free profile UUID.
pub const HFP_PROFILE: Uuid = well_known::HANDS_FREE;

/// The Hands-Free Audio Gateway service class UUID.
pub const HFP_AUDIO_GATEWAY: Uuid = well_known::HANDS_FREE_AUDIO_GATEWAY;

/// The Hands-Free profile version advertised for narrowband speech.
pub const HFP_VERSION_CVSD: u16 = 0x0105;

/// HFP 0.96, which predates the `AT+BRSF` feature exchange.
///
/// A 0.96 Audio Gateway carries its feature bits in the SDP record only, so
/// the Hands-Free unit skips `AT+BRSF` when this version is advertised. A
/// missing version does not imply 0.96: some records use the Audio Gateway
/// service UUID in their profile descriptor list, and a gateway that rejects
/// `AT+BRSF` falls back to the SDP features instead of failing the SLC.
pub const HFP_VERSION_0_96: u16 = 0x0096;

/// The Hands-Free profile version advertised when wideband speech is enabled.
pub const HFP_VERSION_WIDEBAND: u16 = 0x0106;

/// Record handle of the Hands-Free service record.
pub const HANDS_FREE_HANDLE: u32 = bt_classic_core::HFP_HANDLE_RANGE.0;

/// Record handle of the Audio Gateway service record.
pub const AUDIO_GATEWAY_HANDLE: u32 = bt_classic_core::HFP_HANDLE_RANGE.0 + 1;

/// Builds a Hands-Free service record.
///
/// `features` is the HF feature mask and `version` the advertised profile
/// version. The macro expands to a [`ServiceRecord`] value and can be used in
/// a `static` initializer. Pass `name: b"..."` to override the default
/// service name.
#[macro_export]
macro_rules! hfp_hands_free_record {
    (name: $name:expr, $server_channel:expr, $features:expr, $version:expr $(,)?) => {
        $crate::__hfp_hands_free_record!($name, $server_channel, $features, $version)
    };
    ($server_channel:expr, $features:expr, $version:expr $(,)?) => {
        $crate::__hfp_hands_free_record!(b"Hands-Free", $server_channel, $features, $version)
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __hfp_hands_free_record {
    ($name:expr, $server_channel:expr, $features:expr, $version:expr) => {{
        const CHANNEL: u8 = $server_channel;
        const _: () = assert!(
            CHANNEL >= 1 && CHANNEL <= 30,
            "RFCOMM server channel must be between 1 and 30"
        );
        $crate::sdp_record_value! {
            handle: $crate::sdp::HANDS_FREE_HANDLE,
            classes: [$crate::sdp::sdp_well_known::HANDS_FREE],
            protocols: [
                $crate::sdp::l2cap_protocol(),
                $crate::sdp::rfcomm_protocol($crate::sdp::ServerChannel::new(CHANNEL).unwrap()),
            ],
            profile: [
                $crate::sdp::HFP_PROFILE,
                $crate::sdp::Value::Uint16($version),
            ],
            name: $name,
            attributes: [
                (
                    $crate::sdp::SUPPORTED_FEATURES,
                    $crate::sdp::Value::Uint16($features),
                ),
            ],
        }
    }};
}

/// Builds an Audio Gateway service record.
///
/// `features` is the AG feature mask and `version` the advertised profile
/// version. The macro expands to a [`ServiceRecord`] value and can be used in
/// a `static` initializer. Pass `name: b"..."` to override the default
/// service name.
#[macro_export]
macro_rules! hfp_audio_gateway_record {
    (name: $name:expr, $server_channel:expr, $features:expr, $version:expr $(,)?) => {
        $crate::__hfp_audio_gateway_record!($name, $server_channel, $features, $version)
    };
    ($server_channel:expr, $features:expr, $version:expr $(,)?) => {
        $crate::__hfp_audio_gateway_record!(
            b"Hands-Free Audio Gateway",
            $server_channel,
            $features,
            $version
        )
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __hfp_audio_gateway_record {
    ($name:expr, $server_channel:expr, $features:expr, $version:expr) => {{
        const CHANNEL: u8 = $server_channel;
        const _: () = assert!(
            CHANNEL >= 1 && CHANNEL <= 30,
            "RFCOMM server channel must be between 1 and 30"
        );
        $crate::sdp_record_value! {
            handle: $crate::sdp::AUDIO_GATEWAY_HANDLE,
            classes: [$crate::sdp::sdp_well_known::HANDS_FREE_AUDIO_GATEWAY],
            protocols: [
                $crate::sdp::l2cap_protocol(),
                $crate::sdp::rfcomm_protocol($crate::sdp::ServerChannel::new(CHANNEL).unwrap()),
            ],
            profile: [
                $crate::sdp::HFP_PROFILE,
                $crate::sdp::Value::Uint16($version),
            ],
            name: $name,
            attributes: [
                (
                    $crate::sdp::SUPPORTED_FEATURES,
                    $crate::sdp::Value::Uint16($features),
                ),
            ],
        }
    }};
}

/// Builds the Hands-Free and Audio Gateway records for one channel.
/// Builds both HFP service records.
#[macro_export]
macro_rules! hfp_records {
    ($server_channel:expr, $hf_features:expr, $ag_features:expr, $version:expr) => {{
        static RECORDS: [$crate::ServiceRecord; 2] = [
            $crate::hfp_hands_free_record!($server_channel, $hf_features, $version),
            $crate::hfp_audio_gateway_record!($server_channel, $ag_features, $version),
        ];
        &RECORDS
    }};
}

/// A validated summary of an HFP service record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct RecordInfo {
    /// The record advertises the Hands-Free service class.
    pub hands_free: bool,
    /// The record advertises the Hands-Free Audio Gateway service class.
    pub audio_gateway: bool,
    /// The RFCOMM server channel, when present.
    pub server_channel: Option<ServerChannel>,
    /// The Hands-Free profile version (1.5 is `0x0105`).
    pub profile_version: u16,
    /// The `SupportedFeatures` mask.
    pub features: u32,
}

impl RecordInfo {
    /// Returns whether the record can be used by a Hands-Free unit.
    #[must_use]
    pub const fn usable_for_hands_free(&self) -> bool {
        self.audio_gateway && self.server_channel.is_some()
    }

    /// Returns whether the record can be used by an Audio Gateway.
    #[must_use]
    pub const fn usable_for_audio_gateway(&self) -> bool {
        self.hands_free && self.server_channel.is_some()
    }
}

/// Parses a decoded HFP attribute list.
pub fn parse_record(attributes: AttributeList<'_>) -> Result<RecordInfo, Error> {
    let view = RecordView::new(attributes);
    let mut info = RecordInfo::default();

    for uuid in view.classes() {
        info.hands_free |= uuid.matches(well_known::HANDS_FREE);
        info.audio_gateway |= uuid.matches(well_known::HANDS_FREE_AUDIO_GATEWAY);
    }

    info.server_channel = view.rfcomm_channel().and_then(ServerChannel::new);
    info.features = view.uint32(SUPPORTED_FEATURES).unwrap_or(0);
    info.profile_version = view.profile_version(HFP_PROFILE).unwrap_or(0);

    if info.server_channel.is_none() {
        return Err(Error::NotFound);
    }
    Ok(info)
}

/// The profile's specialization of the shared SDP discovery machine.
pub(crate) type Discovery = CoreDiscovery<RecordInfo>;

pub(crate) use bt_classic_core::sdp::DiscoveryAction as SdpAction;

/// Creates an idle Hands-Free-side discovery.
#[must_use]
pub(crate) const fn discovery() -> Discovery {
    Discovery::new(
        well_known::HANDS_FREE_AUDIO_GATEWAY,
        bt_classic_core::sdp_discovery_attributes![],
    )
}

/// Creates an idle Audio-Gateway-side discovery (the peer's Hands-Free record).
#[must_use]
pub(crate) const fn discovery_for_audio_gateway() -> Discovery {
    Discovery::new(
        well_known::HANDS_FREE,
        bt_classic_core::sdp_discovery_attributes![],
    )
}

/// Feeds one core event to `discovery`.
pub(crate) fn handle_input(
    discovery: &mut Discovery,
    event: &Event<'_>,
    role: HfpRole,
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
            L2capEvent::Closed {
                handle,
                cid,
                psm,
                direction,
                ..
            } => {
                discovery.on_channel_closed(handle, cid, psm, direction)?;
                Ok(None)
            }
            _ => Ok(None),
        };
    }
    let Some(sdp) = event.sdp() else {
        return Ok(None);
    };
    let handle = match sdp {
        SdpEvent::ServiceRecord { handle, .. }
        | SdpEvent::Complete { handle, .. }
        | SdpEvent::More { handle }
        | SdpEvent::Error { handle, .. } => handle,
    };
    if !discovery.owns_transaction(handle) {
        return Ok(None);
    }
    match sdp {
        SdpEvent::ServiceRecord { attributes, .. } => {
            let usable = match role {
                HfpRole::HandsFree => RecordInfo::usable_for_hands_free,
                HfpRole::AudioGateway => RecordInfo::usable_for_audio_gateway,
            };
            discovery.on_record(
                parse_record(attributes)
                    .map(|info| usable(&info).then_some(info))
                    .map_err(|_| DiscoveryError::NotFound),
            );
            Ok(None)
        }
        SdpEvent::Complete { handle, .. } => {
            discovery.on_complete(handle).map(Some).map_err(Error::from)
        }
        SdpEvent::More { handle } => {
            discovery.on_more(handle);
            Ok(None)
        }
        SdpEvent::Error { handle, error } => Err(Error::from(discovery.on_error(handle, error))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_classic_core::{sdp::Attribute, sdp::ServiceRecord, sdp::Value};
    use bt_classic_rfcomm::sdp::server_channel_from_protocols;

    #[test]
    fn records_have_the_expected_shape() {
        static HF_RECORDS: [ServiceRecord; 1] = [crate::hfp_hands_free_record!(7, 0x00a3, 0x0106)];
        static AG_RECORDS: [ServiceRecord; 1] =
            [crate::hfp_audio_gateway_record!(7, 0x0aa9, 0x0106)];
        let hands_free = &HF_RECORDS[0];
        let gateway = &AG_RECORDS[0];

        assert_eq!(hands_free.handle, HANDS_FREE_HANDLE);
        assert_eq!(gateway.handle, AUDIO_GATEWAY_HANDLE);
        assert_eq!(
            hands_free.attribute(SUPPORTED_FEATURES),
            Some(&Attribute {
                id: SUPPORTED_FEATURES,
                value: Value::Uint16(0x00a3),
            })
        );
        assert!(
            hands_free
                .service_class_ids()
                .any(|uuid| uuid.matches(well_known::HANDS_FREE))
        );
        assert!(
            gateway
                .service_class_ids()
                .any(|uuid| uuid.matches(well_known::HANDS_FREE_AUDIO_GATEWAY))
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
