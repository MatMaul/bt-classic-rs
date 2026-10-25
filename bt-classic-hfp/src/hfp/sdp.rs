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

use heapless::Deque;

use bt_classic_core::{
    AttributeList, AttributeRange, ChannelDirection, ConnHandle, Uuid,
    sdp::{SDP_PSM, well_known},
};
use bt_classic_rfcomm::sdp::server_channel_from_protocols;

pub use bt_classic_core::sdp::{
    Attribute, BLUETOOTH_PROFILE_DESCRIPTOR_LIST, BROWSE_GROUP_LIST, PROTOCOL_DESCRIPTOR_LIST,
    SERVICE_CLASS_ID_LIST, SERVICE_RECORD_HANDLE, ServiceRecord, Value,
    well_known as sdp_well_known,
};
pub use bt_classic_rfcomm::sdp::{l2cap_protocol, rfcomm_protocol};

use super::HfpInput;
use crate::error::Error;

/// The Hands-Free profile UUID.
pub const HFP_PROFILE: Uuid = well_known::HANDS_FREE;

/// The Hands-Free Audio Gateway service class UUID.
pub const HFP_AUDIO_GATEWAY: Uuid = well_known::HANDS_FREE_AUDIO_GATEWAY;

/// The `SupportedFeatures` attribute ID.
pub const SUPPORTED_FEATURES: u16 = 0x0311;

/// The `ServiceName` attribute ID (base language offset zero).
pub const SERVICE_NAME: u16 = 0x0100;

/// The Hands-Free profile version advertised for narrowband speech.
pub const HFP_VERSION_CVSD: u16 = 0x0105;

/// The Hands-Free profile version advertised when wideband speech is enabled.
pub const HFP_VERSION_WIDEBAND: u16 = 0x0106;

/// Record handle of the Hands-Free service record.
pub const HANDS_FREE_HANDLE: u32 = bt_classic_core::HFP_HANDLE_RANGE.0;

/// Record handle of the Audio Gateway service record.
pub const AUDIO_GATEWAY_HANDLE: u32 = bt_classic_core::HFP_HANDLE_RANGE.0 + 1;

/// Builds a Hands-Free service record.
///
/// `features` is the HF feature mask and `version` the advertised profile
/// version. The macro expands to a `&'static [ServiceRecord; 1]` and can be
/// used in a `static` initializer.
#[macro_export]
macro_rules! hfp_hands_free_record {
    ($server_channel:expr, $features:expr, $version:expr) => {{
        const CHANNEL: u8 = $server_channel;
        const FEATURES: u16 = $features;
        const VERSION: u16 = $version;
        const _: () = assert!(
            CHANNEL >= 1 && CHANNEL <= 30,
            "RFCOMM server channel must be between 1 and 30"
        );
        static L2CAP: [$crate::hfp::sdp::Value<'static>; 2] = $crate::hfp::sdp::l2cap_protocol();
        static RFCOMM: [$crate::hfp::sdp::Value<'static>; 2] =
            $crate::hfp::sdp::rfcomm_protocol(CHANNEL);
        static PROTOCOLS: [$crate::hfp::sdp::Value<'static>; 2] = [
            $crate::hfp::sdp::Value::Sequence(&L2CAP),
            $crate::hfp::sdp::Value::Sequence(&RFCOMM),
        ];
        static CLASS_IDS: [$crate::hfp::sdp::Value<'static>; 1] = [$crate::hfp::sdp::Value::Uuid(
            $crate::hfp::sdp::sdp_well_known::HANDS_FREE,
        )];
        static PROFILE: [$crate::hfp::sdp::Value<'static>; 2] = [
            $crate::hfp::sdp::Value::Uuid($crate::hfp::sdp::HFP_PROFILE),
            $crate::hfp::sdp::Value::Uint16(VERSION),
        ];
        static PROFILES: [$crate::hfp::sdp::Value<'static>; 1] =
            [$crate::hfp::sdp::Value::Sequence(&PROFILE)];
        static BROWSE: [$crate::hfp::sdp::Value<'static>; 1] = [$crate::hfp::sdp::Value::Uuid(
            $crate::hfp::sdp::sdp_well_known::PUBLIC_BROWSE_GROUP,
        )];
        static ATTRIBUTES: [$crate::hfp::sdp::Attribute; 7] = [
            $crate::hfp::sdp::Attribute {
                id: $crate::hfp::sdp::SERVICE_RECORD_HANDLE,
                value: $crate::hfp::sdp::Value::Uint($crate::hfp::sdp::HANDS_FREE_HANDLE as u64),
            },
            $crate::hfp::sdp::Attribute {
                id: $crate::hfp::sdp::SERVICE_CLASS_ID_LIST,
                value: $crate::hfp::sdp::Value::Sequence(&CLASS_IDS),
            },
            $crate::hfp::sdp::Attribute {
                id: $crate::hfp::sdp::PROTOCOL_DESCRIPTOR_LIST,
                value: $crate::hfp::sdp::Value::Sequence(&PROTOCOLS),
            },
            $crate::hfp::sdp::Attribute {
                id: $crate::hfp::sdp::BROWSE_GROUP_LIST,
                value: $crate::hfp::sdp::Value::Sequence(&BROWSE),
            },
            $crate::hfp::sdp::Attribute {
                id: $crate::hfp::sdp::BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
                value: $crate::hfp::sdp::Value::Sequence(&PROFILES),
            },
            $crate::hfp::sdp::Attribute {
                id: $crate::hfp::sdp::SERVICE_NAME,
                value: $crate::hfp::sdp::Value::Text(b"Hands-Free"),
            },
            $crate::hfp::sdp::Attribute {
                id: $crate::hfp::sdp::SUPPORTED_FEATURES,
                value: $crate::hfp::sdp::Value::Uint16(FEATURES),
            },
        ];
        static RECORDS: [$crate::hfp::sdp::ServiceRecord; 1] = [$crate::hfp::sdp::ServiceRecord {
            handle: $crate::hfp::sdp::HANDS_FREE_HANDLE,
            attributes: &ATTRIBUTES,
        }];
        &RECORDS
    }};
}

/// Builds an Audio Gateway service record.
///
/// `features` is the AG feature mask and `version` the advertised profile
/// version. The macro expands to a `&'static [ServiceRecord; 1]` and can be
/// used in a `static` initializer.
#[macro_export]
macro_rules! hfp_audio_gateway_record {
    ($server_channel:expr, $features:expr, $version:expr) => {{
        const CHANNEL: u8 = $server_channel;
        const FEATURES: u16 = $features;
        const VERSION: u16 = $version;
        const _: () = assert!(
            CHANNEL >= 1 && CHANNEL <= 30,
            "RFCOMM server channel must be between 1 and 30"
        );
        static L2CAP: [$crate::hfp::sdp::Value<'static>; 2] = $crate::hfp::sdp::l2cap_protocol();
        static RFCOMM: [$crate::hfp::sdp::Value<'static>; 2] =
            $crate::hfp::sdp::rfcomm_protocol(CHANNEL);
        static PROTOCOLS: [$crate::hfp::sdp::Value<'static>; 2] = [
            $crate::hfp::sdp::Value::Sequence(&L2CAP),
            $crate::hfp::sdp::Value::Sequence(&RFCOMM),
        ];
        static CLASS_IDS: [$crate::hfp::sdp::Value<'static>; 1] = [$crate::hfp::sdp::Value::Uuid(
            $crate::hfp::sdp::sdp_well_known::HANDS_FREE_AUDIO_GATEWAY,
        )];
        static PROFILE: [$crate::hfp::sdp::Value<'static>; 2] = [
            $crate::hfp::sdp::Value::Uuid($crate::hfp::sdp::HFP_PROFILE),
            $crate::hfp::sdp::Value::Uint16(VERSION),
        ];
        static PROFILES: [$crate::hfp::sdp::Value<'static>; 1] =
            [$crate::hfp::sdp::Value::Sequence(&PROFILE)];
        static BROWSE: [$crate::hfp::sdp::Value<'static>; 1] = [$crate::hfp::sdp::Value::Uuid(
            $crate::hfp::sdp::sdp_well_known::PUBLIC_BROWSE_GROUP,
        )];
        static ATTRIBUTES: [$crate::hfp::sdp::Attribute; 7] = [
            $crate::hfp::sdp::Attribute {
                id: $crate::hfp::sdp::SERVICE_RECORD_HANDLE,
                value: $crate::hfp::sdp::Value::Uint($crate::hfp::sdp::AUDIO_GATEWAY_HANDLE as u64),
            },
            $crate::hfp::sdp::Attribute {
                id: $crate::hfp::sdp::SERVICE_CLASS_ID_LIST,
                value: $crate::hfp::sdp::Value::Sequence(&CLASS_IDS),
            },
            $crate::hfp::sdp::Attribute {
                id: $crate::hfp::sdp::PROTOCOL_DESCRIPTOR_LIST,
                value: $crate::hfp::sdp::Value::Sequence(&PROTOCOLS),
            },
            $crate::hfp::sdp::Attribute {
                id: $crate::hfp::sdp::BROWSE_GROUP_LIST,
                value: $crate::hfp::sdp::Value::Sequence(&BROWSE),
            },
            $crate::hfp::sdp::Attribute {
                id: $crate::hfp::sdp::BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
                value: $crate::hfp::sdp::Value::Sequence(&PROFILES),
            },
            $crate::hfp::sdp::Attribute {
                id: $crate::hfp::sdp::SERVICE_NAME,
                value: $crate::hfp::sdp::Value::Text(b"Hands-Free Audio Gateway"),
            },
            $crate::hfp::sdp::Attribute {
                id: $crate::hfp::sdp::SUPPORTED_FEATURES,
                value: $crate::hfp::sdp::Value::Uint16(FEATURES),
            },
        ];
        static RECORDS: [$crate::hfp::sdp::ServiceRecord; 1] = [$crate::hfp::sdp::ServiceRecord {
            handle: $crate::hfp::sdp::AUDIO_GATEWAY_HANDLE,
            attributes: &ATTRIBUTES,
        }];
        &RECORDS
    }};
}

/// Builds both HFP service records.
#[macro_export]
macro_rules! hfp_records {
    ($server_channel:expr, $hf_features:expr, $ag_features:expr, $version:expr) => {{
        static HANDS_FREE_RECORDS: [$crate::hfp::sdp::ServiceRecord; 1] =
            *$crate::hfp_hands_free_record!($server_channel, $hf_features, $version);
        static GATEWAY_RECORDS: [$crate::hfp::sdp::ServiceRecord; 1] =
            *$crate::hfp_audio_gateway_record!($server_channel, $ag_features, $version);
        static RECORDS: [$crate::hfp::sdp::ServiceRecord; 2] =
            [HANDS_FREE_RECORDS[0], GATEWAY_RECORDS[0]];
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
    pub server_channel: Option<u8>,
    /// The Hands-Free profile version (1.5 is `0x0105`).
    pub profile_version: u16,
    /// The `SupportedFeatures` mask.
    pub features: u32,
}

impl RecordInfo {
    /// Returns whether the record can be used by a Hands-Free unit.
    pub const fn usable_for_hands_free(&self) -> bool {
        self.audio_gateway && self.server_channel.is_some()
    }
}

/// Parses a decoded HFP attribute list.
pub fn parse_record(attributes: AttributeList<'_>) -> Result<RecordInfo, Error> {
    let mut info = RecordInfo::default();

    if let Some(element) = attributes.get(SERVICE_CLASS_ID_LIST) {
        if let Some(classes) = element.sequence() {
            for class in classes {
                if let Some(uuid) = class.as_uuid() {
                    info.hands_free |= uuid.matches(well_known::HANDS_FREE);
                    info.audio_gateway |= uuid.matches(well_known::HANDS_FREE_AUDIO_GATEWAY);
                }
            }
        }
    }

    info.server_channel = attributes
        .get(PROTOCOL_DESCRIPTOR_LIST)
        .and_then(server_channel_from_protocols);

    if let Some(element) = attributes.get(SUPPORTED_FEATURES) {
        info.features = element.as_uint().map(|value| value as u32).unwrap_or(0);
    }

    if let Some(element) = attributes.get(BLUETOOTH_PROFILE_DESCRIPTOR_LIST) {
        if let Some(profiles) = element.sequence() {
            for profile in profiles {
                let Some(mut fields) = profile.sequence() else {
                    continue;
                };
                let Some(uuid) = fields.next().and_then(|value| value.as_uuid()) else {
                    continue;
                };
                if uuid.matches(HFP_PROFILE) {
                    info.profile_version =
                        fields.next().and_then(|value| value.as_uint()).unwrap_or(0) as u16;
                }
            }
        }
    }

    if info.server_channel.is_none() {
        return Err(Error::NotFound);
    }
    Ok(info)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SdpAction {
    Connect(ConnHandle),
    Search(ConnHandle),
    Continue(ConnHandle),
    Disconnect(ConnHandle),
}

const MAX_SDP_ACTIONS: usize = 4;

static DISCOVERY_PATTERN: [Uuid; 1] = [well_known::HANDS_FREE_AUDIO_GATEWAY];

static DISCOVERY_ATTRIBUTES: [AttributeRange; 4] = [
    AttributeRange::single(SERVICE_CLASS_ID_LIST),
    AttributeRange::single(PROTOCOL_DESCRIPTOR_LIST),
    AttributeRange::single(BLUETOOTH_PROFILE_DESCRIPTOR_LIST),
    AttributeRange::single(SUPPORTED_FEATURES),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    Connecting,
    Searching,
}

/// The Hands-Free-side SDP discovery state machine.
pub(crate) struct Discovery {
    phase: Phase,
    cid: Option<bt_classic_core::ChannelId>,
    info: Option<RecordInfo>,
    error: Option<Error>,
    pending: Deque<SdpAction, MAX_SDP_ACTIONS>,
}

impl Discovery {
    pub(crate) const fn new() -> Self {
        Self {
            phase: Phase::Idle,
            cid: None,
            info: None,
            error: None,
            pending: Deque::new(),
        }
    }

    pub(crate) fn start(&mut self, handle: ConnHandle) -> Result<(), Error> {
        if self.phase != Phase::Idle {
            return Err(Error::UnexpectedState);
        }
        self.phase = Phase::Connecting;
        self.cid = None;
        self.info = None;
        self.error = None;
        self.pending.clear();
        self.pending
            .push_back(SdpAction::Connect(handle))
            .map_err(|_| Error::NoResources)
    }

    pub(crate) const fn is_active(&self) -> bool {
        !matches!(self.phase, Phase::Idle)
    }

    pub(crate) const fn cid(&self) -> Option<bt_classic_core::ChannelId> {
        self.cid
    }

    pub(crate) fn abort(&mut self, handle: ConnHandle) {
        if self.is_active() {
            self.phase = Phase::Idle;
            self.cid = None;
            let _ = self.pending.push_back(SdpAction::Disconnect(handle));
        }
    }

    pub(crate) fn reset(&mut self) {
        self.phase = Phase::Idle;
        self.cid = None;
        self.info = None;
        self.error = None;
        self.pending.clear();
    }

    pub(crate) fn handle_input(
        &mut self,
        input: HfpInput<'_>,
    ) -> Result<Option<RecordInfo>, Error> {
        match input {
            HfpInput::L2capChannelOpened {
                handle,
                cid,
                psm,
                direction: ChannelDirection::Outbound,
                ..
            } if psm == SDP_PSM => {
                if self.is_active() {
                    self.cid = Some(cid);
                    if self.phase == Phase::Connecting {
                        self.phase = Phase::Searching;
                        let _ = self.pending.push_back(SdpAction::Search(handle));
                    }
                }
                Ok(None)
            }
            HfpInput::L2capChannelClosed { cid, .. } if self.cid == Some(cid) => {
                self.cid = None;
                if self.is_active() {
                    self.phase = Phase::Idle;
                    return Err(Error::NotFound);
                }
                Ok(None)
            }
            HfpInput::SdpServiceRecord { attributes, .. } => {
                if !self.is_active() {
                    return Ok(None);
                }
                match parse_record(attributes) {
                    Ok(info) if info.usable_for_hands_free() => {
                        self.info = Some(info);
                    }
                    Ok(_) => {}
                    Err(error) => {
                        self.error = Some(error);
                    }
                }
                Ok(None)
            }
            HfpInput::SdpComplete { handle, .. } => {
                if !self.is_active() {
                    return Ok(None);
                }
                self.phase = Phase::Idle;
                self.cid = None;
                let _ = self.pending.push_back(SdpAction::Disconnect(handle));
                match self.info.take() {
                    Some(info) => Ok(Some(info)),
                    None => Err(self.error.take().unwrap_or(Error::NotFound)),
                }
            }
            HfpInput::SdpMore { handle } => {
                if self.is_active() {
                    let _ = self.pending.push_back(SdpAction::Continue(handle));
                }
                Ok(None)
            }
            HfpInput::SdpError { error, .. } => {
                if !self.is_active() {
                    return Ok(None);
                }
                self.phase = Phase::Idle;
                self.cid = None;
                Err(Error::Sdp(error))
            }
            _ => Ok(None),
        }
    }

    pub(crate) fn pop_action(&mut self) -> Option<SdpAction> {
        self.pending.pop_front()
    }

    pub(crate) fn pattern(&self) -> &'static [Uuid] {
        &DISCOVERY_PATTERN
    }

    pub(crate) fn attributes(&self) -> &'static [AttributeRange] {
        &DISCOVERY_ATTRIBUTES
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_classic_core::sdp::{Attribute, ServiceRecord, Value};

    #[test]
    fn records_have_the_expected_shape() {
        static HF_RECORDS: [ServiceRecord; 1] = *crate::hfp_hands_free_record!(7, 0x00a3, 0x0106);
        static AG_RECORDS: [ServiceRecord; 1] =
            *crate::hfp_audio_gateway_record!(7, 0x0aa9, 0x0106);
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
        assert_eq!(server_channel_from_protocols(element), Some(7));
    }
}
