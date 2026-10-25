//! HSP service records and client-side discovery.
//!
//! Both HSP roles advertise the Headset profile UUID (`0x1108`) and version
//! 1.2 in `BluetoothProfileDescriptorList`. The Headset record uses the
//! Headset service class (`0x1108`); the Audio Gateway record uses the Headset
//! Audio Gateway service class (`0x1112`). Both include the RFCOMM server
//! channel and the `RemoteAudioVolumeControl` attribute (`0x0302`).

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

use super::HspInput;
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
        static L2CAP: [$crate::hsp::sdp::Value<'static>; 2] = $crate::hsp::sdp::l2cap_protocol();
        static RFCOMM: [$crate::hsp::sdp::Value<'static>; 2] =
            $crate::hsp::sdp::rfcomm_protocol(CHANNEL);
        static PROTOCOLS: [$crate::hsp::sdp::Value<'static>; 2] = [
            $crate::hsp::sdp::Value::Sequence(&L2CAP),
            $crate::hsp::sdp::Value::Sequence(&RFCOMM),
        ];
        static CLASS_IDS: [$crate::hsp::sdp::Value<'static>; 1] = [$crate::hsp::sdp::Value::Uuid(
            $crate::hsp::sdp::sdp_well_known::HEADSET,
        )];
        static PROFILE: [$crate::hsp::sdp::Value<'static>; 2] = [
            $crate::hsp::sdp::Value::Uuid($crate::hsp::sdp::HSP_PROFILE),
            $crate::hsp::sdp::Value::Uint16($crate::hsp::sdp::HSP_VERSION),
        ];
        static PROFILES: [$crate::hsp::sdp::Value<'static>; 1] =
            [$crate::hsp::sdp::Value::Sequence(&PROFILE)];
        static BROWSE: [$crate::hsp::sdp::Value<'static>; 1] = [$crate::hsp::sdp::Value::Uuid(
            $crate::hsp::sdp::sdp_well_known::PUBLIC_BROWSE_GROUP,
        )];
        static ATTRIBUTES: [$crate::hsp::sdp::Attribute; 7] = [
            $crate::hsp::sdp::Attribute {
                id: $crate::hsp::sdp::SERVICE_RECORD_HANDLE,
                value: $crate::hsp::sdp::Value::Uint($crate::hsp::sdp::HEADSET_HANDLE as u64),
            },
            $crate::hsp::sdp::Attribute {
                id: $crate::hsp::sdp::SERVICE_CLASS_ID_LIST,
                value: $crate::hsp::sdp::Value::Sequence(&CLASS_IDS),
            },
            $crate::hsp::sdp::Attribute {
                id: $crate::hsp::sdp::PROTOCOL_DESCRIPTOR_LIST,
                value: $crate::hsp::sdp::Value::Sequence(&PROTOCOLS),
            },
            $crate::hsp::sdp::Attribute {
                id: $crate::hsp::sdp::BROWSE_GROUP_LIST,
                value: $crate::hsp::sdp::Value::Sequence(&BROWSE),
            },
            $crate::hsp::sdp::Attribute {
                id: $crate::hsp::sdp::BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
                value: $crate::hsp::sdp::Value::Sequence(&PROFILES),
            },
            $crate::hsp::sdp::Attribute {
                id: $crate::hsp::sdp::SERVICE_NAME,
                value: $crate::hsp::sdp::Value::Text(b"Headset"),
            },
            $crate::hsp::sdp::Attribute {
                id: $crate::hsp::sdp::REMOTE_AUDIO_VOLUME_CONTROL,
                value: $crate::hsp::sdp::Value::Bool(true),
            },
        ];
        static RECORDS: [$crate::hsp::sdp::ServiceRecord; 1] = [$crate::hsp::sdp::ServiceRecord {
            handle: $crate::hsp::sdp::HEADSET_HANDLE,
            attributes: &ATTRIBUTES,
        }];
        &RECORDS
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
        static L2CAP: [$crate::hsp::sdp::Value<'static>; 2] = $crate::hsp::sdp::l2cap_protocol();
        static RFCOMM: [$crate::hsp::sdp::Value<'static>; 2] =
            $crate::hsp::sdp::rfcomm_protocol(CHANNEL);
        static PROTOCOLS: [$crate::hsp::sdp::Value<'static>; 2] = [
            $crate::hsp::sdp::Value::Sequence(&L2CAP),
            $crate::hsp::sdp::Value::Sequence(&RFCOMM),
        ];
        static CLASS_IDS: [$crate::hsp::sdp::Value<'static>; 1] = [$crate::hsp::sdp::Value::Uuid(
            $crate::hsp::sdp::sdp_well_known::HEADSET_AUDIO_GATEWAY,
        )];
        static PROFILE: [$crate::hsp::sdp::Value<'static>; 2] = [
            $crate::hsp::sdp::Value::Uuid($crate::hsp::sdp::HSP_PROFILE),
            $crate::hsp::sdp::Value::Uint16($crate::hsp::sdp::HSP_VERSION),
        ];
        static PROFILES: [$crate::hsp::sdp::Value<'static>; 1] =
            [$crate::hsp::sdp::Value::Sequence(&PROFILE)];
        static BROWSE: [$crate::hsp::sdp::Value<'static>; 1] = [$crate::hsp::sdp::Value::Uuid(
            $crate::hsp::sdp::sdp_well_known::PUBLIC_BROWSE_GROUP,
        )];
        static ATTRIBUTES: [$crate::hsp::sdp::Attribute; 7] = [
            $crate::hsp::sdp::Attribute {
                id: $crate::hsp::sdp::SERVICE_RECORD_HANDLE,
                value: $crate::hsp::sdp::Value::Uint($crate::hsp::sdp::AUDIO_GATEWAY_HANDLE as u64),
            },
            $crate::hsp::sdp::Attribute {
                id: $crate::hsp::sdp::SERVICE_CLASS_ID_LIST,
                value: $crate::hsp::sdp::Value::Sequence(&CLASS_IDS),
            },
            $crate::hsp::sdp::Attribute {
                id: $crate::hsp::sdp::PROTOCOL_DESCRIPTOR_LIST,
                value: $crate::hsp::sdp::Value::Sequence(&PROTOCOLS),
            },
            $crate::hsp::sdp::Attribute {
                id: $crate::hsp::sdp::BROWSE_GROUP_LIST,
                value: $crate::hsp::sdp::Value::Sequence(&BROWSE),
            },
            $crate::hsp::sdp::Attribute {
                id: $crate::hsp::sdp::BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
                value: $crate::hsp::sdp::Value::Sequence(&PROFILES),
            },
            $crate::hsp::sdp::Attribute {
                id: $crate::hsp::sdp::SERVICE_NAME,
                value: $crate::hsp::sdp::Value::Text(b"Headset Audio Gateway"),
            },
            $crate::hsp::sdp::Attribute {
                id: $crate::hsp::sdp::REMOTE_AUDIO_VOLUME_CONTROL,
                value: $crate::hsp::sdp::Value::Bool(true),
            },
        ];
        static RECORDS: [$crate::hsp::sdp::ServiceRecord; 1] = [$crate::hsp::sdp::ServiceRecord {
            handle: $crate::hsp::sdp::AUDIO_GATEWAY_HANDLE,
            attributes: &ATTRIBUTES,
        }];
        &RECORDS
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
    pub const fn usable_for_headset(&self) -> bool {
        self.audio_gateway && self.server_channel.is_some()
    }
}

/// Parses a decoded HSP attribute list.
pub fn parse_record(attributes: AttributeList<'_>) -> Result<RecordInfo, Error> {
    let mut info = RecordInfo {
        profile_version: 0,
        ..RecordInfo::default()
    };

    if let Some(element) = attributes.get(SERVICE_CLASS_ID_LIST) {
        if let Some(classes) = element.sequence() {
            for class in classes {
                if let Some(uuid) = class.as_uuid() {
                    info.headset |= uuid.matches(well_known::HEADSET);
                    info.audio_gateway |= uuid.matches(well_known::HEADSET_AUDIO_GATEWAY);
                }
            }
        }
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

    if let Some(element) = attributes.get(BLUETOOTH_PROFILE_DESCRIPTOR_LIST) {
        if let Some(profiles) = element.sequence() {
            for profile in profiles {
                let Some(mut fields) = profile.sequence() else {
                    continue;
                };
                let Some(uuid) = fields.next().and_then(|value| value.as_uuid()) else {
                    continue;
                };
                if uuid.matches(HSP_PROFILE) {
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

static DISCOVERY_PATTERN: [Uuid; 1] = [well_known::HEADSET_AUDIO_GATEWAY];

static DISCOVERY_ATTRIBUTES: [AttributeRange; 4] = [
    AttributeRange::single(SERVICE_CLASS_ID_LIST),
    AttributeRange::single(PROTOCOL_DESCRIPTOR_LIST),
    AttributeRange::single(BLUETOOTH_PROFILE_DESCRIPTOR_LIST),
    AttributeRange::single(REMOTE_AUDIO_VOLUME_CONTROL),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    Connecting,
    Searching,
}

/// The Headset-side SDP discovery state machine.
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
        input: HspInput<'_>,
    ) -> Result<Option<RecordInfo>, Error> {
        match input {
            HspInput::L2capChannelOpened {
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
            HspInput::L2capChannelClosed { cid, .. } if self.cid == Some(cid) => {
                self.cid = None;
                if self.is_active() {
                    self.phase = Phase::Idle;
                    return Err(Error::NotFound);
                }
                Ok(None)
            }
            HspInput::SdpServiceRecord { attributes, .. } => {
                if !self.is_active() {
                    return Ok(None);
                }
                match parse_record(attributes) {
                    Ok(info) if info.usable_for_headset() => {
                        self.info = Some(info);
                    }
                    Ok(_) => {}
                    Err(error) => {
                        self.error = Some(error);
                    }
                }
                Ok(None)
            }
            HspInput::SdpComplete { handle, .. } => {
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
            HspInput::SdpMore { handle } => {
                if self.is_active() {
                    let _ = self.pending.push_back(SdpAction::Continue(handle));
                }
                Ok(None)
            }
            HspInput::SdpError { error, .. } => {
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
