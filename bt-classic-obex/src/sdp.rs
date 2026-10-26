//! BIP service records and client-side SDP discovery.
//!
//! A BIP Imaging Responder advertises the Basic Imaging and Imaging Responder
//! service classes, L2CAP with the OBEX PSM, the OBEX protocol, and the
//! `GoepL2capPsm` attribute. The record uses the OBEX record-handle range so it
//! composes with A2DP, HSP, HFP, AVRCP, and RFCOMM records.

use bt_classic_core::{
    AttributeList, AttributeRange, ChannelId, ConnHandle, Uuid,
    sdp::{SDP_PSM, well_known},
};

use crate::error::Error;

pub use bt_classic_core::sdp::{
    ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST, Attribute, BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
    BROWSE_GROUP_LIST, PROTOCOL_DESCRIPTOR_LIST, SERVICE_CLASS_ID_LIST, SERVICE_RECORD_HANDLE,
    ServiceRecord, Value, well_known as sdp_well_known,
};

/// The `ServiceName` attribute ID.
pub const SERVICE_NAME: u16 = 0x0100;

/// The `GoepL2capPsm` attribute ID.
pub const GOEP_L2CAP_PSM: u16 = 0x0200;

/// The L2CAP PSM used by OBEX, BIP, and AVRCP cover art.
pub const PSM: u16 = bt_classic_core::OBEX_PSM;

/// Record handle of the BIP Imaging Responder service record.
pub const RESPONDER_HANDLE: u32 = bt_classic_core::OBEX_HANDLE_RANGE.0;

/// The BIP profile version advertised in service records.
pub const PROFILE_VERSION: u16 = 0x0100;

/// The OBEX protocol version advertised in service records.
pub const OBEX_VERSION: u16 = 0x0100;

/// The Basic Imaging service class.
pub const BASIC_IMAGING: Uuid = well_known::BASIC_IMAGING;

/// The Imaging Responder service class.
pub const IMAGING_RESPONDER: Uuid = well_known::IMAGING_RESPONDER;

/// Builds a BIP Imaging Responder service record for `psm`.
///
/// The macro expands to a `&'static [ServiceRecord; 1]` and can initialize a
/// `static`.
#[macro_export]
macro_rules! bip_imaging_responder_record {
    ($psm:expr) => {{
        const RECORD_PSM: u16 = $psm;
        static L2CAP: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
            $crate::sdp::Value::Uint16(RECORD_PSM),
        ];
        static OBEX: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::OBEX),
            $crate::sdp::Value::Uint16($crate::sdp::OBEX_VERSION),
        ];
        static PROTOCOLS: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Sequence(&L2CAP),
            $crate::sdp::Value::Sequence(&OBEX),
        ];
        static CLASS_IDS: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::BASIC_IMAGING),
            $crate::sdp::Value::Uuid($crate::sdp::IMAGING_RESPONDER),
        ];
        static BROWSE: [$crate::sdp::Value<'static>; 1] = [$crate::sdp::Value::Uuid(
            $crate::sdp::sdp_well_known::PUBLIC_BROWSE_GROUP,
        )];
        static PROFILE: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::BASIC_IMAGING),
            $crate::sdp::Value::Uint16($crate::sdp::PROFILE_VERSION),
        ];
        static PROFILES: [$crate::sdp::Value<'static>; 1] =
            [$crate::sdp::Value::Sequence(&PROFILE)];
        static ATTRIBUTES: [$crate::sdp::Attribute; 7] = [
            $crate::sdp::Attribute {
                id: $crate::sdp::SERVICE_RECORD_HANDLE,
                value: $crate::sdp::Value::Uint($crate::sdp::RESPONDER_HANDLE as u64),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::SERVICE_CLASS_ID_LIST,
                value: $crate::sdp::Value::Sequence(&CLASS_IDS),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::PROTOCOL_DESCRIPTOR_LIST,
                value: $crate::sdp::Value::Sequence(&PROTOCOLS),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::BROWSE_GROUP_LIST,
                value: $crate::sdp::Value::Sequence(&BROWSE),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
                value: $crate::sdp::Value::Sequence(&PROFILES),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::SERVICE_NAME,
                value: $crate::sdp::Value::Text(b"Imaging Responder"),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::GOEP_L2CAP_PSM,
                value: $crate::sdp::Value::Uint16(RECORD_PSM),
            },
        ];
        static RECORDS: [$crate::sdp::ServiceRecord; 1] = [$crate::sdp::ServiceRecord {
            handle: $crate::sdp::RESPONDER_HANDLE,
            attributes: &ATTRIBUTES,
        }];
        &RECORDS
    }};
}

/// The BIP Imaging Responder service record on the standard OBEX PSM.
pub static IMAGING_RESPONDER_RECORD: &[ServiceRecord] = bip_imaging_responder_record!(PSM);

/// Alias used by AVRCP 1.6 cover-art applications.
pub static COVER_ART_RECORD: &[ServiceRecord] = IMAGING_RESPONDER_RECORD;

/// A validated summary of a BIP service record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct RecordInfo {
    /// The OBEX L2CAP PSM.
    pub psm: Option<u16>,
    /// The advertised BIP profile version.
    pub profile_version: u16,
    /// The record advertises the Imaging Responder class.
    pub imaging_responder: bool,
}

impl RecordInfo {
    /// Returns whether the record can be used for BIP Image Pull.
    pub const fn usable_for_client(&self) -> bool {
        self.imaging_responder && self.psm.is_some()
    }
}

fn protocol_psm(element: bt_classic_core::Element<'_>) -> Option<u16> {
    for protocol in element.sequence()? {
        let mut fields = protocol.sequence()?;
        let uuid = fields.next()?.as_uuid()?;
        if uuid.matches(well_known::L2CAP) {
            let value = fields.next()?.as_uint()?;
            return u16::try_from(value).ok();
        }
    }
    None
}

/// Parses a decoded BIP attribute list.
pub fn parse_record(attributes: AttributeList<'_>) -> Result<RecordInfo, Error> {
    let mut info = RecordInfo::default();

    if let Some(element) = attributes.get(SERVICE_CLASS_ID_LIST) {
        if let Some(classes) = element.sequence() {
            for class in classes {
                if let Some(uuid) = class.as_uuid() {
                    info.imaging_responder |= uuid.matches(IMAGING_RESPONDER);
                    info.imaging_responder |= uuid.matches(BASIC_IMAGING);
                }
            }
        }
    }

    info.psm = attributes
        .get(PROTOCOL_DESCRIPTOR_LIST)
        .and_then(protocol_psm);

    if info.psm.is_none() {
        if let Some(element) = attributes.get(GOEP_L2CAP_PSM) {
            info.psm = element
                .as_uint()
                .and_then(|value| u16::try_from(value).ok());
        }
    }

    if info.psm.is_none() {
        if let Some(element) = attributes.get(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST) {
            if let Some(lists) = element.sequence() {
                for list in lists {
                    if let Some(psm) = protocol_psm(list) {
                        info.psm = Some(psm);
                        break;
                    }
                }
            }
        }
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
                if uuid.matches(BASIC_IMAGING) || uuid.matches(IMAGING_RESPONDER) {
                    info.profile_version =
                        fields.next().and_then(|value| value.as_uint()).unwrap_or(0) as u16;
                }
            }
        }
    }

    if info.psm.is_none() {
        return Err(Error::NotFound);
    }
    Ok(info)
}

/// An SDP action produced by the discovery state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SdpAction {
    Connect(ConnHandle),
    Search(ConnHandle),
    Continue(ConnHandle),
    Disconnect(ConnHandle),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    Connecting,
    Searching,
}

static DISCOVERY_ATTRIBUTES: [AttributeRange; 5] = [
    AttributeRange::single(SERVICE_CLASS_ID_LIST),
    AttributeRange::single(PROTOCOL_DESCRIPTOR_LIST),
    AttributeRange::single(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST),
    AttributeRange::single(BLUETOOTH_PROFILE_DESCRIPTOR_LIST),
    AttributeRange::single(GOEP_L2CAP_PSM),
];

/// The client-side BIP SDP discovery state machine.
pub(crate) struct Discovery {
    phase: Phase,
    cid: Option<ChannelId>,
    info: Option<RecordInfo>,
    error: Option<Error>,
    pattern: [Uuid; 1],
}

impl Discovery {
    pub(crate) const fn new() -> Self {
        Self {
            phase: Phase::Idle,
            cid: None,
            info: None,
            error: None,
            pattern: [well_known::IMAGING_RESPONDER],
        }
    }

    pub(crate) fn start(&mut self, handle: ConnHandle, uuid: Uuid) -> Result<SdpAction, Error> {
        if self.phase != Phase::Idle {
            return Err(Error::UnexpectedState);
        }
        self.phase = Phase::Connecting;
        self.cid = None;
        self.info = None;
        self.error = None;
        self.pattern = [uuid];
        Ok(SdpAction::Connect(handle))
    }

    pub(crate) const fn is_active(&self) -> bool {
        !matches!(self.phase, Phase::Idle)
    }

    pub(crate) fn reset(&mut self) {
        self.phase = Phase::Idle;
        self.cid = None;
        self.info = None;
        self.error = None;
    }

    /// Abandons the discovery and returns the action that releases the SDP
    /// channel, if one was opened.
    ///
    /// The core keeps the SDP client registered until the channel closes, so a
    /// failed discovery must disconnect it before another one can start.
    pub(crate) fn abort(&mut self, handle: ConnHandle) -> Option<SdpAction> {
        let active = self.is_active();
        self.reset();
        active.then_some(SdpAction::Disconnect(handle))
    }

    pub(crate) fn on_channel_opened(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
    ) -> Option<SdpAction> {
        if psm != SDP_PSM || self.phase != Phase::Connecting {
            return None;
        }
        self.cid = Some(cid);
        self.phase = Phase::Searching;
        Some(SdpAction::Search(handle))
    }

    pub(crate) fn on_channel_closed(&mut self, cid: ChannelId) -> Result<(), Error> {
        if self.cid != Some(cid) {
            return Ok(());
        }
        self.cid = None;
        if self.is_active() {
            self.phase = Phase::Idle;
            return Err(Error::NotFound);
        }
        Ok(())
    }

    pub(crate) fn on_record(&mut self, attributes: AttributeList<'_>) {
        if !self.is_active() {
            return;
        }
        match parse_record(attributes) {
            Ok(info) if info.usable_for_client() => self.info = Some(info),
            Ok(_) => {}
            Err(Error::NotFound) => {}
            Err(error) => self.error = Some(error),
        }
    }

    pub(crate) fn on_complete(
        &mut self,
        handle: ConnHandle,
    ) -> (Option<SdpAction>, Result<RecordInfo, Error>) {
        self.phase = Phase::Idle;
        self.cid = None;
        let result = match self.info.take() {
            Some(info) => Ok(info),
            None => Err(self.error.take().unwrap_or(Error::NotFound)),
        };
        (Some(SdpAction::Disconnect(handle)), result)
    }

    pub(crate) fn on_more(&mut self, handle: ConnHandle) -> Option<SdpAction> {
        self.is_active().then_some(SdpAction::Continue(handle))
    }

    pub(crate) fn pattern(&self) -> &[Uuid] {
        &self.pattern
    }

    pub(crate) const fn attributes() -> &'static [AttributeRange] {
        &DISCOVERY_ATTRIBUTES
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_classic_core::sdp::server;

    #[test]
    fn failed_discovery_releases_the_sdp_channel() {
        let handle = ConnHandle::new(0x0001).unwrap();
        let mut discovery = Discovery::new();
        discovery
            .start(handle, well_known::IMAGING_RESPONDER)
            .unwrap();
        assert_eq!(
            discovery.abort(handle),
            Some(SdpAction::Disconnect(handle)),
            "a failed discovery must release the SDP channel"
        );
        assert_eq!(discovery.abort(handle), None);
    }

    #[test]
    fn record_is_valid_and_advertises_bip() {
        server::validate_records(IMAGING_RESPONDER_RECORD).unwrap();
        let record = &IMAGING_RESPONDER_RECORD[0];
        assert_eq!(record.handle, RESPONDER_HANDLE);
        let attributes = record.attributes;
        let mut previous: Option<u16> = None;
        for attribute in attributes {
            if let Some(previous) = previous {
                assert!(attribute.id > previous, "attribute IDs must ascend");
            }
            previous = Some(attribute.id);
        }
        assert!(
            attributes
                .iter()
                .any(|attribute| attribute.id == GOEP_L2CAP_PSM)
        );
    }

    #[test]
    fn default_discovery_uses_the_imaging_responder_uuid() {
        let discovery = Discovery::new();
        assert_eq!(discovery.pattern(), &[well_known::IMAGING_RESPONDER]);
    }
}
