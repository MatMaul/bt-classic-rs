//! Bearer-aware OBEX SDP records and discovery.
//!
//! GOEP/OBEX can run over L2CAP or RFCOMM. A service record advertises one or
//! both bearers through its `ProtocolDescriptorList`, the `GoepL2capPsm`
//! attribute, or additional protocol descriptor lists. This module normalises
//! those conventions so BIP, PBAP, MAP, and future OBEX profiles select a
//! bearer the same way.
//!
//! The record uses the OBEX record-handle range so it composes with A2DP, HSP,
//! HFP, AVRCP, and RFCOMM records.

use bt_classic_core::{
    AttributeList, AttributeRange, ChannelDirection, ChannelId, L2capAction, sdp::DiscoveryError,
    sdp::RecordView, sdp::SdpError, sdp::SdpProbe, sdp::SdpProbeDescriptor, sdp::protocol_psm,
    sdp::protocol_rfcomm_channel,
};
use bt_core::{ConnHandle, Uuid, well_known};

use bt_classic_rfcomm::ServerChannel;

use crate::error::Error;

pub use bt_classic_core::{
    sdp::ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST, sdp::Attribute,
    sdp::BLUETOOTH_PROFILE_DESCRIPTOR_LIST, sdp::BROWSE_GROUP_LIST, sdp::GOEP_L2CAP_PSM,
    sdp::PROTOCOL_DESCRIPTOR_LIST, sdp::SERVICE_CLASS_ID_LIST, sdp::SERVICE_NAME,
    sdp::SERVICE_RECORD_HANDLE, sdp::Service, sdp::ServiceRecord, sdp::Value,
};
pub use bt_core::well_known as sdp_well_known;

/// The L2CAP PSM used by OBEX, BIP, and AVRCP cover art.
pub const PSM: u16 = bt_classic_core::OBEX_PSM;
const _: () = assert!(PSM == bt_classic_core::Psm::OBEX.get());

/// The L2CAP PSM used by the RFCOMM multiplexer.
pub const RFCOMM_PSM: u16 = bt_classic_rfcomm::PSM;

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

/// One OBEX bearer discovered in a service record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Bearer {
    /// OBEX over L2CAP with the advertised PSM.
    L2cap {
        /// The OBEX PSM.
        psm: u16,
    },
    /// OBEX over RFCOMM with the advertised server channel.
    Rfcomm {
        /// The RFCOMM server channel.
        server_channel: ServerChannel,
    },
}

/// Bearer selection policy for a client.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum BearerPreference {
    /// Prefer L2CAP and fall back to RFCOMM.
    #[default]
    PreferL2cap,
    /// Prefer RFCOMM and fall back to L2CAP.
    PreferRfcomm,
    /// Accept only L2CAP.
    L2capOnly,
    /// Accept only RFCOMM.
    RfcommOnly,
}

impl BearerPreference {
    /// Chooses a bearer from the advertised options.
    #[must_use]
    pub const fn choose(
        self,
        l2cap_psm: Option<u16>,
        rfcomm_channel: Option<ServerChannel>,
    ) -> Option<Bearer> {
        match self {
            Self::L2capOnly => match l2cap_psm {
                Some(psm) => Some(Bearer::L2cap { psm }),
                None => None,
            },
            Self::RfcommOnly => match rfcomm_channel {
                Some(server_channel) => Some(Bearer::Rfcomm { server_channel }),
                None => None,
            },
            Self::PreferL2cap => match l2cap_psm {
                Some(psm) => Some(Bearer::L2cap { psm }),
                None => match rfcomm_channel {
                    Some(server_channel) => Some(Bearer::Rfcomm { server_channel }),
                    None => None,
                },
            },
            Self::PreferRfcomm => match rfcomm_channel {
                Some(server_channel) => Some(Bearer::Rfcomm { server_channel }),
                None => match l2cap_psm {
                    Some(psm) => Some(Bearer::L2cap { psm }),
                    None => None,
                },
            },
        }
    }
}

/// The bearer options advertised by one OBEX service record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct BearerInfo {
    /// The OBEX L2CAP PSM, when advertised.
    pub l2cap_psm: Option<u16>,
    /// The RFCOMM server channel, when advertised.
    pub rfcomm_channel: Option<ServerChannel>,
}

impl BearerInfo {
    /// Returns whether any bearer is advertised.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.l2cap_psm.is_none() && self.rfcomm_channel.is_none()
    }

    /// Chooses a bearer with `preference`.
    #[must_use]
    pub fn choose(self, preference: BearerPreference) -> Option<Bearer> {
        preference.choose(self.l2cap_psm, self.rfcomm_channel)
    }
}

/// Extracts every OBEX bearer advertised by a decoded attribute list.
#[must_use]
pub fn bearer_info(attributes: AttributeList<'_>) -> BearerInfo {
    let mut info = BearerInfo::default();

    if let Some(element) = attributes.get(GOEP_L2CAP_PSM) {
        info.l2cap_psm = element
            .as_uint()
            .and_then(|value| u16::try_from(value).ok());
    }

    if let Some(element) = attributes.get(PROTOCOL_DESCRIPTOR_LIST) {
        let (psm, channel) = bearer_from_protocols(element);
        info.l2cap_psm = info.l2cap_psm.or(psm);
        info.rfcomm_channel = channel;
    }

    if let Some(element) = attributes.get(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST)
        && let Some(lists) = element.sequence()
    {
        for list in lists {
            let (psm, channel) = bearer_from_protocols(list);
            if info.l2cap_psm.is_none() {
                info.l2cap_psm = psm;
            }
            if info.rfcomm_channel.is_none() {
                info.rfcomm_channel = channel;
            }
        }
    }

    info
}

/// Returns `(OBEX L2CAP PSM, RFCOMM server channel)` from one descriptor list.
///
/// An RFCOMM list starts with L2CAP PSM `0x0003`, which is not an OBEX PSM, so
/// the L2CAP bearer is only accepted when the list does not contain RFCOMM.
fn bearer_from_protocols(
    element: bt_classic_core::sdp::Element<'_>,
) -> (Option<u16>, Option<ServerChannel>) {
    let mut has_obex = false;
    let Some(protocols) = element.sequence() else {
        return (None, None);
    };
    for protocol in protocols {
        let Some(uuid) = protocol
            .sequence()
            .and_then(|mut fields| fields.next())
            .and_then(|field| field.as_uuid())
        else {
            continue;
        };
        if uuid.matches(well_known::OBEX) {
            has_obex = true;
        }
    }
    if let Some(server_channel) = protocol_rfcomm_channel(element).and_then(ServerChannel::new) {
        (None, Some(server_channel))
    } else if has_obex {
        (protocol_psm(element), None)
    } else {
        (None, None)
    }
}

/// Builds a BIP Imaging Responder service record for the given bearer.
///
/// `bearer` is `l2cap(psm)`, `rfcomm(channel)`, or `dual(psm, channel)`.
/// The macro expands to a [`ServiceRecord`] value and composes with
/// `sdp_services_from_records!`. Pass `name: b"..."` to override the default service name.
#[macro_export]
macro_rules! bip_imaging_responder_record {
    {
        name: $name:expr,
        bearer: $bearer:ident $(($($bearer_arg:expr),* $(,)?))? $(,)?
    } => {
        $crate::__bip_imaging_responder_record!(
            $name,
            $bearer $(($($bearer_arg),*))?
        )
    };
    {
        bearer: $bearer:ident $(($($bearer_arg:expr),* $(,)?))? $(,)?
    } => {
        $crate::__bip_imaging_responder_record!(
            b"Imaging Responder",
            $bearer $(($($bearer_arg),*))?
        )
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __bip_imaging_responder_record {
    {
        $name:expr,
        $bearer:ident $(($($bearer_arg:expr),* $(,)?))?
    } => {{
        $crate::sdp_obex_record! {
            handle: $crate::sdp::RESPONDER_HANDLE,
            classes: [$crate::sdp::BASIC_IMAGING, $crate::sdp::IMAGING_RESPONDER],
            profile: [
                $crate::sdp::BASIC_IMAGING,
                $crate::sdp::Value::Uint16($crate::sdp::PROFILE_VERSION),
            ],
            name: $name,
            obex_version: $crate::sdp::OBEX_VERSION,
            bearer: $bearer $(($($bearer_arg),*))?,
            attributes: [],
        }
    }};
}

/// The BIP Imaging Responder service record on the standard OBEX PSM.
pub static IMAGING_RESPONDER_RECORD: &[ServiceRecord] = &[bip_imaging_responder_record! {
    bearer: l2cap(PSM),
}];

/// Alias used by AVRCP 1.6 cover-art applications.
pub static COVER_ART_RECORD: &[ServiceRecord] = IMAGING_RESPONDER_RECORD;

/// The default BIP Imaging Responder service.
pub static IMAGING_RESPONDER_SERVICE: Service = Service::new(&IMAGING_RESPONDER_RECORD[0]);

/// Alias used by AVRCP 1.6 cover-art applications.
pub static COVER_ART_SERVICE: Service = Service::new(&IMAGING_RESPONDER_RECORD[0]);

/// A validated summary of a BIP service record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct RecordInfo {
    /// The selected OBEX bearer.
    pub bearer: Option<Bearer>,
    /// The OBEX L2CAP PSM, when advertised.
    pub l2cap_psm: Option<u16>,
    /// The RFCOMM server channel, when advertised.
    pub rfcomm_channel: Option<ServerChannel>,
    /// The advertised BIP profile version.
    pub profile_version: u16,
    /// The record advertises the Imaging Responder class.
    pub imaging_responder: bool,
}

impl RecordInfo {
    /// Returns whether the record can be used for BIP Image Pull.
    #[must_use]
    pub const fn usable_for_client(&self) -> bool {
        self.imaging_responder && self.bearer.is_some()
    }

    /// Returns whether the record advertises the L2CAP bearer.
    #[must_use]
    pub const fn usable_for_l2cap(&self) -> bool {
        self.imaging_responder && self.l2cap_psm.is_some()
    }
}

/// Parses a decoded BIP attribute list with the default L2CAP-first preference.
pub fn parse_record(attributes: AttributeList<'_>) -> Result<RecordInfo, Error> {
    parse_record_with_preference(attributes, BearerPreference::PreferL2cap)
}

/// Parses a decoded BIP attribute list with an explicit bearer preference.
pub fn parse_record_with_preference(
    attributes: AttributeList<'_>,
    preference: BearerPreference,
) -> Result<RecordInfo, Error> {
    let view = RecordView::new(attributes);
    let mut info = RecordInfo::default();

    for uuid in view.classes() {
        info.imaging_responder |= uuid.matches(IMAGING_RESPONDER) || uuid.matches(BASIC_IMAGING);
    }

    let bearers = bearer_info(attributes);
    info.l2cap_psm = bearers.l2cap_psm;
    info.rfcomm_channel = bearers.rfcomm_channel;
    info.bearer = bearers.choose(preference);

    info.profile_version = view
        .profile_version(BASIC_IMAGING)
        .or_else(|| view.profile_version(IMAGING_RESPONDER))
        .unwrap_or(0);

    if info.bearer.is_none() {
        return Err(Error::NotFound);
    }
    Ok(info)
}

pub(crate) static DISCOVERY_ATTRIBUTES: &[AttributeRange] = bt_classic_core::sdp_discovery_attributes![
    AttributeRange::single(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST),
    AttributeRange::single(GOEP_L2CAP_PSM),
];

fn decode_bip_record(
    attributes: AttributeList<'_>,
    _context: &(),
) -> Result<Option<RecordInfo>, DiscoveryError> {
    parse_record(attributes)
        .map(|info| info.usable_for_l2cap().then_some(info))
        .map_err(|_| DiscoveryError::NotFound)
}

/// Declarative BIP Image Pull client-side SDP probe descriptor.
pub(crate) const BIP_DISCOVERY_DESCRIPTOR: SdpProbeDescriptor<RecordInfo> = SdpProbeDescriptor::new(
    &[well_known::IMAGING_RESPONDER],
    DISCOVERY_ATTRIBUTES,
    512,
    decode_bip_record,
);

/// Creates an idle BIP client-side SDP discovery probe.
#[must_use]
pub(crate) const fn bip_discovery() -> SdpProbe<RecordInfo> {
    SdpProbe::new(BIP_DISCOVERY_DESCRIPTOR)
}

fn decode_outside_probe<T: Copy>(
    _attributes: AttributeList<'_>,
    _context: &(),
) -> Result<Option<T>, DiscoveryError> {
    Ok(None)
}

/// An OBEX client-side SDP discovery driver.
///
/// This is the historical low-level runtime-pattern API: it wraps the core
/// [`SdpProbe`] and exposes manual `on_record`/`on_complete` entries for
/// callers that decode records themselves. Profile clients use the declarative
/// descriptor probe directly; the type is retained so existing applications
/// and tests keep compiling.
pub struct ObexDiscovery<T: Copy> {
    inner: SdpProbe<T, ()>,
}

impl<T: Copy> ObexDiscovery<T> {
    /// Creates an idle discovery for `pattern` and `attributes`.
    #[must_use]
    pub const fn new(pattern: Uuid, attributes: &'static [AttributeRange], max_bytes: u16) -> Self {
        Self {
            inner: SdpProbe::from_pattern(
                pattern,
                attributes,
                max_bytes,
                decode_outside_probe::<T>,
                (),
            ),
        }
    }

    /// Starts discovery on `handle` using the configured pattern.
    pub fn start(&mut self, handle: ConnHandle) -> Result<(), DiscoveryError> {
        self.inner.start(handle)
    }

    /// Starts discovery on `handle` with a different search pattern.
    pub fn start_with(&mut self, handle: ConnHandle, uuid: Uuid) -> Result<(), DiscoveryError> {
        self.inner.start_with(handle, uuid)
    }

    /// Returns whether discovery is in progress.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.inner.is_active()
    }

    /// Returns whether this discovery owns the active SDP transaction on
    /// `handle`.
    #[must_use]
    pub fn owns_transaction(&self, handle: ConnHandle) -> bool {
        self.inner.owns_transaction(handle)
    }

    /// Abandons an active discovery and queues a channel close.
    pub fn abort(&mut self, handle: ConnHandle) {
        self.inner.abort(handle);
    }

    /// Resets discovery without queueing an action.
    pub fn reset(&mut self) {
        self.inner.reset();
    }

    /// Adopts a locally initiated SDP channel and queues the search.
    pub fn on_channel_opened(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        direction: ChannelDirection,
    ) {
        self.inner.on_channel_opened(handle, cid, psm, direction);
    }

    /// Handles the close of the channel discovery owns.
    pub fn on_channel_closed(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        direction: ChannelDirection,
    ) -> Result<(), DiscoveryError> {
        self.inner.on_channel_closed(handle, cid, psm, direction)
    }

    /// Records a parsed service record for the transaction on `handle`.
    pub fn on_record(
        &mut self,
        handle: ConnHandle,
        result: Result<Option<T>, DiscoveryError>,
    ) -> bool {
        self.inner.on_record(handle, result)
    }

    /// Completes discovery, queues the channel close, and returns the record.
    ///
    /// Returns `Ok(None)` when the event belongs to another transaction.
    pub fn on_complete(&mut self, handle: ConnHandle) -> Result<Option<T>, DiscoveryError> {
        self.inner.on_complete(handle)
    }

    /// Queues a continuation after a partial response.
    pub fn on_more(&mut self, handle: ConnHandle) {
        self.inner.on_more(handle);
    }

    /// Abandons discovery after an SDP transaction error.
    #[must_use]
    pub fn on_error(&mut self, handle: ConnHandle, error: SdpError) -> Option<DiscoveryError> {
        self.inner.on_error(handle, error)
    }

    /// Returns the next action to apply to the core, if any.
    pub fn pop_action(&mut self) -> Option<L2capAction<'_>> {
        self.inner.pop_action()
    }

    /// Returns whether an action is queued.
    #[must_use]
    pub fn has_action(&self) -> bool {
        self.inner.has_action()
    }

    /// Returns the current service search pattern.
    #[must_use]
    pub fn pattern(&self) -> &[Uuid] {
        self.inner.pattern()
    }

    /// Returns the attribute ranges to request.
    #[must_use]
    pub const fn attributes(&self) -> &'static [AttributeRange] {
        self.inner.attributes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_classic_core::sdp::server;

    #[test]
    fn failed_discovery_releases_the_sdp_channel() {
        use bt_core::ConnHandle;

        let handle = ConnHandle::new(0x0001).unwrap();
        let mut discovery = ObexDiscovery::<RecordInfo>::new(
            well_known::IMAGING_RESPONDER,
            DISCOVERY_ATTRIBUTES,
            512,
        );
        discovery
            .start_with(handle, well_known::IMAGING_RESPONDER)
            .unwrap();
        assert_eq!(
            discovery.pop_action(),
            Some(L2capAction::SdpConnect { handle })
        );
        discovery.abort(handle);
        assert_eq!(
            discovery.pop_action(),
            Some(L2capAction::SdpDisconnect { handle }),
            "a failed discovery must release the SDP channel"
        );
        discovery.abort(handle);
        assert_eq!(discovery.pop_action(), None);
    }

    #[test]
    fn record_is_valid_and_advertises_bip_l2cap() {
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
        let mut encoded = [0u8; 512];
        let mut len = 0;
        for attribute in record.attributes {
            len += Value::Uint16(attribute.id)
                .encode(&mut encoded[len..])
                .unwrap();
            len += attribute.value.encode(&mut encoded[len..]).unwrap();
        }
        let list = AttributeList::new(&encoded[..len]);
        let info = parse_record(list).unwrap();
        assert_eq!(info.bearer, Some(Bearer::L2cap { psm: PSM }));
    }

    #[test]
    fn default_discovery_uses_the_requested_uuid() {
        let machine = ObexDiscovery::<RecordInfo>::new(
            well_known::IMAGING_RESPONDER,
            DISCOVERY_ATTRIBUTES,
            512,
        );
        assert_eq!(machine.pattern(), &[well_known::IMAGING_RESPONDER]);
    }

    #[test]
    fn preference_prefers_l2cap_then_falls_back_to_rfcomm() {
        assert_eq!(
            BearerPreference::PreferL2cap
                .choose(Some(0x1001), Some(ServerChannel::new(3).unwrap())),
            Some(Bearer::L2cap { psm: 0x1001 })
        );
        assert_eq!(
            BearerPreference::PreferL2cap.choose(None, Some(ServerChannel::new(3).unwrap())),
            Some(Bearer::Rfcomm {
                server_channel: ServerChannel::new(3).unwrap()
            })
        );
        assert_eq!(
            BearerPreference::PreferRfcomm
                .choose(Some(0x1001), Some(ServerChannel::new(3).unwrap())),
            Some(Bearer::Rfcomm {
                server_channel: ServerChannel::new(3).unwrap()
            })
        );
        assert_eq!(
            BearerPreference::L2capOnly.choose(None, Some(ServerChannel::new(3).unwrap())),
            None
        );
        assert_eq!(
            BearerPreference::RfcommOnly.choose(Some(0x1001), None),
            None
        );
    }
}
