//! Serial Port Profile service records and client-side discovery.
//!
//! An SPP server advertises the Serial Port service (`0x1101`) with an L2CAP
//! and RFCOMM `ProtocolDescriptorList`, the SPP profile descriptor, and a
//! public browse group. The RFCOMM server channel in that descriptor is the
//! only endpoint information a client needs.
//!
//! Records use the RFCOMM record-handle range so they compose with the other
//! profile crates.

use bt_classic_core::{
    AttributeList, Event, L2capEvent, SdpEvent, sdp::Discovery as CoreDiscovery,
    sdp::DiscoveryError, sdp::RecordView,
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

/// The Serial Port Profile UUID (`0x1101`).
pub const SPP_PROFILE: Uuid = well_known::SERIAL_PORT;

/// The SPP version advertised by this crate (1.2).
pub const SPP_VERSION: u16 = 0x0102;

/// Record handle of the Serial Port service record.
pub const SERIAL_PORT_HANDLE: u32 = bt_classic_core::RFCOMM_HANDLE_RANGE.0;

/// Builds a Serial Port service record.
///
/// `server_channel` is the RFCOMM server channel (1 through 30). The macro
/// expands to a [`ServiceRecord`] value and can initialize a `static`. The
/// service name defaults to `b"Serial Port"`; pass `name: b"..."` or a second
/// byte-string argument to override it.
///
/// ```
/// use bt_classic_core::ServiceRecord;
///
/// static RECORDS: [ServiceRecord; 1] = [bt_classic_spp::spp_record!(3)];
/// static DATABASE: &[ServiceRecord] = &RECORDS;
/// # let _ = DATABASE;
/// ```
#[macro_export]
macro_rules! spp_record {
    (name: $name:expr, $server_channel:expr $(,)?) => {
        $crate::__spp_record!($name, $server_channel)
    };
    ($server_channel:expr, $name:expr $(,)?) => {
        $crate::__spp_record!($name, $server_channel)
    };
    ($server_channel:expr $(,)?) => {
        $crate::__spp_record!(b"Serial Port", $server_channel)
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __spp_record {
    ($name:expr, $server_channel:expr) => {{
        const CHANNEL: u8 = $server_channel;
        const _: () = assert!(
            CHANNEL >= 1 && CHANNEL <= 30,
            "RFCOMM server channel must be between 1 and 30"
        );
        $crate::sdp_record_value! {
            handle: $crate::sdp::SERIAL_PORT_HANDLE,
            classes: [$crate::sdp::sdp_well_known::SERIAL_PORT],
            protocols: [
                $crate::sdp::l2cap_protocol(),
                $crate::sdp::rfcomm_protocol($crate::sdp::ServerChannel::new(CHANNEL).unwrap()),
            ],
            profile: [
                $crate::sdp::SPP_PROFILE,
                $crate::sdp::Value::Uint16($crate::sdp::SPP_VERSION),
            ],
            name: $name,
            attributes: [],
        }
    }};
}

/// A validated summary of an SPP service record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct RecordInfo {
    /// The RFCOMM server channel, when present.
    pub server_channel: Option<ServerChannel>,
    /// The SPP profile version (1.2 is `0x0102`).
    pub profile_version: u16,
}

impl RecordInfo {
    /// Returns whether the record can be used to open an RFCOMM connection.
    #[must_use]
    pub const fn usable_for_client(&self) -> bool {
        self.server_channel.is_some()
    }
}

/// Parses a decoded SPP attribute list.
pub fn parse_record(attributes: AttributeList<'_>) -> Result<RecordInfo, Error> {
    let view = RecordView::new(attributes);
    if !view.has_class(SPP_PROFILE) {
        return Err(Error::NotFound);
    }

    let Some(server_channel) = view.rfcomm_channel().and_then(ServerChannel::new) else {
        return Err(Error::NotFound);
    };

    Ok(RecordInfo {
        server_channel: Some(server_channel),
        profile_version: view.profile_version(SPP_PROFILE).unwrap_or(0),
    })
}

/// The profile's specialization of the shared SDP discovery machine.
pub(crate) type Discovery = CoreDiscovery<RecordInfo>;

pub(crate) use bt_classic_core::sdp::DiscoveryAction as SdpAction;

/// Creates an idle SPP service discovery.
#[must_use]
pub(crate) const fn discovery() -> Discovery {
    Discovery::new(SPP_PROFILE, bt_classic_core::sdp_discovery_attributes![])
}

/// Feeds one core event to `discovery`.
pub(crate) fn handle_input(
    discovery: &mut Discovery,
    event: &Event<'_>,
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
            discovery.on_record(
                parse_record(attributes)
                    .map(Some)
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
    use bt_classic_core::{sdp::Attribute, sdp::Value, sdp::server};

    #[test]
    fn records_are_valid_and_parse_their_server_channel() {
        static RECORDS: [ServiceRecord; 1] = [crate::spp_record!(7)];
        server::validate_records(&RECORDS).unwrap();

        let record = &RECORDS[0];
        assert_eq!(record.handle, SERIAL_PORT_HANDLE);
        assert!(
            record
                .service_class_ids()
                .any(|uuid| uuid.matches(SPP_PROFILE))
        );

        let mut encoded = [0u8; 256];
        let mut len = 0;
        let mut push = |id: u16, value: Value<'_>| {
            encoded[len] = 0x09;
            encoded[len + 1..len + 3].copy_from_slice(&id.to_be_bytes());
            len += 3;
            len += value.encode(&mut encoded[len..]).unwrap();
        };
        for attribute in record.attributes {
            push(attribute.id, attribute.value);
        }

        let info = parse_record(AttributeList::new(&encoded[..len])).unwrap();
        assert_eq!(info.server_channel, ServerChannel::new(7));
        assert_eq!(info.profile_version, SPP_VERSION);
        assert!(info.usable_for_client());
    }

    #[test]
    fn a_record_without_the_spp_class_is_not_usable() {
        static CLASSES: [Value<'static>; 1] = [Value::Uuid(well_known::DIAL_UP_NETWORKING)];
        static ATTRIBUTES: [Attribute; 1] = [Attribute::new(
            SERVICE_CLASS_ID_LIST,
            Value::Sequence(&CLASSES),
        )];
        static RECORD: ServiceRecord = ServiceRecord::new(SERIAL_PORT_HANDLE, &ATTRIBUTES);
        let mut encoded = [0u8; 64];
        let mut len = 0;
        for attribute in RECORD.attributes {
            encoded[len] = 0x09;
            encoded[len + 1..len + 3].copy_from_slice(&attribute.id.to_be_bytes());
            len += 3;
            len += attribute.value.encode(&mut encoded[len..]).unwrap();
        }
        assert_eq!(
            parse_record(AttributeList::new(&encoded[..len])),
            Err(Error::NotFound)
        );
    }

    #[test]
    fn discovery_searches_for_the_spp_service() {
        let machine = discovery();
        assert_eq!(machine.pattern(), &[SPP_PROFILE]);
        assert!(
            machine
                .attributes()
                .iter()
                .any(|range| range.start <= PROTOCOL_DESCRIPTOR_LIST
                    && range.end >= PROTOCOL_DESCRIPTOR_LIST)
        );
    }
}
