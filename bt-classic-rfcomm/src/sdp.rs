//! RFCOMM server-channel allocation and SDP record helpers.
//!
//! RFCOMM profiles advertise their server channel (1 through 30) in the
//! `ProtocolDescriptorList` attribute of an SDP record. This module provides
//! the small building blocks for those records, a bounded allocator for
//! applications that let the stack choose a free channel, and a parser for the
//! corresponding peer attribute.

use bt_classic_core::sdp::{Element, ServiceRecord, Value, well_known};

use crate::error::Error;
use crate::frame;

/// The SDP `ProtocolDescriptorList` attribute ID.
pub const PROTOCOL_DESCRIPTOR_LIST: u16 = bt_classic_core::sdp::PROTOCOL_DESCRIPTOR_LIST;

/// The Serial Port Profile service class UUID.
pub const SERIAL_PORT: bt_classic_core::sdp::Uuid = well_known::SERIAL_PORT;

/// A `ProtocolDescriptorList` entries for L2CAP/RFCOMM.
///
/// The returned arrays can initialize `static` values, for example:
///
/// ```
/// use bt_classic_core::sdp::Value;
/// use bt_classic_rfcomm::sdp::{l2cap_protocol, rfcomm_protocol};
///
/// static L2CAP: [Value<'static>; 2] = l2cap_protocol();
/// static RFCOMM: [Value<'static>; 2] = rfcomm_protocol(3);
/// static PROTOCOLS: [Value<'static>; 2] = [
///     Value::Sequence(&L2CAP),
///     Value::Sequence(&RFCOMM),
/// ];
/// # let _ = PROTOCOLS;
/// ```
#[must_use]
pub const fn l2cap_protocol() -> [Value<'static>; 2] {
    [Value::Uuid(well_known::L2CAP), Value::Uint16(frame::PSM)]
}

/// The RFCOMM entry of a `ProtocolDescriptorList`.
#[must_use]
pub const fn rfcomm_protocol(server_channel: u8) -> [Value<'static>; 2] {
    [
        Value::Uuid(well_known::RFCOMM),
        Value::Uint(server_channel as u64),
    ]
}

/// Returns the RFCOMM server channel from a decoded `ProtocolDescriptorList`.
///
/// The element must be the sequence value of attribute `0x0004`.
pub fn server_channel_from_protocols(element: Element<'_>) -> Option<u8> {
    for protocol in element.sequence()? {
        let mut fields = protocol.sequence()?;
        let uuid = fields.next()?.as_uuid()?;
        if uuid.matches(well_known::RFCOMM) {
            let channel = fields.next()?.as_uint()?;
            if channel <= u64::from(frame::MAX_SERVER_CHANNEL) {
                return Some(channel as u8);
            }
            return None;
        }
    }
    None
}

/// Returns the RFCOMM server channel from a static service record.
pub fn server_channel_from_record(record: &ServiceRecord) -> Option<u8> {
    let attribute = record.attribute(PROTOCOL_DESCRIPTOR_LIST)?;
    let Value::Sequence(protocols) = attribute.value else {
        return None;
    };
    for protocol in protocols {
        let Value::Sequence(fields) = protocol else {
            continue;
        };
        let Some(Value::Uuid(uuid)) = fields.first() else {
            continue;
        };
        if uuid.matches(well_known::RFCOMM) {
            let Some(Value::Uint(channel)) = fields.get(1) else {
                return None;
            };
            if *channel <= u64::from(frame::MAX_SERVER_CHANNEL) {
                return Some(*channel as u8);
            }
            return None;
        }
    }
    None
}

/// A bounded set of RFCOMM server channels.
///
/// A device may advertise several RFCOMM-based profiles. Each server channel
/// must be unique within the device, so applications that do not use fixed
/// channels can reserve one here and use it both for [`crate::RfcommSession::listen`]
/// and for the SDP record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ServerChannels {
    used: u32,
}

impl ServerChannels {
    /// Creates an empty allocator.
    #[must_use]
    pub const fn new() -> Self {
        Self { used: 0 }
    }

    /// Allocates the lowest free server channel.
    pub fn allocate(&mut self) -> Option<u8> {
        for channel in frame::MIN_SERVER_CHANNEL..=frame::MAX_SERVER_CHANNEL {
            let mask = 1u32 << (channel - 1);
            if self.used & mask == 0 {
                self.used |= mask;
                return Some(channel);
            }
        }
        None
    }

    /// Reserves a specific server channel.
    pub fn reserve(&mut self, channel: u8) -> Result<(), Error> {
        if !frame::is_server_channel(channel) {
            return Err(Error::InvalidParameter);
        }
        let mask = 1u32 << (channel - 1);
        if self.used & mask != 0 {
            return Err(Error::NoResources);
        }
        self.used |= mask;
        Ok(())
    }

    /// Releases a reserved server channel.
    pub fn release(&mut self, channel: u8) -> Result<(), Error> {
        if !frame::is_server_channel(channel) {
            return Err(Error::InvalidParameter);
        }
        let mask = 1u32 << (channel - 1);
        if self.used & mask == 0 {
            return Err(Error::NotFound);
        }
        self.used &= !mask;
        Ok(())
    }

    /// Returns whether `channel` is reserved.
    #[must_use]
    pub const fn is_reserved(self, channel: u8) -> bool {
        if !frame::is_server_channel(channel) {
            return false;
        }
        self.used & (1u32 << (channel - 1)) != 0
    }

    /// Returns the number of reserved channels.
    #[must_use]
    pub const fn len(self) -> u8 {
        self.used.count_ones() as u8
    }

    /// Returns whether no channel is reserved.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.used == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocator_uses_the_lowest_free_channel() {
        let mut channels = ServerChannels::new();
        assert_eq!(channels.allocate(), Some(1));
        assert_eq!(channels.allocate(), Some(2));
        assert!(channels.reserve(1).is_err());
        assert!(channels.is_reserved(1));
        channels.release(1).unwrap();
        assert_eq!(channels.allocate(), Some(1));
        assert_eq!(channels.len(), 2);
    }

    #[test]
    fn allocator_rejects_invalid_channels() {
        let mut channels = ServerChannels::new();
        assert_eq!(channels.reserve(0), Err(Error::InvalidParameter));
        assert_eq!(channels.reserve(31), Err(Error::InvalidParameter));
        assert_eq!(channels.release(1), Err(Error::NotFound));
    }

    #[test]
    fn protocol_helpers_have_the_expected_shape() {
        let l2cap = l2cap_protocol();
        assert_eq!(l2cap[0], Value::Uuid(well_known::L2CAP));
        assert_eq!(l2cap[1], Value::Uint16(frame::PSM));

        let rfcomm = rfcomm_protocol(3);
        assert_eq!(rfcomm[0], Value::Uuid(well_known::RFCOMM));
        assert_eq!(rfcomm[1], Value::Uint(3));
    }

    #[test]
    fn record_parser_finds_the_server_channel() {
        static L2CAP: [Value<'static>; 2] = l2cap_protocol();
        static RFCOMM: [Value<'static>; 2] = rfcomm_protocol(7);
        static PROTOCOLS: [Value<'static>; 2] = [Value::Sequence(&L2CAP), Value::Sequence(&RFCOMM)];
        static ATTRIBUTES: [bt_classic_core::sdp::Attribute; 2] = [
            bt_classic_core::sdp::Attribute {
                id: bt_classic_core::sdp::SERVICE_RECORD_HANDLE,
                value: Value::Uint(0x0006_0001),
            },
            bt_classic_core::sdp::Attribute {
                id: PROTOCOL_DESCRIPTOR_LIST,
                value: Value::Sequence(&PROTOCOLS),
            },
        ];
        static RECORD: ServiceRecord = ServiceRecord::new(0x0006_0001, &ATTRIBUTES);
        assert_eq!(server_channel_from_record(&RECORD), Some(7));

        let mut encoded = [0u8; 64];
        let len = RECORD.attributes[1].value.encode(&mut encoded).unwrap();
        let (element, _) = Element::decode(&encoded[..len]).unwrap();
        assert_eq!(server_channel_from_protocols(element), Some(7));
    }

    #[test]
    fn record_parser_requires_the_rfcomm_entry() {
        static L2CAP: [Value<'static>; 2] = l2cap_protocol();
        static PROTOCOLS: [Value<'static>; 1] = [Value::Sequence(&L2CAP)];
        static ATTRIBUTES: [bt_classic_core::sdp::Attribute; 2] = [
            bt_classic_core::sdp::Attribute {
                id: bt_classic_core::sdp::SERVICE_RECORD_HANDLE,
                value: Value::Uint(0x0006_0001),
            },
            bt_classic_core::sdp::Attribute {
                id: PROTOCOL_DESCRIPTOR_LIST,
                value: Value::Sequence(&PROTOCOLS),
            },
        ];
        static RECORD: ServiceRecord = ServiceRecord::new(0x0006_0001, &ATTRIBUTES);
        assert_eq!(server_channel_from_record(&RECORD), None);
    }
}
