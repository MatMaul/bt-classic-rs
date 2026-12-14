//! A borrowed, profile-neutral view over a decoded service record.
//!
//! Profiles used to re-implement the same `ServiceClassIDList`,
//! `ProtocolDescriptorList`, `BluetoothProfileDescriptorList`, and
//! profile-specific integer decoding in each crate. [`RecordView`] keeps that
//! logic in one place and is thin enough to stay allocation-free and usable in
//! `no_std` callers.

use super::{AttributeList, Element, attributes};
use bt_core::Uuid;

/// A read-only view over one decoded SDP attribute list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordView<'a> {
    attributes: AttributeList<'a>,
}

impl<'a> RecordView<'a> {
    /// Wraps a decoded attribute list.
    #[must_use]
    pub const fn new(attributes: AttributeList<'a>) -> Self {
        Self { attributes }
    }

    /// Returns the underlying attribute list.
    #[must_use]
    pub const fn attributes(&self) -> AttributeList<'a> {
        self.attributes
    }

    /// Iterates over the UUIDs in `ServiceClassIDList`.
    pub fn classes(&self) -> impl Iterator<Item = Uuid> + 'a {
        attributes::service_class_ids(self.attributes)
    }

    /// Returns whether `class` appears in `ServiceClassIDList`.
    #[must_use]
    pub fn has_class(&self, class: Uuid) -> bool {
        self.classes().any(|uuid| uuid.matches(class))
    }

    /// Returns the version advertised for `profile` in
    /// `BluetoothProfileDescriptorList`.
    ///
    /// `Some(0)` means the descriptor exists but carries no readable version.
    #[must_use]
    pub fn profile_version(&self, profile: Uuid) -> Option<u16> {
        attributes::profile_version(self.attributes, profile)
    }

    /// Returns the L2CAP PSM from the primary `ProtocolDescriptorList`.
    #[must_use]
    pub fn l2cap_psm(&self) -> Option<u16> {
        attributes::l2cap_psm(self.attributes)
    }

    /// Returns the RFCOMM server channel.
    ///
    /// The primary `ProtocolDescriptorList` is consulted first; when it has no
    /// RFCOMM entry, the additional descriptor lists are searched in order.
    #[must_use]
    pub fn rfcomm_channel(&self) -> Option<u8> {
        attributes::rfcomm_channel(self.attributes)
    }

    /// Returns the decoded value of attribute `id` as an unsigned integer.
    #[must_use]
    pub fn uint(&self, id: u16) -> Option<u64> {
        attributes::uint_attribute(self.attributes, id)
    }

    /// Returns the value of attribute `id` when it fits in 16 bits.
    #[must_use]
    pub fn uint16(&self, id: u16) -> Option<u16> {
        attributes::uint16_attribute(self.attributes, id)
    }

    /// Returns the value of attribute `id` when it fits in 32 bits.
    #[must_use]
    pub fn uint32(&self, id: u16) -> Option<u32> {
        attributes::uint32_attribute(self.attributes, id)
    }

    /// Returns the boolean value of attribute `id`, if present.
    #[must_use]
    pub fn bool(&self, id: u16) -> Option<bool> {
        attributes::bool_attribute(self.attributes, id)
    }

    /// Returns the decoded data element for attribute `id`.
    #[must_use]
    pub fn attribute(&self, id: u16) -> Option<Element<'a>> {
        self.attributes.get(id)
    }

    /// Returns the `ServiceName` text bytes, if present.
    #[must_use]
    pub fn service_name(&self) -> Option<&'a [u8]> {
        attributes::service_name(self.attributes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{sdp::Value, sdp::server};
    use bt_core::well_known;

    fn encode(attributes: &[(u16, Value<'_>)], buffer: &mut [u8]) -> usize {
        let mut len = 0;
        for (id, value) in attributes {
            len += Value::Uint16(*id).encode(&mut buffer[len..]).unwrap();
            len += value.encode(&mut buffer[len..]).unwrap();
        }
        len
    }

    #[test]
    fn decodes_the_shared_record_fields() {
        let classes = [Value::Uuid(Uuid::Uuid16(0x1101))];
        let l2cap = [Value::Uuid(well_known::L2CAP), Value::Uint16(0x0003)];
        let rfcomm = [Value::Uuid(well_known::RFCOMM), Value::Uint(7)];
        let protocols = [Value::Sequence(&l2cap), Value::Sequence(&rfcomm)];
        let profile = [Value::Uuid(Uuid::Uuid16(0x1101)), Value::Uint16(0x0102)];
        let profiles = [Value::Sequence(&profile)];
        let attributes = [
            (server::SERVICE_CLASS_ID_LIST, Value::Sequence(&classes)),
            (
                server::PROTOCOL_DESCRIPTOR_LIST,
                Value::Sequence(&protocols),
            ),
            (
                server::BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
                Value::Sequence(&profiles),
            ),
            (server::SERVICE_NAME, Value::Text(b"Serial Port")),
            (server::SUPPORTED_FEATURES, Value::Uint16(0x0011)),
            (0x0317, Value::Uint32(0x0001_0002)),
            (0x0302, Value::Bool(true)),
        ];

        let mut buffer = [0u8; 256];
        let len = encode(&attributes, &mut buffer);
        let view = RecordView::new(AttributeList::new(&buffer[..len]));

        assert!(view.has_class(Uuid::Uuid16(0x1101)));
        assert!(!view.has_class(Uuid::Uuid16(0x1102)));
        assert_eq!(view.classes().count(), 1);
        assert_eq!(view.l2cap_psm(), Some(0x0003));
        assert_eq!(view.rfcomm_channel(), Some(7));
        assert_eq!(view.profile_version(Uuid::Uuid16(0x1101)), Some(0x0102));
        assert_eq!(view.service_name(), Some(&b"Serial Port"[..]));
        assert_eq!(view.uint16(server::SUPPORTED_FEATURES), Some(0x0011));
        assert_eq!(view.uint32(0x0317), Some(0x0001_0002));
        assert_eq!(view.bool(0x0302), Some(true));
        assert_eq!(
            view.attribute(server::SERVICE_NAME).unwrap().as_text(),
            Some(&b"Serial Port"[..])
        );
    }
}
