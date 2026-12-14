//! Helpers for reading the service-record attributes profiles request.
//!
//! Profile crates tend to ask SDP for the same handful of attributes
//! (`ServiceClassIDList`, `ProtocolDescriptorList`,
//! `BluetoothProfileDescriptorList`, `SupportedFeatures`, and one or two
//! profile-specific values) and then decode them the same way. These helpers
//! keep that decoding in one place.

use super::{
    AttributeList, Element, server::ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST,
    server::BLUETOOTH_PROFILE_DESCRIPTOR_LIST, server::PROTOCOL_DESCRIPTOR_LIST,
    server::SERVICE_CLASS_ID_LIST, server::SERVICE_NAME,
};
use bt_core::{Uuid, well_known};

/// Iterates over the UUIDs in a `ServiceClassIDList`.
///
/// A missing or malformed list yields no items. Callers that need to tell the
/// two apart should inspect the attribute themselves.
pub fn service_class_ids<'a>(attributes: AttributeList<'a>) -> impl Iterator<Item = Uuid> + 'a {
    attributes
        .get(SERVICE_CLASS_ID_LIST)
        .and_then(|element| element.sequence())
        .into_iter()
        .flatten()
        .filter_map(|class| class.as_uuid())
}

/// Returns the unsigned value of attribute `id`, if present.
pub fn uint_attribute(attributes: AttributeList<'_>, id: u16) -> Option<u64> {
    attributes.get(id).and_then(|element| element.as_uint())
}

/// Returns the unsigned value of attribute `id` when it fits in 16 bits.
pub fn uint16_attribute(attributes: AttributeList<'_>, id: u16) -> Option<u16> {
    uint_attribute(attributes, id).and_then(|value| u16::try_from(value).ok())
}

/// Returns the unsigned value of attribute `id` when it fits in 32 bits.
pub fn uint32_attribute(attributes: AttributeList<'_>, id: u16) -> Option<u32> {
    uint_attribute(attributes, id).and_then(|value| u32::try_from(value).ok())
}

/// Returns the boolean value of attribute `id`, if present.
pub fn bool_attribute(attributes: AttributeList<'_>, id: u16) -> Option<bool> {
    attributes.get(id).and_then(|element| element.as_bool())
}

/// Returns the `ServiceName` text bytes, if present.
pub fn service_name<'a>(attributes: AttributeList<'a>) -> Option<&'a [u8]> {
    attributes.get(SERVICE_NAME)?.as_text()
}

/// Returns the profile version advertised in `BluetoothProfileDescriptorList`
/// for `profile`.
///
/// `Some(0)` means the descriptor exists but carries no readable version.
pub fn profile_version(attributes: AttributeList<'_>, profile: Uuid) -> Option<u16> {
    let profiles = attributes
        .get(BLUETOOTH_PROFILE_DESCRIPTOR_LIST)?
        .sequence()?;
    let mut version = None;
    for descriptor in profiles {
        let Some(mut fields) = descriptor.sequence() else {
            continue;
        };
        let Some(uuid) = fields.next().and_then(|field| field.as_uuid()) else {
            continue;
        };
        if uuid.matches(profile) {
            version = Some(
                fields
                    .next()
                    .and_then(|field| field.as_uint())
                    .and_then(|value| u16::try_from(value).ok())
                    .unwrap_or(0),
            );
        }
    }
    version
}

/// Returns the L2CAP PSM from a decoded `ProtocolDescriptorList`.
///
/// The element may be a sequence of protocol descriptors or, when more than one
/// protocol stack is offered, a data element alternative whose members are
/// candidate protocol-stack sequences (Core Spec Vol 3 Part B §5.1.5). The
/// first usable PSM wins.
pub fn protocol_psm(element: Element<'_>) -> Option<u16> {
    first_in_protocol_stacks(element, psm_in_stack)
}

fn psm_in_stack(stack: Element<'_>) -> Option<u16> {
    for protocol in stack.sequence()? {
        let Some(mut fields) = protocol.sequence() else {
            continue;
        };
        let Some(uuid) = fields.next().and_then(|field| field.as_uuid()) else {
            continue;
        };
        if uuid.matches(well_known::L2CAP) {
            return fields
                .next()
                .and_then(|field| field.as_uint())
                .and_then(|value| u16::try_from(value).ok());
        }
    }
    None
}

/// Returns the L2CAP PSM from the `ProtocolDescriptorList` attribute.
pub fn l2cap_psm(attributes: AttributeList<'_>) -> Option<u16> {
    attributes
        .get(PROTOCOL_DESCRIPTOR_LIST)
        .and_then(protocol_psm)
}

/// Returns the RFCOMM server channel from a decoded `ProtocolDescriptorList`.
///
/// The element may be a sequence of protocol descriptors or, when more than one
/// protocol stack is offered, a data element alternative whose members are
/// candidate protocol-stack sequences (Core Spec Vol 3 Part B §5.1.5). The
/// first usable channel wins.
///
/// RFCOMM server channels are numbered 1 through 30; channel 0 (the
/// multiplexer control channel) and values above 30 are rejected.
pub fn protocol_rfcomm_channel(element: Element<'_>) -> Option<u8> {
    first_in_protocol_stacks(element, rfcomm_channel_in_stack)
}

fn rfcomm_channel_in_stack(stack: Element<'_>) -> Option<u8> {
    const MAX_RFCOMM_SERVER_CHANNEL: u8 = 30;
    for protocol in stack.sequence()? {
        let Some(mut fields) = protocol.sequence() else {
            continue;
        };
        let Some(uuid) = fields.next().and_then(|field| field.as_uuid()) else {
            continue;
        };
        if uuid.matches(well_known::RFCOMM) {
            return fields
                .next()
                .and_then(|field| field.as_uint())
                .and_then(|value| u8::try_from(value).ok())
                .filter(|channel| (1..=MAX_RFCOMM_SERVER_CHANNEL).contains(channel));
        }
    }
    None
}

/// Applies `extract` to the protocol stack described by `element`.
///
/// A sequence is a single stack; a data element alternative lists one or more
/// candidate stacks, and the first stack that yields a value wins.
fn first_in_protocol_stacks<'a, T>(
    element: Element<'a>,
    mut extract: impl FnMut(Element<'a>) -> Option<T>,
) -> Option<T> {
    match element.alternative() {
        Some(mut stacks) => stacks.find_map(extract),
        None => extract(element),
    }
}

/// Returns the RFCOMM server channel advertised by a service record.
///
/// The primary `ProtocolDescriptorList` is consulted first; when it has no
/// RFCOMM entry, the additional descriptor lists are searched in order.
pub fn rfcomm_channel(attributes: AttributeList<'_>) -> Option<u8> {
    attributes
        .get(PROTOCOL_DESCRIPTOR_LIST)
        .and_then(protocol_rfcomm_channel)
        .or_else(|| {
            let lists = attributes
                .get(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST)?
                .sequence()?;
            lists.filter_map(protocol_rfcomm_channel).next()
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sdp::Value;

    fn channel_for(channel: u64) -> Option<u8> {
        let rfcomm = [Value::Uuid(well_known::RFCOMM), Value::Uint(channel)];
        let protocols = [Value::Sequence(&rfcomm)];
        let mut buffer = [0u8; 64];
        let len = Value::Sequence(&protocols).encode(&mut buffer).unwrap();
        let (element, _) = Element::decode(&buffer[..len]).unwrap();
        protocol_rfcomm_channel(element)
    }

    #[test]
    fn accepts_only_valid_server_channel_numbers() {
        assert_eq!(channel_for(0), None);
        assert_eq!(channel_for(1), Some(1));
        assert_eq!(channel_for(30), Some(30));
        assert_eq!(channel_for(31), None);
    }

    #[test]
    fn decodes_an_alternative_of_protocol_stacks() {
        let l2cap = [Value::Uuid(well_known::L2CAP), Value::Uint16(0x0003)];
        let rfcomm = [Value::Uuid(well_known::RFCOMM), Value::Uint(5)];
        let stack = [Value::Sequence(&l2cap), Value::Sequence(&rfcomm)];
        let stacks = [Value::Sequence(&stack)];
        let mut buffer = [0u8; 128];
        let len = Value::Alternative(&stacks).encode(&mut buffer).unwrap();
        let (element, _) = Element::decode(&buffer[..len]).unwrap();

        assert_eq!(protocol_psm(element), Some(0x0003));
        assert_eq!(protocol_rfcomm_channel(element), Some(5));
    }

    #[test]
    fn alternative_skips_unusable_stacks() {
        // The first stack advertises L2CAP without a PSM and RFCOMM channel 0;
        // the second stack is usable.
        let unusable_l2cap = [Value::Uuid(well_known::L2CAP)];
        let unusable_rfcomm = [Value::Uuid(well_known::RFCOMM), Value::Uint(0)];
        let unusable = [
            Value::Sequence(&unusable_l2cap),
            Value::Sequence(&unusable_rfcomm),
        ];
        let l2cap = [Value::Uuid(well_known::L2CAP), Value::Uint16(0x0007)];
        let rfcomm = [Value::Uuid(well_known::RFCOMM), Value::Uint(9)];
        let usable = [Value::Sequence(&l2cap), Value::Sequence(&rfcomm)];
        let stacks = [Value::Sequence(&unusable), Value::Sequence(&usable)];
        let mut buffer = [0u8; 128];
        let len = Value::Alternative(&stacks).encode(&mut buffer).unwrap();
        let (element, _) = Element::decode(&buffer[..len]).unwrap();

        assert_eq!(protocol_psm(element), Some(0x0007));
        assert_eq!(protocol_rfcomm_channel(element), Some(9));
    }
}
