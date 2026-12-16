//! Local services: the single source of truth for SDP and bearer bindings.
//!
//! A [`Service`] wraps the service record advertised to peers and exposes the
//! local endpoints encoded in that record. The composed stack and single-profile
//! applications use the same [`Service`] values for both the SDP database and
//! the RFCOMM/L2CAP registration, so the two cannot describe different devices.
//!
//! Records remain static for now. A future `alloc` build can add an owned
//! service source without changing the callers of [`ServiceSet`].

use super::Value;
use super::error::SdpError;
use super::{
    server::ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST, server::PROTOCOL_DESCRIPTOR_LIST,
    server::ServiceRecord,
};
use bt_core::{Uuid, well_known};
use core::ops::Deref;

/// A local service advertised through SDP.
///
/// The record is the authoritative description: the bearer endpoints returned
/// by [`Service::l2cap_psms`] and [`Service::rfcomm_channels`] are decoded from
/// its `ProtocolDescriptorList` and `AdditionalProtocolDescriptorList`, so a
/// service cannot advertise one endpoint while registering another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Service {
    record: &'static ServiceRecord,
}

impl Deref for Service {
    type Target = ServiceRecord;

    fn deref(&self) -> &Self::Target {
        self.record
    }
}

impl Service {
    /// Wraps a static service record.
    #[must_use]
    pub const fn new(record: &'static ServiceRecord) -> Self {
        Self { record }
    }

    /// Returns the underlying service record.
    #[must_use]
    pub const fn record(&self) -> &'static ServiceRecord {
        self.record
    }

    /// Returns the service record handle.
    #[must_use]
    pub const fn handle(&self) -> u32 {
        self.record.handle
    }

    /// Iterates over the `ServiceClassIDList` UUIDs.
    pub fn service_class_ids(&self) -> impl Iterator<Item = Uuid> + '_ {
        self.record.service_class_ids()
    }

    /// Iterates over every L2CAP PSM advertised by this service.
    ///
    /// Both the primary `ProtocolDescriptorList` and every additional protocol
    /// descriptor list are inspected. The SDP server PSM is not included.
    pub fn l2cap_psms(&self) -> impl Iterator<Item = u16> + '_ {
        self.protocol_lists()
            .flat_map(|list| list.iter())
            .filter_map(|protocol| {
                let Value::Sequence(fields) = protocol else {
                    return None;
                };
                protocol_uuid(fields)
                    .filter(|uuid| uuid.matches(well_known::L2CAP))
                    .and_then(|_| fields.get(1))
                    .and_then(uint16_value)
            })
    }

    /// Iterates over every RFCOMM server channel advertised by this service.
    ///
    /// Both the primary `ProtocolDescriptorList` and every additional protocol
    /// descriptor list are inspected.
    pub fn rfcomm_channels(&self) -> impl Iterator<Item = u8> + '_ {
        self.protocol_lists()
            .flat_map(|list| list.iter())
            .filter_map(|protocol| {
                let Value::Sequence(fields) = protocol else {
                    return None;
                };
                protocol_uuid(fields)
                    .filter(|uuid| uuid.matches(well_known::RFCOMM))
                    .and_then(|_| fields.get(1))
                    .and_then(uint_value)
                    .and_then(|channel| u8::try_from(channel).ok())
                    .filter(|channel| (1..=30).contains(channel))
            })
    }

    /// Returns the first L2CAP PSM, which is the primary bearer for a
    /// single-transport service.
    #[must_use]
    pub fn primary_l2cap_psm(&self) -> Option<u16> {
        self.l2cap_psms().next()
    }

    /// Returns the first RFCOMM server channel, which is the primary bearer for
    /// an RFCOMM service.
    #[must_use]
    pub fn primary_rfcomm_channel(&self) -> Option<u8> {
        self.rfcomm_channels().next()
    }

    /// Returns whether this service advertises `psm`.
    #[must_use]
    pub fn advertises_l2cap_psm(&self, psm: u16) -> bool {
        self.l2cap_psms().any(|value| value == psm)
    }

    /// Returns whether this service advertises `channel`.
    #[must_use]
    pub fn advertises_rfcomm_channel(&self, channel: u8) -> bool {
        self.rfcomm_channels().any(|value| value == channel)
    }

    fn protocol_lists(&self) -> impl Iterator<Item = &'static [Value<'static>]> + '_ {
        let primary = self
            .record
            .attribute(PROTOCOL_DESCRIPTOR_LIST)
            .map(|attribute| stack_slices(&attribute.value))
            .into_iter()
            .flatten();

        let additional = self
            .record
            .attribute(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST)
            .into_iter()
            .flat_map(|attribute| match attribute.value {
                Value::Sequence(lists) => lists,
                _ => &[],
            })
            .flat_map(stack_slices);

        primary.chain(additional)
    }
}

/// Returns the candidate protocol-stack sequences in a descriptor-list value.
///
/// A `ProtocolDescriptorList` is a sequence of protocol descriptors or, when
/// more than one stack is offered, a data element alternative whose members are
/// protocol-stack sequences (Core Spec Vol 3 Part B §5.1.5).
fn stack_slices(value: &'static Value<'static>) -> impl Iterator<Item = &'static [Value<'static>]> {
    let (single, members): (Option<&'static Value<'static>>, &'static [Value<'static>]) =
        match *value {
            Value::Sequence(_) => (Some(value), &[]),
            Value::Alternative(members) => (None, members),
            _ => (None, &[]),
        };
    single
        .into_iter()
        .chain(members)
        .filter_map(|stack| match stack {
            Value::Sequence(protocols) => Some(*protocols),
            _ => None,
        })
}

fn protocol_uuid(fields: &[Value<'_>]) -> Option<Uuid> {
    match fields.first()? {
        Value::Uuid(uuid) => Some(*uuid),
        _ => None,
    }
}

fn uint_value(value: &Value<'_>) -> Option<u64> {
    match value {
        Value::Uint(value) => Some(*value),
        Value::Uint16(value) => Some(u64::from(*value)),
        Value::Uint32(value) => Some(u64::from(*value)),
        _ => None,
    }
}

fn uint16_value(value: &Value<'_>) -> Option<u16> {
    uint_value(value).and_then(|value| u16::try_from(value).ok())
}

/// A bounded set of [`Service`] values.
///
/// The set is the SDP database and the list of local endpoints a stack should
/// expose. It is copied by value, so `SdpConfig` and `Config` stay `Copy`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServiceSet {
    services: &'static [Service],
}

impl ServiceSet {
    /// Wraps a static service slice.
    #[must_use]
    pub const fn new(services: &'static [Service]) -> Self {
        Self { services }
    }

    /// Creates an empty set, which disables the SDP server.
    #[must_use]
    pub const fn empty() -> Self {
        Self { services: &[] }
    }

    /// Returns the wrapped slice.
    #[must_use]
    pub const fn as_slice(&self) -> &'static [Service] {
        self.services
    }

    /// Returns the number of services.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.services.len()
    }

    /// Returns whether the set is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.services.is_empty()
    }

    /// Iterates over the services.
    pub fn iter(&self) -> core::slice::Iter<'static, Service> {
        self.services.iter()
    }

    /// Iterates over every advertised L2CAP PSM.
    pub fn l2cap_psms(&self) -> impl Iterator<Item = u16> + '_ {
        self.services.iter().flat_map(Service::l2cap_psms)
    }

    /// Iterates over every advertised RFCOMM server channel.
    pub fn rfcomm_channels(&self) -> impl Iterator<Item = u8> + '_ {
        self.services.iter().flat_map(Service::rfcomm_channels)
    }

    /// Returns whether any service advertises `psm`.
    #[must_use]
    pub fn advertises_l2cap_psm(&self, psm: u16) -> bool {
        self.services
            .iter()
            .any(|service| service.advertises_l2cap_psm(psm))
    }

    /// Returns whether any service advertises `channel`.
    #[must_use]
    pub fn advertises_rfcomm_channel(&self, channel: u8) -> bool {
        self.services
            .iter()
            .any(|service| service.advertises_rfcomm_channel(channel))
    }

    /// Validates every record and rejects duplicate handles.
    ///
    /// This is the startup check for the static registry. It mirrors
    /// [`super::server::validate_records`] for the wrapped records.
    pub fn validate(&self) -> Result<(), SdpError> {
        for (index, service) in self.services.iter().enumerate() {
            super::server::validate_record(service.record())?;
            for other in &self.services[index + 1..] {
                if other.handle() == service.handle() {
                    return Err(SdpError::InvalidServiceRecordHandle);
                }
            }
        }
        Ok(())
    }
}

impl<'a> IntoIterator for &'a ServiceSet {
    type Item = &'a Service;
    type IntoIter = core::slice::Iter<'a, Service>;

    fn into_iter(self) -> Self::IntoIter {
        self.services.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{sdp::Attribute, sdp::ServiceRecord};

    const CLASSES: &[Value<'static>] = &[Value::Uuid(well_known::SERIAL_PORT)];
    const L2CAP: &[Value<'static>] = &[Value::Uuid(well_known::L2CAP), Value::Uint16(0x0003)];
    const RFCOMM: &[Value<'static>] = &[Value::Uuid(well_known::RFCOMM), Value::Uint(7)];
    const PROTOCOLS: &[Value<'static>] = &[Value::Sequence(L2CAP), Value::Sequence(RFCOMM)];
    const ATTRIBUTES: &[Attribute] = &[
        Attribute::new(0x0000, Value::Uint32(0x0006_0001)),
        Attribute::new(0x0001, Value::Sequence(CLASSES)),
        Attribute::new(0x0004, Value::Sequence(PROTOCOLS)),
    ];
    static RECORD: ServiceRecord = ServiceRecord::new(0x0006_0001, ATTRIBUTES);

    #[test]
    fn derives_bearers_from_the_record() {
        let service = Service::new(&RECORD);
        assert_eq!(service.handle(), 0x0006_0001);
        assert_eq!(service.l2cap_psms().collect::<std::vec::Vec<_>>(), [0x0003]);
        assert_eq!(service.rfcomm_channels().collect::<std::vec::Vec<_>>(), [7]);
        assert_eq!(service.primary_l2cap_psm(), Some(0x0003));
        assert_eq!(service.primary_rfcomm_channel(), Some(7));
        assert!(
            service
                .service_class_ids()
                .any(|uuid| uuid.matches(well_known::SERIAL_PORT))
        );
    }

    #[test]
    fn validation_accepts_a_single_record() {
        static SERVICES: [Service; 1] = [Service::new(&RECORD)];
        ServiceSet::new(&SERVICES).validate().unwrap();
    }

    #[test]
    fn additional_protocol_lists_contribute_bearers() {
        const ALT_L2CAP: &[Value<'static>] =
            &[Value::Uuid(well_known::L2CAP), Value::Uint16(0x001b)];
        const ALT_RFCOMM: &[Value<'static>] = &[Value::Uuid(well_known::RFCOMM), Value::Uint(9)];
        const ALT_PROTOCOLS: &[Value<'static>] =
            &[Value::Sequence(ALT_L2CAP), Value::Sequence(ALT_RFCOMM)];
        const ADDITIONAL: &[Value<'static>] = &[Value::Sequence(ALT_PROTOCOLS)];
        const ATTRIBUTES: &[Attribute] = &[
            Attribute::new(0x0001, Value::Sequence(CLASSES)),
            Attribute::new(0x0004, Value::Sequence(PROTOCOLS)),
            Attribute::new(0x000d, Value::Sequence(ADDITIONAL)),
        ];
        static RECORD: ServiceRecord = ServiceRecord::new(0x0006_0002, ATTRIBUTES);

        let service = Service::new(&RECORD);
        assert_eq!(
            service.l2cap_psms().collect::<std::vec::Vec<_>>(),
            [0x0003, 0x001b]
        );
        assert_eq!(
            service.rfcomm_channels().collect::<std::vec::Vec<_>>(),
            [7, 9]
        );
    }

    #[test]
    fn alternative_protocol_descriptor_lists_contribute_bearers() {
        const ALT_L2CAP: &[Value<'static>] =
            &[Value::Uuid(well_known::L2CAP), Value::Uint16(0x0019)];
        const ALT_RFCOMM: &[Value<'static>] = &[Value::Uuid(well_known::RFCOMM), Value::Uint(11)];
        const ALT_PROTOCOLS: &[Value<'static>] =
            &[Value::Sequence(ALT_L2CAP), Value::Sequence(ALT_RFCOMM)];
        const STACKS: &[Value<'static>] = &[Value::Sequence(ALT_PROTOCOLS)];
        const ATTRIBUTES: &[Attribute] = &[
            Attribute::new(0x0001, Value::Sequence(CLASSES)),
            Attribute::new(0x0004, Value::Alternative(STACKS)),
        ];
        static RECORD: ServiceRecord = ServiceRecord::new(0x0006_0003, ATTRIBUTES);

        let service = Service::new(&RECORD);
        assert_eq!(service.l2cap_psms().collect::<std::vec::Vec<_>>(), [0x0019]);
        assert_eq!(
            service.rfcomm_channels().collect::<std::vec::Vec<_>>(),
            [11]
        );
        assert_eq!(service.primary_l2cap_psm(), Some(0x0019));
        assert_eq!(service.primary_rfcomm_channel(), Some(11));
    }

    #[test]
    fn duplicate_handles_are_rejected() {
        static SERVICES: [Service; 2] = [Service::new(&RECORD), Service::new(&RECORD)];
        assert_eq!(
            ServiceSet::new(&SERVICES).validate(),
            Err(crate::sdp::SdpError::InvalidServiceRecordHandle)
        );
    }
}
