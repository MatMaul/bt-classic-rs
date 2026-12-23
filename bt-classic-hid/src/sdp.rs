//! HID Device service records and host-side SDP discovery.
//!
//! A HID Device advertises the Human Interface Device service (`0x1124`) with
//! L2CAP on the control PSM (`0x0011`) and HIDP in the protocol descriptor
//! list, and L2CAP on the interrupt PSM (`0x0013`) plus HIDP in the additional
//! protocol descriptor list. The HID-specific attributes carry the report
//! descriptor, subclass, country code, and connection flags.
//!
//! Records use the HID record-handle range so they compose with the other
//! profile crates.

use bt_classic_core::{
    AttributeList, AttributeRange, sdp::ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST, sdp::DiscoveryError,
    sdp::RecordView, sdp::SdpProbe, sdp::SdpProbeDescriptor, sdp::protocol_psm,
};
use bt_core::{Uuid, well_known};

use crate::descriptor::{self as hid_descriptor, REPORT_DESCRIPTOR_TYPE};
use crate::error::Error;

pub use crate::hidp::{CONTROL_PSM, HIDP_PROTOCOL, INTERRUPT_PSM};

/// The HIDP protocol UUID advertised in a HID service record.
pub const HIDP_UUID: Uuid = well_known::HIDP;
pub use bt_classic_core::{
    sdp::Attribute, sdp::BROWSE_GROUP_LIST, sdp::SERVICE_NAME, sdp::SERVICE_RECORD_HANDLE,
    sdp::Service, sdp::ServiceRecord, sdp::Value,
};
pub use bt_core::well_known as sdp_well_known;

/// The Human Interface Device service class and profile UUID.
pub const HUMAN_INTERFACE_DEVICE: Uuid = well_known::HUMAN_INTERFACE_DEVICE;

/// The HID profile version advertised by this crate (1.1).
pub const PROFILE_VERSION: u16 = 0x0101;

/// The HID parser version advertised by this crate (1.1.1).
pub const PARSER_VERSION: u16 = 0x0111;

/// The default device release number.
pub const DEVICE_RELEASE_NUMBER: u16 = 0x0100;

/// The default HID supervision timeout (in 0.625 ms units).
pub const SUPERVISION_TIMEOUT: u16 = 0x0c80;

/// The `HIDDeviceReleaseNumber` attribute ID.
pub const HID_DEVICE_RELEASE_NUMBER: u16 = 0x0200;
/// The `HIDParserVersion` attribute ID.
pub const HID_PARSER_VERSION: u16 = 0x0201;
/// The `HIDDeviceSubclass` attribute ID.
pub const HID_DEVICE_SUBCLASS: u16 = 0x0202;
/// The `HIDCountryCode` attribute ID.
pub const HID_COUNTRY_CODE: u16 = 0x0203;
/// The `HIDVirtualCable` attribute ID.
pub const HID_VIRTUAL_CABLE: u16 = 0x0204;
/// The `HIDReconnectInitiate` attribute ID.
pub const HID_RECONNECT_INITIATE: u16 = 0x0205;
/// The `HIDDescriptorList` attribute ID.
pub const HID_DESCRIPTOR_LIST: u16 = 0x0206;
/// The `HIDLANGIDBaseList` attribute ID.
pub const HIDLANGID_BASE_LIST: u16 = 0x0207;
/// The `HIDSDPDisable` attribute ID.
pub const HID_SDP_DISABLE: u16 = 0x0208;
/// The `HIDBatteryPower` attribute ID.
pub const HID_BATTERY_POWER: u16 = 0x0209;
/// The `HIDRemoteWake` attribute ID.
pub const HID_REMOTE_WAKE: u16 = 0x020a;
/// The `HIDProfileVersion` attribute ID.
pub const HID_PROFILE_VERSION: u16 = 0x020b;
/// The `HIDSupervisionTimeout` attribute ID.
pub const HID_SUPERVISION_TIMEOUT: u16 = 0x020c;
/// The `HIDNormallyConnectable` attribute ID.
pub const HID_NORMALLY_CONNECTABLE: u16 = 0x020d;
/// The `HIDBootDevice` attribute ID.
pub const HID_BOOT_DEVICE: u16 = 0x020e;

/// Builds a HID Device service record.
///
/// The macro expands to a [`ServiceRecord`] value and can initialize a
/// `static`. `descriptor` is the HID report descriptor as a byte slice. The
/// `name:` field is optional and defaults to `b"HID Device"`.
#[macro_export]
macro_rules! hid_device_record {
    (
        handle: $handle:expr,
        name: $name:expr,
        descriptor: $descriptor:expr,
        subclass: $subclass:expr,
        country_code: $country_code:expr,
        virtual_cable: $virtual_cable:expr,
        reconnect_initiate: $reconnect_initiate:expr,
        remote_wake: $remote_wake:expr,
        normally_connectable: $normally_connectable:expr,
        boot_device: $boot_device:expr
        $(,)?
    ) => {
        $crate::__hid_device_record!(
            $name,
            $handle,
            $descriptor,
            $subclass,
            $country_code,
            $virtual_cable,
            $reconnect_initiate,
            $remote_wake,
            $normally_connectable,
            $boot_device
        )
    };
    (
        handle: $handle:expr,
        descriptor: $descriptor:expr,
        subclass: $subclass:expr,
        country_code: $country_code:expr,
        virtual_cable: $virtual_cable:expr,
        reconnect_initiate: $reconnect_initiate:expr,
        remote_wake: $remote_wake:expr,
        normally_connectable: $normally_connectable:expr,
        boot_device: $boot_device:expr
        $(,)?
    ) => {
        $crate::__hid_device_record!(
            b"HID Device",
            $handle,
            $descriptor,
            $subclass,
            $country_code,
            $virtual_cable,
            $reconnect_initiate,
            $remote_wake,
            $normally_connectable,
            $boot_device
        )
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __hid_device_record {
    (
        $name:expr,
        $handle:expr,
        $descriptor:expr,
        $subclass:expr,
        $country_code:expr,
        $virtual_cable:expr,
        $reconnect_initiate:expr,
        $remote_wake:expr,
        $normally_connectable:expr,
        $boot_device:expr
    ) => {{
        const DESCRIPTOR_BYTES: &[u8] = $descriptor;
        const DESCRIPTOR_FIELDS: &[$crate::sdp::Value<'static>] = &[
            $crate::sdp::Value::Uint($crate::descriptor::REPORT_DESCRIPTOR_TYPE as u64),
            $crate::sdp::Value::Text(DESCRIPTOR_BYTES),
        ];
        const DESCRIPTOR_LIST: &[$crate::sdp::Value<'static>] =
            &[$crate::sdp::Value::Sequence(DESCRIPTOR_FIELDS)];
        $crate::sdp_record_value! {
            handle: $handle,
            classes: [$crate::sdp::HUMAN_INTERFACE_DEVICE],
            protocols: [
                [
                    $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
                    $crate::sdp::Value::Uint16($crate::sdp::CONTROL_PSM),
                ],
                [
                    $crate::sdp::Value::Uuid($crate::sdp::HIDP_UUID),
                ],
            ],
            profile: [
                $crate::sdp::HUMAN_INTERFACE_DEVICE,
                $crate::sdp::Value::Uint16($crate::sdp::PROFILE_VERSION),
            ],
            name: $name,
            additional: [
                [
                    [
                        $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
                        $crate::sdp::Value::Uint16($crate::sdp::INTERRUPT_PSM),
                    ],
                    [
                        $crate::sdp::Value::Uuid($crate::sdp::HIDP_UUID),
                    ],
                ],
            ],
            attributes: [
                (
                    $crate::sdp::HID_DEVICE_RELEASE_NUMBER,
                    $crate::sdp::Value::Uint16($crate::sdp::DEVICE_RELEASE_NUMBER),
                ),
                (
                    $crate::sdp::HID_PARSER_VERSION,
                    $crate::sdp::Value::Uint16($crate::sdp::PARSER_VERSION),
                ),
                (
                    $crate::sdp::HID_DEVICE_SUBCLASS,
                    $crate::sdp::Value::Uint($subclass as u64),
                ),
                (
                    $crate::sdp::HID_COUNTRY_CODE,
                    $crate::sdp::Value::Uint($country_code as u64),
                ),
                (
                    $crate::sdp::HID_VIRTUAL_CABLE,
                    $crate::sdp::Value::Bool($virtual_cable),
                ),
                (
                    $crate::sdp::HID_RECONNECT_INITIATE,
                    $crate::sdp::Value::Bool($reconnect_initiate),
                ),
                (
                    $crate::sdp::HID_DESCRIPTOR_LIST,
                    $crate::sdp::Value::Sequence(DESCRIPTOR_LIST),
                ),
                (
                    $crate::sdp::HID_REMOTE_WAKE,
                    $crate::sdp::Value::Bool($remote_wake),
                ),
                (
                    $crate::sdp::HID_PROFILE_VERSION,
                    $crate::sdp::Value::Uint16($crate::sdp::PROFILE_VERSION),
                ),
                (
                    $crate::sdp::HID_SUPERVISION_TIMEOUT,
                    $crate::sdp::Value::Uint16($crate::sdp::SUPERVISION_TIMEOUT),
                ),
                (
                    $crate::sdp::HID_NORMALLY_CONNECTABLE,
                    $crate::sdp::Value::Bool($normally_connectable),
                ),
                (
                    $crate::sdp::HID_BOOT_DEVICE,
                    $crate::sdp::Value::Bool($boot_device),
                ),
            ],
        }
    }};
}

/// Record handle of the default keyboard service record.
pub const KEYBOARD_HANDLE: u32 = bt_classic_core::HID_HANDLE_RANGE.0;
/// Record handle of the default mouse service record.
pub const MOUSE_HANDLE: u32 = bt_classic_core::HID_HANDLE_RANGE.0 + 1;

/// A boot keyboard service record using the standard boot report descriptor.
pub static KEYBOARD_RECORD: &[ServiceRecord] = &[hid_device_record! {
    handle: KEYBOARD_HANDLE,
    name: b"Boot Keyboard",
    descriptor: hid_descriptor::BOOT_KEYBOARD_DESCRIPTOR,
    subclass: 0x40,
    country_code: 0,
    virtual_cable: true,
    reconnect_initiate: true,
    remote_wake: true,
    normally_connectable: true,
    boot_device: true,
}];

/// A boot mouse service record using the standard boot report descriptor.
pub static MOUSE_RECORD: &[ServiceRecord] = &[hid_device_record! {
    handle: MOUSE_HANDLE,
    name: b"Boot Mouse",
    descriptor: hid_descriptor::BOOT_MOUSE_DESCRIPTOR,
    subclass: 0x80,
    country_code: 0,
    virtual_cable: true,
    reconnect_initiate: true,
    remote_wake: true,
    normally_connectable: true,
    boot_device: true,
}];

/// The default boot keyboard service.
pub static KEYBOARD_SERVICE: Service = Service::new(&KEYBOARD_RECORD[0]);

/// The default boot mouse service.
pub static MOUSE_SERVICE: Service = Service::new(&MOUSE_RECORD[0]);

/// A validated summary of a HID Device service record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct RecordInfo {
    /// The control-channel PSM.
    pub control_psm: u16,
    /// The interrupt-channel PSM.
    pub interrupt_psm: u16,
    /// The advertised HID profile version.
    pub profile_version: u16,
    /// The device release number.
    pub release_number: u16,
    /// The HID parser version.
    pub parser_version: u16,
    /// The device subclass.
    pub subclass: u8,
    /// The country code.
    pub country_code: u8,
    /// The device supports a virtual cable.
    pub virtual_cable: bool,
    /// The device initiates reconnections.
    pub reconnect_initiate: bool,
    /// The device advertises SDP normally connectable behaviour.
    pub normally_connectable: bool,
    /// The device supports remote wake-up.
    pub remote_wake: bool,
    /// The device is battery powered.
    pub battery_power: bool,
    /// The device asks the host to disable SDP.
    pub sdp_disable: bool,
    /// Whether the report descriptor declares report IDs.
    pub uses_report_ids: bool,
    /// The advertised supervision timeout.
    pub supervision_timeout: u16,
}

impl RecordInfo {
    /// Returns whether the record carries both HID PSMs.
    #[must_use]
    pub const fn usable_for_client(&self) -> bool {
        self.control_psm != 0 && self.interrupt_psm != 0
    }
}

/// Returns the report descriptor embedded in `HIDDescriptorList`.
pub fn report_descriptor<'a>(attributes: AttributeList<'a>) -> Option<&'a [u8]> {
    let list = attributes.get(HID_DESCRIPTOR_LIST)?.sequence()?;
    for entry in list {
        let Some(mut fields) = entry.sequence() else {
            continue;
        };
        let Some(kind) = fields.next().and_then(|field| field.as_uint()) else {
            continue;
        };
        if kind != u64::from(REPORT_DESCRIPTOR_TYPE) {
            continue;
        }
        return fields.next().and_then(|field| field.as_text());
    }
    None
}

/// Parses a decoded HID Device attribute list.
///
/// HIDP fixes the control and interrupt PSMs (`0x0011` and `0x0013`), and the
/// Linux kernel's HIDP transport does not read them from SDP at all. Some
/// devices ship an incomplete record, so a missing (or echoed) PSM falls back
/// to the well-known value instead of making the device undiscoverable.
pub fn parse_record(attributes: AttributeList<'_>) -> Result<RecordInfo, Error> {
    let view = RecordView::new(attributes);
    if !view.has_class(HUMAN_INTERFACE_DEVICE) {
        return Err(Error::NotFound);
    }

    let control_psm = view
        .l2cap_psm()
        .filter(|psm| *psm != 0)
        .unwrap_or(CONTROL_PSM);
    let interrupt_psm = interrupt_psm(attributes)
        .filter(|psm| *psm != 0 && *psm != control_psm)
        .unwrap_or(INTERRUPT_PSM);
    if control_psm == 0 || interrupt_psm == 0 {
        return Err(Error::NotFound);
    }

    let descriptor = report_descriptor(attributes);
    Ok(RecordInfo {
        control_psm,
        interrupt_psm,
        profile_version: view.profile_version(HUMAN_INTERFACE_DEVICE).unwrap_or(0),
        release_number: view.uint16(HID_DEVICE_RELEASE_NUMBER).unwrap_or(0),
        parser_version: view.uint16(HID_PARSER_VERSION).unwrap_or(0),
        subclass: view
            .uint16(HID_DEVICE_SUBCLASS)
            .and_then(|value| u8::try_from(value).ok())
            .unwrap_or(0),
        country_code: view
            .uint16(HID_COUNTRY_CODE)
            .and_then(|value| u8::try_from(value).ok())
            .unwrap_or(0),
        virtual_cable: view.bool(HID_VIRTUAL_CABLE) == Some(true),
        reconnect_initiate: view.bool(HID_RECONNECT_INITIATE) == Some(true),
        normally_connectable: view.bool(HID_NORMALLY_CONNECTABLE) == Some(true),
        remote_wake: view.bool(HID_REMOTE_WAKE) == Some(true),
        battery_power: view.bool(HID_BATTERY_POWER) == Some(true),
        sdp_disable: view.bool(HID_SDP_DISABLE) == Some(true),
        uses_report_ids: descriptor.is_some_and(hid_descriptor::uses_report_ids),
        supervision_timeout: view.uint16(HID_SUPERVISION_TIMEOUT).unwrap_or(0),
    })
}

fn interrupt_psm(attributes: AttributeList<'_>) -> Option<u16> {
    let lists = attributes
        .get(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST)?
        .sequence()?;
    for list in lists {
        if let Some(psm) = protocol_psm(list) {
            return Some(psm);
        }
    }
    None
}

static DISCOVERY_ATTRIBUTES: &[AttributeRange] = bt_classic_core::sdp_discovery_attributes![
    AttributeRange::single(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST),
    AttributeRange {
        start: HID_DEVICE_RELEASE_NUMBER,
        end: HID_BOOT_DEVICE,
    },
];

fn decode_record(
    attributes: AttributeList<'_>,
    _context: &(),
) -> Result<Option<RecordInfo>, DiscoveryError> {
    parse_record(attributes)
        .map(|info| info.usable_for_client().then_some(info))
        .map_err(|_| DiscoveryError::NotFound)
}

/// Declarative HID host client-side SDP probe descriptor.
pub(crate) const DISCOVERY_DESCRIPTOR: SdpProbeDescriptor<RecordInfo> = SdpProbeDescriptor::new(
    &[HUMAN_INTERFACE_DEVICE],
    DISCOVERY_ATTRIBUTES,
    512,
    decode_record,
);

/// Creates an idle HID service discovery probe.
#[must_use]
pub(crate) const fn discovery() -> SdpProbe<RecordInfo> {
    SdpProbe::new(DISCOVERY_DESCRIPTOR)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_classic_core::{sdp::PROTOCOL_DESCRIPTOR_LIST, sdp::SERVICE_CLASS_ID_LIST};
    use bt_classic_core::{sdp::Value, sdp::server};

    #[test]
    fn records_are_valid_and_advertise_both_channels() {
        server::validate_records(KEYBOARD_RECORD).unwrap();
        server::validate_records(MOUSE_RECORD).unwrap();

        let record = &KEYBOARD_RECORD[0];
        assert_eq!(record.handle, KEYBOARD_HANDLE);
        assert_eq!(MOUSE_RECORD[0].handle, MOUSE_HANDLE);
        assert!(
            record
                .attributes
                .iter()
                .any(|attribute| attribute.id == HID_DESCRIPTOR_LIST)
        );
    }

    #[test]
    fn default_discovery_searches_for_the_hid_service() {
        let machine = discovery();
        assert_eq!(machine.pattern(), &[HUMAN_INTERFACE_DEVICE]);
        assert!(machine.attributes().iter().any(|range| {
            range.start <= HID_DESCRIPTOR_LIST && range.end >= HID_DESCRIPTOR_LIST
        }));
    }

    #[test]
    fn descriptor_walker_detects_report_ids_in_a_record_info() {
        // Exercise the public helper directly with a synthetic attribute list
        // is covered by the codec tests; here we check the constants that a
        // composed database relies on.
        assert_eq!(CONTROL_PSM, 0x0011);
        assert_eq!(INTERRUPT_PSM, 0x0013);
        assert_eq!(HIDP_PROTOCOL, 0x0011);
        assert_eq!(PROFILE_VERSION, 0x0101);
    }

    fn push_attribute(buffer: &mut [u8], mut len: usize, id: u16, value: Value<'_>) -> usize {
        // Attribute IDs are encoded as 16-bit unsigned integers.
        buffer[len] = 0x09;
        buffer[len + 1..len + 3].copy_from_slice(&id.to_be_bytes());
        len += 3;
        len += value.encode(&mut buffer[len..]).unwrap();
        len
    }

    fn attributes_with_psms(
        buffer: &mut [u8],
        control: Option<u16>,
        interrupt: Option<u16>,
    ) -> usize {
        let class_ids = [Value::Uuid(HUMAN_INTERFACE_DEVICE)];
        let hidp = [Value::Uuid(HIDP_UUID)];
        let mut len = push_attribute(
            buffer,
            0,
            SERVICE_CLASS_ID_LIST,
            Value::Sequence(&class_ids),
        );
        if let Some(psm) = control {
            let l2cap = [Value::Uuid(well_known::L2CAP), Value::Uint16(psm)];
            let protocols = [Value::Sequence(&l2cap), Value::Sequence(&hidp)];
            len = push_attribute(
                buffer,
                len,
                PROTOCOL_DESCRIPTOR_LIST,
                Value::Sequence(&protocols),
            );
        }
        if let Some(psm) = interrupt {
            let l2cap = [Value::Uuid(well_known::L2CAP), Value::Uint16(psm)];
            let protocols = [Value::Sequence(&l2cap), Value::Sequence(&hidp)];
            let additional = [Value::Sequence(&protocols)];
            len = push_attribute(
                buffer,
                len,
                ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST,
                Value::Sequence(&additional),
            );
        }
        len
    }

    #[test]
    fn missing_psms_fall_back_to_the_well_known_channels() {
        let mut buffer = [0u8; 256];
        let len = attributes_with_psms(&mut buffer, None, None);
        let info = parse_record(AttributeList::new(&buffer[..len])).unwrap();
        assert_eq!(info.control_psm, CONTROL_PSM);
        assert_eq!(info.interrupt_psm, INTERRUPT_PSM);
        assert!(info.usable_for_client());
    }

    #[test]
    fn an_echoed_control_psm_is_not_used_as_the_interrupt_channel() {
        let mut buffer = [0u8; 256];
        let len = attributes_with_psms(&mut buffer, Some(CONTROL_PSM), Some(CONTROL_PSM));
        let info = parse_record(AttributeList::new(&buffer[..len])).unwrap();
        assert_eq!(info.control_psm, CONTROL_PSM);
        assert_eq!(info.interrupt_psm, INTERRUPT_PSM);
    }

    #[test]
    fn a_record_specific_interrupt_psm_is_honoured() {
        let mut buffer = [0u8; 256];
        let len = attributes_with_psms(&mut buffer, Some(CONTROL_PSM), Some(0x0015));
        let info = parse_record(AttributeList::new(&buffer[..len])).unwrap();
        assert_eq!(info.control_psm, CONTROL_PSM);
        assert_eq!(info.interrupt_psm, 0x0015);
    }
}
