//! PBAP application-parameter encoding and decoding.
//!
//! PBAP carries request and response options in the OBEX
//! `ApplicationParameters` header. Each parameter is a one-octet tag, a
//! one-octet length, and the value. This module provides a fixed-size typed
//! representation, a writer, and a bounded parser. Unknown tags are ignored.

use bt_classic_core::wire::{Reader, Writer};
use bt_classic_obex::{Bytes, MAX_APPLICATION_PARAMETERS};

use crate::profile::{
    Order, PropertyMask, SearchProperty, SupportedFeatures, VCardFormat, VCardSelectorOperator,
};
use crate::{Error, MAX_SEARCH_VALUE};

/// PBAP application-parameter tags.
pub mod tag {
    /// `Order`.
    pub const ORDER: u8 = 0x01;
    /// `SearchValue`.
    pub const SEARCH_VALUE: u8 = 0x02;
    /// `SearchProperty`.
    pub const SEARCH_PROPERTY: u8 = 0x03;
    /// `MaxListCount`.
    pub const MAX_LIST_COUNT: u8 = 0x04;
    /// `ListStartOffset`.
    pub const LIST_START_OFFSET: u8 = 0x05;
    /// `PropertySelector`.
    pub const PROPERTY_SELECTOR: u8 = 0x06;
    /// `Format`.
    pub const FORMAT: u8 = 0x07;
    /// `PhonebookSize`.
    pub const PHONEBOOK_SIZE: u8 = 0x08;
    /// `NewMissedCalls`.
    pub const NEW_MISSED_CALLS: u8 = 0x09;
    /// `PrimaryVersionCounter`.
    pub const PRIMARY_VERSION_COUNTER: u8 = 0x0a;
    /// `SecondaryVersionCounter`.
    pub const SECONDARY_VERSION_COUNTER: u8 = 0x0b;
    /// `vCardSelector`.
    pub const VCARD_SELECTOR: u8 = 0x0c;
    /// `DatabaseIdentifier`.
    pub const DATABASE_IDENTIFIER: u8 = 0x0d;
    /// `vCardSelectorOperator`.
    pub const VCARD_SELECTOR_OPERATOR: u8 = 0x0e;
    /// `ResetNewMissedCalls`.
    pub const RESET_NEW_MISSED_CALLS: u8 = 0x0f;
    /// `PbapSupportedFeatures`.
    pub const PBAP_SUPPORTED_FEATURES: u8 = 0x10;
}

/// A decoded `ApplicationParameters` header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ApplicationParameters {
    /// `Order`.
    pub order: Option<Order>,
    /// `SearchValue`.
    pub search_value: Option<Bytes<MAX_SEARCH_VALUE>>,
    /// `SearchProperty`.
    pub search_property: Option<SearchProperty>,
    /// `MaxListCount`.
    pub max_list_count: Option<u16>,
    /// `ListStartOffset`.
    pub list_start_offset: Option<u16>,
    /// `PropertySelector`.
    pub property_selector: Option<PropertyMask>,
    /// `Format`.
    pub format: Option<VCardFormat>,
    /// `PhonebookSize`.
    pub phonebook_size: Option<u16>,
    /// `NewMissedCalls`.
    pub new_missed_calls: Option<u8>,
    /// `PrimaryVersionCounter`.
    pub primary_version_counter: Option<Bytes<16>>,
    /// `SecondaryVersionCounter`.
    pub secondary_version_counter: Option<Bytes<16>>,
    /// `vCardSelector`.
    pub vcard_selector: Option<PropertyMask>,
    /// `DatabaseIdentifier`.
    pub database_identifier: Option<Bytes<16>>,
    /// `vCardSelectorOperator`.
    pub vcard_selector_operator: Option<VCardSelectorOperator>,
    /// `ResetNewMissedCalls`.
    pub reset_new_missed_calls: Option<bool>,
    /// `PbapSupportedFeatures`.
    pub supported_features: Option<SupportedFeatures>,
}

impl ApplicationParameters {
    /// Creates an empty parameter list.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            order: None,
            search_value: None,
            search_property: None,
            max_list_count: None,
            list_start_offset: None,
            property_selector: None,
            format: None,
            phonebook_size: None,
            new_missed_calls: None,
            primary_version_counter: None,
            secondary_version_counter: None,
            vcard_selector: None,
            database_identifier: None,
            vcard_selector_operator: None,
            reset_new_missed_calls: None,
            supported_features: None,
        }
    }

    /// Creates a request that asks only for the number of entries.
    #[must_use]
    pub const fn size_request() -> Self {
        let mut parameters = Self::new();
        parameters.max_list_count = Some(0);
        parameters
    }

    /// Creates a listing search for `value` on `property`.
    pub fn search(property: SearchProperty, value: &[u8]) -> Result<Self, Error> {
        let mut parameters = Self::new();
        parameters.search_property = Some(property);
        parameters.search_value = Some(Bytes::from_slice(value)?);
        Ok(parameters)
    }

    /// Encodes the parameters into `out`.
    ///
    /// Returns the number of bytes written. The list is bounded by the
    /// application-parameter header limit.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Error> {
        let limit = out.len().min(MAX_APPLICATION_PARAMETERS);
        let mut writer = Writer::new(&mut out[..limit]);
        if let Some(order) = self.order {
            put_u8(&mut writer, tag::ORDER, order.as_raw())?;
        }
        if let Some(value) = self.search_value {
            put_bytes(&mut writer, tag::SEARCH_VALUE, value.as_slice())?;
        }
        if let Some(property) = self.search_property {
            put_u8(&mut writer, tag::SEARCH_PROPERTY, property.as_raw())?;
        }
        if let Some(value) = self.max_list_count {
            put_u16(&mut writer, tag::MAX_LIST_COUNT, value)?;
        }
        if let Some(value) = self.list_start_offset {
            put_u16(&mut writer, tag::LIST_START_OFFSET, value)?;
        }
        if let Some(mask) = self.property_selector {
            put_u64(&mut writer, tag::PROPERTY_SELECTOR, mask.bits())?;
        }
        if let Some(format) = self.format {
            put_u8(&mut writer, tag::FORMAT, format.as_raw())?;
        }
        if let Some(value) = self.phonebook_size {
            put_u16(&mut writer, tag::PHONEBOOK_SIZE, value)?;
        }
        if let Some(value) = self.new_missed_calls {
            put_u8(&mut writer, tag::NEW_MISSED_CALLS, value)?;
        }
        if let Some(value) = self.primary_version_counter {
            put_bytes(&mut writer, tag::PRIMARY_VERSION_COUNTER, value.as_slice())?;
        }
        if let Some(value) = self.secondary_version_counter {
            put_bytes(
                &mut writer,
                tag::SECONDARY_VERSION_COUNTER,
                value.as_slice(),
            )?;
        }
        if let Some(mask) = self.vcard_selector {
            put_u64(&mut writer, tag::VCARD_SELECTOR, mask.bits())?;
        }
        if let Some(value) = self.database_identifier {
            put_bytes(&mut writer, tag::DATABASE_IDENTIFIER, value.as_slice())?;
        }
        if let Some(operator) = self.vcard_selector_operator {
            put_u8(&mut writer, tag::VCARD_SELECTOR_OPERATOR, operator.as_raw())?;
        }
        if let Some(value) = self.reset_new_missed_calls {
            put_u8(&mut writer, tag::RESET_NEW_MISSED_CALLS, u8::from(value))?;
        }
        if let Some(features) = self.supported_features {
            put_u32(&mut writer, tag::PBAP_SUPPORTED_FEATURES, features.bits())?;
        }
        Ok(writer.written())
    }

    /// Parses an `ApplicationParameters` header.
    ///
    /// Unknown tags are skipped. A known tag with a wrong length is rejected
    /// because accepting it would silently misread the request.
    pub fn parse(data: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(data);
        let mut parameters = Self::new();
        while !reader.is_empty() {
            let tag = reader.u8().map_err(|_| Error::Malformed)?;
            let length = usize::from(reader.u8().map_err(|_| Error::Malformed)?);
            let value = reader.take(length).map_err(|_| Error::Malformed)?;
            match tag {
                tag::ORDER => {
                    parameters.order = Some(Order::from_raw(one(value)?).ok_or(Error::Malformed)?);
                }
                tag::SEARCH_VALUE => {
                    parameters.search_value = Some(Bytes::from_slice(value)?);
                }
                tag::SEARCH_PROPERTY => {
                    parameters.search_property =
                        Some(SearchProperty::from_raw(one(value)?).ok_or(Error::Malformed)?);
                }
                tag::MAX_LIST_COUNT => {
                    parameters.max_list_count = Some(u16::from_be_bytes(two(value)?));
                }
                tag::LIST_START_OFFSET => {
                    parameters.list_start_offset = Some(u16::from_be_bytes(two(value)?));
                }
                tag::PROPERTY_SELECTOR => {
                    parameters.property_selector =
                        Some(PropertyMask::from_bits(u64::from_be_bytes(eight(value)?)));
                }
                tag::FORMAT => {
                    parameters.format =
                        Some(VCardFormat::from_raw(one(value)?).ok_or(Error::Malformed)?);
                }
                tag::PHONEBOOK_SIZE => {
                    parameters.phonebook_size = Some(u16::from_be_bytes(two(value)?));
                }
                tag::NEW_MISSED_CALLS => {
                    parameters.new_missed_calls = Some(one(value)?);
                }
                tag::PRIMARY_VERSION_COUNTER => {
                    parameters.primary_version_counter = Some(counter(value)?);
                }
                tag::SECONDARY_VERSION_COUNTER => {
                    parameters.secondary_version_counter = Some(counter(value)?);
                }
                tag::VCARD_SELECTOR => {
                    parameters.vcard_selector =
                        Some(PropertyMask::from_bits(u64::from_be_bytes(eight(value)?)));
                }
                tag::DATABASE_IDENTIFIER => {
                    parameters.database_identifier = Some(counter(value)?);
                }
                tag::VCARD_SELECTOR_OPERATOR => {
                    parameters.vcard_selector_operator =
                        Some(VCardSelectorOperator::from_raw(one(value)?).ok_or(Error::Malformed)?);
                }
                tag::RESET_NEW_MISSED_CALLS => {
                    parameters.reset_new_missed_calls = Some(one(value)? != 0);
                }
                tag::PBAP_SUPPORTED_FEATURES => {
                    parameters.supported_features = Some(SupportedFeatures::from_bits(
                        u32::from_be_bytes(four(value)?),
                    ));
                }
                _ => {}
            }
        }
        Ok(parameters)
    }
}

fn put_u8(writer: &mut Writer<'_>, tag: u8, value: u8) -> Result<(), Error> {
    writer.u8(tag).map_err(|_| Error::NoResources)?;
    writer.u8(1).map_err(|_| Error::NoResources)?;
    writer.u8(value).map_err(|_| Error::NoResources)
}

fn put_u16(writer: &mut Writer<'_>, tag: u8, value: u16) -> Result<(), Error> {
    writer.u8(tag).map_err(|_| Error::NoResources)?;
    writer.u8(2).map_err(|_| Error::NoResources)?;
    writer.be_u16(value).map_err(|_| Error::NoResources)
}

fn put_u32(writer: &mut Writer<'_>, tag: u8, value: u32) -> Result<(), Error> {
    writer.u8(tag).map_err(|_| Error::NoResources)?;
    writer.u8(4).map_err(|_| Error::NoResources)?;
    writer.be_u32(value).map_err(|_| Error::NoResources)
}

fn put_u64(writer: &mut Writer<'_>, tag: u8, value: u64) -> Result<(), Error> {
    writer.u8(tag).map_err(|_| Error::NoResources)?;
    writer.u8(8).map_err(|_| Error::NoResources)?;
    writer.be_u64(value).map_err(|_| Error::NoResources)
}

fn put_bytes(writer: &mut Writer<'_>, tag: u8, value: &[u8]) -> Result<(), Error> {
    if value.len() > u8::MAX as usize {
        return Err(Error::NoResources);
    }
    writer.u8(tag).map_err(|_| Error::NoResources)?;
    writer
        .u8(value.len() as u8)
        .map_err(|_| Error::NoResources)?;
    writer.bytes(value).map_err(|_| Error::NoResources)
}

fn one(value: &[u8]) -> Result<u8, Error> {
    value
        .first()
        .copied()
        .filter(|_| value.len() == 1)
        .ok_or(Error::Malformed)
}

fn two(value: &[u8]) -> Result<[u8; 2], Error> {
    value.try_into().map_err(|_| Error::Malformed)
}

fn four(value: &[u8]) -> Result<[u8; 4], Error> {
    value.try_into().map_err(|_| Error::Malformed)
}

fn eight(value: &[u8]) -> Result<[u8; 8], Error> {
    value.try_into().map_err(|_| Error::Malformed)
}

fn counter(value: &[u8]) -> Result<Bytes<16>, Error> {
    if value.len() != 16 {
        return Err(Error::Malformed);
    }
    Ok(Bytes::from_slice(value)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_request_parameters() {
        let parameters = ApplicationParameters {
            order: Some(Order::Alphanumeric),
            search_value: Some(Bytes::from_slice(b"Alice").unwrap()),
            search_property: Some(SearchProperty::Name),
            max_list_count: Some(100),
            list_start_offset: Some(5),
            property_selector: Some(PropertyMask::FN),
            format: Some(VCardFormat::VCard30),
            ..ApplicationParameters::new()
        };
        let mut buffer = [0u8; MAX_APPLICATION_PARAMETERS];
        let length = parameters.encode(&mut buffer).unwrap();
        assert_eq!(
            ApplicationParameters::parse(&buffer[..length]).unwrap(),
            parameters
        );
    }

    #[test]
    fn round_trips_response_parameters() {
        let parameters = ApplicationParameters {
            phonebook_size: Some(42),
            new_missed_calls: Some(3),
            primary_version_counter: Some(Bytes::from_slice(&[0x11; 16]).unwrap()),
            secondary_version_counter: Some(Bytes::from_slice(&[0x22; 16]).unwrap()),
            database_identifier: Some(Bytes::from_slice(&[0x33; 16]).unwrap()),
            supported_features: Some(SupportedFeatures::ALL),
            ..ApplicationParameters::new()
        };
        let mut buffer = [0u8; MAX_APPLICATION_PARAMETERS];
        let length = parameters.encode(&mut buffer).unwrap();
        assert_eq!(
            ApplicationParameters::parse(&buffer[..length]).unwrap(),
            parameters
        );
    }

    #[test]
    fn ignores_unknown_tags() {
        let data = [0x7f, 2, 0xaa, 0xbb, tag::PHONEBOOK_SIZE, 2, 0, 7];
        let parameters = ApplicationParameters::parse(&data).unwrap();
        assert_eq!(parameters.phonebook_size, Some(7));
    }

    #[test]
    fn rejects_truncated_and_wrong_length_values() {
        assert_eq!(
            ApplicationParameters::parse(&[tag::MAX_LIST_COUNT, 2, 0]),
            Err(Error::Malformed)
        );
        assert_eq!(
            ApplicationParameters::parse(&[tag::PHONEBOOK_SIZE, 1, 0]),
            Err(Error::Malformed)
        );
        assert_eq!(
            ApplicationParameters::parse(&[tag::FORMAT, 1, 9]),
            Err(Error::Malformed)
        );
        assert_eq!(
            ApplicationParameters::parse(&[tag::DATABASE_IDENTIFIER, 4, 0, 0, 0, 0]),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn size_request_only_carries_max_list_count() {
        let parameters = ApplicationParameters::size_request();
        let mut buffer = [0u8; 16];
        let length = parameters.encode(&mut buffer).unwrap();
        assert_eq!(&buffer[..length], &[tag::MAX_LIST_COUNT, 2, 0, 0]);
    }
}
