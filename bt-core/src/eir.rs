//! Extended Inquiry Response (EIR) parsing and construction.
//!
//! EIR data is a sequence of length-type-value records. Parsing is
//! allocation-free and bounds-checked: a record that claims more bytes than
//! remain terminates iteration, and truncated records are skipped. Unknown
//! record types are exposed through [`Eir::records`] and otherwise ignored.
//!
//! [`Eir::service_uuid_lists16`] and its 32- and 128-bit counterparts preserve
//! whether each service UUID list is complete or incomplete. The flattened
//! [`Eir::service_uuids16`] / `32` / `128` iterators merge both kinds in record
//! order and are convenience accessors.
//!
//! [`EirAdvertisement`] builds the local EIR written with `Write Extended
//! Inquiry Response`. It owns a fixed 240-octet buffer and rejects records that
//! do not fit or that would exceed the one-octet record length.

use core::iter::FusedIterator;

use crate::addr::ClassOfDevice;
use crate::error::Error;

/// Maximum length of an Extended Inquiry Response, in octets.
pub const MAX_EIR_LEN: usize = 240;

/// EIR data type: flags.
pub const EIR_FLAGS: u8 = 0x01;
/// EIR data type: incomplete list of 16-bit service UUIDs.
pub const EIR_UUID16_INCOMPLETE: u8 = 0x02;
/// EIR data type: complete list of 16-bit service UUIDs.
pub const EIR_UUID16_COMPLETE: u8 = 0x03;
/// EIR data type: incomplete list of 32-bit service UUIDs.
pub const EIR_UUID32_INCOMPLETE: u8 = 0x04;
/// EIR data type: complete list of 32-bit service UUIDs.
pub const EIR_UUID32_COMPLETE: u8 = 0x05;
/// EIR data type: incomplete list of 128-bit service UUIDs.
pub const EIR_UUID128_INCOMPLETE: u8 = 0x06;
/// EIR data type: complete list of 128-bit service UUIDs.
pub const EIR_UUID128_COMPLETE: u8 = 0x07;
/// EIR data type: shortened local name.
pub const EIR_NAME_SHORT: u8 = 0x08;
/// EIR data type: complete local name.
pub const EIR_NAME_COMPLETE: u8 = 0x09;
/// EIR data type: transmit power level.
pub const EIR_TX_POWER: u8 = 0x0a;
/// EIR data type: Class of Device.
pub const EIR_CLASS_OF_DEVICE: u8 = 0x0d;
/// EIR data type: service data.
pub const EIR_SERVICE_DATA: u8 = 0x16;
/// EIR data type: manufacturer-specific data.
pub const EIR_MANUFACTURER_DATA: u8 = 0xff;

/// A local Extended Inquiry Response advertisement.
///
/// The advertisement is a fixed-size buffer so it can live in the BR/EDR
/// host's `HostConfig`.
/// Build it with the `add_*` methods, which append length-type-value records and
/// return [`Error::BufferTooSmall`] rather than truncating. The EIR wire format
/// allows at most 240 octets of records.
///
/// `HostConfig` is provided by the BR/EDR host core.
#[derive(Clone, Copy, PartialEq, Eq, derive_more::Debug)]
#[debug(
    "EirAdvertisement {{ fec_required: {}, data: {:?} }}",
    self.fec_required,
    self.as_bytes()
)]
pub struct EirAdvertisement {
    data: [u8; MAX_EIR_LEN],
    len: u8,
    fec_required: bool,
}

impl EirAdvertisement {
    /// Creates an empty advertisement.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            data: [0; MAX_EIR_LEN],
            len: 0,
            fec_required: false,
        }
    }

    /// Returns whether the controller should transmit with FEC required.
    #[must_use]
    pub const fn fec_required(&self) -> bool {
        self.fec_required
    }

    /// Sets whether the controller should require FEC.
    pub fn set_fec_required(&mut self, required: bool) {
        self.fec_required = required;
    }

    /// Returns the encoded record length in octets.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns whether the advertisement contains no records.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the encoded EIR bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.data[..usize::from(self.len)]
    }

    /// Removes every record. The FEC setting is preserved.
    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// Appends an arbitrary length-type-value record.
    ///
    /// The `data` slice is the record payload; the data-type octet is supplied
    /// separately. A record whose payload exceeds 254 octets, or that does not
    /// fit in the remaining EIR space, is rejected.
    pub fn add_record(&mut self, data_type: u8, data: &[u8]) -> Result<(), Error> {
        let record_len = data.len().checked_add(1).ok_or(Error::InvalidParameter)?;
        if record_len > usize::from(u8::MAX) {
            return Err(Error::InvalidParameter);
        }
        let start = usize::from(self.len);
        let end = start
            .checked_add(record_len + 1)
            .ok_or(Error::InvalidParameter)?;
        if end > MAX_EIR_LEN {
            return Err(Error::BufferTooSmall);
        }

        self.data[start] = record_len as u8;
        self.data[start + 1] = data_type;
        self.data[start + 2..end].copy_from_slice(data);
        self.len = end as u8;
        Ok(())
    }

    /// Appends a flags record.
    pub fn add_flags(&mut self, flags: u8) -> Result<(), Error> {
        self.add_record(EIR_FLAGS, &[flags])
    }

    /// Appends a 16-bit service UUID list.
    ///
    /// Set `complete` when the list contains every 16-bit service UUID the
    /// device advertises, or clear it for an incomplete list.
    pub fn add_service_uuids16(&mut self, complete: bool, uuids: &[u16]) -> Result<(), Error> {
        let payload_len = uuids.len().checked_mul(2).ok_or(Error::InvalidParameter)?;
        let mut bytes = [0u8; MAX_EIR_LEN];
        let bytes = bytes.get_mut(..payload_len).ok_or(Error::BufferTooSmall)?;
        for (index, uuid) in uuids.iter().enumerate() {
            bytes[index * 2..index * 2 + 2].copy_from_slice(&uuid.to_le_bytes());
        }
        self.add_record(
            if complete {
                EIR_UUID16_COMPLETE
            } else {
                EIR_UUID16_INCOMPLETE
            },
            bytes,
        )
    }

    /// Appends a 32-bit service UUID list.
    pub fn add_service_uuids32(&mut self, complete: bool, uuids: &[u32]) -> Result<(), Error> {
        let payload_len = uuids.len().checked_mul(4).ok_or(Error::InvalidParameter)?;
        let mut bytes = [0u8; MAX_EIR_LEN];
        let bytes = bytes.get_mut(..payload_len).ok_or(Error::BufferTooSmall)?;
        for (index, uuid) in uuids.iter().enumerate() {
            bytes[index * 4..index * 4 + 4].copy_from_slice(&uuid.to_le_bytes());
        }
        self.add_record(
            if complete {
                EIR_UUID32_COMPLETE
            } else {
                EIR_UUID32_INCOMPLETE
            },
            bytes,
        )
    }

    /// Appends a 128-bit service UUID list in EIR wire order (little-endian).
    ///
    /// Use [`crate::uuid::Uuid::to_le_128`] to convert a canonical UUID.
    pub fn add_service_uuids128(
        &mut self,
        complete: bool,
        uuids: &[[u8; 16]],
    ) -> Result<(), Error> {
        let payload_len = uuids.len().checked_mul(16).ok_or(Error::InvalidParameter)?;
        let mut bytes = [0u8; MAX_EIR_LEN];
        let bytes = bytes.get_mut(..payload_len).ok_or(Error::BufferTooSmall)?;
        for (index, uuid) in uuids.iter().enumerate() {
            bytes[index * 16..index * 16 + 16].copy_from_slice(uuid);
        }
        self.add_record(
            if complete {
                EIR_UUID128_COMPLETE
            } else {
                EIR_UUID128_INCOMPLETE
            },
            bytes,
        )
    }

    /// Appends a complete local name record.
    pub fn add_local_name(&mut self, name: &str) -> Result<(), Error> {
        self.add_record(EIR_NAME_COMPLETE, name.as_bytes())
    }

    /// Appends a shortened local name record.
    pub fn add_shortened_local_name(&mut self, name: &str) -> Result<(), Error> {
        self.add_record(EIR_NAME_SHORT, name.as_bytes())
    }

    /// Returns a copy whose local-name record reflects `name`.
    ///
    /// The device name sent in the EIR is owned by the Host
    /// (`HostConfig::local_name`), not by the advertisement, so any complete
    /// (`0x09`) or shortened (`0x08`) name record already present is dropped and
    /// a fresh one is appended following the rules in Vol 3 Part C §8:
    ///
    /// - A name that fits is sent as a complete name.
    /// - A name that does not fit is sent as a shortened name, truncated to the
    ///   space that remains.
    /// - An empty name produces a zero-length complete-name record when it fits.
    /// - When no room is left for a name record, no name is sent (§8 rule 1b/2a).
    ///
    /// `HostConfig::local_name` is provided by the BR/EDR host core.
    #[must_use]
    pub fn with_local_name(&self, name: &str) -> Self {
        let mut result = Self {
            data: [0; MAX_EIR_LEN],
            len: 0,
            fec_required: self.fec_required,
        };
        // Every record comes from a valid advertisement, so re-adding it without
        // the name records always fits.
        for record in Eir::new(self.as_bytes()).records() {
            if matches!(record.data_type, EIR_NAME_COMPLETE | EIR_NAME_SHORT) {
                continue;
            }
            let _ = result.add_record(record.data_type, record.data);
        }
        result.append_name(name);
        result
    }

    /// Appends the name record for `name` within the remaining space.
    fn append_name(&mut self, name: &str) {
        let remaining = MAX_EIR_LEN - usize::from(self.len);
        let bytes = name.as_bytes();

        if bytes.is_empty() {
            // Rule 1a: a zero-length complete-name record when it fits.
            if remaining >= 2 {
                let _ = self.add_record(EIR_NAME_COMPLETE, &[]);
            }
            return;
        }

        if bytes.len() + 2 <= remaining {
            let _ = self.add_record(EIR_NAME_COMPLETE, bytes);
            return;
        }

        // Rule 2a: mark the name shortened and truncate it to the space left.
        // A tag plus one length octet still has to fit, but a zero-octet
        // shortened name is allowed.
        if remaining >= 2 {
            let mut end = remaining - 2;
            while end > 0 && !name.is_char_boundary(end) {
                end -= 1;
            }
            let _ = self.add_record(EIR_NAME_SHORT, &bytes[..end]);
        }
    }

    /// Appends a Class of Device record.
    pub fn add_class_of_device(&mut self, class_of_device: ClassOfDevice) -> Result<(), Error> {
        self.add_record(EIR_CLASS_OF_DEVICE, &class_of_device.to_hci_bytes())
    }

    /// Appends a transmit-power record.
    pub fn add_tx_power(&mut self, power: i8) -> Result<(), Error> {
        self.add_record(EIR_TX_POWER, &[power as u8])
    }

    /// Appends a 16-bit service-data record.
    pub fn add_service_data(&mut self, uuid: u16, data: &[u8]) -> Result<(), Error> {
        let payload_len = data.len().checked_add(2).ok_or(Error::InvalidParameter)?;
        let mut bytes = [0u8; MAX_EIR_LEN];
        let bytes = bytes.get_mut(..payload_len).ok_or(Error::BufferTooSmall)?;
        bytes[..2].copy_from_slice(&uuid.to_le_bytes());
        bytes[2..].copy_from_slice(data);
        self.add_record(EIR_SERVICE_DATA, bytes)
    }

    /// Appends a manufacturer-specific data record.
    ///
    /// The payload is the 2-octet little-endian `company_id` followed by
    /// `data`.
    pub fn add_manufacturer_data(&mut self, company_id: u16, data: &[u8]) -> Result<(), Error> {
        let payload_len = data.len().checked_add(2).ok_or(Error::InvalidParameter)?;
        let mut bytes = [0u8; MAX_EIR_LEN];
        let bytes = bytes.get_mut(..payload_len).ok_or(Error::BufferTooSmall)?;
        bytes[..2].copy_from_slice(&company_id.to_le_bytes());
        bytes[2..].copy_from_slice(data);
        self.add_record(EIR_MANUFACTURER_DATA, bytes)
    }
}

impl Default for EirAdvertisement {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for EirAdvertisement {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(
            f,
            "EirAdvertisement {{ fec_required: {}, data: {=[u8]} }}",
            self.fec_required,
            self.as_bytes()
        )
    }
}

/// A single EIR length-type-value record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EirRecord<'a> {
    /// Record data type.
    pub data_type: u8,
    /// Record payload, excluding the length and type octets.
    pub data: &'a [u8],
}

/// Iterator over the records in an EIR blob.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EirRecords<'a> {
    data: &'a [u8],
}

impl<'a> Iterator for EirRecords<'a> {
    type Item = EirRecord<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let (&length, rest) = self.data.split_first()?;
        if length == 0 {
            // A zero length octet marks the end of significant data.
            self.data = &[];
            return None;
        }

        let length = usize::from(length);
        if rest.len() < length {
            // Truncated record: stop rather than exposing a partial value.
            self.data = &[];
            return None;
        }

        let (record, remaining) = rest.split_at(length);
        self.data = remaining;

        Some(EirRecord {
            data_type: record[0],
            data: &record[1..],
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.data.len()))
    }
}

impl FusedIterator for EirRecords<'_> {}

/// Whether an EIR local-name record is complete or shortened.
///
/// A shortened name (Vol 3 Part C §8) tells the receiver that a remote name
/// request is required to obtain the full name of the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum NameKind {
    /// The record is a complete local name (`0x09`).
    Complete,
    /// The record is a shortened local name (`0x08`).
    Shortened,
}

/// A parsed view over an EIR blob.
///
/// The view is cheap to copy and borrows the raw bytes. Use [`Eir::records`]
/// for the full record list or the convenience accessors for common types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Eir<'a> {
    raw: &'a [u8],
}

impl<'a> Eir<'a> {
    /// Creates a view over `raw` EIR bytes.
    #[must_use]
    pub const fn new(raw: &'a [u8]) -> Self {
        Self { raw }
    }

    /// Returns the raw EIR bytes.
    #[must_use]
    pub const fn raw(self) -> &'a [u8] {
        self.raw
    }

    /// Returns whether the EIR blob contains no parseable records.
    ///
    /// A zero-length octet terminates the significant part (Vol 3 Part C §8),
    /// so the all-zero EIR a controller reports when it failed to receive an
    /// extended inquiry response is empty even though [`Eir::raw`] is not. A
    /// truncated first record is also empty because [`Eir::records`] yields
    /// nothing for it. A valid first record followed by a truncated tail is
    /// still non-empty; the iterator simply stops at the truncated record.
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.records().next().is_none()
    }

    /// Iterates over the raw records.
    #[must_use]
    pub const fn records(self) -> EirRecords<'a> {
        EirRecords { data: self.raw }
    }

    /// Returns the flags value, if present.
    pub fn flags(self) -> Option<u8> {
        self.records()
            .find(|record| record.data_type == EIR_FLAGS && !record.data.is_empty())
            .map(|record| record.data[0])
    }

    /// Returns the preferred local name together with the tag that carried it.
    ///
    /// A complete name wins over a shortened name, matching the previous
    /// `local_name()` behaviour. The payload may be empty when the record is
    /// present but zero-length.
    pub fn local_name_with_kind(self) -> Option<(NameKind, &'a [u8])> {
        let mut shortened = None;
        for record in self.records() {
            match record.data_type {
                EIR_NAME_COMPLETE => return Some((NameKind::Complete, record.data)),
                EIR_NAME_SHORT => shortened = Some(record.data),
                _ => {}
            }
        }
        shortened.map(|data| (NameKind::Shortened, data))
    }

    /// Returns the complete local name if present, otherwise the shortened
    /// name.
    ///
    /// This convenience accessor does not distinguish the two tags. Use
    /// [`Eir::local_name_with_kind`] when the kind matters.
    pub fn local_name(self) -> Option<&'a [u8]> {
        self.local_name_with_kind().map(|(_, name)| name)
    }

    /// Returns the transmit power level, if present.
    pub fn tx_power(self) -> Option<i8> {
        self.records()
            .find(|record| record.data_type == EIR_TX_POWER && !record.data.is_empty())
            .map(|record| record.data[0] as i8)
    }

    /// Returns the Class of Device, if present.
    pub fn class_of_device(self) -> Option<ClassOfDevice> {
        self.records()
            .find(|record| record.data_type == EIR_CLASS_OF_DEVICE && record.data.len() >= 3)
            .map(|record| {
                ClassOfDevice::from_hci_bytes([record.data[0], record.data[1], record.data[2]])
            })
    }

    /// Returns the first manufacturer-specific data entry as
    /// `(company_id, data)`, if present.
    ///
    /// Records shorter than the 2-octet Company Identifier are ignored.
    pub fn manufacturer_data(self) -> Option<(u16, &'a [u8])> {
        self.records()
            .find(|record| record.data_type == EIR_MANUFACTURER_DATA && record.data.len() >= 2)
            .map(|record| {
                let company_id = u16::from_le_bytes([record.data[0], record.data[1]]);
                (company_id, &record.data[2..])
            })
    }

    /// Returns the first service-data entry as `(uuid16, data)`, if present.
    pub fn service_data(self) -> Option<(u16, &'a [u8])> {
        self.records()
            .find(|record| record.data_type == EIR_SERVICE_DATA && record.data.len() >= 2)
            .map(|record| {
                let uuid = u16::from_le_bytes([record.data[0], record.data[1]]);
                (uuid, &record.data[2..])
            })
    }

    /// Iterates over the 16-bit service UUIDs in incomplete and complete
    /// lists, in record order.
    ///
    /// This flattens the lists and discards each list's completeness. Use
    /// [`Eir::service_uuid_lists16`] when the complete/incomplete distinction
    /// matters.
    pub fn service_uuids16(self) -> impl Iterator<Item = u16> + 'a {
        self.service_uuid_lists16()
            .flat_map(ServiceUuidList16::uuids)
    }

    /// Iterates over the 16-bit service UUID list records, preserving whether
    /// each list is complete or incomplete.
    #[must_use]
    pub const fn service_uuid_lists16(self) -> ServiceUuidLists16<'a> {
        ServiceUuidLists16 {
            records: self.records(),
        }
    }

    /// Iterates over the 32-bit service UUIDs in incomplete and complete
    /// lists, in record order.
    ///
    /// This flattens the lists and discards each list's completeness. Use
    /// [`Eir::service_uuid_lists32`] when the complete/incomplete distinction
    /// matters.
    pub fn service_uuids32(self) -> impl Iterator<Item = u32> + 'a {
        self.service_uuid_lists32()
            .flat_map(ServiceUuidList32::uuids)
    }

    /// Iterates over the 32-bit service UUID list records, preserving whether
    /// each list is complete or incomplete.
    #[must_use]
    pub const fn service_uuid_lists32(self) -> ServiceUuidLists32<'a> {
        ServiceUuidLists32 {
            records: self.records(),
        }
    }

    /// Iterates over the 128-bit service UUIDs in incomplete and complete
    /// lists, in record order.
    ///
    /// This flattens the lists and discards each list's completeness. Use
    /// [`Eir::service_uuid_lists128`] when the complete/incomplete distinction
    /// matters.
    pub fn service_uuids128(self) -> impl Iterator<Item = [u8; 16]> + 'a {
        self.service_uuid_lists128()
            .flat_map(ServiceUuidList128::uuids)
    }

    /// Iterates over the 128-bit service UUID list records, preserving whether
    /// each list is complete or incomplete.
    #[must_use]
    pub const fn service_uuid_lists128(self) -> ServiceUuidLists128<'a> {
        ServiceUuidLists128 {
            records: self.records(),
        }
    }
}

/// Whether an EIR service UUID list is complete or incomplete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ServiceUuidListKind {
    /// Incomplete list (`0x02`, `0x04`, `0x06`): the device has additional
    /// service UUIDs that were not advertised.
    Incomplete,
    /// Complete list (`0x03`, `0x05`, `0x07`): every service UUID the device
    /// offers is present in the list.
    Complete,
}

/// One 16-bit service UUID list record in an EIR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceUuidList16<'a> {
    kind: ServiceUuidListKind,
    data: &'a [u8],
}

impl<'a> ServiceUuidList16<'a> {
    /// Returns whether the list is complete or incomplete.
    #[must_use]
    pub const fn kind(self) -> ServiceUuidListKind {
        self.kind
    }

    /// Returns whether the list is complete.
    #[must_use]
    pub const fn is_complete(self) -> bool {
        matches!(self.kind, ServiceUuidListKind::Complete)
    }

    /// Iterates over the UUIDs in this list.
    ///
    /// A trailing partial UUID is ignored.
    #[must_use]
    pub const fn uuids(self) -> Uuids16<'a> {
        Uuids16 { data: self.data }
    }
}

/// Iterator over 16-bit EIR service UUID lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceUuidLists16<'a> {
    records: EirRecords<'a>,
}

impl<'a> Iterator for ServiceUuidLists16<'a> {
    type Item = ServiceUuidList16<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let record = self.records.next()?;
            let kind = match record.data_type {
                EIR_UUID16_INCOMPLETE => ServiceUuidListKind::Incomplete,
                EIR_UUID16_COMPLETE => ServiceUuidListKind::Complete,
                _ => continue,
            };
            return Some(ServiceUuidList16 {
                kind,
                data: record.data,
            });
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, self.records.size_hint().1)
    }
}

impl FusedIterator for ServiceUuidLists16<'_> {}

/// Iterator over 16-bit EIR service UUIDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Uuids16<'a> {
    data: &'a [u8],
}

impl Iterator for Uuids16<'_> {
    type Item = u16;

    fn next(&mut self) -> Option<Self::Item> {
        if self.data.len() < 2 {
            self.data = &[];
            return None;
        }
        let (value, rest) = self.data.split_at(2);
        self.data = rest;
        Some(u16::from_le_bytes([value[0], value[1]]))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.data.len() / 2;
        (remaining, Some(remaining))
    }
}

impl FusedIterator for Uuids16<'_> {}

/// One 32-bit service UUID list record in an EIR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceUuidList32<'a> {
    kind: ServiceUuidListKind,
    data: &'a [u8],
}

impl<'a> ServiceUuidList32<'a> {
    /// Returns whether the list is complete or incomplete.
    #[must_use]
    pub const fn kind(self) -> ServiceUuidListKind {
        self.kind
    }

    /// Returns whether the list is complete.
    #[must_use]
    pub const fn is_complete(self) -> bool {
        matches!(self.kind, ServiceUuidListKind::Complete)
    }

    /// Iterates over the UUIDs in this list.
    ///
    /// A trailing partial UUID is ignored.
    #[must_use]
    pub const fn uuids(self) -> Uuids32<'a> {
        Uuids32 { data: self.data }
    }
}

/// Iterator over 32-bit EIR service UUID lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceUuidLists32<'a> {
    records: EirRecords<'a>,
}

impl<'a> Iterator for ServiceUuidLists32<'a> {
    type Item = ServiceUuidList32<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let record = self.records.next()?;
            let kind = match record.data_type {
                EIR_UUID32_INCOMPLETE => ServiceUuidListKind::Incomplete,
                EIR_UUID32_COMPLETE => ServiceUuidListKind::Complete,
                _ => continue,
            };
            return Some(ServiceUuidList32 {
                kind,
                data: record.data,
            });
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, self.records.size_hint().1)
    }
}

impl FusedIterator for ServiceUuidLists32<'_> {}

/// Iterator over 32-bit EIR service UUIDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Uuids32<'a> {
    data: &'a [u8],
}

impl Iterator for Uuids32<'_> {
    type Item = u32;

    fn next(&mut self) -> Option<Self::Item> {
        if self.data.len() < 4 {
            self.data = &[];
            return None;
        }
        let (value, rest) = self.data.split_at(4);
        self.data = rest;
        Some(u32::from_le_bytes([value[0], value[1], value[2], value[3]]))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.data.len() / 4;
        (remaining, Some(remaining))
    }
}

impl FusedIterator for Uuids32<'_> {}

/// One 128-bit service UUID list record in an EIR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceUuidList128<'a> {
    kind: ServiceUuidListKind,
    data: &'a [u8],
}

impl<'a> ServiceUuidList128<'a> {
    /// Returns whether the list is complete or incomplete.
    #[must_use]
    pub const fn kind(self) -> ServiceUuidListKind {
        self.kind
    }

    /// Returns whether the list is complete.
    #[must_use]
    pub const fn is_complete(self) -> bool {
        matches!(self.kind, ServiceUuidListKind::Complete)
    }

    /// Iterates over the UUIDs in this list.
    ///
    /// A trailing partial UUID is ignored.
    #[must_use]
    pub const fn uuids(self) -> Uuids128<'a> {
        Uuids128 { data: self.data }
    }
}

/// Iterator over 128-bit EIR service UUID lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceUuidLists128<'a> {
    records: EirRecords<'a>,
}

impl<'a> Iterator for ServiceUuidLists128<'a> {
    type Item = ServiceUuidList128<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let record = self.records.next()?;
            let kind = match record.data_type {
                EIR_UUID128_INCOMPLETE => ServiceUuidListKind::Incomplete,
                EIR_UUID128_COMPLETE => ServiceUuidListKind::Complete,
                _ => continue,
            };
            return Some(ServiceUuidList128 {
                kind,
                data: record.data,
            });
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, self.records.size_hint().1)
    }
}

impl FusedIterator for ServiceUuidLists128<'_> {}

/// Iterator over 128-bit EIR service UUIDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Uuids128<'a> {
    data: &'a [u8],
}

impl Iterator for Uuids128<'_> {
    type Item = [u8; 16];

    fn next(&mut self) -> Option<Self::Item> {
        if self.data.len() < 16 {
            self.data = &[];
            return None;
        }
        let (value, rest) = self.data.split_at(16);
        self.data = rest;
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(value);
        Some(uuid)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.data.len() / 16;
        (remaining, Some(remaining))
    }
}

impl FusedIterator for Uuids128<'_> {}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::{vec, vec::Vec};

    fn eir(records: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for record in records {
            out.push(record.len() as u8);
            out.extend_from_slice(record);
        }
        out
    }

    fn record_data(view: Eir<'_>, data_type: u8) -> Option<&[u8]> {
        view.records()
            .find(|record| record.data_type == data_type)
            .map(|record| record.data)
    }

    #[test]
    fn records_are_iterated_and_zero_terminates() {
        let raw = eir(&[&[EIR_FLAGS, 0x06], &[EIR_TX_POWER, 0xf4]]);
        let mut raw = raw;
        raw.push(0); // padding
        raw.push(0xff); // must not be parsed

        let records: Vec<_> = Eir::new(&raw).records().collect();
        assert_eq!(
            records,
            vec![
                EirRecord {
                    data_type: EIR_FLAGS,
                    data: &[0x06],
                },
                EirRecord {
                    data_type: EIR_TX_POWER,
                    data: &[0xf4],
                },
            ]
        );
    }

    #[test]
    fn truncated_record_stops_iteration() {
        let raw = [0x05, EIR_FLAGS, 0x06];
        assert_eq!(Eir::new(&raw).records().next(), None);
    }

    #[test]
    fn common_fields_are_parsed() {
        let name = b"Peer";
        let mut name_record = vec![EIR_NAME_COMPLETE];
        name_record.extend_from_slice(name);
        let raw = eir(&[
            &[EIR_FLAGS, 0x06],
            &[EIR_UUID16_COMPLETE, 0x01, 0x11, 0x02, 0x11],
            &[EIR_CLASS_OF_DEVICE, 0x04, 0x03, 0x02],
            &[EIR_TX_POWER, 0x04],
            &name_record,
        ]);

        let view = Eir::new(&raw);
        assert_eq!(view.flags(), Some(0x06));
        assert_eq!(view.local_name(), Some(&b"Peer"[..]));
        assert_eq!(
            view.class_of_device(),
            Some(ClassOfDevice::from_hci_bytes([0x04, 0x03, 0x02]))
        );
        assert_eq!(view.tx_power(), Some(4));
        assert_eq!(
            view.service_uuids16().collect::<Vec<_>>(),
            vec![0x1101, 0x1102]
        );
        let lists: Vec<_> = view
            .service_uuid_lists16()
            .map(|list| (list.kind(), list.uuids().collect::<Vec<_>>()))
            .collect();
        assert_eq!(
            lists,
            vec![(ServiceUuidListKind::Complete, vec![0x1101, 0x1102])]
        );
    }

    #[test]
    fn service_uuid_lists_preserve_completeness() {
        let raw = eir(&[
            &[EIR_UUID16_INCOMPLETE, 0x01, 0x11],
            &[EIR_UUID16_COMPLETE, 0x02, 0x11, 0x03, 0x11],
            &[EIR_UUID16_INCOMPLETE],
        ]);

        let view = Eir::new(&raw);
        let lists: Vec<_> = view
            .service_uuid_lists16()
            .map(|list| {
                (
                    list.kind(),
                    list.is_complete(),
                    list.uuids().collect::<Vec<_>>(),
                )
            })
            .collect();
        assert_eq!(
            lists,
            vec![
                (ServiceUuidListKind::Incomplete, false, vec![0x1101]),
                (ServiceUuidListKind::Complete, true, vec![0x1102, 0x1103]),
                (ServiceUuidListKind::Incomplete, false, vec![]),
            ]
        );
        assert_eq!(
            view.service_uuids16().collect::<Vec<_>>(),
            vec![0x1101, 0x1102, 0x1103]
        );
    }

    #[test]
    fn wide_service_uuid_lists_preserve_completeness() {
        let raw = eir(&[
            &[EIR_UUID32_INCOMPLETE, 0x01, 0x00, 0x00, 0x00],
            &[
                EIR_UUID128_COMPLETE,
                0,
                1,
                2,
                3,
                4,
                5,
                6,
                7,
                8,
                9,
                10,
                11,
                12,
                13,
                14,
                15,
            ],
        ]);

        let view = Eir::new(&raw);
        let list32 = view.service_uuid_lists32().next().unwrap();
        assert_eq!(list32.kind(), ServiceUuidListKind::Incomplete);
        assert!(!list32.is_complete());
        assert_eq!(list32.uuids().collect::<Vec<_>>(), vec![1]);

        let list128 = view.service_uuid_lists128().next().unwrap();
        assert_eq!(list128.kind(), ServiceUuidListKind::Complete);
        assert!(list128.is_complete());
        assert_eq!(
            list128.uuids().collect::<Vec<_>>(),
            vec![[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]]
        );
    }

    #[test]
    fn complete_name_wins_over_shortened_name() {
        let raw = eir(&[
            &[EIR_NAME_SHORT, b'P'],
            &[EIR_NAME_COMPLETE, b'P', b'e', b'e', b'r'],
        ]);
        let view = Eir::new(&raw);
        assert_eq!(view.local_name(), Some(&b"Peer"[..]));
        assert_eq!(
            view.local_name_with_kind(),
            Some((NameKind::Complete, &b"Peer"[..]))
        );
        assert_eq!(record_data(view, EIR_NAME_COMPLETE), Some(&b"Peer"[..]));
        assert_eq!(record_data(view, EIR_NAME_SHORT), Some(&b"P"[..]));
    }

    #[test]
    fn shortened_name_reports_its_kind() {
        let raw = eir(&[&[EIR_NAME_SHORT, b'P', b'e']]);
        let view = Eir::new(&raw);
        assert_eq!(
            view.local_name_with_kind(),
            Some((NameKind::Shortened, &b"Pe"[..]))
        );
        assert_eq!(view.local_name(), Some(&b"Pe"[..]));
        assert_eq!(record_data(view, EIR_NAME_COMPLETE), None);
        assert_eq!(record_data(view, EIR_NAME_SHORT), Some(&b"Pe"[..]));
    }

    #[test]
    fn empty_complete_name_is_still_a_complete_tag() {
        let raw = eir(&[&[EIR_NAME_COMPLETE]]);
        let view = Eir::new(&raw);
        assert_eq!(
            view.local_name_with_kind(),
            Some((NameKind::Complete, &[][..]))
        );
        assert_eq!(record_data(view, EIR_NAME_COMPLETE), Some(&[][..]));
        assert_eq!(record_data(view, EIR_NAME_SHORT), None);
    }

    #[test]
    fn emptied_complete_name_does_not_hide_a_shortened_name() {
        let raw = eir(&[&[EIR_NAME_COMPLETE], &[EIR_NAME_SHORT, b'P']]);
        let view = Eir::new(&raw);
        // A zero-length complete tag wins as a tag, but the stack must treat the
        // empty payload as "no name" rather than as a name to install.
        assert_eq!(
            view.local_name_with_kind(),
            Some((NameKind::Complete, &[][..]))
        );
        assert_eq!(record_data(view, EIR_NAME_SHORT), Some(&b"P"[..]));
    }

    #[test]
    fn uuid32_and_uuid128_are_parsed() {
        let raw = eir(&[
            &[EIR_UUID32_COMPLETE, 0x01, 0x00, 0x00, 0x00],
            &[
                EIR_UUID128_COMPLETE,
                0,
                1,
                2,
                3,
                4,
                5,
                6,
                7,
                8,
                9,
                10,
                11,
                12,
                13,
                14,
                15,
            ],
        ]);

        let view = Eir::new(&raw);
        assert_eq!(view.service_uuids32().collect::<Vec<_>>(), vec![1]);
        assert_eq!(
            view.service_uuids128().collect::<Vec<_>>(),
            vec![[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]]
        );
    }

    #[test]
    fn service_and_manufacturer_data_are_exposed() {
        let raw = eir(&[
            &[EIR_SERVICE_DATA, 0x01, 0x11, 0xaa, 0xbb],
            &[EIR_MANUFACTURER_DATA, 0x0f, 0x00, 0x42],
        ]);

        let view = Eir::new(&raw);
        assert_eq!(view.service_data(), Some((0x1101, &[0xaa, 0xbb][..])));
        assert_eq!(view.manufacturer_data(), Some((0x000f, &[0x42][..])));
    }

    #[test]
    fn short_manufacturer_data_is_ignored() {
        let raw = eir(&[
            &[EIR_MANUFACTURER_DATA],
            &[EIR_MANUFACTURER_DATA, 0x0f],
            &[EIR_MANUFACTURER_DATA, 0x4c, 0x00],
        ]);

        let view = Eir::new(&raw);
        assert_eq!(view.manufacturer_data(), Some((0x004c, &[][..])));
    }

    #[test]
    fn empty_eir_has_no_fields() {
        let view = Eir::new(&[]);
        assert!(view.is_empty());
        assert_eq!(view.flags(), None);
        assert_eq!(view.local_name(), None);
        assert_eq!(view.service_uuids16().next(), None);
        assert_eq!(view.service_uuid_lists16().next(), None);
    }

    #[test]
    fn emptiness_follows_parseable_records() {
        // The all-zero sentinel a controller reports when it did not receive
        // an extended inquiry response must count as empty.
        let zeroed = [0u8; MAX_EIR_LEN];
        assert!(Eir::new(&zeroed).is_empty());
        assert_eq!(Eir::new(&zeroed).records().next(), None);

        // A leading zero terminator followed by padding is empty too.
        assert!(Eir::new(&[0x00, 0xff]).is_empty());
        // A truncated first record yields no records, so it is empty.
        assert!(Eir::new(&[0x05, EIR_FLAGS, 0x06]).is_empty());
        // A complete first record makes the blob non-empty, even when a
        // truncated record follows it.
        assert!(!Eir::new(&[0x02, EIR_FLAGS, 0x06]).is_empty());
        assert!(!Eir::new(&[0x02, EIR_FLAGS, 0x06, 0x05, EIR_TX_POWER]).is_empty());
    }

    #[test]
    fn advertisement_encodes_records() {
        let mut advertisement = EirAdvertisement::new();
        advertisement.add_flags(0x06).unwrap();
        advertisement
            .add_service_uuids16(true, &[0x110a, 0x110d])
            .unwrap();
        advertisement.add_local_name("Audio Sink").unwrap();

        assert_eq!(
            advertisement.as_bytes(),
            &[
                0x02, 0x01, 0x06, 0x05, 0x03, 0x0a, 0x11, 0x0d, 0x11, 0x0b, 0x09, b'A', b'u', b'd',
                b'i', b'o', b' ', b'S', b'i', b'n', b'k',
            ]
        );

        let view = Eir::new(advertisement.as_bytes());
        assert_eq!(view.flags(), Some(0x06));
        assert_eq!(
            view.service_uuids16().collect::<Vec<_>>(),
            vec![0x110a, 0x110d]
        );
        assert_eq!(view.local_name(), Some(&b"Audio Sink"[..]));
    }

    #[test]
    fn with_local_name_replaces_any_name_record() {
        let mut advertisement = EirAdvertisement::new();
        advertisement.set_fec_required(true);
        advertisement.add_flags(0x06).unwrap();
        advertisement.add_local_name("Old").unwrap();

        let named = advertisement.with_local_name("New Name");
        assert!(named.fec_required());
        let view = Eir::new(named.as_bytes());
        assert_eq!(view.flags(), Some(0x06));
        assert_eq!(
            view.local_name_with_kind(),
            Some((NameKind::Complete, &b"New Name"[..]))
        );
        assert_eq!(
            view.records()
                .filter(|record| matches!(record.data_type, EIR_NAME_COMPLETE | EIR_NAME_SHORT))
                .count(),
            1
        );
    }

    #[test]
    fn with_local_name_shortens_when_it_does_not_fit() {
        let mut advertisement = EirAdvertisement::new();
        // Leave seven octets: the six-byte name needs eight, so it is truncated
        // to the five octets left after the shortened tag and length.
        advertisement.add_record(0xff, &[0u8; 231]).unwrap();
        assert_eq!(advertisement.len(), MAX_EIR_LEN - 7);

        let named = advertisement.with_local_name("abcdef");
        let view = Eir::new(named.as_bytes());
        assert_eq!(
            view.local_name_with_kind(),
            Some((NameKind::Shortened, &b"abcde"[..]))
        );
    }

    #[test]
    fn with_local_name_emits_an_empty_complete_name() {
        let named = EirAdvertisement::new().with_local_name("");
        assert_eq!(named.as_bytes(), &[0x01, EIR_NAME_COMPLETE]);
    }

    #[test]
    fn with_local_name_is_skipped_when_full() {
        let mut advertisement = EirAdvertisement::new();
        advertisement.add_record(0xff, &[0u8; 238]).unwrap();
        assert_eq!(advertisement.len(), MAX_EIR_LEN);

        let named = advertisement.with_local_name("name");
        assert_eq!(named.as_bytes(), advertisement.as_bytes());
        assert_eq!(Eir::new(named.as_bytes()).local_name(), None);
    }

    #[test]
    fn advertisement_rejects_overflow() {
        let mut advertisement = EirAdvertisement::new();
        let payload = [0u8; 238];
        advertisement.add_record(0xff, &payload).unwrap();
        assert_eq!(advertisement.len(), MAX_EIR_LEN);
        assert_eq!(
            advertisement.add_record(0xff, &[0]),
            Err(Error::BufferTooSmall)
        );

        let mut advertisement = EirAdvertisement::new();
        assert_eq!(
            advertisement.add_record(0xff, &[0; 255]),
            Err(Error::InvalidParameter)
        );

        let mut advertisement = EirAdvertisement::new();
        let uuids = [0u16; 121];
        assert_eq!(
            advertisement.add_service_uuids16(true, &uuids),
            Err(Error::BufferTooSmall)
        );
    }

    #[test]
    fn advertisement_clears_without_changing_fec() {
        let mut advertisement = EirAdvertisement::new();
        advertisement.set_fec_required(true);
        advertisement.add_tx_power(-12).unwrap();
        advertisement.clear();
        assert!(advertisement.is_empty());
        assert!(advertisement.fec_required());
    }

    #[test]
    fn advertisement_encodes_wide_uuids_and_data() {
        let mut advertisement = EirAdvertisement::new();
        advertisement
            .add_service_uuids32(false, &[1, 0x1122_3344])
            .unwrap();
        advertisement
            .add_service_uuids128(true, &[[0x11; 16]])
            .unwrap();
        advertisement.add_service_data(0x180f, &[0xaa]).unwrap();
        advertisement.add_manufacturer_data(0x004c, &[]).unwrap();

        let view = Eir::new(advertisement.as_bytes());
        assert_eq!(
            view.service_uuids32().collect::<Vec<_>>(),
            vec![1, 0x1122_3344]
        );
        assert_eq!(
            view.service_uuids128().collect::<Vec<_>>(),
            vec![[0x11; 16]]
        );
        assert_eq!(view.service_data(), Some((0x180f, &[0xaa][..])));
        assert_eq!(view.manufacturer_data(), Some((0x004c, &[][..])));
    }
}
