//! A bounded walker for HID report descriptors.
//!
//! The profile never needs a full HID parser to move reports. Applications can
//! use [`Walker`] to walk the items of their own descriptor; the profile uses
//! [`uses_report_ids`] to decide whether a report ID octet precedes report
//! data, which HIDP does not signal on the wire.
//!
//! The walker is bounded by the slice it is given and never allocates. Long
//! items (`0xFE`) are not used by HID report descriptors and are reported as
//! [`Error::Unsupported`].

use bt_classic_core::wire::Reader;

use crate::error::Error;

/// The descriptor type value for a HID report descriptor.
pub const REPORT_DESCRIPTOR_TYPE: u8 = 0x22;

/// The `Report ID` global item tag.
pub const REPORT_ID_TAG: u8 = 0x8;

/// The standard boot keyboard report descriptor.
pub const BOOT_KEYBOARD_DESCRIPTOR: &[u8] = &[
    0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x05, 0x07, 0x19, 0xe0, 0x29, 0xe7, 0x15, 0x00, 0x25, 0x01,
    0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0x95, 0x01, 0x75, 0x08, 0x81, 0x01, 0x95, 0x05, 0x75, 0x01,
    0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x91, 0x02, 0x95, 0x01, 0x75, 0x03, 0x91, 0x01, 0x95, 0x06,
    0x75, 0x08, 0x15, 0x00, 0x25, 0x65, 0x05, 0x07, 0x19, 0x00, 0x29, 0x65, 0x81, 0x00, 0xc0,
];

/// The standard boot mouse report descriptor.
pub const BOOT_MOUSE_DESCRIPTOR: &[u8] = &[
    0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x01, 0xa1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29, 0x03,
    0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05, 0x81, 0x01,
    0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x81, 0x25, 0x7f, 0x75, 0x08, 0x95, 0x02, 0x81, 0x06,
    0xc0, 0xc0,
];

/// The type of one report-descriptor item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ItemKind {
    /// A main item, such as Input or Output.
    Main,
    /// A global item, such as Report ID or Usage Page.
    Global,
    /// A local item, such as Usage or Usage Minimum.
    Local,
    /// An item whose type field is reserved.
    Reserved,
}

/// One decoded report-descriptor item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Item<'a> {
    /// The item type.
    pub kind: ItemKind,
    /// The item tag (the high nibble of the prefix).
    pub tag: u8,
    /// The item payload, in wire byte order.
    pub data: &'a [u8],
}

impl Item<'_> {
    /// Returns the item's unsigned value, little-endian as it is on the wire.
    ///
    /// Payloads longer than eight octets yield `None`.
    pub fn as_u32(&self) -> Option<u32> {
        if self.data.len() > 4 {
            return None;
        }
        let mut value = 0u32;
        for (index, byte) in self.data.iter().enumerate() {
            value |= u32::from(*byte) << (index * 8);
        }
        Some(value)
    }
}

/// A bounded report-descriptor item walker.
#[derive(Clone, Copy, Debug)]
pub struct Walker<'a> {
    reader: Reader<'a>,
}

impl<'a> Walker<'a> {
    /// Creates a walker over `descriptor`.
    #[must_use]
    pub const fn new(descriptor: &'a [u8]) -> Self {
        Self {
            reader: Reader::new(descriptor),
        }
    }

    /// Reads the next item.
    pub fn next_item(&mut self) -> Option<Result<Item<'a>, Error>> {
        if self.reader.peek(1).is_ok_and(|prefix| prefix[0] == 0xfe) {
            // Long item: prefix, size, tag, payload. HID report descriptors do
            // not use these.
            return Some(Err(Error::Unsupported));
        }
        let prefix = self.reader.u8().ok()?;

        let size = match prefix & 0x03 {
            0 => 0,
            1 => 1,
            2 => 2,
            _ => 4,
        };
        let data = match self.reader.take(size) {
            Ok(data) => data,
            Err(_) => {
                self.reader = Reader::new(&[]);
                return Some(Err(Error::Malformed));
            }
        };

        let kind = match (prefix >> 2) & 0x03 {
            0 => ItemKind::Main,
            1 => ItemKind::Global,
            2 => ItemKind::Local,
            _ => ItemKind::Reserved,
        };
        Some(Ok(Item {
            kind,
            tag: prefix >> 4,
            data,
        }))
    }
}

impl<'a> Iterator for Walker<'a> {
    type Item = Result<Item<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_item()
    }
}

/// Calls `visit` for each well-formed item.
///
/// Returns the first parse error and stops walking.
pub fn walk<'a, F>(descriptor: &'a [u8], mut visit: F) -> Result<(), Error>
where
    F: FnMut(Item<'a>),
{
    for item in Walker::new(descriptor) {
        visit(item?);
    }
    Ok(())
}

/// Returns whether `descriptor` declares a non-zero report ID.
#[must_use]
pub fn uses_report_ids(descriptor: &[u8]) -> bool {
    let mut walker = Walker::new(descriptor);
    while let Some(item) = walker.next_item() {
        let Ok(item) = item else {
            return false;
        };
        if item.kind == ItemKind::Global
            && item.tag == REPORT_ID_TAG
            && item.as_u32().is_some_and(|id| id != 0)
        {
            return true;
        }
    }
    false
}

/// Calls `visit` for every declared non-zero report ID.
pub fn report_ids(descriptor: &[u8], mut visit: impl FnMut(u8)) -> Result<(), Error> {
    walk(descriptor, |item| {
        if item.kind == ItemKind::Global && item.tag == REPORT_ID_TAG {
            if let Some(id) = item.as_u32().and_then(|id| u8::try_from(id).ok()) {
                if id != 0 {
                    visit(id);
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_descriptors_use_no_report_ids() {
        assert!(!uses_report_ids(BOOT_KEYBOARD_DESCRIPTOR));
        assert!(!uses_report_ids(BOOT_MOUSE_DESCRIPTOR));
        let mut ids = 0;
        report_ids(BOOT_KEYBOARD_DESCRIPTOR, |_| ids += 1).unwrap();
        assert_eq!(ids, 0);
    }

    #[test]
    fn report_id_items_are_detected() {
        let descriptor = [0x05, 0x01, 0x85, 0x01, 0x09, 0x30, 0x81, 0x02, 0xc0];
        assert!(uses_report_ids(&descriptor));
        let mut ids = [0u8; 4];
        let mut count = 0;
        report_ids(&descriptor, |id| {
            ids[count] = id;
            count += 1;
        })
        .unwrap();
        assert_eq!(&ids[..count], &[1]);
    }

    #[test]
    fn zero_report_id_is_not_a_declaration() {
        let descriptor = [0x85, 0x00, 0xc0];
        assert!(!uses_report_ids(&descriptor));
    }

    #[test]
    fn malformed_and_long_items_are_reported() {
        let mut walker = Walker::new(&[0x26, 0x01]);
        assert_eq!(walker.next_item(), Some(Err(Error::Malformed)));
        assert_eq!(walker.next_item(), None);

        let mut walker = Walker::new(&[0xfe, 0x01, 0x00, 0x00]);
        assert_eq!(walker.next_item(), Some(Err(Error::Unsupported)));
    }

    #[test]
    fn walker_decodes_sizes_and_types() {
        let descriptor = [0x05, 0x01, 0x09, 0x30, 0x81, 0x02];
        let mut kinds = [ItemKind::Main; 5];
        let mut tags = [0u8; 5];
        let mut count = 0;
        walk(&descriptor, |item| {
            kinds[count] = item.kind;
            tags[count] = item.tag;
            count += 1;
        })
        .unwrap();
        assert_eq!(count, 3);
        assert_eq!(
            &kinds[..3],
            &[ItemKind::Global, ItemKind::Local, ItemKind::Main]
        );
        assert_eq!(&tags[..3], &[0, 0, 0x8]);
    }
}
