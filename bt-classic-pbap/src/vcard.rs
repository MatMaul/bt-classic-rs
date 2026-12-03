//! Bounded parsing of the PBAP vCard listing XML document.
//!
//! A PullvCardListing response body is an XML document whose `<card>` elements
//! carry a `handle` attribute (the vCard file name) and an optional `name`
//! attribute. This is a bounded tag walker, not a general XML parser: it never
//! allocates and never panics on malformed input.

use crate::profile::{MAX_CARD_NAME, MAX_HANDLE};

/// A borrowed vCard listing document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listing<'a> {
    data: &'a [u8],
}

impl<'a> Listing<'a> {
    /// Wraps a listing body.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// Iterates over the `<card>` elements.
    #[must_use]
    pub const fn cards(self) -> Cards<'a> {
        Cards {
            rest: self.data,
            done: false,
        }
    }
}

/// One `<card>` entry in a listing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Card<'a> {
    handle: &'a [u8],
    name: &'a [u8],
}

impl<'a> Card<'a> {
    /// Returns the vCard handle (usually a `NNNN.vcf` file name).
    #[must_use]
    pub const fn handle(&self) -> &'a [u8] {
        self.handle
    }

    /// Returns the display name, or an empty slice when it is absent.
    #[must_use]
    pub const fn name(&self) -> &'a [u8] {
        self.name
    }

    /// Returns the handle as UTF-8 when valid.
    #[must_use]
    pub fn handle_str(&self) -> Option<&'a str> {
        core::str::from_utf8(self.handle).ok()
    }

    /// Returns the display name as UTF-8 when valid.
    #[must_use]
    pub fn name_str(&self) -> Option<&'a str> {
        core::str::from_utf8(self.name).ok()
    }

    /// Returns whether the handle is too long for the profile limit.
    #[must_use]
    pub const fn validate(&self) -> bool {
        self.handle.len() <= MAX_HANDLE && self.name.len() <= MAX_CARD_NAME
    }
}

/// An iterator over the `<card>` elements of a listing.
#[derive(Clone, Copy, Debug)]
pub struct Cards<'a> {
    rest: &'a [u8],
    done: bool,
}

impl<'a> Iterator for Cards<'a> {
    type Item = Card<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        loop {
            let start = find(self.rest, b"<card")?;
            let after = &self.rest[start + b"<card".len()..];
            let end = attribute_end(after)?;
            let element = &after[..end];
            self.rest = &after[end..];
            // Consume the closing '>' so the next search starts after this
            // element, including the `<card ...></card>` form.
            self.rest = match self.rest.first() {
                Some(b'>') => &self.rest[1..],
                _ => self.rest,
            };
            let handle = attribute(element, b"handle").unwrap_or(&[]);
            if handle.is_empty() {
                continue;
            }
            let name = attribute(element, b"name").unwrap_or(&[]);
            return Some(Card { handle, name });
        }
    }
}

/// Finds the end of an element's attribute list.
///
/// Returns the index of the `>` or `/` that closes the start tag.
fn attribute_end(data: &[u8]) -> Option<usize> {
    let mut index = 0;
    let mut quote = None;
    while index < data.len() {
        let byte = data[index];
        match quote {
            Some(mark) => {
                if byte == mark {
                    quote = None;
                }
            }
            None => match byte {
                b'\'' | b'"' => quote = Some(byte),
                b'>' => return Some(index),
                b'/' if data.get(index + 1) == Some(&b'>') => return Some(index),
                _ => {}
            },
        }
        index += 1;
    }
    None
}

/// Returns the value of `name` in an attribute list.
fn attribute<'a>(data: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let mut index = 0;
    while index < data.len() {
        while data.get(index).is_some_and(u8::is_ascii_whitespace) {
            index += 1;
        }
        if index >= data.len() {
            return None;
        }
        let key_start = index;
        while data
            .get(index)
            .is_some_and(|byte| !byte.is_ascii_whitespace() && *byte != b'=')
        {
            index += 1;
        }
        let key = &data[key_start..index];
        while data.get(index).is_some_and(u8::is_ascii_whitespace) {
            index += 1;
        }
        if data.get(index) != Some(&b'=') {
            // Skip a valueless token and try the next one.
            continue;
        }
        index += 1;
        while data.get(index).is_some_and(u8::is_ascii_whitespace) {
            index += 1;
        }
        let quote = match data.get(index) {
            Some(b'\'') => b'\'',
            Some(b'"') => b'"',
            _ => {
                // Unquoted values run until whitespace.
                let value_start = index;
                while data
                    .get(index)
                    .is_some_and(|byte| !byte.is_ascii_whitespace())
                {
                    index += 1;
                }
                if eq_ignore_ascii_case(key, name) {
                    return Some(&data[value_start..index]);
                }
                continue;
            }
        };
        index += 1;
        let value_start = index;
        while data.get(index).is_some_and(|byte| *byte != quote) {
            index += 1;
        }
        let value = &data[value_start..index];
        if data.get(index) == Some(&quote) {
            index += 1;
        }
        if eq_ignore_ascii_case(key, name) {
            return Some(value);
        }
    }
    None
}

fn eq_ignore_ascii_case(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .all(|(left, right)| left.eq_ignore_ascii_case(right))
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bluez_style_listing() {
        let document = br#"<?xml version="1.0"?>
<!DOCTYPE vcard-listing SYSTEM "vcard-listing.dtd">
<vCard-listing version="1.0">
<card handle = "1.vcf" name = "Alice"/>
<card handle = "2.vcf" name = "Bob &amp; Co"/>
</vCard-listing>"#;
        let cards: std::vec::Vec<_> = Listing::new(document).cards().collect();
        assert_eq!(cards.len(), 2);
        assert_eq!(cards[0].handle(), b"1.vcf");
        assert_eq!(cards[0].name(), b"Alice");
        assert_eq!(cards[1].handle(), b"2.vcf");
        assert_eq!(cards[1].name(), b"Bob &amp; Co");
    }

    #[test]
    fn parses_unquoted_and_closed_elements() {
        let document = br#"<vCard-listing><card handle=7.vcf name='Carol'></card>
            <card name="No handle"/><card handle="9.vcf"/></vCard-listing>"#;
        let cards: std::vec::Vec<_> = Listing::new(document).cards().collect();
        assert_eq!(cards.len(), 2);
        assert_eq!(cards[0].handle(), b"7.vcf");
        assert_eq!(cards[0].name(), b"Carol");
        assert_eq!(cards[1].handle(), b"9.vcf");
        assert_eq!(cards[1].name(), b"");
    }

    #[test]
    fn malformed_input_yields_no_panic() {
        for document in [
            &b""[..],
            b"<card",
            b"<card handle=",
            b"<card handle=\"unterminated",
            b"<vCard-listing></vCard-listing>",
        ] {
            let count = Listing::new(document).cards().count();
            assert_eq!(count, 0);
        }
    }
}
