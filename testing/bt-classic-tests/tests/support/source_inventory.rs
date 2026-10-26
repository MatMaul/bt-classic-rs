//! Small source inventory for golden-vector coverage checks.
//!
//! The coverage tests should fail when a new `hci::Command` or `hci::HciEvent`
//! variant is added without a vector. Rather than keeping a second hard-coded
//! list in the tests, this module extracts variant names directly from the core
//! sources with `include_str!`, so the implementation remains the source of
//! truth.
#![allow(dead_code)]

use std::collections::BTreeSet;

const COMMAND_SOURCE: &str = include_str!("../../../../bt-classic-core/src/hci/cmd.rs");
const EVENT_SOURCE: &str = include_str!("../../../../bt-classic-core/src/hci/event.rs");

/// Returns every `hci::Command` variant name.
pub fn command_variants() -> BTreeSet<&'static str> {
    enum_variants(COMMAND_SOURCE, "Command")
}

/// Returns every `hci::HciEvent` variant name.
pub fn hci_event_variants() -> BTreeSet<&'static str> {
    enum_variants(EVENT_SOURCE, "HciEvent")
}

fn enum_variants(source: &'static str, name: &str) -> BTreeSet<&'static str> {
    let needle = format!("pub enum {name}");
    let after_name = source
        .find(&needle)
        .unwrap_or_else(|| panic!("enum `{name}` not found in core source"))
        + needle.len();
    let body_start = source[after_name..]
        .find('{')
        .map(|offset| after_name + offset)
        .unwrap_or_else(|| panic!("enum `{name}` has no body"));

    let bytes = source.as_bytes();
    let mut variants = BTreeSet::new();
    let mut index = body_start;
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut previous = b'{';

    while index < bytes.len() {
        match bytes[index] {
            b'/' if bytes.get(index + 1) == Some(&b'/') => {
                index += 2;
                while index < bytes.len() && bytes[index] != b'\n' {
                    index += 1;
                }
            }
            b'/' if bytes.get(index + 1) == Some(&b'*') => {
                index += 2;
                while index + 1 < bytes.len() && !(bytes[index] == b'*' && bytes[index + 1] == b'/')
                {
                    index += 1;
                }
                index = (index + 2).min(bytes.len());
            }
            b'"' => {
                index += 1;
                while index < bytes.len() {
                    match bytes[index] {
                        b'\\' => index += 2,
                        b'"' => {
                            index += 1;
                            break;
                        }
                        _ => index += 1,
                    }
                }
            }
            b'{' => {
                brace_depth += 1;
                previous = b'{';
                index += 1;
            }
            b'}' => {
                brace_depth -= 1;
                if brace_depth == 0 {
                    break;
                }
                previous = b'}';
                index += 1;
            }
            b'(' => {
                paren_depth += 1;
                previous = b'(';
                index += 1;
            }
            b')' => {
                paren_depth = paren_depth.saturating_sub(1);
                previous = b')';
                index += 1;
            }
            b'[' => {
                bracket_depth += 1;
                previous = b'[';
                index += 1;
            }
            b']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                previous = b']';
                index += 1;
            }
            b',' if brace_depth == 1 && paren_depth == 0 && bracket_depth == 0 => {
                previous = b',';
                index += 1;
            }
            byte if byte.is_ascii_alphabetic() || byte == b'_' => {
                let start = index;
                while index < bytes.len()
                    && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_')
                {
                    index += 1;
                }
                let identifier = &source[start..index];
                if brace_depth == 1
                    && paren_depth == 0
                    && bracket_depth == 0
                    && (previous == b'{' || previous == b',')
                {
                    variants.insert(identifier);
                }
                previous = bytes[index - 1];
            }
            _ => index += 1,
        }
    }

    assert!(
        !variants.is_empty(),
        "enum `{name}` inventory unexpectedly empty"
    );
    variants
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_contains_representative_variants() {
        let commands = command_variants();
        assert!(commands.contains("Reset"));
        assert!(commands.contains("HostBufferSize"));
        assert!(commands.contains("RemoteOobDataRequestNegativeReply"));

        let events = hci_event_variants();
        assert!(events.contains("InquiryResult"));
        assert!(events.contains("ExtendedInquiryResult"));
        assert!(events.contains("FlushOccurred"));
    }
}
