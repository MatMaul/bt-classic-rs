//! Small bounded helpers for the XML documents used by MAP.
//!
//! These helpers are intentionally not a general XML parser. They scan for a
//! start tag and a named attribute, never allocate, and terminate on malformed
//! input.

/// Finds the end of an element's attribute list.
///
/// Returns the index of the `>` or `/` that closes the start tag.
pub(crate) fn attribute_end(data: &[u8]) -> Option<usize> {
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
pub(crate) fn attribute<'a>(data: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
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

/// Compares two byte strings ignoring ASCII case.
pub(crate) fn eq_ignore_ascii_case(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .all(|(left, right)| left.eq_ignore_ascii_case(right))
}

/// Finds `needle` in `haystack`.
pub(crate) fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Finds an opening tag, requiring a tag-name boundary after it.
pub(crate) fn find_start_tag(haystack: &[u8], name: &[u8]) -> Option<usize> {
    let mut offset = 0;
    while let Some(index) = find(&haystack[offset..], name) {
        let absolute = offset + index;
        let after = haystack.get(absolute + name.len()).copied();
        if after.is_none_or(|byte| byte.is_ascii_whitespace() || byte == b'>' || byte == b'/') {
            return Some(absolute);
        }
        offset = absolute + 1;
    }
    None
}

/// Returns the value of a `KEY:value` line.
pub(crate) fn line_value<'a>(data: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    for line in data.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        if eq_ignore_ascii_case(line, b"BEGIN:VCARD") || eq_ignore_ascii_case(line, b"BEGIN:MSG") {
            break;
        }
        let Some(colon) = line.iter().position(|byte| *byte == b':') else {
            continue;
        };
        let (name, value) = (&line[..colon], &line[colon + 1..]);
        if eq_ignore_ascii_case(name, key) {
            return Some(value);
        }
    }
    None
}

/// Returns the content between `BEGIN:<name>` and `END:<name>`.
pub(crate) fn section<'a>(data: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let mut start = None;
    let mut offset = 0;
    for line in data.split_inclusive(|byte| *byte == b'\n') {
        let trimmed = line.strip_suffix(b"\n").unwrap_or(line);
        let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
        if start.is_none() {
            if is_marker(trimmed, b"BEGIN:", name) {
                start = Some(offset + line.len());
            }
        } else if is_marker(trimmed, b"END:", name) {
            return Some(&data[start?..offset]);
        }
        offset += line.len();
    }
    None
}

fn is_marker(line: &[u8], prefix: &[u8], name: &[u8]) -> bool {
    line.len() == prefix.len() + name.len()
        && line.starts_with(prefix)
        && eq_ignore_ascii_case(&line[prefix.len()..], name)
}
