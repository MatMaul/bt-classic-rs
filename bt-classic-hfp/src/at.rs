//! The Hands-Free Profile AT command parser and writer.
//!
//! HFP carries one AT command or result per line, terminated by `\r`. Lines may
//! be fragmented across RFCOMM frames, so [`AtParser`] is a byte-at-a-time
//! state machine with a fixed line buffer. Parsed values are copied into
//! bounded, `Copy` structures so they can outlive the line buffer.
//!
//! The parser deliberately accepts a small, explicit subset: the SLC setup
//! commands, indicator reports, call control, volume, and codec negotiation.
//! Unknown lines are reported as [`AtCommand::Unknown`] and ignored by the
//! profile.

use bt_classic_core::collections::{ByteQueue, ByteQueueError};

/// The largest AT line accepted before it is discarded as malformed.
pub const MAX_AT_LINE: usize = 192;

/// The largest phone number accepted from `ATD` or `+CLIP`.
pub const MAX_PHONE_NUMBER: usize = 32;

/// The largest number of indicators tracked from `+CIND`.
///
/// HFP defines seven, but gateways sometimes append vendor indicators or
/// insert an extra one before the standard list. Tracking a few spare slots
/// lets the named-indicator mapping follow the gateway's declared order, the
/// way BTstack and Zephyr do.
pub const MAX_INDICATORS: usize = 10;

/// The `AT+CMER` mode that enables indicator reporting.
const CMER_MODE_INDICATORS: u8 = 3;

/// A dialling string or caller number.
#[derive(Clone, Copy, PartialEq, Eq, derive_more::Debug)]
#[debug("{}", self.as_str())]
pub struct PhoneNumber {
    bytes: [u8; MAX_PHONE_NUMBER],
    len: u8,
}

impl PhoneNumber {
    /// Creates an empty number.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: [0; MAX_PHONE_NUMBER],
            len: 0,
        }
    }

    /// Copies `bytes`, dropping trailing separators and quotes.
    ///
    /// Returns `None` when the result is empty or contains a character that
    /// cannot appear in a dialling string.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut number = Self::new();
        for &byte in bytes {
            if byte == b'"' || byte == b',' || byte == b';' || byte == b'\r' || byte == b'\n' {
                break;
            }
            if byte == b' ' {
                continue;
            }
            if !byte.is_ascii_digit() && byte != b'+' && byte != b'*' && byte != b'#' {
                return None;
            }
            if number.len as usize == MAX_PHONE_NUMBER {
                return None;
            }
            number.bytes[number.len as usize] = byte;
            number.len += 1;
        }
        (number.len > 0).then_some(number)
    }

    /// Returns the number as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len as usize]).unwrap_or("")
    }

    /// Returns the number as bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    /// Returns whether the number is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Default for PhoneNumber {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for PhoneNumber {
    fn format(&self, f: defmt::Formatter) {
        defmt::write!(f, "{}", self.as_str())
    }
}

/// The AG's `+CIND=?` indicator layout, using one-based indices.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct IndicatorLayout {
    /// `service` index.
    pub service: Option<u8>,
    /// `call` index.
    pub call: Option<u8>,
    /// `callsetup` index.
    pub call_setup: Option<u8>,
    /// `callheld` index.
    pub call_held: Option<u8>,
    /// `signal` index.
    pub signal: Option<u8>,
    /// `roam` index.
    pub roam: Option<u8>,
    /// `battchg` index.
    pub battery: Option<u8>,
    /// Number of indicators declared by the AG.
    pub count: u8,
}

impl IndicatorLayout {
    /// The layout used when the AG did not provide `+CIND=?`.
    pub const DEFAULT: Self = Self {
        service: Some(1),
        call: Some(2),
        call_setup: Some(3),
        call_held: Some(4),
        signal: Some(5),
        roam: Some(6),
        battery: Some(7),
        count: 7,
    };
}

/// The values carried by `+CIND?` or updated by `+CIEV`, in AG order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct IndicatorValues {
    /// Raw values in the AG's declared order.
    pub values: [u8; MAX_INDICATORS],
    /// Number of valid entries in [`Self::values`].
    pub len: u8,
}

impl IndicatorValues {
    /// Returns the value at one-based `index`.
    pub const fn get(&self, index: u8) -> Option<u8> {
        if index == 0 || index > self.len {
            return None;
        }
        Some(self.values[index as usize - 1])
    }
}

/// One parsed AT command or result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtCommand {
    // Commands (HF to AG).
    /// `AT` (a line check).
    At,
    /// `AT+BRSF=<features>`.
    Brsf(u32),
    /// `AT+CIND=?`.
    CindTest,
    /// `AT+CIND?`.
    CindRead,
    /// `AT+CMER=<mode>,<keyp>,<disp>,<ind>`.
    Cmer {
        /// Whether indicator reporting was enabled.
        indicators: bool,
    },
    /// `AT+CHLD=?`.
    ChldTest,
    /// `AT+CHLD=<action>`.
    Chld(u8),
    /// `AT+CLIP=<enabled>`.
    Clip(bool),
    /// `AT+CCWA=<enabled>`.
    Ccwa(bool),
    /// `AT+NREC=<enabled>`.
    Nrec(bool),
    /// `AT+CMEE=<mode>`.
    Cmee(u8),
    /// `AT+BIA=<indicator list>`.
    Bia,
    /// `AT+VGS=<gain>`.
    SpeakerGain(u8),
    /// `AT+VGM=<gain>`.
    MicrophoneGain(u8),
    /// `AT+CHUP`.
    Chup,
    /// `ATA`.
    Answer,
    /// `ATD<number>;`.
    Dial(PhoneNumber),
    /// `AT+BLDN`.
    Redial,
    /// `AT+BCC`.
    Bcc,
    /// `AT+BAC=<codec list>`.
    Bac(u16),
    /// `AT+BCS=<codec>`.
    Bcs(u8),
    /// A syntactically valid command this profile does not implement.
    Unsupported,

    // Results and unsolicited results (AG to HF).
    /// `OK`.
    Ok,
    /// `ERROR`.
    Error,
    /// `+CME ERROR: <code>`.
    CmeError(u16),
    /// `RING`.
    Ring,
    /// `+BRSF: <features>`.
    BrsfReport(u32),
    /// `+CIND: ("name",(min-max)),...`.
    CindTestReport(IndicatorLayout),
    /// `+CIND: <value>,...`.
    CindValuesReport(IndicatorValues),
    /// `+CHLD: (<actions>)`.
    ChldReport(u8),
    /// `+CIEV: <indicator>,<value>`.
    Ciev(u8, u8),
    /// `+VGS: <gain>`.
    SpeakerGainReport(u8),
    /// `+VGM: <gain>`.
    MicrophoneGainReport(u8),
    /// `+CLIP: "<number>",...`.
    ClipReport(PhoneNumber),
    /// `+CCWA: "<number>",...`.
    CcwaReport(PhoneNumber),
    /// `+BAC: <codec list>`.
    BacReport(u16),
    /// `+BCS: <codec>`.
    BcsReport(u8),

    /// A well-formed line that this profile does not use.
    Unknown,
    /// A malformed command.
    Invalid,
    /// The line exceeded [`MAX_AT_LINE`] and was discarded.
    Overflow,
}

/// A bounded AT line assembler.
pub struct AtParser {
    line: bt_classic_core::collections::Vec<u8, MAX_AT_LINE>,
    overflowed: bool,
}

impl AtParser {
    /// Creates an empty parser.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            line: bt_classic_core::collections::Vec::new(),
            overflowed: false,
        }
    }

    /// Discards any partial line.
    pub fn reset(&mut self) {
        self.line.clear();
        self.overflowed = false;
    }

    /// Feeds one byte and returns a command when a line terminator is reached.
    pub fn push(&mut self, byte: u8) -> Option<AtCommand> {
        if byte == b'\r' || byte == b'\n' {
            if self.overflowed {
                self.reset();
                return Some(AtCommand::Overflow);
            }
            if self.line.is_empty() {
                return None;
            }
            let command = parse_line(&self.line);
            self.line.clear();
            return Some(command);
        }

        if self.overflowed {
            return None;
        }
        if self.line.push(byte).is_err() {
            self.overflowed = true;
        }
        None
    }
}

impl Default for AtParser {
    fn default() -> Self {
        Self::new()
    }
}

fn parse_line(line: &[u8]) -> AtCommand {
    let line = trim(line);
    if line.is_empty() {
        return AtCommand::Unknown;
    }
    if eq_ignore_case(line, b"OK") {
        return AtCommand::Ok;
    }
    if eq_ignore_case(line, b"ERROR") {
        return AtCommand::Error;
    }
    if eq_ignore_case(line, b"RING") {
        return AtCommand::Ring;
    }
    if let Some(rest) = strip_prefix_ignore_case(line, b"AT") {
        return parse_at(rest);
    }
    if let Some(rest) = line.strip_prefix(b"+") {
        return parse_report(rest);
    }
    AtCommand::Unknown
}

fn parse_at(rest: &[u8]) -> AtCommand {
    if rest.is_empty() {
        return AtCommand::At;
    }
    if let Some(command) = rest.strip_prefix(b"+") {
        return parse_command(command);
    }
    if eq_ignore_case(rest, b"A") {
        return AtCommand::Answer;
    }
    if let Some(number) = strip_prefix_ignore_case(rest, b"D") {
        return match PhoneNumber::from_bytes(number) {
            Some(number) => AtCommand::Dial(number),
            None => AtCommand::Invalid,
        };
    }
    AtCommand::Unsupported
}

fn parse_command(command: &[u8]) -> AtCommand {
    if let Some(value) = strip_prefix_ignore_case(command, b"BRSF=") {
        return match parse_u32(value) {
            Some(features) => AtCommand::Brsf(features),
            None => AtCommand::Invalid,
        };
    }
    if eq_ignore_case(command, b"CIND=?") {
        return AtCommand::CindTest;
    }
    if eq_ignore_case(command, b"CIND?") {
        return AtCommand::CindRead;
    }
    if let Some(value) = strip_prefix_ignore_case(command, b"CMER=") {
        return match parse_cmer(value) {
            Some(indicators) => AtCommand::Cmer { indicators },
            None => AtCommand::Invalid,
        };
    }
    if eq_ignore_case(command, b"CHLD=?") {
        return AtCommand::ChldTest;
    }
    if let Some(value) = strip_prefix_ignore_case(command, b"CHLD=") {
        return match parse_u8(value) {
            Some(action) if action <= 4 => AtCommand::Chld(action),
            _ => AtCommand::Invalid,
        };
    }
    if let Some(value) = strip_prefix_ignore_case(command, b"CLIP=") {
        return match parse_bool(value) {
            Some(enabled) => AtCommand::Clip(enabled),
            None => AtCommand::Invalid,
        };
    }
    if let Some(value) = strip_prefix_ignore_case(command, b"CCWA=") {
        return match parse_bool(value) {
            Some(enabled) => AtCommand::Ccwa(enabled),
            None => AtCommand::Invalid,
        };
    }
    if let Some(value) = strip_prefix_ignore_case(command, b"NREC=") {
        return match parse_bool(value) {
            Some(enabled) => AtCommand::Nrec(enabled),
            None => AtCommand::Invalid,
        };
    }
    if let Some(value) = strip_prefix_ignore_case(command, b"CMEE=") {
        return match parse_u8(value) {
            Some(mode) => AtCommand::Cmee(mode),
            None => AtCommand::Invalid,
        };
    }
    if command.len() >= 4 && eq_ignore_case(&command[..4], b"BIA=") {
        return AtCommand::Bia;
    }
    if let Some(value) = strip_prefix_ignore_case(command, b"VGS=") {
        return match parse_gain(value) {
            Some(gain) => AtCommand::SpeakerGain(gain),
            None => AtCommand::Invalid,
        };
    }
    if let Some(value) = strip_prefix_ignore_case(command, b"VGM=") {
        return match parse_gain(value) {
            Some(gain) => AtCommand::MicrophoneGain(gain),
            None => AtCommand::Invalid,
        };
    }
    if eq_ignore_case(command, b"CHUP") {
        return AtCommand::Chup;
    }
    if eq_ignore_case(command, b"BLDN") {
        return AtCommand::Redial;
    }
    if eq_ignore_case(command, b"BCC") {
        return AtCommand::Bcc;
    }
    if let Some(value) = strip_prefix_ignore_case(command, b"BAC=") {
        return AtCommand::Bac(parse_codec_list(value));
    }
    if let Some(value) = strip_prefix_ignore_case(command, b"BCS=") {
        return match parse_u8(value) {
            Some(codec) => AtCommand::Bcs(codec),
            None => AtCommand::Invalid,
        };
    }
    AtCommand::Unsupported
}

fn parse_report(report: &[u8]) -> AtCommand {
    if let Some(value) = strip_prefix_ignore_case(report, b"CME ERROR:") {
        return match parse_u16(value) {
            Some(code) => AtCommand::CmeError(code),
            None => AtCommand::Unknown,
        };
    }
    if let Some(value) = strip_prefix_ignore_case(report, b"BRSF:") {
        return match parse_u32(value) {
            Some(features) => AtCommand::BrsfReport(features),
            None => AtCommand::Unknown,
        };
    }
    if let Some(value) = strip_prefix_ignore_case(report, b"CIND:") {
        return match parse_cind(value) {
            Some(Cind::Test(layout)) => AtCommand::CindTestReport(layout),
            Some(Cind::Values(values)) => AtCommand::CindValuesReport(values),
            None => AtCommand::Unknown,
        };
    }
    if let Some(value) = strip_prefix_ignore_case(report, b"CHLD:") {
        return match parse_chld(value) {
            Some(actions) => AtCommand::ChldReport(actions),
            None => AtCommand::Unknown,
        };
    }
    if let Some(value) = strip_prefix_ignore_case(report, b"CIEV:") {
        return match parse_pair(value) {
            Some((indicator, value)) => AtCommand::Ciev(indicator, value),
            None => AtCommand::Unknown,
        };
    }
    if let Some(value) = strip_prefix_ignore_case(report, b"VGS:") {
        return match parse_gain(value) {
            Some(gain) => AtCommand::SpeakerGainReport(gain),
            None => AtCommand::Unknown,
        };
    }
    if let Some(value) = strip_prefix_ignore_case(report, b"VGM:") {
        return match parse_gain(value) {
            Some(gain) => AtCommand::MicrophoneGainReport(gain),
            None => AtCommand::Unknown,
        };
    }
    if let Some(value) = strip_prefix_ignore_case(report, b"CLIP:") {
        return match parse_quoted_number(value) {
            Some(number) => AtCommand::ClipReport(number),
            None => AtCommand::Unknown,
        };
    }
    if let Some(value) = strip_prefix_ignore_case(report, b"CCWA:") {
        return match parse_quoted_number(value) {
            Some(number) => AtCommand::CcwaReport(number),
            None => AtCommand::Unknown,
        };
    }
    if let Some(value) = strip_prefix_ignore_case(report, b"BAC:") {
        return AtCommand::BacReport(parse_codec_list(value));
    }
    if let Some(value) = strip_prefix_ignore_case(report, b"BCS:") {
        return match parse_u8(value) {
            Some(codec) => AtCommand::BcsReport(codec),
            None => AtCommand::Unknown,
        };
    }
    AtCommand::Unknown
}

enum Cind {
    Test(IndicatorLayout),
    Values(IndicatorValues),
}

fn parse_cind(value: &[u8]) -> Option<Cind> {
    let value = trim(value);
    if value.first() == Some(&b'(') {
        parse_indicator_layout(value).map(Cind::Test)
    } else {
        parse_indicator_values(value).map(Cind::Values)
    }
}

fn parse_indicator_layout(value: &[u8]) -> Option<IndicatorLayout> {
    let mut layout = IndicatorLayout::default();
    let mut index: u8 = 0;
    let mut position = 0;

    while position < value.len() {
        if value[position] != b'"' {
            position += 1;
            continue;
        }
        let start = position + 1;
        let offset = value[start..].iter().position(|&byte| byte == b'"')?;
        let end = start + offset;
        let name = &value[start..end];
        index = index.saturating_add(1);
        if index as usize > MAX_INDICATORS {
            return None;
        }
        if eq_ignore_case(name, b"service") {
            layout.service = Some(index);
        } else if eq_ignore_case(name, b"call") {
            layout.call = Some(index);
        } else if eq_ignore_case(name, b"callsetup") {
            layout.call_setup = Some(index);
        } else if eq_ignore_case(name, b"callheld") {
            layout.call_held = Some(index);
        } else if eq_ignore_case(name, b"signal") {
            layout.signal = Some(index);
        } else if eq_ignore_case(name, b"roam") {
            layout.roam = Some(index);
        } else if eq_ignore_case(name, b"battchg") {
            layout.battery = Some(index);
        }
        position = end + 1;
    }

    layout.count = index;
    (index > 0).then_some(layout)
}

fn parse_indicator_values(value: &[u8]) -> Option<IndicatorValues> {
    let mut values = IndicatorValues::default();
    for part in value.split(|&byte| byte == b',') {
        if values.len as usize == MAX_INDICATORS {
            break;
        }
        let part = trim(part);
        if part.is_empty() {
            break;
        }
        let value = parse_u8(part)?;
        values.values[values.len as usize] = value;
        values.len += 1;
    }
    (values.len > 0).then_some(values)
}

fn parse_chld(value: &[u8]) -> Option<u8> {
    let start = value.iter().position(|&byte| byte == b'(')? + 1;
    let end = value[start..]
        .iter()
        .position(|&byte| byte == b')')
        .map(|offset| start + offset)
        .unwrap_or(value.len());
    let mut actions = 0u8;
    for &byte in &value[start..end] {
        if byte.is_ascii_digit() {
            let action = byte - b'0';
            if action <= 4 {
                actions |= 1 << action;
            }
        }
    }
    Some(actions)
}

fn parse_pair(value: &[u8]) -> Option<(u8, u8)> {
    let mut parts = value.split(|&byte| byte == b',');
    let first = parse_u8(trim(parts.next()?))?;
    let second = parse_u8(trim(parts.next()?))?;
    Some((first, second))
}

fn parse_quoted_number(value: &[u8]) -> Option<PhoneNumber> {
    let start = value.iter().position(|&byte| byte == b'"')? + 1;
    let offset = value[start..].iter().position(|&byte| byte == b'"')?;
    PhoneNumber::from_bytes(&value[start..start + offset])
}

fn parse_codec_list(value: &[u8]) -> u16 {
    let mut mask = 0u16;
    for part in value.split(|&byte| byte == b',') {
        if let Some(codec) = parse_u8(trim(part))
            && codec < 16
        {
            mask |= 1 << codec;
        }
    }
    mask
}

fn parse_gain(value: &[u8]) -> Option<u8> {
    let gain = parse_u8(value)?;
    (gain <= 15).then_some(gain)
}

fn parse_bool(value: &[u8]) -> Option<bool> {
    // Some Hands-Free units append the 3GPP service class, for example
    // `AT+CCWA=1,1`. Only the first field is the HFP parameter.
    let first = value.split(|&byte| byte == b',').next()?;
    match parse_u8(first)? {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

fn parse_cmer(value: &[u8]) -> Option<bool> {
    let mut parts = value.split(|&byte| byte == b',');
    let mode = parse_u8(trim(parts.next()?))?;
    let _keyp = parts.next();
    let _display = parts.next();
    let indicators = match parts.next() {
        Some(part) => parse_u8(trim(part))?,
        None => 0,
    };
    Some(mode == CMER_MODE_INDICATORS && indicators != 0)
}

fn parse_u8(value: &[u8]) -> Option<u8> {
    let value = trim(value);
    if value.is_empty() || value.len() > 3 {
        return None;
    }
    let mut result: u16 = 0;
    for &byte in value {
        if !byte.is_ascii_digit() {
            return None;
        }
        result = result * 10 + u16::from(byte - b'0');
    }
    u8::try_from(result).ok()
}

fn parse_u16(value: &[u8]) -> Option<u16> {
    let value = trim(value);
    if value.is_empty() || value.len() > 5 {
        return None;
    }
    let mut result: u32 = 0;
    for &byte in value {
        if !byte.is_ascii_digit() {
            return None;
        }
        result = result * 10 + u32::from(byte - b'0');
    }
    u16::try_from(result).ok()
}

fn parse_u32(value: &[u8]) -> Option<u32> {
    let value = trim(value);
    if value.is_empty() || value.len() > 10 {
        return None;
    }
    let mut result: u32 = 0;
    for &byte in value {
        if !byte.is_ascii_digit() {
            return None;
        }
        result = result
            .checked_mul(10)?
            .checked_add(u32::from(byte - b'0'))?;
    }
    Some(result)
}

fn trim(mut value: &[u8]) -> &[u8] {
    while let Some((first, rest)) = value.split_first() {
        if first.is_ascii_whitespace() {
            value = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = value.split_last() {
        if last.is_ascii_whitespace() {
            value = rest;
        } else {
            break;
        }
    }
    value
}

fn eq_ignore_case(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .all(|(&a, &b)| a.eq_ignore_ascii_case(&b))
}

fn strip_prefix_ignore_case<'a>(value: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    if value.len() >= prefix.len() && eq_ignore_case(&value[..prefix.len()], prefix) {
        Some(&value[prefix.len()..])
    } else {
        None
    }
}

/// Appends `bytes` followed by `\r` to `queue`.
///
/// The line is either queued completely or not at all.
pub(crate) fn push_line<const N: usize>(
    queue: &mut ByteQueue<N>,
    bytes: &[u8],
) -> Result<(), ByteQueueError> {
    if bytes.len() + 1 > N - queue.len() {
        return Err(ByteQueueError);
    }
    queue.push_slice(bytes)?;
    queue.push(b'\r')
}

/// Appends one AT response or unsolicited result with HFP framing.
///
/// HFP section 4.34 requires responses and unsolicited results to be
/// delimited by `<CR><LF>`, unlike AT commands, which end with a lone `<CR>`.
pub(crate) fn push_response_line<const N: usize>(
    queue: &mut ByteQueue<N>,
    bytes: &[u8],
) -> Result<(), ByteQueueError> {
    if bytes.len() + 4 > N - queue.len() {
        return Err(ByteQueueError);
    }
    queue.push_slice(b"\r\n")?;
    queue.push_slice(bytes)?;
    queue.push_slice(b"\r\n")
}

/// A bounded AT line builder.
///
/// Commands are assembled here and then pushed to the transmit queue in one
/// atomic `push_slice`, so an overflow cannot leave a partial line on the wire.
pub(crate) struct LineBuilder {
    buffer: [u8; MAX_AT_LINE],
    len: usize,
}

impl LineBuilder {
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self {
            buffer: [0; MAX_AT_LINE],
            len: 0,
        }
    }

    pub(crate) fn push(&mut self, bytes: &[u8]) -> Result<(), ()> {
        if bytes.len() > MAX_AT_LINE - self.len {
            return Err(());
        }
        self.buffer[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }

    pub(crate) fn push_byte(&mut self, byte: u8) -> Result<(), ()> {
        if self.len == MAX_AT_LINE {
            return Err(());
        }
        self.buffer[self.len] = byte;
        self.len += 1;
        Ok(())
    }

    pub(crate) fn push_decimal(&mut self, value: u32) -> Result<(), ()> {
        let mut digits = [0u8; 10];
        let mut offset = digits.len();
        let mut remaining = value;
        loop {
            offset -= 1;
            digits[offset] = b'0' + (remaining % 10) as u8;
            remaining /= 10;
            if remaining == 0 {
                break;
            }
        }
        self.push(&digits[offset..])
    }

    #[must_use]
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.buffer[..self.len]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(parser: &mut AtParser, data: &[u8]) -> std::vec::Vec<AtCommand> {
        let mut commands = std::vec::Vec::new();
        for &byte in data {
            if let Some(command) = parser.push(byte) {
                commands.push(command);
            }
        }
        commands
    }

    #[test]
    fn parses_the_hf_slc_commands() {
        let mut parser = AtParser::new();
        assert_eq!(feed(&mut parser, b"AT+BRSF=60\r"), [AtCommand::Brsf(60)]);
        assert_eq!(feed(&mut parser, b"AT+CIND=?\r"), [AtCommand::CindTest]);
        assert_eq!(feed(&mut parser, b"AT+CIND?\r"), [AtCommand::CindRead]);
        assert_eq!(
            feed(&mut parser, b"AT+CMER=3,0,0,1\r"),
            [AtCommand::Cmer { indicators: true }]
        );
        assert_eq!(
            feed(&mut parser, b"AT+CMER=3,0,0,0\r"),
            [AtCommand::Cmer { indicators: false }]
        );
        assert_eq!(feed(&mut parser, b"AT+CHLD=?\r"), [AtCommand::ChldTest]);
        assert_eq!(feed(&mut parser, b"AT+CHLD=2\r"), [AtCommand::Chld(2)]);
        assert_eq!(feed(&mut parser, b"AT+CLIP=1\r"), [AtCommand::Clip(true)]);
        assert_eq!(feed(&mut parser, b"AT+CCWA=1\r"), [AtCommand::Ccwa(true)]);
        assert_eq!(feed(&mut parser, b"AT+NREC=0\r"), [AtCommand::Nrec(false)]);
        assert_eq!(feed(&mut parser, b"AT+CMEE=1\r"), [AtCommand::Cmee(1)]);
        assert_eq!(feed(&mut parser, b"AT+BIA=1,2\r"), [AtCommand::Bia]);
        assert_eq!(
            feed(&mut parser, b"AT+VGS=7\r"),
            [AtCommand::SpeakerGain(7)]
        );
        assert_eq!(
            feed(&mut parser, b"AT+VGM=15\r"),
            [AtCommand::MicrophoneGain(15)]
        );
        assert_eq!(feed(&mut parser, b"ATA\r"), [AtCommand::Answer]);
        assert_eq!(feed(&mut parser, b"AT+CHUP\r"), [AtCommand::Chup]);
        assert_eq!(feed(&mut parser, b"AT+BLDN\r"), [AtCommand::Redial]);
        assert_eq!(feed(&mut parser, b"AT+BCC\r"), [AtCommand::Bcc]);
        assert_eq!(feed(&mut parser, b"AT+BAC=1,2\r"), [AtCommand::Bac(0b110)]);
        assert_eq!(feed(&mut parser, b"AT+BCS=2\r"), [AtCommand::Bcs(2)]);
        assert_eq!(feed(&mut parser, b"AT\r"), [AtCommand::At]);
    }

    #[test]
    fn parses_dialling_numbers() {
        let mut parser = AtParser::new();
        assert_eq!(
            feed(&mut parser, b"ATD+123456;\r"),
            [AtCommand::Dial(
                PhoneNumber::from_bytes(b"+123456").unwrap()
            )]
        );
        assert_eq!(feed(&mut parser, b"ATD;\r"), [AtCommand::Invalid]);
    }

    #[test]
    fn parses_ag_reports() {
        let mut parser = AtParser::new();
        assert_eq!(feed(&mut parser, b"OK\r"), [AtCommand::Ok]);
        assert_eq!(feed(&mut parser, b"ERROR\r"), [AtCommand::Error]);
        assert_eq!(feed(&mut parser, b"RING\r"), [AtCommand::Ring]);
        assert_eq!(
            feed(&mut parser, b"+BRSF: 45\r"),
            [AtCommand::BrsfReport(45)]
        );
        assert_eq!(
            feed(&mut parser, b"+CHLD: (0,1,2,3)\r"),
            [AtCommand::ChldReport(0b1111)]
        );
        assert_eq!(feed(&mut parser, b"+CIEV: 2,1\r"), [AtCommand::Ciev(2, 1)]);
        assert_eq!(
            feed(&mut parser, b"+VGS: 9\r"),
            [AtCommand::SpeakerGainReport(9)]
        );
        assert_eq!(
            feed(&mut parser, b"+VGM: 3\r"),
            [AtCommand::MicrophoneGainReport(3)]
        );
        assert_eq!(
            feed(&mut parser, b"+BAC: 1,2\r"),
            [AtCommand::BacReport(0b110)]
        );
        assert_eq!(feed(&mut parser, b"+BCS: 2\r"), [AtCommand::BcsReport(2)]);
        assert_eq!(
            feed(&mut parser, b"+CLIP: \"+3312\",145\r"),
            [AtCommand::ClipReport(
                PhoneNumber::from_bytes(b"+3312").unwrap()
            )]
        );
        assert_eq!(
            feed(&mut parser, b"+CME ERROR: 3\r"),
            [AtCommand::CmeError(3)]
        );
    }

    #[test]
    fn parses_the_indicator_test_and_values() {
        let mut parser = AtParser::new();
        let commands = feed(
            &mut parser,
            b"+CIND: (\"service\",(0-1)),(\"call\",(0-1)),(\"callsetup\",(0-3)),\
              (\"callheld\",(0-2)),(\"signal\",(0-5)),(\"roam\",(0-1)),(\"battchg\",(0-5))\r",
        );
        assert_eq!(commands.len(), 1);
        let AtCommand::CindTestReport(layout) = commands[0] else {
            panic!("expected an indicator test report");
        };
        assert_eq!(layout.service, Some(1));
        assert_eq!(layout.call, Some(2));
        assert_eq!(layout.call_setup, Some(3));
        assert_eq!(layout.call_held, Some(4));
        assert_eq!(layout.signal, Some(5));
        assert_eq!(layout.roam, Some(6));
        assert_eq!(layout.battery, Some(7));
        assert_eq!(layout.count, 7);

        let commands = feed(&mut parser, b"+CIND: 1,0,1,0,5,0,4\r");
        assert_eq!(commands.len(), 1);
        let AtCommand::CindValuesReport(values) = commands[0] else {
            panic!("expected indicator values");
        };
        assert_eq!(values.len, 7);
        assert_eq!(values.get(1), Some(1));
        assert_eq!(values.get(3), Some(1));
        assert_eq!(values.get(7), Some(4));
        assert_eq!(values.get(8), None);
    }

    #[test]
    fn parses_extra_and_reordered_indicators() {
        // A gateway may add a vendor indicator ahead of the standard ones.
        let mut parser = AtParser::new();
        let commands = feed(
            &mut parser,
            b"+CIND: (\"charger\",(0-1)),(\"service\",(0-1)),(\"call\",(0-1)),\
              (\"callsetup\",(0-3)),(\"callheld\",(0-2)),(\"signal\",(0-5)),\
              (\"roam\",(0-1)),(\"battchg\",(0-5))\r",
        );
        assert_eq!(commands.len(), 1);
        let AtCommand::CindTestReport(layout) = commands[0] else {
            panic!("expected an indicator test report");
        };
        assert_eq!(layout.count, 8);
        assert_eq!(layout.service, Some(2));
        assert_eq!(layout.call, Some(3));
        assert_eq!(layout.call_setup, Some(4));
        assert_eq!(layout.call_held, Some(5));
        assert_eq!(layout.signal, Some(6));
        assert_eq!(layout.roam, Some(7));
        assert_eq!(layout.battery, Some(8));

        let commands = feed(&mut parser, b"+CIND: 1,1,0,1,0,5,0,4\r");
        let AtCommand::CindValuesReport(values) = commands[0] else {
            panic!("expected indicator values");
        };
        assert_eq!(values.len, 8);
        assert_eq!(values.get(layout.service.unwrap()), Some(1));
        assert_eq!(values.get(layout.call_setup.unwrap()), Some(1));
        assert_eq!(values.get(layout.signal.unwrap()), Some(5));
        assert_eq!(values.get(layout.battery.unwrap()), Some(4));
    }

    #[test]
    fn accepts_trailing_parameters_on_boolean_commands() {
        // Some units append the 3GPP service class after the HFP parameter.
        let mut parser = AtParser::new();
        assert_eq!(feed(&mut parser, b"AT+CLIP=1,1\r"), [AtCommand::Clip(true)]);
        assert_eq!(
            feed(&mut parser, b"AT+CCWA=0,2\r"),
            [AtCommand::Ccwa(false)]
        );
        assert_eq!(
            feed(&mut parser, b"AT+NREC=0,0\r"),
            [AtCommand::Nrec(false)]
        );
    }

    #[test]
    fn assembles_fragmented_lines_and_multiple_commands() {
        let mut parser = AtParser::new();
        assert!(feed(&mut parser, b"AT+BR").is_empty());
        assert_eq!(
            feed(&mut parser, b"SF=1\rRING\r"),
            [AtCommand::Brsf(1), AtCommand::Ring]
        );
    }

    #[test]
    fn rejects_malformed_commands_without_panicking() {
        let mut parser = AtParser::new();
        assert_eq!(feed(&mut parser, b"AT+VGS=16\r"), [AtCommand::Invalid]);
        assert_eq!(feed(&mut parser, b"AT+VGM=\r"), [AtCommand::Invalid]);
        assert_eq!(
            feed(&mut parser, b"AT+CKPD=200\r"),
            [AtCommand::Unsupported]
        );
        assert_eq!(feed(&mut parser, b"AT+NOPE\r"), [AtCommand::Unsupported]);
        assert_eq!(feed(&mut parser, b"AT+COPS?\r"), [AtCommand::Unsupported]);
        assert_eq!(feed(&mut parser, b"+CIEV: 1\r"), [AtCommand::Unknown]);
        assert_eq!(feed(&mut parser, b"+CIND: (\r"), [AtCommand::Unknown]);
        assert_eq!(feed(&mut parser, b"garbage\r"), [AtCommand::Unknown]);
    }

    #[test]
    fn overflowing_lines_are_discarded() {
        let mut parser = AtParser::new();
        let mut data = std::vec::Vec::new();
        data.extend_from_slice(b"AT+BRSF=");
        data.extend(core::iter::repeat_n(b'0', MAX_AT_LINE));
        data.push(b'\r');
        assert_eq!(feed(&mut parser, &data), [AtCommand::Overflow]);
        assert_eq!(feed(&mut parser, b"AT\r"), [AtCommand::At]);
    }

    #[test]
    fn line_builder_formats_bounded_values() {
        let mut line = LineBuilder::new();
        line.push(b"+CIEV: ").unwrap();
        line.push_decimal(7).unwrap();
        line.push_byte(b',').unwrap();
        line.push_decimal(0).unwrap();
        assert_eq!(line.as_slice(), b"+CIEV: 7,0");

        let mut line = LineBuilder::new();
        assert!(line.push(&[b'x'; MAX_AT_LINE]).is_ok());
        assert!(line.push(b"y").is_err());
    }

    #[test]
    fn lines_are_queued_atomically() {
        let mut queue = ByteQueue::<5>::new();
        assert!(push_line(&mut queue, b"abc").is_ok());
        assert_eq!(queue.as_slice(), b"abc\r");
        // Four bytes plus the terminator do not fit in the remaining slot.
        assert!(push_line(&mut queue, b"abcd").is_err());
        assert_eq!(queue.as_slice(), b"abc\r");
    }
}
