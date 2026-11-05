//! The minimal HSP AT command parser.
//!
//! HSP carries one command per line, terminated by `\r`. Commands may be
//! fragmented across RFCOMM frames, so the parser is a byte-at-a-time state
//! machine with a fixed line buffer.

/// The largest AT line accepted before it is discarded as malformed.
pub const MAX_AT_LINE: usize = 64;

/// One parsed AT command or unsolicited result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum AtCommand {
    /// `OK`.
    Ok,
    /// `ERROR`.
    Error,
    /// `RING`.
    Ring,
    /// `AT+CKPD=<duration>`.
    Ckpd(u8),
    /// `AT+VGS=<gain>` (`command == true`) or `+VGS=<gain>`.
    SpeakerGain {
        /// Gain value.
        gain: u8,
        /// Whether the line was an `AT` command rather than a report.
        command: bool,
    },
    /// `AT+VGM=<gain>` (`command == true`) or `+VGM=<gain>`.
    MicrophoneGain {
        /// Gain value.
        gain: u8,
        /// Whether the line was an `AT` command rather than a report.
        command: bool,
    },
    /// A malformed `AT` command.
    Invalid,
    /// An unsupported or unsolicited line.
    Unknown,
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
    if eq_ignore_case(line, b"AT") {
        return AtCommand::Ok;
    }
    if let Some(rest) = strip_prefix_ignore_case(line, b"AT+") {
        return parse_command(rest);
    }
    if let Some(rest) = line.strip_prefix(b"+") {
        return parse_unsolicited(rest);
    }
    AtCommand::Unknown
}

fn parse_command(command: &[u8]) -> AtCommand {
    if let Some(value) = strip_prefix_ignore_case(command, b"CKPD=") {
        return match parse_u8(value) {
            Some(duration) => AtCommand::Ckpd(duration),
            None => AtCommand::Invalid,
        };
    }
    if let Some(value) = strip_prefix_ignore_case(command, b"VGS=") {
        return match parse_gain(value) {
            Some(gain) => AtCommand::SpeakerGain {
                gain,
                command: true,
            },
            None => AtCommand::Invalid,
        };
    }
    if let Some(value) = strip_prefix_ignore_case(command, b"VGM=") {
        return match parse_gain(value) {
            Some(gain) => AtCommand::MicrophoneGain {
                gain,
                command: true,
            },
            None => AtCommand::Invalid,
        };
    }
    AtCommand::Invalid
}

fn parse_unsolicited(result: &[u8]) -> AtCommand {
    if let Some(value) = strip_prefix_ignore_case(result, b"VGS=") {
        return match parse_gain(value) {
            Some(gain) => AtCommand::SpeakerGain {
                gain,
                command: false,
            },
            None => AtCommand::Unknown,
        };
    }
    if let Some(value) = strip_prefix_ignore_case(result, b"VGM=") {
        return match parse_gain(value) {
            Some(gain) => AtCommand::MicrophoneGain {
                gain,
                command: false,
            },
            None => AtCommand::Unknown,
        };
    }
    AtCommand::Unknown
}

fn parse_gain(value: &[u8]) -> Option<u8> {
    let gain = parse_u8(value)?;
    (gain <= 15).then_some(gain)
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
    fn parses_hsp_commands_case_insensitively() {
        let mut parser = AtParser::new();
        assert_eq!(feed(&mut parser, b"AT+CKPD=200\r"), [AtCommand::Ckpd(200)]);
        assert_eq!(
            feed(&mut parser, b"at+vgs=15\r"),
            [AtCommand::SpeakerGain {
                gain: 15,
                command: true
            }]
        );
        assert_eq!(
            feed(&mut parser, b"AT+VGM=0\r"),
            [AtCommand::MicrophoneGain {
                gain: 0,
                command: true
            }]
        );
        assert_eq!(feed(&mut parser, b"RING\r"), [AtCommand::Ring]);
        assert_eq!(
            feed(&mut parser, b"+VGS=7\r"),
            [AtCommand::SpeakerGain {
                gain: 7,
                command: false
            }]
        );
        assert_eq!(feed(&mut parser, b"OK\r"), [AtCommand::Ok]);
    }

    #[test]
    fn assembles_fragmented_lines_and_multiple_commands() {
        let mut parser = AtParser::new();
        assert!(feed(&mut parser, b"AT+CK").is_empty());
        assert_eq!(
            feed(&mut parser, b"PD=1\rRING\r"),
            [AtCommand::Ckpd(1), AtCommand::Ring]
        );
    }

    #[test]
    fn rejects_out_of_range_gains_and_malformed_commands() {
        let mut parser = AtParser::new();
        assert_eq!(feed(&mut parser, b"AT+VGS=16\r"), [AtCommand::Invalid]);
        assert_eq!(feed(&mut parser, b"AT+CKPD=\r"), [AtCommand::Invalid]);
        assert_eq!(feed(&mut parser, b"AT+NOPE\r"), [AtCommand::Invalid]);
        assert_eq!(feed(&mut parser, b"+VGS=16\r"), [AtCommand::Unknown]);
        assert_eq!(feed(&mut parser, b"garbage\r"), [AtCommand::Unknown]);
    }

    #[test]
    fn overflowing_lines_are_discarded() {
        let mut parser = AtParser::new();
        let mut data = std::vec::Vec::new();
        data.extend_from_slice(b"AT+VGS=");
        data.extend(core::iter::repeat_n(b'0', MAX_AT_LINE));
        data.push(b'\r');
        assert_eq!(feed(&mut parser, &data), [AtCommand::Overflow]);
        assert_eq!(feed(&mut parser, b"AT\r"), [AtCommand::Ok]);
    }
}
