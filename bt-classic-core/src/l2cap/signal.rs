//! L2CAP signaling command encoding and decoding.
//!
//! A signaling PDU has the following layout:
//!
//! ```text
//! Command Code (1) | Identifier (1) | Length (2, little-endian) | Data
//! ```
//!
//! One PDU may contain several commands. [`CommandIter`] walks them while
//! enforcing the signaled length exactly.

use heapless::Vec;

use crate::error::Error;

/// The signaling PDU header length.
pub(crate) const HEADER_LEN: usize = 4;

/// The largest signaling PDU accepted or produced by the core.
pub(crate) const MAX_PDU: usize = 64;

/// Signaling command codes.
pub(crate) mod code {
    pub const COMMAND_REJECT: u8 = 0x01;
    pub const CONNECTION_REQUEST: u8 = 0x02;
    pub const CONNECTION_RESPONSE: u8 = 0x03;
    pub const CONFIGURE_REQUEST: u8 = 0x04;
    pub const CONFIGURE_RESPONSE: u8 = 0x05;
    pub const DISCONNECTION_REQUEST: u8 = 0x06;
    pub const DISCONNECTION_RESPONSE: u8 = 0x07;
    pub const ECHO_REQUEST: u8 = 0x08;
    pub const ECHO_RESPONSE: u8 = 0x09;
    pub const INFORMATION_REQUEST: u8 = 0x0a;
    pub const INFORMATION_RESPONSE: u8 = 0x0b;
}

/// Command Reject reason codes.
pub(crate) mod reject_reason {
    pub const NOT_UNDERSTOOD: u16 = 0x0000;
    pub const INVALID_CID_IN_REQUEST: u16 = 0x0002;
}

/// Configuration response result codes.
pub(crate) mod config_result {
    pub const SUCCESS: u16 = 0x0000;
    pub const UNACCEPTABLE_PARAMETERS: u16 = 0x0001;
    pub const REJECTED: u16 = 0x0002;
    pub const UNKNOWN_OPTIONS: u16 = 0x0003;
}

/// Information request/response types.
pub(crate) mod info_type {
    pub const EXTENDED_FEATURES: u16 = 0x0002;
    pub const FIXED_CHANNELS_SUPPORTED: u16 = 0x0003;
}

/// Information response result codes.
pub(crate) mod info_result {
    pub const SUCCESS: u16 = 0x0000;
    pub const NOT_SUPPORTED: u16 = 0x0001;
}

/// Configuration option types.
pub(crate) mod option {
    pub const MTU: u8 = 0x01;
    pub const FLUSH_TIMEOUT: u8 = 0x02;
    pub const QOS: u8 = 0x03;
    pub const RETRANSMISSION_AND_FLOW_CONTROL: u8 = 0x04;
}

/// A decoded signaling command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Command<'a> {
    /// Command code.
    pub code: u8,
    /// Transaction identifier.
    pub identifier: u8,
    /// Command payload.
    pub data: &'a [u8],
}

/// Iterates over the commands contained in a signaling PDU.
pub(crate) struct CommandIter<'a> {
    rest: &'a [u8],
    failed: bool,
}

impl<'a> CommandIter<'a> {
    /// Creates an iterator over a signaling PDU payload.
    pub(crate) const fn new(pdu: &'a [u8]) -> Self {
        Self {
            rest: pdu,
            failed: false,
        }
    }
}

impl<'a> Iterator for CommandIter<'a> {
    type Item = Result<Command<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.rest.is_empty() {
            return None;
        }
        if self.rest.len() < HEADER_LEN {
            self.failed = true;
            return Some(Err(Error::Malformed));
        }

        let code = self.rest[0];
        let identifier = self.rest[1];
        let length = usize::from(u16::from_le_bytes([self.rest[2], self.rest[3]]));
        let end = match HEADER_LEN.checked_add(length) {
            Some(end) => end,
            None => {
                self.failed = true;
                return Some(Err(Error::Malformed));
            }
        };
        let Some(data) = self.rest.get(HEADER_LEN..end) else {
            self.failed = true;
            return Some(Err(Error::Malformed));
        };
        self.rest = &self.rest[end..];
        Some(Ok(Command {
            code,
            identifier,
            data,
        }))
    }
}

/// Encodes one signaling command into a bounded PDU buffer.
pub(crate) fn encode(code: u8, identifier: u8, data: &[u8]) -> Result<Vec<u8, MAX_PDU>, Error> {
    if data.len() > MAX_PDU - HEADER_LEN || data.len() > usize::from(u16::MAX) {
        return Err(Error::BufferTooSmall);
    }

    let mut pdu = Vec::new();
    pdu.push(code).map_err(|_| Error::BufferTooSmall)?;
    pdu.push(identifier).map_err(|_| Error::BufferTooSmall)?;
    let length = data.len() as u16;
    pdu.extend_from_slice(&length.to_le_bytes())
        .map_err(|_| Error::BufferTooSmall)?;
    pdu.extend_from_slice(data)
        .map_err(|_| Error::BufferTooSmall)?;
    Ok(pdu)
}

/// Decoded configuration options.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ConfigOptions {
    /// Peer receive MTU, if it sent the MTU option.
    pub mtu: Option<u16>,
    /// Result to place in the Configure Response.
    pub result: u16,
    /// Option bytes to echo in a non-successful Configure Response.
    pub echo: Vec<u8, MAX_PDU>,
}

/// Parses configuration options.
///
/// The MTU is accepted, flush timeout and QoS are ignored for basic-mode
/// interoperability, and ERTM flow-control options are rejected. Unknown
/// option types produce `Unknown Options` and are echoed back.
pub(crate) fn parse_config_options(data: &[u8]) -> Result<ConfigOptions, Error> {
    let mut options = ConfigOptions {
        mtu: None,
        result: config_result::SUCCESS,
        echo: Vec::new(),
    };

    let mut offset = 0;
    while offset < data.len() {
        if data.len() - offset < 2 {
            return Err(Error::Malformed);
        }
        let kind = data[offset];
        let length = usize::from(data[offset + 1]);
        let end = offset.checked_add(2 + length).ok_or(Error::Malformed)?;
        let value = data.get(offset + 2..end).ok_or(Error::Malformed)?;

        let fail = |result: u16, options: &mut ConfigOptions| {
            if options.result == config_result::SUCCESS {
                options.result = result;
            }
            let _ = options.echo.extend_from_slice(&data[offset..end]);
        };

        match kind {
            option::MTU => {
                if length != 2 {
                    return Err(Error::Malformed);
                }
                let mtu = u16::from_le_bytes([value[0], value[1]]);
                if mtu < super::MIN_MTU {
                    fail(config_result::UNACCEPTABLE_PARAMETERS, &mut options);
                } else {
                    options.mtu = Some(mtu);
                }
            }
            option::FLUSH_TIMEOUT => {
                if length != 2 {
                    return Err(Error::Malformed);
                }
            }
            option::QOS => {
                if length != 22 {
                    return Err(Error::Malformed);
                }
            }
            option::RETRANSMISSION_AND_FLOW_CONTROL => {
                fail(config_result::UNACCEPTABLE_PARAMETERS, &mut options);
            }
            _ => fail(config_result::UNKNOWN_OPTIONS, &mut options),
        }

        offset = end;
    }

    Ok(options)
}

/// Reads a little-endian `u16` at `offset`.
pub(crate) fn read_u16(data: &[u8], offset: usize) -> Result<u16, Error> {
    let bytes = data.get(offset..offset + 2).ok_or(Error::Malformed)?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_iter_parses_multiple_commands() {
        let mut pdu = Vec::<u8, MAX_PDU>::new();
        pdu.extend_from_slice(&[code::ECHO_REQUEST, 7, 2, 0, 0xaa, 0xbb])
            .unwrap();
        pdu.extend_from_slice(&[code::INFORMATION_REQUEST, 8, 2, 0, 2, 0])
            .unwrap();

        let mut iter = CommandIter::new(&pdu);
        let first = iter.next().unwrap().unwrap();
        assert_eq!(first.code, code::ECHO_REQUEST);
        assert_eq!(first.identifier, 7);
        assert_eq!(first.data, &[0xaa, 0xbb]);

        let second = iter.next().unwrap().unwrap();
        assert_eq!(second.code, code::INFORMATION_REQUEST);
        assert_eq!(second.identifier, 8);
        assert_eq!(second.data, &[2, 0]);
        assert!(iter.next().is_none());
    }

    #[test]
    fn command_iter_rejects_truncated_commands() {
        let mut iter = CommandIter::new(&[code::ECHO_REQUEST, 1, 4, 0, 0xaa]);
        assert_eq!(iter.next(), Some(Err(Error::Malformed)));
        assert!(iter.next().is_none());

        let mut iter = CommandIter::new(&[code::ECHO_REQUEST, 1]);
        assert_eq!(iter.next(), Some(Err(Error::Malformed)));
    }

    #[test]
    fn encode_round_trips() {
        let pdu = encode(code::CONNECTION_REQUEST, 3, &[0x01, 0x00, 0x40, 0x00]).unwrap();
        assert_eq!(pdu, [0x02, 0x03, 0x04, 0x00, 0x01, 0x00, 0x40, 0x00]);
        let command = CommandIter::new(&pdu).next().unwrap().unwrap();
        assert_eq!(command.code, code::CONNECTION_REQUEST);
        assert_eq!(command.identifier, 3);
        assert_eq!(command.data, &[0x01, 0x00, 0x40, 0x00]);
    }

    #[test]
    fn config_options_accept_mtu_and_ignore_basic_options() {
        let data = [
            option::MTU,
            2,
            0xa0,
            0x02,
            option::FLUSH_TIMEOUT,
            2,
            0xff,
            0xff,
        ];
        let options = parse_config_options(&data).unwrap();
        assert_eq!(options.mtu, Some(672));
        assert_eq!(options.result, config_result::SUCCESS);
        assert!(options.echo.is_empty());
    }

    #[test]
    fn config_options_reject_ertm() {
        let data = [
            option::RETRANSMISSION_AND_FLOW_CONTROL,
            9,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        let options = parse_config_options(&data).unwrap();
        assert_eq!(options.result, config_result::UNACCEPTABLE_PARAMETERS);
        assert_eq!(options.echo.as_slice(), &data[..]);
    }

    #[test]
    fn config_options_echo_unknown_option() {
        let data = [0x7f, 2, 0xaa, 0xbb];
        let options = parse_config_options(&data).unwrap();
        assert_eq!(options.result, config_result::UNKNOWN_OPTIONS);
        assert_eq!(options.echo.as_slice(), &data[..]);
    }

    #[test]
    fn config_options_reject_malformed_lengths() {
        assert_eq!(
            parse_config_options(&[option::MTU, 1, 0]),
            Err(Error::Malformed)
        );
        assert_eq!(parse_config_options(&[option::MTU]), Err(Error::Malformed));
    }

    #[test]
    fn golden_signal_encoding_matches_the_corpus() {
        use bt_classic_test_vectors::load;

        let corpus = load().expect("embedded signaling vectors must validate");
        assert!(!corpus.l2cap_signal_encode.is_empty());
        for vector in &corpus.l2cap_signal_encode {
            let pdu = encode(vector.code, vector.identifier, &vector.data).unwrap();
            assert_eq!(pdu.as_slice(), vector.packet.as_slice(), "{}", vector.id);
        }
    }

    #[test]
    fn golden_signal_decoding_matches_the_corpus() {
        use bt_classic_test_vectors::{L2capDecodeOutcome, load};

        let corpus = load().expect("embedded signaling vectors must validate");
        assert!(!corpus.l2cap_signal_decode.is_empty());
        for vector in &corpus.l2cap_signal_decode {
            match &vector.outcome {
                L2capDecodeOutcome::Parsed(expected) => {
                    let actual: std::vec::Vec<_> = CommandIter::new(&vector.packet).collect();
                    assert_eq!(actual.len(), expected.len(), "{}", vector.id);
                    for (actual, expected) in actual.into_iter().zip(expected) {
                        let actual = actual.unwrap_or_else(|error| {
                            panic!("{}: unexpected decode error: {error:?}", vector.id)
                        });
                        assert_eq!(actual.code, expected.code, "{}: code", vector.id);
                        assert_eq!(
                            actual.identifier, expected.identifier,
                            "{}: identifier",
                            vector.id
                        );
                        assert_eq!(actual.data, expected.data.as_slice(), "{}: data", vector.id);
                    }
                }
                L2capDecodeOutcome::Malformed => {
                    let mut malformed = false;
                    for command in CommandIter::new(&vector.packet) {
                        if command.is_err() {
                            malformed = true;
                            break;
                        }
                    }
                    assert!(malformed, "{}: expected a malformed command", vector.id);
                }
            }
        }
    }

    #[test]
    fn golden_config_options_match_the_corpus() {
        use bt_classic_test_vectors::{L2capConfigOutcome, load};

        let corpus = load().expect("embedded signaling vectors must validate");
        assert!(!corpus.l2cap_config.is_empty());
        for vector in &corpus.l2cap_config {
            match &vector.outcome {
                L2capConfigOutcome::Parsed { mtu, result, echo } => {
                    let parsed = parse_config_options(&vector.options)
                        .unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
                    assert_eq!(parsed.mtu, *mtu, "{}: MTU", vector.id);
                    assert_eq!(parsed.result, *result, "{}: result", vector.id);
                    assert_eq!(
                        parsed.echo.as_slice(),
                        echo.as_slice(),
                        "{}: echo",
                        vector.id
                    );
                }
                L2capConfigOutcome::Malformed => {
                    assert_eq!(
                        parse_config_options(&vector.options),
                        Err(Error::Malformed),
                        "{}",
                        vector.id
                    );
                }
            }
        }
    }
}
