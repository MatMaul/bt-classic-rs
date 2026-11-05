//! OBEX operations, response codes, and packet framing.
//!
//! An OBEX packet is `code, length (u16, big-endian), parameters, headers`.
//! The length includes the three-octet preamble. Operations that carry
//! operation-specific parameters (`CONNECT` and `SETPATH`) place them before
//! the header list.

use bt_classic_core::wire::Reader;

use crate::error::Error;
use crate::header::HeaderIter;

/// OBEX version advertised in `CONNECT`.
pub const VERSION: u8 = 0x14;

/// Length of the OBEX packet preamble.
pub const PACKET_HEADER_LEN: usize = 3;

/// The default maximum OBEX packet length.
pub const MAX_PACKET_LENGTH: u16 = 0xffff;

/// OBEX request opcodes.
pub mod opcode {
    /// `CONNECT`.
    pub const CONNECT: u8 = 0x80;
    /// `DISCONNECT`.
    pub const DISCONNECT: u8 = 0x81;
    /// `PUT` with the final bit clear.
    pub const PUT: u8 = 0x02;
    /// `PUT` with the final bit set.
    pub const PUT_FINAL: u8 = 0x82;
    /// `GET` with the final bit clear.
    pub const GET: u8 = 0x03;
    /// `GET` with the final bit set.
    pub const GET_FINAL: u8 = 0x83;
    /// `SETPATH`.
    pub const SETPATH: u8 = 0x85;
    /// `ACTION` with the final bit clear.
    pub const ACTION: u8 = 0x06;
    /// `SESSION`.
    pub const SESSION: u8 = 0x87;
    /// `ABORT`.
    pub const ABORT: u8 = 0xff;

    /// Final-bit mask used by `GET`, `PUT`, `ACTION`, and `SESSION`.
    pub const FINAL_BIT: u8 = 0x80;
}

/// OBEX response codes.
pub mod response {
    /// `Continue`.
    pub const CONTINUE: u8 = 0x90;
    /// `Success`.
    pub const SUCCESS: u8 = 0xa0;
    /// `Created`.
    pub const CREATED: u8 = 0xa1;
    /// `Accepted`.
    pub const ACCEPTED: u8 = 0xa2;
    /// `Non-Authoritative Information`.
    pub const NON_AUTHORITATIVE: u8 = 0xa3;
    /// `No Content`.
    pub const NO_CONTENT: u8 = 0xa4;
    /// `Reset Content`.
    pub const RESET_CONTENT: u8 = 0xa5;
    /// `Partial Content`.
    pub const PARTIAL_CONTENT: u8 = 0xa6;
    /// `Bad Request`.
    pub const BAD_REQUEST: u8 = 0xc0;
    /// `Unauthorized`.
    pub const UNAUTHORIZED: u8 = 0xc1;
    /// `Payment Required`.
    pub const PAYMENT_REQUIRED: u8 = 0xc2;
    /// `Forbidden`.
    pub const FORBIDDEN: u8 = 0xc3;
    /// `Not Found`.
    pub const NOT_FOUND: u8 = 0xc4;
    /// `Method Not Allowed`.
    pub const METHOD_NOT_ALLOWED: u8 = 0xc5;
    /// `Not Acceptable`.
    pub const NOT_ACCEPTABLE: u8 = 0xc6;
    /// `Proxy Authentication Required`.
    pub const PROXY_AUTH_REQUIRED: u8 = 0xc7;
    /// `Request Timeout`.
    pub const REQUEST_TIMEOUT: u8 = 0xc8;
    /// `Conflict`.
    pub const CONFLICT: u8 = 0xc9;
    /// `Gone`.
    pub const GONE: u8 = 0xca;
    /// `Length Required`.
    pub const LENGTH_REQUIRED: u8 = 0xcb;
    /// `Precondition Failed`.
    pub const PRECONDITION_FAILED: u8 = 0xcc;
    /// `Requested Entity Too Large`.
    pub const ENTITY_TOO_LARGE: u8 = 0xcd;
    /// `Request URL Too Large`.
    pub const URL_TOO_LARGE: u8 = 0xce;
    /// `Unsupported Media Type`.
    pub const UNSUPPORTED_MEDIA_TYPE: u8 = 0xcf;
    /// `Internal Server Error`.
    pub const INTERNAL_SERVER_ERROR: u8 = 0xd0;
    /// `Not Implemented`.
    pub const NOT_IMPLEMENTED: u8 = 0xd1;
    /// `Bad Gateway`.
    pub const BAD_GATEWAY: u8 = 0xd2;
    /// `Service Unavailable`.
    pub const SERVICE_UNAVAILABLE: u8 = 0xd3;
    /// `Gateway Timeout`.
    pub const GATEWAY_TIMEOUT: u8 = 0xd4;
    /// `Version Not Supported`.
    pub const VERSION_NOT_SUPPORTED: u8 = 0xd5;
    /// `Database Full`.
    pub const DATABASE_FULL: u8 = 0xe0;
    /// `Database Locked`.
    pub const DATABASE_LOCKED: u8 = 0xe1;
}

/// A decoded request opcode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum RequestOpcode {
    /// `CONNECT`.
    Connect,
    /// `DISCONNECT`.
    Disconnect,
    /// `PUT`, with the final-bit state.
    Put {
        /// Whether this is the last packet of the object.
        final_packet: bool,
    },
    /// `GET`, with the final-bit state.
    Get {
        /// Whether this is the last packet of the operation.
        final_packet: bool,
    },
    /// `SETPATH`.
    SetPath,
    /// `ACTION`, with the final-bit state.
    Action {
        /// Whether this is the last packet of the operation.
        final_packet: bool,
    },
    /// `SESSION`.
    Session,
    /// `ABORT`.
    Abort,
    /// An unrecognised opcode.
    Unknown(u8),
}

impl RequestOpcode {
    /// Decodes a request opcode.
    ///
    /// Any code that is not one of the defined request opcodes is returned as
    /// [`RequestOpcode::Unknown`]; callers can answer it with
    /// `Not Implemented`.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            opcode::CONNECT => Self::Connect,
            opcode::DISCONNECT => Self::Disconnect,
            opcode::PUT => Self::Put {
                final_packet: false,
            },
            opcode::PUT_FINAL => Self::Put { final_packet: true },
            opcode::GET => Self::Get {
                final_packet: false,
            },
            opcode::GET_FINAL => Self::Get { final_packet: true },
            opcode::SETPATH => Self::SetPath,
            opcode::ACTION => Self::Action {
                final_packet: false,
            },
            opcode::SESSION => Self::Session,
            opcode::ABORT => Self::Abort,
            other => Self::Unknown(other),
        }
    }

    /// Returns the wire opcode.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Connect => opcode::CONNECT,
            Self::Disconnect => opcode::DISCONNECT,
            Self::Put {
                final_packet: false,
            } => opcode::PUT,
            Self::Put { final_packet: true } => opcode::PUT_FINAL,
            Self::Get {
                final_packet: false,
            } => opcode::GET,
            Self::Get { final_packet: true } => opcode::GET_FINAL,
            Self::SetPath => opcode::SETPATH,
            Self::Action {
                final_packet: false,
            } => opcode::ACTION,
            Self::Action { final_packet: true } => opcode::ACTION | opcode::FINAL_BIT,
            Self::Session => opcode::SESSION,
            Self::Abort => opcode::ABORT,
            Self::Unknown(raw) => raw,
        }
    }

    /// Returns whether this is `CONNECT`.
    #[must_use]
    pub const fn is_connect(self) -> bool {
        matches!(self, Self::Connect)
    }

    /// Returns whether this is `DISCONNECT`.
    #[must_use]
    pub const fn is_disconnect(self) -> bool {
        matches!(self, Self::Disconnect)
    }
}

/// A decoded response code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[display("0x{:02x} ({:?})", self.as_raw(), self)]
pub enum ResponseCode {
    /// `Continue`.
    Continue,
    /// `Success`.
    Success,
    /// `Created`.
    Created,
    /// `Accepted`.
    Accepted,
    /// `Non-Authoritative Information`.
    NonAuthoritative,
    /// `No Content`.
    NoContent,
    /// `Reset Content`.
    ResetContent,
    /// `Partial Content`.
    PartialContent,
    /// `Bad Request`.
    BadRequest,
    /// `Unauthorized`.
    Unauthorized,
    /// `Payment Required`.
    PaymentRequired,
    /// `Forbidden`.
    Forbidden,
    /// `Not Found`.
    NotFound,
    /// `Method Not Allowed`.
    MethodNotAllowed,
    /// `Not Acceptable`.
    NotAcceptable,
    /// `Proxy Authentication Required`.
    ProxyAuthRequired,
    /// `Request Timeout`.
    RequestTimeout,
    /// `Conflict`.
    Conflict,
    /// `Gone`.
    Gone,
    /// `Length Required`.
    LengthRequired,
    /// `Precondition Failed`.
    PreconditionFailed,
    /// `Requested Entity Too Large`.
    EntityTooLarge,
    /// `Request URL Too Large`.
    UrlTooLarge,
    /// `Unsupported Media Type`.
    UnsupportedMediaType,
    /// `Internal Server Error`.
    InternalServerError,
    /// `Not Implemented`.
    NotImplemented,
    /// `Bad Gateway`.
    BadGateway,
    /// `Service Unavailable`.
    ServiceUnavailable,
    /// `Gateway Timeout`.
    GatewayTimeout,
    /// `Version Not Supported`.
    VersionNotSupported,
    /// `Database Full`.
    DatabaseFull,
    /// `Database Locked`.
    DatabaseLocked,
    /// An unrecognised response code.
    Unknown(u8),
}

impl ResponseCode {
    /// Decodes a response code.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            response::CONTINUE => Self::Continue,
            response::SUCCESS => Self::Success,
            response::CREATED => Self::Created,
            response::ACCEPTED => Self::Accepted,
            response::NON_AUTHORITATIVE => Self::NonAuthoritative,
            response::NO_CONTENT => Self::NoContent,
            response::RESET_CONTENT => Self::ResetContent,
            response::PARTIAL_CONTENT => Self::PartialContent,
            response::BAD_REQUEST => Self::BadRequest,
            response::UNAUTHORIZED => Self::Unauthorized,
            response::PAYMENT_REQUIRED => Self::PaymentRequired,
            response::FORBIDDEN => Self::Forbidden,
            response::NOT_FOUND => Self::NotFound,
            response::METHOD_NOT_ALLOWED => Self::MethodNotAllowed,
            response::NOT_ACCEPTABLE => Self::NotAcceptable,
            response::PROXY_AUTH_REQUIRED => Self::ProxyAuthRequired,
            response::REQUEST_TIMEOUT => Self::RequestTimeout,
            response::CONFLICT => Self::Conflict,
            response::GONE => Self::Gone,
            response::LENGTH_REQUIRED => Self::LengthRequired,
            response::PRECONDITION_FAILED => Self::PreconditionFailed,
            response::ENTITY_TOO_LARGE => Self::EntityTooLarge,
            response::URL_TOO_LARGE => Self::UrlTooLarge,
            response::UNSUPPORTED_MEDIA_TYPE => Self::UnsupportedMediaType,
            response::INTERNAL_SERVER_ERROR => Self::InternalServerError,
            response::NOT_IMPLEMENTED => Self::NotImplemented,
            response::BAD_GATEWAY => Self::BadGateway,
            response::SERVICE_UNAVAILABLE => Self::ServiceUnavailable,
            response::GATEWAY_TIMEOUT => Self::GatewayTimeout,
            response::VERSION_NOT_SUPPORTED => Self::VersionNotSupported,
            response::DATABASE_FULL => Self::DatabaseFull,
            response::DATABASE_LOCKED => Self::DatabaseLocked,
            other => Self::Unknown(other),
        }
    }

    /// Returns the wire response code.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Continue => response::CONTINUE,
            Self::Success => response::SUCCESS,
            Self::Created => response::CREATED,
            Self::Accepted => response::ACCEPTED,
            Self::NonAuthoritative => response::NON_AUTHORITATIVE,
            Self::NoContent => response::NO_CONTENT,
            Self::ResetContent => response::RESET_CONTENT,
            Self::PartialContent => response::PARTIAL_CONTENT,
            Self::BadRequest => response::BAD_REQUEST,
            Self::Unauthorized => response::UNAUTHORIZED,
            Self::PaymentRequired => response::PAYMENT_REQUIRED,
            Self::Forbidden => response::FORBIDDEN,
            Self::NotFound => response::NOT_FOUND,
            Self::MethodNotAllowed => response::METHOD_NOT_ALLOWED,
            Self::NotAcceptable => response::NOT_ACCEPTABLE,
            Self::ProxyAuthRequired => response::PROXY_AUTH_REQUIRED,
            Self::RequestTimeout => response::REQUEST_TIMEOUT,
            Self::Conflict => response::CONFLICT,
            Self::Gone => response::GONE,
            Self::LengthRequired => response::LENGTH_REQUIRED,
            Self::PreconditionFailed => response::PRECONDITION_FAILED,
            Self::EntityTooLarge => response::ENTITY_TOO_LARGE,
            Self::UrlTooLarge => response::URL_TOO_LARGE,
            Self::UnsupportedMediaType => response::UNSUPPORTED_MEDIA_TYPE,
            Self::InternalServerError => response::INTERNAL_SERVER_ERROR,
            Self::NotImplemented => response::NOT_IMPLEMENTED,
            Self::BadGateway => response::BAD_GATEWAY,
            Self::ServiceUnavailable => response::SERVICE_UNAVAILABLE,
            Self::GatewayTimeout => response::GATEWAY_TIMEOUT,
            Self::VersionNotSupported => response::VERSION_NOT_SUPPORTED,
            Self::DatabaseFull => response::DATABASE_FULL,
            Self::DatabaseLocked => response::DATABASE_LOCKED,
            Self::Unknown(raw) => raw,
        }
    }

    /// Returns whether the response is a successful final response.
    #[must_use]
    pub const fn is_success(self) -> bool {
        matches!(
            self,
            Self::Success
                | Self::Created
                | Self::Accepted
                | Self::NonAuthoritative
                | Self::NoContent
                | Self::ResetContent
                | Self::PartialContent
        )
    }

    /// Returns whether the response requests another body chunk.
    #[must_use]
    pub const fn is_continue(self) -> bool {
        matches!(self, Self::Continue)
    }
}

/// The four `CONNECT` parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ConnectParams {
    /// OBEX version.
    pub version: u8,
    /// Flags; bit 0 is the "supports time" flag.
    pub flags: u8,
    /// Maximum OBEX packet length the sender accepts.
    pub max_packet: u16,
}

impl ConnectParams {
    /// Parses the four `CONNECT` parameters from `params`.
    pub fn parse(params: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(params);
        let version = reader.u8().ok()?;
        let flags = reader.u8().ok()?;
        let max_packet = reader.be_u16().ok()?;
        Some(Self {
            version,
            flags,
            max_packet,
        })
    }
}

/// A decoded OBEX packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message<'a> {
    code: u8,
    body: &'a [u8],
}

impl<'a> Message<'a> {
    /// Parses a complete OBEX packet.
    ///
    /// The declared length must equal `data.len()`; one L2CAP SDU carries one
    /// complete OBEX packet.
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(data);
        let code = reader.u8().map_err(|_| Error::Malformed)?;
        let length = usize::from(reader.be_u16().map_err(|_| Error::Malformed)?);
        if length != data.len() {
            return Err(Error::Malformed);
        }
        Ok(Self {
            code,
            body: reader.rest(),
        })
    }

    /// Returns the raw opcode or response code.
    #[must_use]
    pub const fn code(self) -> u8 {
        self.code
    }

    /// Returns the request opcode.
    #[must_use]
    pub const fn request_opcode(self) -> RequestOpcode {
        RequestOpcode::from_raw(self.code)
    }

    /// Returns the response code.
    #[must_use]
    pub const fn response_code(self) -> ResponseCode {
        ResponseCode::from_raw(self.code)
    }

    /// Returns the bytes between the packet preamble and the header list.
    #[must_use]
    pub const fn body(self) -> &'a [u8] {
        self.body
    }

    /// Returns the operation-specific parameters known from the opcode.
    ///
    /// `CONNECT` requests carry four octets and `SETPATH` requests carry two.
    /// Response parameters depend on the request they answer and are obtained
    /// through [`Self::connect_params`] or [`Self::headers_after`].
    #[must_use]
    pub fn params(self) -> &'a [u8] {
        let length = match self.code {
            opcode::CONNECT => 4,
            opcode::SETPATH => 2,
            _ => 0,
        };
        &self.body[..length.min(self.body.len())]
    }

    /// Returns the packet headers, skipping operation-specific parameters.
    #[must_use]
    pub fn headers(self) -> HeaderIter<'a> {
        HeaderIter::new(&self.body[self.params().len()..])
    }

    /// Returns the headers starting at `offset` in the packet body.
    #[must_use]
    pub fn headers_after(self, offset: usize) -> HeaderIter<'a> {
        HeaderIter::new(&self.body[offset.min(self.body.len())..])
    }

    /// Returns the decoded `CONNECT` parameters.
    pub fn connect_params(self) -> Option<ConnectParams> {
        ConnectParams::parse(self.body)
    }

    /// Returns the `SETPATH` flags.
    pub fn set_path_flags(self) -> Option<u8> {
        self.body.first().copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_request_opcodes() {
        assert_eq!(
            RequestOpcode::from_raw(opcode::CONNECT),
            RequestOpcode::Connect
        );
        assert_eq!(
            RequestOpcode::from_raw(opcode::GET_FINAL),
            RequestOpcode::Get { final_packet: true }
        );
        assert_eq!(
            RequestOpcode::from_raw(opcode::PUT),
            RequestOpcode::Put {
                final_packet: false
            }
        );
        assert_eq!(RequestOpcode::from_raw(0x42), RequestOpcode::Unknown(0x42));
        assert_eq!(
            RequestOpcode::Get { final_packet: true }.as_raw(),
            opcode::GET_FINAL
        );
    }

    #[test]
    fn decodes_response_codes() {
        assert_eq!(
            ResponseCode::from_raw(response::CONTINUE),
            ResponseCode::Continue
        );
        assert!(ResponseCode::Success.is_success());
        assert!(!ResponseCode::BadRequest.is_success());
        assert!(ResponseCode::Continue.is_continue());
        assert_eq!(
            ResponseCode::UnsupportedMediaType.as_raw(),
            response::UNSUPPORTED_MEDIA_TYPE
        );
    }

    #[test]
    fn parses_connect_and_headers() {
        // CONNECT with target header.
        let packet = [
            opcode::CONNECT,
            0x00,
            0x1a,
            VERSION,
            0x00,
            0x02,
            0x00,
            0x46,
            0x00,
            0x13,
            0x71,
            0x63,
            0xdd,
            0x54,
            0x4a,
            0x7e,
            0x11,
            0xe2,
            0xb4,
            0x7c,
            0x00,
            0x50,
            0xc2,
            0x49,
            0x00,
            0x48,
        ];
        let message = Message::parse(&packet).unwrap();
        assert_eq!(message.request_opcode(), RequestOpcode::Connect);
        let params = message.connect_params().unwrap();
        assert_eq!(params.version, VERSION);
        assert_eq!(params.max_packet, 512);
        let mut headers = message.headers();
        assert_eq!(
            headers.next().unwrap().unwrap().id(),
            crate::header::id::TARGET
        );
        assert!(headers.next().is_none());
    }

    #[test]
    fn rejects_wrong_declared_length() {
        assert_eq!(
            Message::parse(&[opcode::GET_FINAL, 0, 5, 0]),
            Err(Error::Malformed)
        );
        assert_eq!(Message::parse(&[opcode::GET_FINAL]), Err(Error::Malformed));
    }
}
