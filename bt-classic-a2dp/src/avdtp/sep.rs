//! Stream endpoints and bounded capability stores.
//!
//! AVDTP is codec-agnostic. A local endpoint stores its service capabilities as
//! a validated capability list; the media-codec category is interpreted by the
//! profile layer.

use crate::avdtp::signal::{self, MAX_SIGNAL_MESSAGE, ProtocolError, SepInfo};
pub use crate::avdtp::signal::{MediaType, SepType};

/// Maximum number of local stream endpoints.
pub const MAX_LOCAL_SEPS: usize = 4;

/// Maximum number of cached remote stream endpoints.
pub const MAX_REMOTE_SEPS: usize = 8;

/// Maximum size of a service capability list.
///
/// Derived from [`MAX_SIGNAL_MESSAGE`] minus the two-octet ACP/INT SEID
/// prefix of a Set Configuration command.
pub const MAX_CAPABILITY_LEN: usize = MAX_SIGNAL_MESSAGE - 2;

/// Local per-endpoint stream state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum StreamState {
    /// The endpoint is not configured.
    #[default]
    Idle,
    /// A configuration is established.
    Configured,
    /// The transport channel is open.
    Open,
    /// Audio is streaming.
    Streaming,
    /// The stream is being released (AVDTP_CLOSING).
    Closing,
    /// The stream is being aborted (AVDTP_ABORTING).
    Aborting,
}

/// A bounded, validated service capability list.
#[derive(Clone, Copy, PartialEq, Eq, derive_more::Debug)]
pub struct Capabilities {
    len: u8,
    #[debug("{:?}", self.as_slice())]
    data: [u8; MAX_CAPABILITY_LEN],
}

impl Capabilities {
    /// An empty capability list.
    pub const EMPTY: Self = Self {
        len: 0,
        data: [0; MAX_CAPABILITY_LEN],
    };

    /// Copies and validates an advertised capability list.
    pub fn new(data: &[u8]) -> Result<Self, ProtocolError> {
        let capabilities = Self::copy(data)?;
        signal::validate_service_capabilities(data, signal::CapabilityContext::Advertised)
            .map_err(|error| error.error)?;
        Ok(capabilities)
    }

    /// Copies and validates a Set Configuration or Reconfigure capability list.
    pub fn new_configuration(data: &[u8]) -> Result<Self, signal::CapabilityListError> {
        let capabilities =
            Self::copy(data).map_err(|error| signal::CapabilityListError::new(0, error))?;
        signal::validate_service_capabilities(data, signal::CapabilityContext::Configuration)?;
        Ok(capabilities)
    }

    fn copy(data: &[u8]) -> Result<Self, ProtocolError> {
        if data.len() > MAX_CAPABILITY_LEN {
            return Err(ProtocolError::BadLength);
        }
        let mut capabilities = Self::EMPTY;
        capabilities.data[..data.len()].copy_from_slice(data);
        capabilities.len = data.len() as u8;
        Ok(capabilities)
    }

    /// Returns the capability bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.data[..usize::from(self.len)]
    }

    /// Returns whether the list is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns whether the list contains `category`.
    #[must_use]
    pub fn contains_category(&self, category: u8) -> bool {
        signal::find_capability(self.as_slice(), category).is_some()
    }

    /// Copies the list into `out` and returns the number of bytes written.
    #[must_use]
    pub(crate) fn write_to(&self, out: &mut [u8]) -> usize {
        let len = self.as_slice().len();
        let copy = len.min(out.len());
        out[..copy].copy_from_slice(&self.as_slice()[..copy]);
        copy
    }
}

impl Default for Capabilities {
    fn default() -> Self {
        Self::EMPTY
    }
}

/// A local stream endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalSep {
    /// Stream endpoint identifier, 1–62.
    pub seid: u8,
    /// Source or sink.
    pub tsep: SepType,
    /// Media type.
    pub media_type: MediaType,
    /// Current stream state.
    pub state: StreamState,
    capabilities: Capabilities,
}

impl LocalSep {
    /// Creates a local endpoint.
    pub fn new(
        seid: u8,
        tsep: SepType,
        media_type: MediaType,
        capabilities: &[u8],
    ) -> Result<Self, ProtocolError> {
        if seid == 0 || seid > 62 {
            return Err(ProtocolError::BadAcpSeid);
        }
        Ok(Self {
            seid,
            tsep,
            media_type,
            state: StreamState::Idle,
            capabilities: Capabilities::new(capabilities)?,
        })
    }

    /// Returns the endpoint capabilities.
    #[must_use]
    pub fn capabilities(&self) -> &[u8] {
        self.capabilities.as_slice()
    }

    /// Returns whether the endpoint is configured, open, or streaming.
    #[must_use]
    pub const fn in_use(&self) -> bool {
        !matches!(self.state, StreamState::Idle)
    }

    /// Returns the endpoint information advertised by Discover.
    #[must_use]
    pub const fn info(&self) -> SepInfo {
        SepInfo {
            seid: self.seid,
            in_use: self.in_use(),
            media_type: self.media_type,
            tsep: self.tsep,
        }
    }
}

/// A remote stream endpoint discovered through AVDTP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemoteSep {
    /// Stream endpoint identifier, 1–62.
    pub seid: u8,
    /// Source or sink.
    pub tsep: SepType,
    /// Media type.
    pub media_type: MediaType,
    /// Whether the peer reported the endpoint as in use.
    pub in_use: bool,
    /// Whether capabilities have been cached.
    pub has_capabilities: bool,
    capabilities: Capabilities,
}

impl RemoteSep {
    /// Creates an entry from SEP Information.
    #[must_use]
    pub fn new(info: SepInfo) -> Self {
        Self {
            seid: info.seid,
            tsep: info.tsep,
            media_type: info.media_type,
            in_use: info.in_use,
            has_capabilities: false,
            capabilities: Capabilities::EMPTY,
        }
    }

    /// Creates an inferred entry for a peer that skipped Discover.
    pub fn inferred(seid: u8, tsep: SepType, media_type: MediaType) -> Result<Self, ProtocolError> {
        if seid == 0 || seid > 62 {
            return Err(ProtocolError::BadAcpSeid);
        }
        Ok(Self {
            seid,
            tsep,
            media_type,
            in_use: true,
            has_capabilities: false,
            capabilities: Capabilities::EMPTY,
        })
    }

    /// Stores a validated capability list.
    pub fn set_capabilities(&mut self, data: &[u8]) -> Result<(), ProtocolError> {
        self.capabilities = Capabilities::new(data)?;
        self.has_capabilities = true;
        Ok(())
    }

    /// Returns the cached capabilities, if any.
    #[must_use]
    pub fn capabilities(&self) -> &[u8] {
        self.capabilities.as_slice()
    }

    /// Returns whether the cached capabilities contain `category`.
    #[must_use]
    pub fn contains_category(&self, category: u8) -> bool {
        self.capabilities.contains_category(category)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::avdtp::signal::category;

    #[test]
    fn local_sep_validates_seid_and_capabilities() {
        assert!(LocalSep::new(0, SepType::Source, MediaType::Audio, &[]).is_err());
        assert!(LocalSep::new(63, SepType::Source, MediaType::Audio, &[]).is_err());
        assert!(LocalSep::new(1, SepType::Source, MediaType::Audio, &[0xff]).is_err());
        let sep = LocalSep::new(
            1,
            SepType::Source,
            MediaType::Audio,
            &[category::MEDIA_TRANSPORT, 0],
        )
        .unwrap();
        assert_eq!(sep.state, StreamState::Idle);
        assert!(!sep.in_use());
        assert_eq!(sep.info().seid, 1);
    }
}
