//! Engine construction and shared configuration/state.

use super::*;

impl<
    const CONTROL_MESSAGE: usize,
    const BROWSING_MESSAGE: usize,
    const PACKET: usize,
    const METADATA: usize,
    const EVENTS: usize,
    const BROWSING_PACKET: usize,
> Engine<CONTROL_MESSAGE, BROWSING_MESSAGE, PACKET, METADATA, EVENTS, BROWSING_PACKET>
{
    pub(crate) fn new(role: AvrcpRole, mut config: AvrcpConfig) -> Result<Self, Error> {
        // A zero-sized browsing buffer profile cannot carry a browsing channel.
        // Force it off so the engine never tries to open one.
        if BROWSING_MESSAGE == 0 || BROWSING_PACKET == 0 {
            config.browsing = false;
        }
        if config.target.volume > 0x7f {
            return Err(Error::InvalidParameter);
        }
        if config.target.default_cover_art.len() > MAX_DEFAULT_COVER_ART {
            return Err(Error::InvalidParameter);
        }
        Self::validate_buffers()?;
        let discovery = discovery().with_max_bytes(config.sdp_max_bytes);
        Ok(Self {
            role,
            config,
            target: config.target,
            discovery,
            control: Channel::new(),
            browsing: Channel::new(),
            actions: Deque::new(),
            sending: None,
            events: Deque::new(),
            pending: [None; MAX_TRANSACTIONS],
            registrations: [None; MAX_REGISTRATIONS],
            metadata: [[0; METADATA]; MAX_METADATA_BLOCKS],
            metadata_next: 0,
            pending_browsing_psm: None,
            peer_cover_art_psm: None,
            now: Instant::ZERO,
            handle: None,
            addr: None,
            state: AvrcpState::Idle,
            security: SecurityState::NONE,
            awaiting_security: false,
            connect_requested: false,
            listening: false,
            session_active: false,
            next_transaction: 0,
            peer_features: 0,
            peer_version: 0,
            events_dropped: 0,
            protocol_errors: 0,
        })
    }

    /// Rejects buffer profiles that cannot frame or reassemble a message.
    pub(super) fn validate_buffers() -> Result<(), Error> {
        let header = avctp::START_HEADER_LEN;
        if CONTROL_MESSAGE == 0 || METADATA == 0 || EVENTS == 0 {
            return Err(Error::InvalidParameter);
        }
        if CONTROL_MESSAGE > u16::MAX as usize
            || BROWSING_MESSAGE > u16::MAX as usize
            || PACKET > u16::MAX as usize
            || BROWSING_PACKET > u16::MAX as usize
        {
            return Err(Error::InvalidParameter);
        }
        if PACKET <= header || CONTROL_MESSAGE + header > PACKET {
            return Err(Error::InvalidParameter);
        }
        // A zero browsing buffer means the browsing channel is disabled, not
        // that the profile is invalid.
        if BROWSING_MESSAGE != 0
            && (BROWSING_PACKET <= header || BROWSING_MESSAGE + header > BROWSING_PACKET)
        {
            return Err(Error::InvalidParameter);
        }
        if METADATA > CONTROL_MESSAGE {
            return Err(Error::InvalidParameter);
        }
        Ok(())
    }

    #[must_use]
    pub(crate) const fn config(&self) -> AvrcpConfig {
        self.config
    }

    #[must_use]
    pub(crate) const fn state(&self) -> AvrcpState {
        self.state
    }

    pub(crate) const fn handle(&self) -> Option<ConnHandle> {
        self.handle
    }

    #[must_use]
    pub(crate) const fn peer_features(&self) -> u32 {
        self.peer_features
    }

    #[must_use]
    pub(crate) const fn peer_version(&self) -> u16 {
        self.peer_version
    }

    #[must_use]
    pub(crate) const fn events_dropped(&self) -> u32 {
        self.events_dropped
    }

    #[must_use]
    pub(crate) const fn protocol_errors(&self) -> u32 {
        self.protocol_errors
    }

    #[must_use]
    pub(crate) const fn target(&self) -> TargetConfig {
        self.target
    }

    pub(crate) fn set_target(&mut self, target: TargetConfig) -> Result<(), Error> {
        if target.volume > 0x7f {
            return Err(Error::InvalidParameter);
        }
        if target.default_cover_art.len() > MAX_DEFAULT_COVER_ART {
            return Err(Error::InvalidParameter);
        }
        self.target = target;
        Ok(())
    }

    #[must_use]
    pub(crate) fn is_connected(&self) -> bool {
        self.control.is_open()
    }

    #[must_use]
    pub(crate) fn is_listening(&self) -> bool {
        self.listening
    }

    #[must_use]
    pub(crate) fn is_browsing(&self) -> bool {
        self.browsing.is_open()
    }

    /// Returns the cover-art OBEX PSM advertised by the peer's AVRCP record.
    ///
    /// A controller passes this to [`crate::AvrcpCoverArt::connect`] so a peer
    /// that publishes the cover-art transport only in its AVRCP additional
    /// protocol descriptor list can be reached without a separate BIP service
    /// search.
    #[must_use]
    pub(crate) const fn peer_cover_art_psm(&self) -> Option<u16> {
        self.peer_cover_art_psm
    }
}
