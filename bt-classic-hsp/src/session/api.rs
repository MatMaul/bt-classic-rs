//! Engine construction and accessors.

use super::*;

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Engine<'a, SCO_PACKET, EVENTS> {
    pub(crate) fn new(
        role: HspRole,
        config: HspConfig,
        pcm: PcmBuffers<'a, u8>,
    ) -> Result<Self, Error> {
        config.validate()?;
        // A packet has to hold at least one 16-bit sample.
        if SCO_PACKET < 2 {
            return Err(Error::InvalidParameter);
        }
        let (tx_pcm, rx_pcm) = pcm.into_parts();
        let discovery = match role {
            HspRole::Headset => discovery(),
            HspRole::AudioGateway => sdp::discovery_for_audio_gateway(),
        }
        .with_max_bytes(config.sdp_max_bytes);
        Ok(Self {
            role,
            config,
            discovery,
            at: AtParser::new(),
            at_tx: ByteQueue::new(),
            now: Instant::ZERO,
            handle: None,
            addr: None,
            dlci: None,
            sco_handle: None,
            state: HspState::Idle,
            connect_requested: false,
            listening: false,
            awaiting_security: false,
            security: SecurityState::NONE,
            session_active: false,
            local_speaker_gain: config.speaker_gain,
            local_microphone_gain: config.microphone_gain,
            peer_speaker_gain: config.speaker_gain,
            peer_microphone_gain: config.microphone_gain,
            peer_volume_control: None,
            tx_pcm: PcmRing::new(tx_pcm),
            rx_pcm: PcmRing::new(rx_pcm),
            tx_scratch: [0; SCO_PACKET],
            next_audio: None,
            tx_underrun_reported: false,
            rx_underrun_reported: false,
            sco_pending: false,
            sco_sample_octets: ScoParams::cvsd().pcm_sample_octets(),
            control: Deque::new(),
            events: Deque::new(),
            events_dropped: 0,
            protocol_errors: 0,
        })
    }

    #[must_use]
    pub(crate) const fn role(&self) -> HspRole {
        self.role
    }

    #[must_use]
    pub(crate) const fn config(&self) -> HspConfig {
        self.config
    }

    #[must_use]
    pub(crate) const fn state(&self) -> HspState {
        self.state
    }

    pub(crate) const fn handle(&self) -> Option<ConnHandle> {
        self.handle
    }

    pub(crate) const fn dlci(&self) -> Option<u8> {
        self.dlci
    }

    #[must_use]
    pub(crate) const fn is_connected(&self) -> bool {
        self.dlci.is_some()
    }

    #[must_use]
    pub(crate) const fn is_audio_active(&self) -> bool {
        self.sco_handle.is_some()
    }

    #[must_use]
    pub(crate) const fn is_listening(&self) -> bool {
        self.listening
    }

    #[must_use]
    pub(crate) const fn speaker_gain(&self) -> u8 {
        self.local_speaker_gain
    }

    #[must_use]
    pub(crate) const fn microphone_gain(&self) -> u8 {
        self.local_microphone_gain
    }

    #[must_use]
    pub(crate) const fn peer_gains(&self) -> (u8, u8) {
        (self.peer_speaker_gain, self.peer_microphone_gain)
    }

    pub(crate) const fn peer_volume_control(&self) -> Option<bool> {
        self.peer_volume_control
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
    pub(crate) const fn buffered_samples(&self) -> usize {
        self.tx_pcm.len()
    }

    // ---- Role commands -------------------------------------------------
}
