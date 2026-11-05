//! AVRCP Target (TG) facade.

use bt_classic_core::{ConnHandle, Error as CoreError, Event, Instant, L2capAction};
use bt_classic_obex::ResponseCode;

use crate::error::Error;
use crate::pdu::{NotificationEvent, NotificationValue, PlayStatus};
use crate::profile::{AvrcpConfig, AvrcpEvent, AvrcpRole, AvrcpState, CoverArtKind, TargetConfig};
use crate::session::Engine;

/// An AVRCP Target.
pub struct AvrcpTarget {
    engine: Engine,
}

impl AvrcpTarget {
    /// Creates a target.
    pub fn new(config: AvrcpConfig) -> Result<Self, Error> {
        Ok(Self {
            engine: Engine::new(AvrcpRole::Target, config)?,
        })
    }

    /// Returns the target role.
    #[must_use]
    pub const fn role(&self) -> AvrcpRole {
        AvrcpRole::Target
    }

    /// Returns the configuration.
    #[must_use]
    pub const fn config(&self) -> AvrcpConfig {
        self.engine.config()
    }

    /// Registers the control, browsing (when enabled), and cover-art PSMs with
    /// the target's channel policies.
    pub fn register_psms(
        &self,
        stack: &mut impl bt_classic_core::StackOps,
    ) -> Result<(), CoreError> {
        let config = self.config();
        stack.register_psm(crate::CONTROL_PSM, config.control_psm_policy())?;
        if config.browsing {
            stack.register_psm(crate::BROWSING_PSM, config.browsing_psm_policy())?;
        }
        if config.cover_art.enabled {
            stack.register_psm(bt_classic_obex::PSM, config.cover_art_psm_policy())?;
        }
        Ok(())
    }

    /// Returns the current default target state.
    #[must_use]
    pub const fn target(&self) -> TargetConfig {
        self.engine.target()
    }

    /// Replaces the default target state used for automatic responses.
    pub fn set_target(&mut self, target: TargetConfig) -> Result<(), Error> {
        self.engine.set_target(target)
    }

    /// Returns the profile state.
    #[must_use]
    pub const fn state(&self) -> AvrcpState {
        self.engine.state()
    }

    /// Returns the ACL handle, once known.
    pub const fn handle(&self) -> Option<ConnHandle> {
        self.engine.handle()
    }

    /// Returns whether the control channel is open.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.engine.is_connected()
    }

    /// Returns whether the target is accepting inbound AVCTP channels.
    #[must_use]
    pub fn is_listening(&self) -> bool {
        self.engine.is_listening()
    }

    /// Returns whether the browsing channel is open.
    #[must_use]
    pub fn is_browsing(&self) -> bool {
        self.engine.is_browsing()
    }

    /// Returns whether the AVRCP 1.6 cover-art OBEX connection is open.
    #[must_use]
    pub fn is_cover_art_connected(&self) -> bool {
        self.engine.is_cover_art_connected()
    }

    /// Returns the cover-art transport state, when cover art is enabled.
    pub fn cover_art_state(&self) -> Option<bt_classic_obex::ObexState> {
        self.engine.cover_art_state()
    }

    /// Returns the number of dropped application events.
    #[must_use]
    pub const fn events_dropped(&self) -> u32 {
        self.engine.events_dropped()
    }

    /// Returns the number of malformed protocol exchanges.
    #[must_use]
    pub const fn protocol_errors(&self) -> u32 {
        self.engine.protocol_errors()
    }

    /// Starts accepting inbound AVCTP channels.
    pub fn listen(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.listen(now)
    }

    /// Answers a BIP Image Pull request with the next body chunk.
    ///
    /// `length` is the complete object length; `data` is this chunk. Set
    /// `end_of_body` on the final chunk. The application owns the image bytes.
    pub fn respond_cover_art(
        &mut self,
        now: Instant,
        kind: CoverArtKind,
        length: u32,
        data: &[u8],
        end_of_body: bool,
    ) -> Result<(), Error> {
        self.engine
            .respond_cover_art(now, kind, length, data, end_of_body)
    }

    /// Answers a BIP Image Pull request with an error.
    pub fn respond_cover_art_error(
        &mut self,
        now: Instant,
        code: ResponseCode,
    ) -> Result<(), Error> {
        self.engine.respond_cover_art_error(now, code)
    }

    /// Closes the AVRCP channels.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.disconnect(now)
    }

    /// Returns the next action to apply to the core.
    pub fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        self.engine.poll_action()
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<AvrcpEvent<'_>> {
        self.engine.poll_event()
    }

    /// Consumes one core event.
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        self.engine.handle_core_event(now, event)
    }

    /// Expires timers.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.engine.handle_timeout(now);
    }

    /// Returns the next timer deadline.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.engine.next_deadline()
    }

    /// Sends a notification to every controller registered for `event`.
    pub fn notify(
        &mut self,
        now: Instant,
        event: NotificationEvent,
        value: NotificationValue<'_>,
    ) -> Result<(), Error> {
        self.engine.notify(now, event, value)
    }

    /// Reports a playback-status change.
    pub fn notify_playback_status(
        &mut self,
        now: Instant,
        status: PlayStatus,
    ) -> Result<(), Error> {
        self.engine.notify_playback_status(now, status)
    }

    /// Reports a volume change and updates the target volume.
    pub fn notify_volume(&mut self, now: Instant, volume: u8) -> Result<(), Error> {
        self.engine.notify_volume(now, volume)
    }

    /// Reports a track change.
    pub fn notify_track_changed(&mut self, now: Instant, uid: u64) -> Result<(), Error> {
        self.engine.notify_track_changed(now, uid)
    }

    /// Reports a playback-position change.
    pub fn notify_playback_position(
        &mut self,
        now: Instant,
        position_ms: u32,
    ) -> Result<(), Error> {
        self.engine.notify_playback_position(now, position_ms)
    }

    /// Updates the default target state and reports a play-status change.
    pub fn set_play_status(&mut self, now: Instant, status: PlayStatus) -> Result<(), Error> {
        self.notify_playback_status(now, status)
    }
}

impl bt_classic_core::ActionSource for AvrcpTarget {
    type Action<'a>
        = L2capAction<'a>
    where
        Self: 'a;

    fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        AvrcpTarget::poll_action(self)
    }
}

impl bt_classic_core::Profile for AvrcpTarget {
    type Error = Error;

    fn register(&self, stack: &mut impl bt_classic_core::StackOps) -> Result<(), CoreError> {
        self.register_psms(stack)
    }

    fn listen(&mut self, now: Instant) -> Result<(), Error> {
        AvrcpTarget::listen(self, now)
    }

    fn is_listening(&self) -> bool {
        self.engine.is_listening()
    }

    fn next_deadline(&self) -> Option<Instant> {
        AvrcpTarget::next_deadline(self)
    }
}
