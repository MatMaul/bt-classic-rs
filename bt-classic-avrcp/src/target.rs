//! AVRCP Target (TG) facade.

use bt_classic_core::{ConnHandle, Instant};

use crate::error::Error;
use crate::pdu::{NotificationEvent, NotificationValue, PlayStatus};
use crate::profile::{
    AvrcpAction, AvrcpConfig, AvrcpEvent, AvrcpInput, AvrcpRole, AvrcpState, TargetConfig,
};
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
    pub const fn role(&self) -> AvrcpRole {
        AvrcpRole::Target
    }

    /// Returns the configuration.
    pub const fn config(&self) -> AvrcpConfig {
        self.engine.config()
    }

    /// Returns the current default target state.
    pub const fn target(&self) -> TargetConfig {
        self.engine.target()
    }

    /// Replaces the default target state used for automatic responses.
    pub fn set_target(&mut self, target: TargetConfig) -> Result<(), Error> {
        self.engine.set_target(target)
    }

    /// Returns the profile state.
    pub const fn state(&self) -> AvrcpState {
        self.engine.state()
    }

    /// Returns the ACL handle, once known.
    pub const fn handle(&self) -> Option<ConnHandle> {
        self.engine.handle()
    }

    /// Returns whether the control channel is open.
    pub fn is_connected(&self) -> bool {
        self.engine.is_connected()
    }

    /// Returns whether the browsing channel is open.
    pub fn is_browsing(&self) -> bool {
        self.engine.is_browsing()
    }

    /// Returns the number of dropped application events.
    pub const fn events_dropped(&self) -> u32 {
        self.engine.events_dropped()
    }

    /// Returns the number of malformed protocol exchanges.
    pub const fn protocol_errors(&self) -> u32 {
        self.engine.protocol_errors()
    }

    /// Starts accepting inbound AVCTP channels.
    pub fn listen(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.listen(now)
    }

    /// Closes the AVRCP channels.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.disconnect(now)
    }

    /// Returns the next action to apply to the core.
    pub fn poll_action(&mut self) -> Option<AvrcpAction<'_>> {
        self.engine.poll_action()
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<AvrcpEvent<'_>> {
        self.engine.poll_event()
    }

    /// Consumes one normalized core event.
    pub fn handle_core_event(&mut self, now: Instant, input: AvrcpInput<'_>) -> Result<(), Error> {
        self.engine.handle_core_event(now, input)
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

/// A target with the default configuration.
pub type DefaultAvrcpTarget = AvrcpTarget;
