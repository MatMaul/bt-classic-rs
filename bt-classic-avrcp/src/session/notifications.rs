//! Target-side event notifications and registrations.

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
    pub(crate) fn notify(
        &mut self,
        now: Instant,
        event: NotificationEvent,
        value: NotificationValue<'_>,
    ) -> Result<(), Error> {
        self.now = now;
        if self.role != AvrcpRole::Target {
            return Err(Error::UnexpectedState);
        }
        if !self.control.is_open() {
            return Err(Error::UnexpectedState);
        }

        let mut params = [0u8; CONTROL_MESSAGE];
        params[0] = event.as_raw();
        let len = 1 + value.encode(&mut params[1..])?;
        let mut frame = [0u8; CONTROL_MESSAGE];
        let frame_len = avc::encode_vendor_dependent(
            Ctype::ChangedStable,
            PDU_REGISTER_NOTIFICATION,
            &params[..len],
            &mut frame,
        )?;

        let mut sent = false;
        for slot in self.registrations.iter_mut() {
            let Some(registration) = slot else {
                continue;
            };
            if registration.event == event {
                self.control.enqueue(
                    registration.transaction,
                    MessageType::Response,
                    &frame[..frame_len],
                )?;
                // A CHANGED_STABLE response completes the registration; the
                // controller must register again for the next value.
                *slot = None;
                sent = true;
            }
        }
        if !sent {
            debug!(
                "avrcp",
                "notification not sent",
                u8("event", event.as_raw()),
                text("no controller registration")
            );
            if let NotificationValue::Volume(volume) = value {
                self.target.volume = volume.min(0x7f);
            }
            return Ok(());
        }
        debug!("avrcp", "notification changed", u8("event", event.as_raw()));
        if let NotificationValue::Volume(volume) = value {
            self.target.volume = volume.min(0x7f);
        }
        Ok(())
    }

    pub(crate) fn notify_playback_status(
        &mut self,
        now: Instant,
        status: PlayStatus,
    ) -> Result<(), Error> {
        self.target.play_status = status;
        self.notify(
            now,
            NotificationEvent::PlaybackStatusChanged,
            NotificationValue::PlaybackStatus(status),
        )
    }

    pub(crate) fn notify_volume(&mut self, now: Instant, volume: u8) -> Result<(), Error> {
        if volume > 0x7f {
            return Err(Error::InvalidParameter);
        }
        self.target.volume = volume;
        self.notify(
            now,
            NotificationEvent::VolumeChanged,
            NotificationValue::Volume(volume),
        )
    }

    pub(crate) fn notify_track_changed(&mut self, now: Instant, uid: u64) -> Result<(), Error> {
        self.notify(
            now,
            NotificationEvent::TrackChanged,
            NotificationValue::TrackChanged(uid),
        )
    }

    pub(crate) fn notify_playback_position(
        &mut self,
        now: Instant,
        position_ms: u32,
    ) -> Result<(), Error> {
        self.target.track_position_ms = position_ms;
        self.notify(
            now,
            NotificationEvent::PlaybackPositionChanged,
            NotificationValue::PlaybackPosition(position_ms),
        )
    }
}
