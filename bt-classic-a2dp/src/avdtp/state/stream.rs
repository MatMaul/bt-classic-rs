//! Media-channel setup, teardown, and stream reset.

use super::*;

impl Session {
    /// Updates the active stream and its local SEP to `state`.
    pub(super) fn set_stream_state(&mut self, state: StreamState) {
        let Some(stream) = self.stream else {
            return;
        };
        let local_seid = stream.local_seid;
        if let Some(stream) = self.stream.as_mut() {
            stream.state = state;
        }
        if let Some(local) = self
            .local_seps
            .iter_mut()
            .find(|sep| sep.seid == local_seid)
        {
            local.state = state;
        }
    }

    pub(super) fn open_media_outbound(&mut self) -> Result<(), Error> {
        let Some(handle) = self.handle else {
            return Err(Error::UnexpectedState);
        };
        let Some(stream) = self.stream else {
            return Ok(());
        };
        if stream.media != MediaState::None || self.media.is_some() {
            return Ok(());
        }
        self.pending_outbound
            .push_back(PendingChannel {
                handle,
                role: ChannelRole::Media,
            })
            .map_err(|_| Error::NoResources)?;
        debug!(
            "avdtp",
            "opening media channel",
            u16("handle", handle.raw())
        );
        let params = self.media_params();
        if let Err(error) = self.queue_connect(handle, params) {
            self.pending_outbound.pop_back();
            return Err(error);
        }
        if let Some(stream) = self.stream.as_mut() {
            stream.media = MediaState::Connecting;
        }
        Ok(())
    }

    pub(super) fn teardown_stream(&mut self, close_media: bool) -> Result<(), Error> {
        if let Some(stream) = self.stream.take() {
            debug!(
                "avdtp",
                "stream torn down",
                bool("close_media", close_media)
            );
            if let Some(local) = self
                .local_seps
                .iter_mut()
                .find(|sep| sep.seid == stream.local_seid)
            {
                local.state = StreamState::Idle;
            }
            if close_media && let Some(cid) = stream.media_cid.or(self.media) {
                self.media = None;
                self.queue_disconnect(cid)?;
            }
        }
        self.media = None;
        self.media_peer_mtu = None;
        self.media_validated = false;
        self.last_delay = 0;
        Ok(())
    }

    pub(super) fn handle_channel_closed(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        direction: bt_classic_core::ChannelDirection,
        reason: Status,
    ) -> Result<(), Error> {
        if psm != AVDTP_PSM || self.handle != Some(handle) {
            return Ok(());
        }
        if Some(cid) == self.signaling {
            let media_cid = self.media.take();
            info!(
                "avdtp",
                "signaling closed",
                u16("handle", handle.raw()),
                u8("reason", reason.raw())
            );
            self.signaling = None;
            self.signaling_connecting = false;
            self.pending_transaction = None;
            self.pending_outbound.clear();
            self.pending_inbound.clear();
            self.rx_fragment.reset();
            self.tx_queue.clear();
            self.tx_in_flight = false;
            self.discard_pending_signaling_sends();
            self.stream = None;
            self.media_peer_mtu = None;
            self.media_validated = false;
            self.last_delay = 0;
            // Detach the ACL link so a new signaling channel (on this or a
            // different handle) can attach cleanly. Security state stays keyed
            // by the ACL handle and is discarded when a different link binds.
            self.handle = None;
            for sep in &mut self.local_seps {
                sep.state = StreamState::Idle;
            }
            if let Some(media_cid) = media_cid {
                self.queue_disconnect(media_cid)?;
            }
            self.emit(Event::SignalingClosed { handle, reason });
            Ok(())
        } else if Some(cid) == self.media {
            self.handle_media_loss(cid, reason)
        } else if direction == bt_classic_core::ChannelDirection::Outbound {
            // An outbound channel may fail before it opens (the peer refuses the
            // connection or the connection times out), in which case the local
            // cid was never learned. Match the pending outbound role so the
            // failure is reported instead of leaving the facade waiting.
            let Some(index) = self
                .pending_outbound
                .iter()
                .position(|pending| pending.handle == handle)
            else {
                return Ok(());
            };
            let pending = self.pending_outbound.swap_remove_back(index).unwrap();
            match pending.role {
                ChannelRole::Signaling => {
                    self.signaling_connecting = false;
                    self.emit(Event::SignalingClosed { handle, reason });
                    Ok(())
                }
                ChannelRole::Media => self.handle_media_loss(cid, reason),
            }
        } else {
            Ok(())
        }
    }

    /// Handles the loss of the media transport channel.
    ///
    /// This is used both for an established channel that closes unexpectedly
    /// and for an outbound media connection that fails before opening.
    fn handle_media_loss(&mut self, cid: ChannelId, reason: Status) -> Result<(), Error> {
        info!(
            "avdtp",
            "media closed",
            u16("cid", cid.raw()),
            u8("reason", reason.raw())
        );
        self.media = None;
        self.media_peer_mtu = None;
        self.media_validated = false;
        let Some(stream) = self.stream else {
            self.last_delay = 0;
            self.emit(Event::MediaClosed { cid, reason });
            return Ok(());
        };
        let (remote_seid, state) = (stream.remote_seid, stream.state);
        if let Some(stream) = self.stream.as_mut() {
            stream.media = MediaState::None;
            stream.media_cid = None;
        }
        if matches!(state, StreamState::Closing | StreamState::Aborting) {
            // Transport-channel release is part of the Close/Abort procedure
            // (§6.13, §6.17); keep the CLOSING/ABORTING state until the
            // signaling transaction completes.
            self.emit(Event::MediaClosed { cid, reason });
            return Ok(());
        }
        // Unexpected transport-channel loss: resynchronize both SEPs with an
        // Abort (§9.11, §6.17) instead of silently leaving the peer in
        // OPEN/STREAMING. Keep the stream in ABORTING until the response.
        if self.send_abort_command(self.now, remote_seid, None).is_ok() {
            self.set_stream_state(StreamState::Aborting);
            self.emit(Event::MediaClosed { cid, reason });
            return Ok(());
        }
        // Without a usable signaling channel, reset the local stream so no
        // stale configured/open state remains.
        let _ = self.teardown_stream(false);
        self.emit(Event::MediaClosed { cid, reason });
        Ok(())
    }

    pub(super) fn reset_link(&mut self) {
        info!("avdtp", "link reset", text("dropping all session state"));
        self.signaling = None;
        self.signaling_connecting = false;
        self.media = None;
        self.media_peer_mtu = None;
        self.stream = None;
        self.remote_seps.clear();
        self.pending_transaction = None;
        self.pending_outbound.clear();
        self.pending_inbound.clear();
        self.rx_fragment.reset();
        self.tx_queue.clear();
        self.tx_in_flight = false;
        self.actions.clear();
        self.action_data_len = 0;
        self.pending_sends = 0;
        self.media_validated = false;
        self.last_delay = 0;
        self.handle = None;
        self.security = SecurityState::NONE;
        self.security_handle = None;
        for sep in &mut self.local_seps {
            sep.state = StreamState::Idle;
        }
    }

    pub(super) fn media_params(&self) -> L2capChannelParams {
        let params = match self.config.media_mode {
            L2capMode::Basic => L2capChannelParams::basic(self.config.media_mtu),
            L2capMode::EnhancedRetransmission => L2capChannelParams::enhanced_retransmission(
                self.config.media_mtu,
                self.config.media_segmented,
                self.config.media_ertm,
            ),
            L2capMode::Streaming => {
                // SessionConfig validation requires a finite flush timeout for
                // Streaming mode (§8.7); fall back to Basic if a Session were
                // somehow built without one.
                let Some(flush_timeout) = self.config.media_flush_timeout else {
                    return L2capChannelParams::basic(self.config.media_mtu);
                };
                L2capChannelParams::streaming(
                    self.config.media_mtu,
                    self.config.media_segmented,
                    flush_timeout,
                )
            }
        };
        match self.config.media_flush_timeout {
            Some(timeout) => params.with_flush_timeout(timeout),
            None => params,
        }
    }
}
