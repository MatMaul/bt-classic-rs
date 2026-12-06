//! Deadline computation and timeout handling for channels and ERTM.

use super::*;

impl<const MAX_CONNECTIONS: usize, const MAX_CHANNELS: usize, const L2CAP_MTU: usize>
    L2capState<MAX_CONNECTIONS, MAX_CHANNELS, L2CAP_MTU>
{
    /// Returns the earliest channel deadline.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        let mut deadline = None;
        for channel in self.channels.iter().flatten() {
            let channel_deadline = match (channel.deadline, channel.ertm.as_ref()) {
                (Some(protocol), Some(ertm)) => match ertm.next_deadline() {
                    Some(reliability) if Instant::reached(reliability, protocol) => {
                        Some(reliability)
                    }
                    _ => Some(protocol),
                },
                (Some(protocol), None) => Some(protocol),
                (None, Some(ertm)) => ertm.next_deadline(),
                (None, None) => None,
            };
            if let Some(channel_deadline) = channel_deadline {
                deadline = Some(match deadline {
                    Some(current) => {
                        if Instant::reached(channel_deadline, current) {
                            channel_deadline
                        } else {
                            current
                        }
                    }
                    None => channel_deadline,
                });
            }
        }
        deadline
    }

    /// Expires channels whose configuration or connection deadline has passed.
    #[must_use]
    pub(crate) fn handle_timeout(&mut self, now: Instant) -> Effects {
        let mut effects = Effects::new();
        for index in 0..self.channels.len() {
            let Some((handle, expired)) = self.channels[index].as_ref().map(|channel| {
                (
                    channel.handle,
                    channel
                        .deadline
                        .is_some_and(|deadline| Instant::reached(now, deadline)),
                )
            }) else {
                continue;
            };
            if !expired {
                continue;
            }

            let conn_index = self.connection_index(handle);
            if let Some(conn_index) = conn_index
                && let Some(conn) = self.connections[conn_index].as_mut()
                && conn
                    .pending
                    .is_some_and(|pending| pending.kind.channel() == index)
            {
                conn.pending = None;
            }

            warn!("l2cap", "channel timeout", |line| {
                line.u16("handle", handle.raw());
                line.u16(
                    "cid",
                    self.channels[index]
                        .as_ref()
                        .map_or(0, |channel| channel.local_cid),
                );
                if let Some(channel) = self.channels[index].as_ref() {
                    line.text(match channel.state {
                        ChannelState::WaitConnect => "wait-connect",
                        ChannelState::WaitConnectRsp => "wait-connect-rsp",
                        ChannelState::Config => "config",
                        ChannelState::Open => "open",
                        ChannelState::WaitDisconnect => "wait-disconnect",
                        ChannelState::Closed => "closed",
                    });
                }
            });
            self.remove_channel(index, Status::HOST_TIMEOUT, &mut effects);
            if let Some(conn_index) = conn_index {
                merge_effects(&mut effects, self.start_next_configuration(conn_index, now));
            }
        }

        for index in 0..self.channels.len() {
            let Some(handle) = self.channels[index].as_ref().map(|channel| channel.handle) else {
                continue;
            };
            let timeout = self.channels[index]
                .as_mut()
                .and_then(|channel| channel.ertm.as_mut())
                .map_or(ErtmTimeout::None, |ertm| ertm.handle_timeout(now));
            if timeout != ErtmTimeout::Fatal {
                continue;
            }

            let conn_index = self.connection_index(handle);
            warn!(
                "l2cap",
                "ertm timeout",
                u16("handle", handle.raw()),
                u16(
                    "cid",
                    self.channels[index]
                        .as_ref()
                        .map_or(0, |channel| channel.local_cid),
                )
            );
            self.remove_channel(index, Status::CONNECTION_TIMEOUT, &mut effects);
            if let Some(conn_index) = conn_index {
                merge_effects(&mut effects, self.start_next_configuration(conn_index, now));
            }
        }
        effects
    }
}
