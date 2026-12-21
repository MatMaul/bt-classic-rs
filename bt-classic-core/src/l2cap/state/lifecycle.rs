//! Per-connection creation, teardown, and flush.

use super::*;

impl<const MAX_CONNECTIONS: usize, const MAX_CHANNELS: usize, const L2CAP_MTU: usize>
    L2capState<MAX_CONNECTIONS, MAX_CHANNELS, L2CAP_MTU>
{
    /// Creates the per-connection L2CAP state.
    pub(crate) fn add_connection(&mut self, handle: ConnHandle) -> Result<(), Error> {
        if self.connection_index(handle).is_some() {
            return Ok(());
        }
        let index = self.free_connection_slot().ok_or(Error::NoResources)?;
        self.connections[index] = Some(ConnectionState::new(handle));
        Ok(())
    }

    /// Closes every channel on a connection and releases its signaling state.
    #[must_use]
    pub(crate) fn remove_connection(&mut self, handle: ConnHandle, reason: Status) -> Effects {
        let mut effects = Effects::new();
        for index in 0..self.channels.len() {
            if self.channels[index]
                .as_ref()
                .is_some_and(|channel| channel.handle == handle)
            {
                self.remove_channel(index, reason, &mut effects);
            }
        }
        if let Some(index) = self.connection_index(handle) {
            self.connections[index] = None;
        }
        effects
    }

    /// Drops every link-scoped record after a controller reset.
    ///
    /// Registered PSMs, timing parameters, and diagnostics survive: they are
    /// host configuration or cumulative counters, not controller state. The
    /// channel and per-connection tables are cleared because `HCI_Reset`
    /// discards every link without a `Disconnection Complete` (Core Vol 4 Part
    /// E §7.3.2), and any deferred effect refers to a channel that no longer
    /// exists.
    pub(crate) fn reset_links(&mut self) {
        self.channels.clear();
        self.connections.clear();
        self.deferred_effects = Effects::new();
        self.next_cid = MIN_DYNAMIC_CID;
    }

    /// Recovers or releases in-flight TX state after a controller flush.
    #[must_use]
    pub(crate) fn flush(&mut self, handle: ConnHandle, now: Instant) -> Effects {
        let mut effects = Effects::new();
        if let Some(index) = self.connection_index(handle)
            && let Some(conn) = self.connections[index].as_mut()
        {
            conn.tx_active = None;
            conn.signal_tx.clear();
        }

        let conn_index = self.connection_index(handle);
        for index in 0..self.channels.len() {
            let mut fatal = false;
            {
                let Some(channel) = self.channels[index].as_mut() else {
                    continue;
                };
                if channel.handle != handle {
                    continue;
                }
                if let Some(ertm) = channel.segmented.as_mut() {
                    let flushed = ertm.flush(now);
                    if flushed.aborted {
                        channel.tx_buf.clear();
                        emit(
                            &mut effects,
                            L2capEvent::TxReady {
                                cid: ChannelId::from_raw(channel.local_cid),
                                owner: channel.owner,
                            },
                        );
                    }
                    if let Some((first_seq, last_seq)) = flushed.lost {
                        emit(
                            &mut effects,
                            L2capEvent::FlushOutcome {
                                handle,
                                cid: ChannelId::from_raw(channel.local_cid),
                                first_seq,
                                last_seq,
                                owner: channel.owner,
                            },
                        );
                    }
                    fatal = flushed.fatal;
                } else if channel.tx_pending {
                    channel.tx_pending = false;
                    channel.tx_buf.clear();
                    emit(
                        &mut effects,
                        L2capEvent::TxReady {
                            cid: ChannelId::from_raw(channel.local_cid),
                            owner: channel.owner,
                        },
                    );
                }
            }
            if fatal {
                self.close_after_fatal(
                    index,
                    conn_index,
                    now,
                    Status::CONNECTION_TIMEOUT,
                    &mut effects,
                );
            }
        }
        effects
    }
}
