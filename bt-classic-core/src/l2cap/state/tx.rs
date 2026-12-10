//! Egress: fragmenting buffered signaling and channel PDUs into ACL packets.

use super::*;

impl<const MAX_CONNECTIONS: usize, const MAX_CHANNELS: usize, const L2CAP_MTU: usize>
    L2capState<MAX_CONNECTIONS, MAX_CHANNELS, L2CAP_MTU>
{
    /// Writes the next L2CAP fragment into `out`.
    pub(crate) fn poll_tx(&mut self, out: &mut [u8], max: usize, now: Instant) -> Option<L2capTx> {
        let max = max.min(out.len());
        if max == 0 {
            return None;
        }

        for conn_index in 0..self.connections.len() {
            let Some(handle) = self.connections[conn_index]
                .as_ref()
                .map(|conn| conn.handle)
            else {
                continue;
            };

            // A completed signaling PDU frees a slot, so retry commands retained
            // from an earlier C-frame before choosing the next source. Only do
            // this between PDUs: resuming could remove a channel and drop the
            // PDU that is currently being fragmented. The effects they produce
            // are delivered by the host after this poll.
            if self.connections[conn_index]
                .as_ref()
                .is_some_and(|conn| conn.tx_active.is_none())
            {
                let mut resumed = Effects::new();
                self.service_deferred(conn_index, now, &mut resumed);
                for effect in resumed {
                    let _ = self.deferred_effects.push(effect);
                }
            }

            let source = match self.connections[conn_index]
                .as_ref()
                .and_then(|conn| conn.tx_active)
            {
                Some(active) => active.source,
                None => {
                    let has_signal = self.connections[conn_index]
                        .as_ref()
                        .is_some_and(|conn| !conn.signal_tx.is_empty());
                    if has_signal {
                        TxSource::Signal
                    } else {
                        let ertm =
                            self.channels
                                .iter_mut()
                                .enumerate()
                                .find_map(|(index, slot)| {
                                    let channel = slot.as_mut()?;
                                    if channel.handle != handle {
                                        return None;
                                    }
                                    let Channel { ertm, tx_buf, .. } = channel;
                                    let ertm = ertm.as_mut()?;
                                    if !ertm.has_tx() {
                                        return None;
                                    }
                                    let frame = ertm.next_frame(now, tx_buf)?;
                                    Some(TxSource::Ertm { index, frame })
                                });
                        match ertm {
                            Some(source) => source,
                            None => match self.channels.iter().position(|slot| {
                                slot.as_ref().is_some_and(|ch| {
                                    ch.handle == handle && ch.tx_pending && ch.ertm.is_none()
                                })
                            }) {
                                Some(index) => TxSource::Channel(index),
                                None => continue,
                            },
                        }
                    }
                }
            };

            let offset = self.connections[conn_index]
                .as_ref()
                .and_then(|conn| conn.tx_active)
                .map_or(0, |active| active.offset);

            let total = match source {
                TxSource::Signal => {
                    4 + self.connections[conn_index]
                        .as_ref()
                        .and_then(|conn| conn.signal_tx.front())
                        .map(|pdu| pdu.data.len())?
                }
                TxSource::Channel(index) => {
                    4 + self.channels[index].as_ref().map(|ch| ch.tx_buf.len())?
                }
                TxSource::Ertm { index, frame } => {
                    let channel = self.channels[index].as_ref()?;
                    let fcs = channel.ertm.as_ref().is_some_and(ErtmChannel::tx_fcs);
                    frame.encoded_len(fcs)
                }
            };

            if offset >= total {
                if let Some(conn) = self.connections[conn_index].as_mut() {
                    conn.tx_active = None;
                }
                continue;
            }

            let len = (total - offset).min(max);
            let pb = if offset == 0 {
                if len == total {
                    PbFlag::Complete
                } else {
                    PbFlag::FirstFlushable
                }
            } else {
                PbFlag::Continuing
            };

            match source {
                TxSource::Signal => {
                    let conn = self.connections[conn_index].as_ref()?;
                    let pdu = conn.signal_tx.front()?;
                    let length = (pdu.data.len() as u16).to_le_bytes();
                    let cid = SIGNALING_CID.to_le_bytes();
                    let header = [length[0], length[1], cid[0], cid[1]];
                    write_pdu(&mut out[..len], &header, &pdu.data, offset);
                }
                TxSource::Channel(index) => {
                    let channel = self.channels[index].as_ref()?;
                    // The CID field names the peer's channel endpoint, not the
                    // local one.
                    let cid = channel.remote_cid?;
                    let length = (channel.tx_buf.len() as u16).to_le_bytes();
                    let cid = cid.to_le_bytes();
                    let header = [length[0], length[1], cid[0], cid[1]];
                    write_pdu(&mut out[..len], &header, &channel.tx_buf, offset);
                }
                TxSource::Ertm { index, frame } => {
                    let channel = self.channels[index].as_ref()?;
                    let fcs = channel.ertm.as_ref().is_some_and(ErtmChannel::tx_fcs);
                    let cid = channel.remote_cid.unwrap_or(channel.local_cid);
                    reliability::write_frame(
                        &frame,
                        cid,
                        fcs,
                        &channel.tx_buf,
                        offset,
                        &mut out[..len],
                    );
                }
            }

            let end = offset + len;
            let completed = if end == total {
                match source {
                    TxSource::Signal => {
                        self.connections[conn_index].as_mut()?.signal_tx.pop_front();
                        None
                    }
                    TxSource::Channel(index) => {
                        let channel = self.channels[index].as_mut()?;
                        channel.tx_pending = false;
                        channel.tx_buf.clear();
                        Some(ChannelId::from_raw(channel.local_cid))
                    }
                    TxSource::Ertm { .. } => None,
                }
            } else {
                None
            };

            if let Some(conn) = self.connections[conn_index].as_mut() {
                conn.tx_active = if end == total {
                    None
                } else {
                    Some(TxActive {
                        source,
                        offset: end,
                    })
                };
            }

            return Some(L2capTx {
                handle,
                pb,
                len,
                completed,
            });
        }

        None
    }
}

/// Writes the `offset`-relative slice of `header` followed by `payload` into
/// `out`.
///
/// `out` is one ACL fragment, so the two runs are copied with `copy_from_slice`
/// instead of the per-octet loop the fragment framing used to need. The caller
/// guarantees `offset` is within `header.len() + payload.len()` and that `out`
/// is at most the remaining length.
fn write_pdu(out: &mut [u8], header: &[u8; 4], payload: &[u8], offset: usize) {
    let end = offset + out.len();
    let header_len = header.len();
    let mut written = 0;
    if offset < header_len {
        let take = (header_len - offset).min(out.len());
        out[..take].copy_from_slice(&header[offset..offset + take]);
        written = take;
    }
    if end > header_len {
        let payload_start = offset.max(header_len) - header_len;
        let count = end - offset.max(header_len);
        out[written..written + count]
            .copy_from_slice(&payload[payload_start..payload_start + count]);
    }
}
