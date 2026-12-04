use super::*;
use crate::debug;

impl<
    const MAX_CONNECTIONS: usize,
    const MAX_L2CAP_CHANNELS: usize,
    const ACL_MTU: usize,
    const L2CAP_MTU: usize,
    const MAX_EVENTS: usize,
    const SCO_MTU: usize,
    const MAX_DEVICES: usize,
> Stack<MAX_CONNECTIONS, MAX_L2CAP_CHANNELS, ACL_MTU, L2CAP_MTU, MAX_EVENTS, SCO_MTU, MAX_DEVICES>
{
    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<Event<'_>> {
        // The previous synchronous packet has been dropped by the caller; its
        // buffer can be reused.
        if let Some(handle) = self.sco_delivered.take()
            && let Some(link) = self.sco.link_mut(handle)
        {
            link.delivered = None;
        }

        if self.pending_payload.is_none() {
            loop {
                let event = self.events.pop_front()?;
                match event {
                    EventMeta::DeviceDiscovered { .. }
                    | EventMeta::RemoteName { .. }
                    | EventMeta::L2capData { .. }
                    | EventMeta::ScoData { .. }
                    | EventMeta::SdpServiceRecord { .. }
                    | EventMeta::SdpRawResponse { .. } => {
                        self.pending_payload = Some(event);
                        break;
                    }
                    event => {
                        if let Some(event) = event.to_event() {
                            debug!("event", crate::log::event_name(&event));
                            return Some(event);
                        }
                    }
                }
            }
        }

        let event = self.pending_payload.take()?;
        let event = self.resolve_payload(event)?;
        debug!("event", crate::log::event_name(&event));
        Some(event)
    }

    fn resolve_payload(&mut self, event: EventMeta) -> Option<Event<'_>> {
        match event {
            EventMeta::DeviceDiscovered { slot } => {
                self.gap.device_info(slot).map(Event::DeviceDiscovered)
            }
            EventMeta::RemoteName { addr } => {
                let (name, raw) = self.gap.remote_name_result.view();
                Some(Event::RemoteName { addr, name, raw })
            }
            EventMeta::L2capData { handle, cid } => {
                if !self.l2cap.has_rx(cid) {
                    return None;
                }
                self.l2cap.clear_rx(cid);
                let data = self.l2cap.rx_data(cid)?;
                Some(Event::L2capData { handle, cid, data })
            }
            EventMeta::ScoData { handle } => {
                let link = self.sco.link_mut(handle)?;
                if !link.rx_queued {
                    return None;
                }
                link.delivered = link.rx.take();
                link.rx_queued = false;
                let packet_status = link.rx_status;
                let data = link.delivered.as_deref()?;
                self.sco_delivered = Some(handle);
                Some(Event::ScoData {
                    handle,
                    packet_status,
                    data,
                })
            }
            EventMeta::SdpServiceRecord {
                handle,
                record_handle,
                offset,
                len,
            } => {
                self.sdp.note_event_resolved(handle);
                let data = self.sdp.attributes(handle, offset, len)?;
                Some(Event::SdpServiceRecord {
                    handle,
                    record_handle,
                    attributes: AttributeList::new(data),
                })
            }
            EventMeta::SdpRawResponse {
                handle,
                offset,
                len,
            } => {
                self.sdp.note_event_resolved(handle);
                let data = self.sdp.attributes(handle, offset, len)?;
                Some(Event::SdpRawResponse { handle, data })
            }
            _ => None,
        }
    }

    pub(super) fn push_l2cap_effects(&mut self, effects: L2capEffects) {
        for effect in effects {
            match effect {
                L2capEvent::Data { handle, cid } => {
                    if self.sdp.client_for_cid(cid).is_some() {
                        let now = self.now;
                        let sdp_effects = match self.l2cap.rx_data(cid) {
                            Some(data) => self.sdp.client_receive(handle, cid, data, now),
                            None => crate::collections::Vec::new(),
                        };
                        self.l2cap.mark_rx_consumed(cid);
                        self.push_sdp_effects(sdp_effects);
                        continue;
                    }

                    if self.sdp.server_enabled()
                        && self
                            .l2cap
                            .channel(cid)
                            .is_some_and(|info| info.psm == SDP_PSM)
                    {
                        let remote_mtu = self
                            .l2cap
                            .channel(cid)
                            .and_then(|info| info.remote_mtu)
                            .unwrap_or(DEFAULT_MTU);
                        let length = match self.l2cap.rx_data(cid) {
                            Some(data) => self.sdp.server_receive(handle, cid, data, remote_mtu),
                            None => None,
                        };
                        self.l2cap.mark_rx_consumed(cid);
                        if let Some(length) = length.filter(|length| *length > 0) {
                            let _ = self.l2cap.send(cid, &self.sdp.tx_scratch()[..length]);
                        }
                        continue;
                    }

                    let meta = EventMeta::L2capData { handle, cid };
                    if !self.push_event(meta) {
                        self.l2cap.mark_rx_consumed(cid);
                    }
                }
                L2capEvent::ChannelOpened {
                    handle,
                    cid,
                    psm,
                    mtu,
                    direction,
                } => {
                    if psm == SDP_PSM {
                        self.sdp.on_channel_opened(handle, cid);
                    }
                    let _ = self.push_event(EventMeta::L2capChannelOpened {
                        handle,
                        cid,
                        psm,
                        mtu,
                        direction,
                    });
                }
                L2capEvent::ChannelClosed {
                    handle,
                    cid,
                    reason,
                } => {
                    let sdp_effects = self.sdp.on_channel_closed(handle, cid);
                    self.push_sdp_effects(sdp_effects);
                    let _ = self.push_event(EventMeta::L2capChannelClosed {
                        handle,
                        cid,
                        reason,
                    });
                }
                L2capEvent::ChannelRequest { handle, cid, psm } => {
                    let _ = self.push_event(EventMeta::L2capChannelRequest { handle, cid, psm });
                }
                L2capEvent::TxReady { cid } => {
                    let _ = self.push_event(EventMeta::L2capTxReady { cid });
                }
                L2capEvent::RxOverrun { handle, cid } => {
                    let _ = self.push_event(EventMeta::RxOverrun { handle, cid });
                }
                L2capEvent::ErtmFlush {
                    handle,
                    cid,
                    first_seq,
                    last_seq,
                } => {
                    let _ = self.push_event(EventMeta::L2capFlush {
                        handle,
                        cid,
                        first_seq,
                        last_seq,
                    });
                }
                L2capEvent::SecurityRequired {
                    handle,
                    psm,
                    requirements,
                } => {
                    let _ = self.push_event(EventMeta::SecurityRequired {
                        handle,
                        psm,
                        requirements,
                    });
                }
            }
        }
    }

    pub(super) fn push_sdp_effects(
        &mut self,
        effects: crate::collections::Vec<ClientEvent, SDP_EFFECTS>,
    ) {
        for effect in effects {
            match effect {
                ClientEvent::ServiceRecord {
                    handle,
                    record_handle,
                    offset,
                    len,
                } => {
                    let enqueued = self.push_event(EventMeta::SdpServiceRecord {
                        handle,
                        record_handle,
                        offset,
                        len,
                    });
                    if enqueued {
                        self.sdp.note_event_enqueued(handle);
                    }
                }
                ClientEvent::Complete {
                    handle,
                    total_records,
                } => {
                    let _ = self.push_event(EventMeta::SdpComplete {
                        handle,
                        total_records,
                    });
                }
                ClientEvent::More { handle } => {
                    let _ = self.push_event(EventMeta::SdpMore { handle });
                }
                ClientEvent::Error { handle, error } => {
                    let _ = self.push_event(EventMeta::SdpError { handle, error });
                }
                ClientEvent::Raw {
                    handle,
                    offset,
                    len,
                } => {
                    let enqueued = self.push_event(EventMeta::SdpRawResponse {
                        handle,
                        offset,
                        len,
                    });
                    if enqueued {
                        self.sdp.note_event_enqueued(handle);
                    }
                }
            }
        }
    }

    pub(super) fn push_event(&mut self, event: EventMeta) -> bool {
        if self.events.push_back(event).is_err() {
            self.events_dropped = self.events_dropped.saturating_add(1);
            false
        } else {
            true
        }
    }

    /// Returns a bitmask of device-cache slots referenced by unconsumed
    /// events. Such slots must not be evicted.
    pub(super) fn pinned_device_slots(&self) -> u32 {
        let mut mask = 0u32;
        if let Some(EventMeta::DeviceDiscovered { slot }) = self.pending_payload
            && slot < 32
        {
            mask |= 1 << slot;
        }
        for event in &self.events {
            if let EventMeta::DeviceDiscovered { slot } = event
                && *slot < 32
            {
                mask |= 1 << *slot;
            }
        }
        mask
    }

    pub(super) fn remote_name_event_pending(&self) -> bool {
        matches!(self.pending_payload, Some(EventMeta::RemoteName { .. }))
            || self
                .events
                .iter()
                .any(|event| matches!(event, EventMeta::RemoteName { .. }))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum EventMeta {
    Ready {
        bd_addr: BdAddr,
        acl_mtu: u16,
    },
    InitFailed {
        stage: InitStage,
        status: Status,
    },
    DeviceDiscovered {
        slot: usize,
    },
    InquiryComplete {
        status: Status,
    },
    RemoteName {
        addr: BdAddr,
    },
    ConnectionRequest {
        addr: BdAddr,
        class_of_device: ClassOfDevice,
    },
    Connected {
        handle: ConnHandle,
        addr: BdAddr,
        role: Role,
    },
    ConnectionFailed {
        addr: BdAddr,
        status: Status,
    },
    Disconnected {
        handle: ConnHandle,
        addr: BdAddr,
        reason: Status,
    },
    ScoConnectionRequest {
        addr: BdAddr,
        link_type: ScoLinkType,
    },
    ScoConnected {
        handle: ConnHandle,
        acl_handle: ConnHandle,
        addr: BdAddr,
        link_type: ScoLinkType,
    },
    ScoConnectionFailed {
        addr: BdAddr,
        status: Status,
    },
    ScoDisconnected {
        handle: ConnHandle,
        reason: Status,
    },
    ScoData {
        handle: ConnHandle,
    },
    ScoTxReady {
        handle: ConnHandle,
    },
    ScoRxOverrun {
        handle: ConnHandle,
    },
    ScoConnectionChanged {
        handle: ConnHandle,
        transmission_interval: u8,
        retransmission_window: u8,
        rx_packet_length: u16,
        tx_packet_length: u16,
    },
    HardwareError {
        code: u8,
    },
    DataBufferOverflow {
        link_type: u8,
    },
    FlushOccurred {
        handle: ConnHandle,
    },
    L2capChannelRequest {
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
    },
    L2capChannelOpened {
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        mtu: u16,
        direction: ChannelDirection,
    },
    L2capData {
        handle: ConnHandle,
        cid: ChannelId,
    },
    L2capChannelClosed {
        handle: ConnHandle,
        cid: ChannelId,
        reason: Status,
    },
    L2capTxReady {
        cid: ChannelId,
    },
    RxOverrun {
        handle: ConnHandle,
        cid: Option<ChannelId>,
    },
    L2capFlush {
        handle: ConnHandle,
        cid: ChannelId,
        first_seq: u8,
        last_seq: u8,
    },
    LinkKeyRequest {
        addr: BdAddr,
    },
    LinkKeyNotification {
        addr: BdAddr,
        key: LinkKey,
        key_type: LinkKeyType,
    },
    IoCapabilityRequest {
        addr: BdAddr,
    },
    PairingRequest {
        addr: BdAddr,
    },
    UserConfirmationRequest {
        addr: BdAddr,
        numeric_value: u32,
    },
    UserPasskeyRequest {
        addr: BdAddr,
    },
    UserPasskeyNotification {
        addr: BdAddr,
        passkey: u32,
    },
    PinCodeRequest {
        addr: BdAddr,
    },
    AuthenticationComplete {
        handle: Option<ConnHandle>,
        addr: BdAddr,
        status: Status,
        security: SecurityState,
    },
    EncryptionChanged {
        handle: ConnHandle,
        enabled: bool,
        key_size: u8,
        security: SecurityState,
    },
    SecurityRequired {
        handle: ConnHandle,
        psm: u16,
        requirements: SecurityRequirements,
    },
    SdpServiceRecord {
        handle: ConnHandle,
        record_handle: u32,
        offset: usize,
        len: usize,
    },
    SdpComplete {
        handle: ConnHandle,
        total_records: u16,
    },
    SdpMore {
        handle: ConnHandle,
    },
    SdpError {
        handle: ConnHandle,
        error: SdpError,
    },
    SdpRawResponse {
        handle: ConnHandle,
        offset: usize,
        len: usize,
    },
    SdpServerConfigError {
        error: SdpError,
    },
}

impl EventMeta {
    fn to_event(self) -> Option<Event<'static>> {
        match self {
            Self::Ready { bd_addr, acl_mtu } => Some(Event::Ready { bd_addr, acl_mtu }),
            Self::InitFailed { stage, status } => Some(Event::InitFailed { stage, status }),
            Self::InquiryComplete { status } => Some(Event::InquiryComplete { status }),
            Self::ConnectionRequest {
                addr,
                class_of_device,
            } => Some(Event::ConnectionRequest {
                addr,
                cod: class_of_device,
            }),
            Self::Connected { handle, addr, role } => Some(Event::Connected { handle, addr, role }),
            Self::ConnectionFailed { addr, status } => {
                Some(Event::ConnectionFailed { addr, status })
            }
            Self::Disconnected {
                handle,
                addr,
                reason,
            } => Some(Event::Disconnected {
                handle,
                addr,
                reason,
            }),
            Self::ScoConnectionRequest { addr, link_type } => {
                Some(Event::ScoConnectionRequest { addr, link_type })
            }
            Self::ScoConnected {
                handle,
                acl_handle,
                addr,
                link_type,
            } => Some(Event::ScoConnected {
                handle,
                acl_handle,
                addr,
                link_type,
            }),
            Self::ScoConnectionFailed { addr, status } => {
                Some(Event::ScoConnectionFailed { addr, status })
            }
            Self::ScoDisconnected { handle, reason } => {
                Some(Event::ScoDisconnected { handle, reason })
            }
            Self::ScoTxReady { handle } => Some(Event::ScoTxReady { handle }),
            Self::ScoRxOverrun { handle } => Some(Event::ScoRxOverrun { handle }),
            Self::ScoConnectionChanged {
                handle,
                transmission_interval,
                retransmission_window,
                rx_packet_length,
                tx_packet_length,
            } => Some(Event::ScoConnectionChanged {
                handle,
                transmission_interval,
                retransmission_window,
                rx_packet_length,
                tx_packet_length,
            }),
            Self::HardwareError { code } => Some(Event::HardwareError { code }),
            Self::DataBufferOverflow { link_type } => Some(Event::DataBufferOverflow { link_type }),
            Self::FlushOccurred { handle } => Some(Event::FlushOccurred { handle }),
            Self::L2capChannelRequest { handle, cid, psm } => {
                Some(Event::L2capChannelRequest { handle, cid, psm })
            }
            Self::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            } => Some(Event::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            }),
            Self::L2capChannelClosed {
                handle,
                cid,
                reason,
            } => Some(Event::L2capChannelClosed {
                handle,
                cid,
                reason,
            }),
            Self::L2capTxReady { cid } => Some(Event::L2capTxReady { cid }),
            Self::RxOverrun { handle, cid } => Some(Event::RxOverrun { handle, cid }),
            Self::L2capFlush {
                handle,
                cid,
                first_seq,
                last_seq,
            } => Some(Event::L2capFlush {
                handle,
                cid,
                first_seq,
                last_seq,
            }),
            Self::LinkKeyRequest { addr } => Some(Event::LinkKeyRequest { addr }),
            Self::LinkKeyNotification {
                addr,
                key,
                key_type,
            } => Some(Event::LinkKeyNotification {
                addr,
                key,
                key_type,
            }),
            Self::IoCapabilityRequest { addr } => Some(Event::IoCapabilityRequest { addr }),
            Self::PairingRequest { addr } => Some(Event::PairingRequest { addr }),
            Self::UserConfirmationRequest {
                addr,
                numeric_value,
            } => Some(Event::UserConfirmationRequest {
                addr,
                numeric_value,
            }),
            Self::UserPasskeyRequest { addr } => Some(Event::UserPasskeyRequest { addr }),
            Self::UserPasskeyNotification { addr, passkey } => {
                Some(Event::UserPasskeyNotification { addr, passkey })
            }
            Self::PinCodeRequest { addr } => Some(Event::PinCodeRequest { addr }),
            Self::AuthenticationComplete {
                handle,
                addr,
                status,
                security,
            } => Some(Event::AuthenticationComplete {
                handle,
                addr,
                status,
                security,
            }),
            Self::EncryptionChanged {
                handle,
                enabled,
                key_size,
                security,
            } => Some(Event::EncryptionChanged {
                handle,
                enabled,
                key_size,
                security,
            }),
            Self::SecurityRequired {
                handle,
                psm,
                requirements,
            } => Some(Event::SecurityRequired {
                handle,
                psm,
                requirements,
            }),
            Self::SdpComplete {
                handle,
                total_records,
            } => Some(Event::SdpComplete {
                handle,
                total_records,
            }),
            Self::SdpMore { handle } => Some(Event::SdpMore { handle }),
            Self::SdpError { handle, error } => Some(Event::SdpError { handle, error }),
            Self::SdpServerConfigError { error } => Some(Event::SdpServerConfigError { error }),
            // Payload-bearing variants are resolved in `poll_event`.
            Self::DeviceDiscovered { .. }
            | Self::RemoteName { .. }
            | Self::L2capData { .. }
            | Self::ScoData { .. }
            | Self::SdpServiceRecord { .. }
            | Self::SdpRawResponse { .. } => None,
        }
    }
}
