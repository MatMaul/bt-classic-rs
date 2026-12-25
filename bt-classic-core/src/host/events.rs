use super::*;
use bt_core::{debug, error};

impl<
    const MAX_CONNECTIONS: usize,
    const MAX_L2CAP_CHANNELS: usize,
    const ACL_MTU: usize,
    const L2CAP_MTU: usize,
    const MAX_EVENTS: usize,
    const SCO_MTU: usize,
    const MAX_DEVICES: usize,
> Host<MAX_CONNECTIONS, MAX_L2CAP_CHANNELS, ACL_MTU, L2CAP_MTU, MAX_EVENTS, SCO_MTU, MAX_DEVICES>
{
    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<Event<'_>> {
        self.poll_routed_event().map(|routed| routed.event)
    }

    /// Returns the next application event together with the facade that owns it.
    ///
    /// Channel-scoped L2CAP events carry the owner assigned to their PSM or
    /// channel, and SDP client events carry the owner of their transaction.
    /// Link, GAP, SCO, and other broadcast events have no owner (`owner` is
    /// `None`).
    pub fn poll_routed_event(&mut self) -> Option<RoutedEvent<'_>> {
        // The previous synchronous packet has been dropped by the caller; its
        // buffer can be reused.
        if let Some(handle) = self.sco_delivered.take()
            && let Some(link) = self.sco.link_mut(handle)
        {
            link.delivered = None;
        }

        let meta = self.next_deliverable_meta()?;
        let owner = meta.owner();
        if let Some(event) = meta.to_event() {
            debug!("event", crate::log::event_name(&event));
            return Some(RoutedEvent { event, owner });
        }

        // `next_deliverable_meta` only returns a payload-bearing meta after its
        // backing payload was found present, so this resolution cannot fail.
        let meta = self.pending_payload.take()?;
        match self.resolve_payload(meta) {
            Some(event) => {
                debug!("event", crate::log::event_name(&event));
                Some(RoutedEvent { event, owner })
            }
            None => {
                debug_assert!(false, "payload vanished between check and resolve");
                None
            }
        }
    }

    /// Returns the next queued event whose backing payload is still present.
    ///
    /// Payload-bearing events whose backing slot, buffer, or link has since
    /// disappeared are discarded here so a stale event does not make
    /// `poll_event` report an empty queue while valid events remain behind it.
    fn next_deliverable_meta(&mut self) -> Option<EventMeta> {
        loop {
            if let Some(meta) = self.pending_payload {
                if self.payload_ready(meta) {
                    return Some(meta);
                }
                self.pending_payload = None;
            }

            let meta = self.next_event_meta()?;
            match meta {
                EventMeta::DeviceDiscovered { .. }
                | EventMeta::RemoteName { .. }
                | EventMeta::L2capData { .. }
                | EventMeta::ScoData { .. }
                | EventMeta::SdpServiceRecord { .. }
                | EventMeta::SdpRawResponse { .. } => {
                    if self.payload_ready(meta) {
                        self.pending_payload = Some(meta);
                        return Some(meta);
                    }
                }
                meta => {
                    if meta.to_event().is_some() {
                        return Some(meta);
                    }
                }
            }
        }
    }

    /// Reports whether [`Self::resolve_payload`] can still build an event from
    /// `meta`.
    ///
    /// The checks mirror the failure conditions in `resolve_payload`; a meta is
    /// only promoted to `pending_payload` after this returns `true`, so the
    /// immediate resolution cannot fail.
    fn payload_ready(&mut self, meta: EventMeta) -> bool {
        match meta {
            EventMeta::DeviceDiscovered { slot } => self.gap.device_info(slot).is_some(),
            EventMeta::RemoteName { .. } => true,
            EventMeta::L2capData { cid, .. } => self.l2cap.has_rx(cid),
            EventMeta::ScoData { handle } => self
                .sco
                .link_mut(handle)
                .is_some_and(|link| link.rx_queued && link.rx.is_some()),
            EventMeta::SdpServiceRecord {
                handle,
                owner,
                offset,
                len,
                ..
            }
            | EventMeta::SdpRawResponse {
                handle,
                owner,
                offset,
                len,
                ..
            } => {
                self.sdp.client_owner(handle) == Some(owner)
                    && self.sdp.attributes(handle, offset, len).is_some()
            }
            _ => false,
        }
    }

    /// Returns the next queued event, or pulls one from a parsed SDP response.
    ///
    /// SDP records are delivered lazily from the client's retained response so
    /// a response may carry more records than the event queue can hold without
    /// dropping any or losing the terminal `Complete`/`More` event.
    fn next_event_meta(&mut self) -> Option<EventMeta> {
        if let Some(meta) = self.events.pop_front() {
            return Some(meta);
        }
        let event = self.sdp.next_client_event()?;
        Some(match event {
            ClientEvent::ServiceRecord {
                handle,
                owner,
                record_handle,
                offset,
                len,
            } => EventMeta::SdpServiceRecord {
                handle,
                owner,
                record_handle,
                offset,
                len,
            },
            ClientEvent::Complete {
                handle,
                owner,
                total_records,
            } => EventMeta::SdpComplete {
                handle,
                owner,
                total_records,
            },
            ClientEvent::More { handle, owner } => EventMeta::SdpMore { handle, owner },
            ClientEvent::Error {
                handle,
                owner,
                error,
            } => EventMeta::SdpError {
                handle,
                owner,
                error,
            },
            ClientEvent::Raw {
                handle,
                owner,
                offset,
                len,
            } => EventMeta::SdpRawResponse {
                handle,
                owner,
                offset,
                len,
            },
        })
    }

    fn resolve_payload(&mut self, event: EventMeta) -> Option<Event<'_>> {
        match event {
            EventMeta::DeviceDiscovered { slot } => {
                self.gap.device_info(slot).map(Event::DeviceDiscovered)
            }
            EventMeta::RemoteName { addr, status } => {
                let (name, raw) = self.gap.remote_name_result.view();
                Some(Event::RemoteName {
                    addr,
                    status,
                    name,
                    raw,
                })
            }
            EventMeta::L2capData {
                handle,
                cid,
                owner: _,
            } => {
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
                owner,
                record_handle,
                offset,
                len,
            } => {
                if self.sdp.client_owner(handle) != Some(owner) {
                    return None;
                }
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
                owner,
                offset,
                len,
            } => {
                if self.sdp.client_owner(handle) != Some(owner) {
                    return None;
                }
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
                L2capEvent::Data { handle, cid, owner } => {
                    if self.sdp.client_for_cid(cid).is_some() {
                        let now = self.now;
                        let sdp_effects = match self.l2cap.rx_data(cid) {
                            Some(data) => self.sdp.client_receive(handle, cid, data, now),
                            None => bt_core::collections::Vec::new(),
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

                    let meta = EventMeta::L2capData { handle, cid, owner };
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
                    owner,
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
                        owner,
                    });
                }
                L2capEvent::Reconfiguring {
                    handle,
                    cid,
                    mtu,
                    owner,
                } => {
                    let _ = self.push_event(EventMeta::L2capChannelReconfiguring {
                        handle,
                        cid,
                        mtu,
                        owner,
                    });
                }
                L2capEvent::Reconfigured {
                    handle,
                    cid,
                    mtu,
                    owner,
                } => {
                    let _ = self.push_event(EventMeta::L2capChannelReconfigured {
                        handle,
                        cid,
                        mtu,
                        owner,
                    });
                }
                L2capEvent::ChannelClosed {
                    handle,
                    cid,
                    psm,
                    direction,
                    reason,
                    owner,
                } => {
                    let sdp_effects = self.sdp.on_channel_closed(handle, cid);
                    self.push_sdp_effects(sdp_effects);
                    let _ = self.push_event(EventMeta::L2capChannelClosed {
                        handle,
                        cid,
                        psm,
                        direction,
                        reason,
                        owner,
                    });
                }
                L2capEvent::ChannelRequest {
                    handle,
                    cid,
                    psm,
                    owner,
                } => {
                    let _ = self.push_event(EventMeta::L2capChannelRequest {
                        handle,
                        cid,
                        psm,
                        owner,
                    });
                }
                L2capEvent::TxReady { cid, owner } => {
                    let _ = self.push_event(EventMeta::L2capTxReady { cid, owner });
                }
                L2capEvent::RxOverrun { handle, cid, owner } => {
                    let _ = self.push_event(EventMeta::RxOverrun { handle, cid, owner });
                }
                L2capEvent::ChannelUnreliable { handle, cid, owner } => {
                    let _ =
                        self.push_event(EventMeta::L2capChannelUnreliable { handle, cid, owner });
                }
                L2capEvent::FlushOutcome {
                    handle,
                    cid,
                    first_seq,
                    last_seq,
                    owner,
                } => {
                    let _ = self.push_event(EventMeta::L2capFlush {
                        handle,
                        cid,
                        first_seq,
                        last_seq,
                        owner,
                    });
                }
                L2capEvent::SecurityRequired {
                    handle,
                    psm,
                    requirements,
                    owner,
                } => {
                    let addr = self
                        .gap
                        .connection(handle)
                        .map(|connection| connection.addr)
                        .unwrap_or(BdAddr::NULL);
                    let _ = self.push_event(EventMeta::SecurityRequired {
                        handle,
                        addr,
                        psm,
                        requirements,
                        owner,
                    });
                }
            }
        }
    }

    pub(super) fn push_sdp_effects(
        &mut self,
        effects: bt_core::collections::Vec<ClientEvent, SDP_EFFECTS>,
    ) {
        for effect in effects {
            match effect {
                ClientEvent::ServiceRecord {
                    handle,
                    owner,
                    record_handle,
                    offset,
                    len,
                } => {
                    let enqueued = self.push_event(EventMeta::SdpServiceRecord {
                        handle,
                        owner,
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
                    owner,
                    total_records,
                } => {
                    let _ = self.push_event(EventMeta::SdpComplete {
                        handle,
                        owner,
                        total_records,
                    });
                }
                ClientEvent::More { handle, owner } => {
                    let _ = self.push_event(EventMeta::SdpMore { handle, owner });
                }
                ClientEvent::Error {
                    handle,
                    owner,
                    error,
                } => {
                    let _ = self.push_event(EventMeta::SdpError {
                        handle,
                        owner,
                        error,
                    });
                }
                ClientEvent::Raw {
                    handle,
                    owner,
                    offset,
                    len,
                } => {
                    let enqueued = self.push_event(EventMeta::SdpRawResponse {
                        handle,
                        owner,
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
        let is_state = event.is_state_event();
        // State events may use the whole queue. High-volume events must leave
        // the reserved slots free so a burst cannot evict a state transition.
        let limit = if is_state {
            MAX_EVENTS
        } else {
            MAX_EVENTS - Self::STATE_EVENT_RESERVE
        };
        if self.events.len() < limit && self.events.push_back(event).is_ok() {
            return true;
        }

        self.events_dropped = self.events_dropped.saturating_add(1);
        if is_state {
            self.state_events_dropped = self.state_events_dropped.saturating_add(1);
            error!("hci", "state event queue full; state event dropped");
        }
        false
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
    ConfigChanged {
        kind: ConfigKind,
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
        status: Status,
    },
    ConnectionRequest {
        addr: BdAddr,
        class_of_device: ClassOfDevice,
    },
    Connected {
        handle: ConnHandle,
        addr: BdAddr,
        role: Role,
        encryption: EncryptionEnabled,
    },
    RoleChanged {
        handle: ConnHandle,
        addr: BdAddr,
        role: Role,
        status: Status,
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
        status: Status,
        transmission_interval: u8,
        retransmission_window: u8,
        rx_packet_length: u16,
        tx_packet_length: u16,
    },
    ConnectionPacketTypeChanged {
        handle: ConnHandle,
        status: Status,
        packet_type: u16,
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
        owner: OwnerId,
    },
    L2capChannelOpened {
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        mtu: u16,
        direction: ChannelDirection,
        owner: OwnerId,
    },
    L2capChannelReconfiguring {
        handle: ConnHandle,
        cid: ChannelId,
        mtu: u16,
        owner: OwnerId,
    },
    L2capChannelReconfigured {
        handle: ConnHandle,
        cid: ChannelId,
        mtu: u16,
        owner: OwnerId,
    },
    L2capData {
        handle: ConnHandle,
        cid: ChannelId,
        owner: OwnerId,
    },
    L2capChannelClosed {
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        direction: ChannelDirection,
        reason: Status,
        owner: OwnerId,
    },
    L2capTxReady {
        cid: ChannelId,
        owner: OwnerId,
    },
    RxOverrun {
        handle: ConnHandle,
        cid: Option<ChannelId>,
        owner: OwnerId,
    },
    L2capChannelUnreliable {
        handle: ConnHandle,
        cid: ChannelId,
        owner: OwnerId,
    },
    L2capFlush {
        handle: ConnHandle,
        cid: ChannelId,
        first_seq: u8,
        last_seq: u8,
        owner: OwnerId,
    },
    LinkKeyRequest {
        addr: BdAddr,
        remote_supports_ssp: Option<bool>,
    },
    LinkKeyNotification {
        handle: Option<ConnHandle>,
        addr: BdAddr,
        key: LinkKey,
        key_type: LinkKeyType,
        bonded: bool,
        security: SecurityState,
    },
    LinkKeyRejected {
        handle: Option<ConnHandle>,
        addr: BdAddr,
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
    RemoteOobDataRequest {
        addr: BdAddr,
    },
    PinCodeRequest {
        addr: BdAddr,
    },
    SimplePairingComplete {
        handle: Option<ConnHandle>,
        addr: BdAddr,
        status: Status,
        security: SecurityState,
    },
    AuthenticationComplete {
        handle: Option<ConnHandle>,
        addr: BdAddr,
        status: Status,
        security: SecurityState,
    },
    EncryptionChanged {
        handle: ConnHandle,
        status: Status,
        encryption: EncryptionEnabled,
        key_size: Option<u8>,
        security: SecurityState,
    },
    SecurityRequired {
        handle: ConnHandle,
        addr: BdAddr,
        psm: u16,
        requirements: SecurityRequirements,
        owner: OwnerId,
    },
    SecurityMismatch {
        handle: Option<ConnHandle>,
        addr: BdAddr,
        expected: Option<AssociationModel>,
        key_type: LinkKeyType,
    },
    SecurityReplyFailed {
        addr: BdAddr,
        kind: SecurityRequestKind,
        status: Status,
        prompt_available: bool,
    },
    SdpServiceRecord {
        handle: ConnHandle,
        owner: OwnerId,
        record_handle: u32,
        offset: usize,
        len: usize,
    },
    SdpComplete {
        handle: ConnHandle,
        owner: OwnerId,
        total_records: u16,
    },
    SdpMore {
        handle: ConnHandle,
        owner: OwnerId,
    },
    SdpError {
        handle: ConnHandle,
        owner: OwnerId,
        error: SdpError,
    },
    SdpRawResponse {
        handle: ConnHandle,
        owner: OwnerId,
        offset: usize,
        len: usize,
    },
    SdpServerConfigError {
        error: SdpError,
    },
}

impl EventMeta {
    /// Returns whether the event reports a control or connection state
    /// transition rather than high-volume data-path progress.
    ///
    /// The queue reserves [`Host::STATE_EVENT_RESERVE`] slots for these events,
    /// so a burst of droppable events cannot push one out of the queue.
    fn is_state_event(self) -> bool {
        match self {
            // Initialization, connection, and controller state.
            Self::Ready { .. }
            | Self::InitFailed { .. }
            | Self::ConfigChanged { .. }
            | Self::InquiryComplete { .. }
            | Self::RemoteName { .. }
            | Self::ConnectionRequest { .. }
            | Self::Connected { .. }
            | Self::RoleChanged { .. }
            | Self::ConnectionFailed { .. }
            | Self::Disconnected { .. }
            | Self::ScoConnectionRequest { .. }
            | Self::ScoConnected { .. }
            | Self::ScoConnectionFailed { .. }
            | Self::ScoDisconnected { .. }
            | Self::ScoConnectionChanged { .. }
            | Self::ConnectionPacketTypeChanged { .. }
            | Self::HardwareError { .. }
            | Self::DataBufferOverflow { .. }
            | Self::FlushOccurred { .. }
            // L2CAP and SDP channel/transaction lifecycle.
            | Self::L2capChannelRequest { .. }
            | Self::L2capChannelOpened { .. }
            | Self::L2capChannelReconfiguring { .. }
            | Self::L2capChannelReconfigured { .. }
            | Self::L2capChannelClosed { .. }
            | Self::L2capChannelUnreliable { .. }
            | Self::L2capFlush { .. }
            | Self::SdpComplete { .. }
            | Self::SdpMore { .. }
            | Self::SdpError { .. }
            | Self::SdpServerConfigError { .. }
            // Security and pairing requests/results.
            | Self::LinkKeyRequest { .. }
            | Self::LinkKeyNotification { .. }
            | Self::LinkKeyRejected { .. }
            | Self::IoCapabilityRequest { .. }
            | Self::PairingRequest { .. }
            | Self::UserConfirmationRequest { .. }
            | Self::UserPasskeyRequest { .. }
            | Self::UserPasskeyNotification { .. }
            | Self::RemoteOobDataRequest { .. }
            | Self::PinCodeRequest { .. }
            | Self::SimplePairingComplete { .. }
            | Self::AuthenticationComplete { .. }
            | Self::EncryptionChanged { .. }
            | Self::SecurityRequired { .. }
            | Self::SecurityMismatch { .. }
            | Self::SecurityReplyFailed { .. } => true,

            // High-volume or repeatable data-path events. An overflow may drop
            // these; the stack recovers the corresponding payload on the next
            // poll or reports it through [`Self::ScoRxOverrun`]/
            // [`Self::RxOverrun`].
            Self::DeviceDiscovered { .. }
            | Self::ScoData { .. }
            | Self::ScoTxReady { .. }
            | Self::ScoRxOverrun { .. }
            | Self::L2capData { .. }
            | Self::L2capTxReady { .. }
            | Self::RxOverrun { .. }
            | Self::SdpServiceRecord { .. }
            | Self::SdpRawResponse { .. } => false,
        }
    }

    fn to_event(self) -> Option<Event<'static>> {
        match self {
            Self::Ready { bd_addr, acl_mtu } => Some(Event::Ready { bd_addr, acl_mtu }),
            Self::InitFailed { stage, status } => Some(Event::InitFailed { stage, status }),
            Self::ConfigChanged { kind, status } => Some(Event::ConfigChanged { kind, status }),
            Self::InquiryComplete { status } => Some(Event::InquiryComplete { status }),
            Self::ConnectionRequest {
                addr,
                class_of_device,
            } => Some(Event::ConnectionRequest {
                addr,
                cod: class_of_device,
            }),
            Self::Connected {
                handle,
                addr,
                role,
                encryption,
            } => Some(Event::Connected {
                handle,
                addr,
                role,
                encryption,
            }),
            Self::RoleChanged {
                handle,
                addr,
                role,
                status,
            } => Some(Event::RoleChanged {
                handle,
                addr,
                role,
                status,
            }),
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
                status,
                transmission_interval,
                retransmission_window,
                rx_packet_length,
                tx_packet_length,
            } => Some(Event::ScoConnectionChanged {
                handle,
                status,
                transmission_interval,
                retransmission_window,
                rx_packet_length,
                tx_packet_length,
            }),
            Self::ConnectionPacketTypeChanged {
                handle,
                status,
                packet_type,
            } => Some(Event::ConnectionPacketTypeChanged {
                handle,
                status,
                packet_type,
            }),
            Self::HardwareError { code } => Some(Event::HardwareError { code }),
            Self::DataBufferOverflow { link_type } => Some(Event::DataBufferOverflow { link_type }),
            Self::FlushOccurred { handle } => Some(Event::FlushOccurred { handle }),
            Self::L2capChannelRequest {
                handle,
                cid,
                psm,
                owner: _,
            } => Some(Event::L2capChannelRequest { handle, cid, psm }),
            Self::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                direction,
                owner: _,
            } => Some(Event::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            }),
            Self::L2capChannelReconfiguring {
                handle,
                cid,
                mtu,
                owner: _,
            } => Some(Event::L2capChannelReconfiguring { handle, cid, mtu }),
            Self::L2capChannelReconfigured {
                handle,
                cid,
                mtu,
                owner: _,
            } => Some(Event::L2capChannelReconfigured { handle, cid, mtu }),
            Self::L2capChannelClosed {
                handle,
                cid,
                psm,
                direction,
                reason,
                owner: _,
            } => Some(Event::L2capChannelClosed {
                handle,
                cid,
                psm,
                direction,
                reason,
            }),
            Self::L2capTxReady { cid, owner: _ } => Some(Event::L2capTxReady { cid }),
            Self::RxOverrun {
                handle,
                cid,
                owner: _,
            } => Some(Event::RxOverrun { handle, cid }),
            Self::L2capChannelUnreliable {
                handle,
                cid,
                owner: _,
            } => Some(Event::L2capChannelUnreliable { handle, cid }),
            Self::L2capFlush {
                handle,
                cid,
                first_seq,
                last_seq,
                owner: _,
            } => Some(Event::L2capFlush {
                handle,
                cid,
                first_seq,
                last_seq,
            }),
            Self::LinkKeyRequest {
                addr,
                remote_supports_ssp,
            } => Some(Event::LinkKeyRequest {
                addr,
                remote_supports_ssp,
            }),
            Self::LinkKeyNotification {
                handle,
                addr,
                key,
                key_type,
                bonded,
                security,
            } => Some(Event::LinkKeyNotification {
                handle,
                addr,
                key,
                key_type,
                bonded,
                security,
            }),
            Self::LinkKeyRejected {
                handle,
                addr,
                key_type,
            } => Some(Event::LinkKeyRejected {
                handle,
                addr,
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
            Self::RemoteOobDataRequest { addr } => Some(Event::RemoteOobDataRequest { addr }),
            Self::PinCodeRequest { addr } => Some(Event::PinCodeRequest { addr }),
            Self::SimplePairingComplete {
                handle,
                addr,
                status,
                security,
            } => Some(Event::SimplePairingComplete {
                handle,
                addr,
                status,
                security,
            }),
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
                status,
                encryption,
                key_size,
                security,
            } => Some(Event::EncryptionChanged {
                handle,
                status,
                encryption,
                key_size,
                security,
            }),
            Self::SecurityRequired {
                handle,
                addr,
                psm,
                requirements,
                owner: _,
            } => Some(Event::SecurityRequired {
                handle,
                addr,
                psm,
                requirements,
            }),
            Self::SecurityMismatch {
                handle,
                addr,
                expected,
                key_type,
            } => Some(Event::SecurityMismatch {
                handle,
                addr,
                expected,
                key_type,
            }),
            Self::SecurityReplyFailed {
                addr,
                kind,
                status,
                prompt_available,
            } => Some(Event::SecurityReplyFailed {
                addr,
                kind,
                status,
                prompt_available,
            }),
            Self::SdpComplete {
                handle,
                owner: _,
                total_records,
            } => Some(Event::SdpComplete {
                handle,
                total_records,
            }),
            Self::SdpMore { handle, owner: _ } => Some(Event::SdpMore { handle }),
            Self::SdpError {
                handle,
                owner: _,
                error,
            } => Some(Event::SdpError { handle, error }),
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

    /// Returns the facade that owns this event, when it is channel-scoped.
    fn owner(self) -> Option<OwnerId> {
        match self {
            Self::L2capChannelRequest { owner, .. }
            | Self::L2capChannelOpened { owner, .. }
            | Self::L2capChannelReconfiguring { owner, .. }
            | Self::L2capChannelReconfigured { owner, .. }
            | Self::L2capData { owner, .. }
            | Self::L2capChannelClosed { owner, .. }
            | Self::L2capTxReady { owner, .. }
            | Self::RxOverrun { owner, .. }
            | Self::L2capChannelUnreliable { owner, .. }
            | Self::L2capFlush { owner, .. }
            | Self::SecurityRequired { owner, .. }
            | Self::SdpServiceRecord { owner, .. }
            | Self::SdpComplete { owner, .. }
            | Self::SdpMore { owner, .. }
            | Self::SdpError { owner, .. }
            | Self::SdpRawResponse { owner, .. } => (owner != OwnerId::UNOWNED).then_some(owner),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handle() -> ConnHandle {
        ConnHandle::new(1).unwrap()
    }

    fn cid() -> ChannelId {
        ChannelId::new(0x40).unwrap()
    }

    #[test]
    fn channel_scoped_events_report_the_assigned_owner() {
        let owner = OwnerId::new(3);
        let metas = [
            EventMeta::L2capChannelRequest {
                handle: handle(),
                cid: cid(),
                psm: 0x1001,
                owner,
            },
            EventMeta::L2capChannelOpened {
                handle: handle(),
                cid: cid(),
                psm: 0x1001,
                mtu: 672,
                direction: ChannelDirection::Outbound,
                owner,
            },
            EventMeta::L2capData {
                handle: handle(),
                cid: cid(),
                owner,
            },
            EventMeta::L2capChannelClosed {
                handle: handle(),
                cid: cid(),
                psm: 0x1001,
                direction: ChannelDirection::Outbound,
                reason: Status::SUCCESS,
                owner,
            },
            EventMeta::L2capTxReady { cid: cid(), owner },
            EventMeta::RxOverrun {
                handle: handle(),
                cid: Some(cid()),
                owner,
            },
            EventMeta::L2capFlush {
                handle: handle(),
                cid: cid(),
                first_seq: 1,
                last_seq: 2,
                owner,
            },
            EventMeta::SecurityRequired {
                handle: handle(),
                addr: BdAddr::NULL,
                psm: 0x1001,
                requirements: SecurityRequirements::NONE,
                owner,
            },
        ];
        for meta in metas {
            assert_eq!(meta.owner(), Some(owner));
        }
    }

    #[test]
    fn sdp_events_report_the_transaction_owner() {
        let owner = OwnerId::new(5);
        let metas = [
            EventMeta::SdpServiceRecord {
                handle: handle(),
                owner,
                record_handle: 0x1000,
                offset: 0,
                len: 0,
            },
            EventMeta::SdpComplete {
                handle: handle(),
                owner,
                total_records: 0,
            },
            EventMeta::SdpMore {
                handle: handle(),
                owner,
            },
            EventMeta::SdpError {
                handle: handle(),
                owner,
                error: SdpError::Malformed,
            },
            EventMeta::SdpRawResponse {
                handle: handle(),
                owner,
                offset: 0,
                len: 0,
            },
        ];
        for meta in metas {
            assert_eq!(meta.owner(), Some(owner));
        }
    }

    #[test]
    fn poll_event_drains_past_unresolvable_payload_events() {
        let mut host: Host<4, 8, 1024, 672, 16, 64, 8> = Host::new(HostConfig::default());
        // The device cache is empty, so this payload-bearing event cannot
        // resolve. A valid event is queued behind it.
        assert!(host.push_event(EventMeta::DeviceDiscovered { slot: 0 }));
        assert!(host.push_event(EventMeta::Ready {
            bd_addr: BdAddr::NULL,
            acl_mtu: 672,
        }));

        match host.poll_event() {
            Some(Event::Ready { acl_mtu, .. }) => assert_eq!(acl_mtu, 672),
            other => panic!("expected the queued Ready event, got {other:?}"),
        }
        assert!(host.pending_payload.is_none());
        assert!(host.poll_event().is_none());
    }

    #[test]
    fn state_events_survive_a_high_volume_burst() {
        type TestHost = Host<4, 8, 1024, 672, 8, 64, 8>;
        let mut host = TestHost::new(HostConfig::default());
        let capacity = TestHost::EVENT_CAPACITY;
        let reserve = TestHost::STATE_EVENT_RESERVE;
        assert_eq!(reserve, 2);

        // Fill every slot available to droppable events, then overflow them.
        let droppable_capacity = capacity - reserve;
        for _ in 0..droppable_capacity + 4 {
            host.push_event(EventMeta::ScoTxReady { handle: handle() });
        }
        assert_eq!(host.events_dropped(), 4);
        assert_eq!(host.state_events_dropped(), 0);

        // The reserved slots still accept a control/state event.
        assert!(host.push_event(EventMeta::Ready {
            bd_addr: BdAddr::NULL,
            acl_mtu: 672,
        }));

        let mut ready = false;
        let mut delivered = 0;
        while let Some(event) = host.poll_event() {
            delivered += 1;
            if matches!(event, Event::Ready { .. }) {
                ready = true;
            }
        }
        assert!(ready, "the state event was dropped");
        assert_eq!(delivered, droppable_capacity + 1);
    }

    #[test]
    fn state_event_overflow_is_counted_separately() {
        type TestHost = Host<4, 8, 1024, 672, 4, 64, 8>;
        let mut host = TestHost::new(HostConfig::default());
        for _ in 0..TestHost::EVENT_CAPACITY {
            assert!(host.push_event(EventMeta::HardwareError { code: 0x42 }));
        }

        assert!(!host.push_event(EventMeta::Ready {
            bd_addr: BdAddr::NULL,
            acl_mtu: 672,
        }));
        assert_eq!(host.events_dropped(), 1);
        assert_eq!(host.state_events_dropped(), 1);
    }

    #[test]
    fn unowned_and_broadcast_events_have_no_owner() {
        assert_eq!(
            EventMeta::L2capData {
                handle: handle(),
                cid: cid(),
                owner: OwnerId::UNOWNED,
            }
            .owner(),
            None
        );
        assert_eq!(
            EventMeta::Ready {
                bd_addr: BdAddr::NULL,
                acl_mtu: 0,
            }
            .owner(),
            None
        );
    }
}
