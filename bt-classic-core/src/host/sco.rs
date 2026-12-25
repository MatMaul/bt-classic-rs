use super::*;
use crate::{hci::PacketStatusFlag, hci::ScoHeader};
use bt_core::{trace, warn};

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
    /// Removes a synchronous link and returns its outstanding controller
    /// credits to the global counter.
    pub(super) fn remove_sco_link(
        &mut self,
        handle: ConnHandle,
    ) -> Option<crate::sco::ScoLink<SCO_MTU>> {
        let link = self.sco.remove(handle)?;
        self.hci.sco_outstanding = self.hci.sco_outstanding.saturating_sub(link.outstanding);
        Some(link)
    }

    /// Removes the synchronous link attached to `acl_handle` and returns its
    /// outstanding controller credits to the global counter.
    pub(super) fn remove_sco_for_acl(
        &mut self,
        acl_handle: ConnHandle,
    ) -> Option<crate::sco::ScoLink<SCO_MTU>> {
        let link = self.sco.remove_for_acl(acl_handle)?;
        self.hci.sco_outstanding = self.hci.sco_outstanding.saturating_sub(link.outstanding);
        Some(link)
    }

    /// Queues one synchronous packet on an established link.
    ///
    /// HCI synchronous packets are not fragmented. The packet must fit in
    /// [`Self::max_sco_packet`] and in the link's negotiated TX packet length
    /// (`tx_packet_length`, reported in [`ScoInfo`]
    /// from `HCI_Synchronous_Connection_Complete`).
    /// A payload larger than the negotiated length is rejected with
    /// [`Error::InvalidParameter`]; a payload that fits the negotiated length
    /// but exceeds [`Self::max_sco_packet`] is rejected with
    /// [`Error::BufferTooSmall`]. Returns [`Error::WouldBlock`] when the
    /// per-link TX queue is full; [`Event::ScoTxReady`] reports when space is
    /// available again.
    ///
    /// An empty payload is accepted: `Data_Total_Length` is a plain one-octet
    /// length with no minimum (Core spec, Vol 4, Part E, section 5.4.3), so a
    /// zero-length synchronous packet is representable and is sent as such.
    ///
    /// For an SCO link the controller reports `tx_packet_length == 0`
    /// (Vol 4 Part E §7.7.35 requires zero for SCO links) and does not report
    /// which HV1/HV2/HV3 packet the Link Manager selected. The profile owns SCO
    /// packet sizing: it must pass the length matching the negotiated packet
    /// type and `Voice_Setting` (the HCI payload is in the host input format,
    /// not the over-air frame size). The core then enforces only the
    /// `SCO_MTU`/runtime MTU bounds for SCO links; eSCO links additionally
    /// enforce the negotiated `tx_packet_length`.
    ///
    /// Returns [`Error::Unsupported`] when the controller reported that it does
    /// not support SCO or eSCO over HCI (Vol 4 Part E §7.4.5).
    pub fn sco_send(&mut self, handle: ConnHandle, data: &[u8]) -> Result<(), Error> {
        self.require_ready()?;
        if !self.hci.controller_supports_sco_over_hci() {
            return Err(Error::Unsupported);
        }
        if let Some(link) = self.sco.link(handle)
            && link.tx_packet_length != 0
            && data.len() > usize::from(link.tx_packet_length)
        {
            return Err(Error::InvalidParameter);
        }
        if data.len() > self.max_sco_packet() {
            return Err(Error::BufferTooSmall);
        }

        let mut packet = Vec::new();
        packet
            .extend_from_slice(data)
            .map_err(|_| Error::BufferTooSmall)?;
        let Some(link) = self.sco.link_mut(handle) else {
            return Err(Error::NotFound);
        };
        if link.disconnecting {
            return Err(Error::WouldBlock);
        }
        link.tx.push_back(packet).map_err(|_| Error::WouldBlock)
    }

    /// Returns the next synchronous packet to send.
    ///
    /// `out` holds the payload; the returned [`ScoTx::header`] must be written
    /// as the three-octet HCI Synchronous Data header. Host-originated packets
    /// always set `Packet_Status_Flag` to `0b00` (Core spec, Vol 4, Part E,
    /// section 5.4.3). Use [`Self::max_sco_packet`] to size `out`. Packets are
    /// not fragmented.
    ///
    /// Submission follows the controller's synchronous buffer count from the
    /// first packet: `Total_Num_Synchronous_Data_Packets` from `Read Buffer
    /// Size` is a host-to-controller credit limit (Vol 4 Part E §4.1.1), and
    /// `Write Synchronous Flow Control Enable` only controls whether the
    /// controller reports the completions that replenish it. A known controller
    /// defect (it accepts that command but never sends `Number Of Completed
    /// Packets` for SCO/eSCO) can make the limit silence the link; the opt-in
    /// [`HostConfig::sco_missing_completion_quirk`] keeps audio flowing past the
    /// advertised count until the first completion. It is off by default, so
    /// the host never overruns the controller's synchronous buffers unless the
    /// caller accepts that risk for a specific controller.
    ///
    /// A controller that reports `Total_Num_Synchronous_Data_Packets == 0x0000`
    /// does not support SCO or eSCO over HCI (Vol 4 Part E §7.4.5), so
    /// `poll_sco` never returns a packet for it.
    pub fn poll_sco<'a>(&'a mut self, out: &'a mut [u8]) -> Option<ScoTx<'a>> {
        // A zero-length payload needs no output space, so an empty `out` still
        // lets a queued empty packet be returned. Non-empty packets are skipped
        // by `take_pending_sco` when `max` is zero.
        let max = self.max_sco_packet().min(out.len());
        let (handle, len) = self.take_pending_sco(out, max)?;
        self.hci.sco_outstanding = self.hci.sco_outstanding.saturating_add(1);
        trace!(
            "hci",
            "tx sco",
            u16("handle", handle.raw()),
            u16("len", len.min(usize::from(u16::MAX)) as u16),
            // Pacing is the profile's job; the timestamp makes the packet rate
            // visible in a trace, which is how a codec-pacing fault is told
            // apart from a payload or link fault.
            u32("us", self.now.as_micros() as u32)
        );
        self.push_event(EventMeta::ScoTxReady { handle });
        Some(ScoTx {
            header: ScoHeader::new(handle, PacketStatusFlag::CorrectlyReceived),
            data: &out[..len],
        })
    }

    fn take_pending_sco(&mut self, out: &mut [u8], max: usize) -> Option<(ConnHandle, usize)> {
        // Vol 4 Part E §7.4.5: a zero `Total_Num_Synchronous_Data_Packets`
        // means the controller does not support SCO or eSCO over HCI. It is
        // zero credit, not an unlimited budget, and the Host shall not send an
        // HCI Synchronous Data packet without a free controller buffer
        // (§4.1.1). This also covers an uninitialized host, where no link can
        // legitimately exist yet.
        if !self.hci.controller_supports_sco_over_hci() {
            return None;
        }
        let limit = self.hci.sco_total_packets;
        // `Total_Num_Synchronous_Data_Packets` is a single controller budget
        // shared by every synchronous link, so the gate uses the global count.
        let outstanding = self.hci.sco_outstanding;
        let quirk = self.config.sco_missing_completion_quirk;
        let completions_enabled = self.hci.sco_flow_control_enabled;
        let count = self.sco.links.len();
        if count == 0 {
            return None;
        }
        let start = self.sco.next_link % count;
        for offset in 0..count {
            let index = (start + offset) % count;

            let (handle, len, exceeded_credit) = {
                let Some(link) = self.sco.links[index].as_mut() else {
                    continue;
                };
                // `Total_Num_Synchronous_Data_Packets` is the controller's
                // host-to-controller buffer count. Vol 4 Part E §4.1.1 forbids
                // sending while the free count is zero, so it applies from the
                // first packet and is independent of whether synchronous flow
                // control was enabled to report completions.
                let mut exceeded_credit = false;
                if outstanding >= limit {
                    // The opt-in quirk covers controllers that accept `Write
                    // Synchronous Flow Control Enable` but never report a
                    // completion for synchronous handles. Until the first
                    // completion proves the controller accounts for the link,
                    // keep the audio flowing past the advertised count instead
                    // of stalling it. This deliberately overruns the controller
                    // buffers and is off by default.
                    if quirk && completions_enabled && !link.credits_reported {
                        exceeded_credit = true;
                    } else {
                        continue;
                    }
                }
                let Some(packet) = link.tx.front() else {
                    continue;
                };
                let len = packet.len();
                if len > max {
                    continue;
                }
                out[..len].copy_from_slice(packet);
                let handle = link.handle;
                link.tx.pop_front();
                link.outstanding = link.outstanding.saturating_add(1);
                (handle, len, exceeded_credit)
            };

            if exceeded_credit && !self.hci.sco_missing_completions_logged {
                // The controller announced synchronous buffers but has not
                // reported a single completion for the link. Keep the audio
                // flowing and surface the condition once.
                self.hci.sco_missing_completions_logged = true;
                warn!(
                    "hci",
                    "controller does not report synchronous completions",
                    u16("handle", handle.raw()),
                    u16("limit", limit)
                );
            }

            self.sco.next_link = (index + 1) % count;
            return Some((handle, len));
        }
        None
    }

    /// Returns the current maximum synchronous packet size.
    ///
    /// This is the `SCO_MTU` const generic clamped to the controller's
    /// advertised synchronous MTU. It is zero when the controller does not
    /// support SCO or eSCO over HCI (Vol 4 Part E §7.4.5) or before `Read
    /// Buffer Size` has supplied the limits. For SCO links the selected
    /// HV1/HV2/HV3 packet type and the per-packet length are not reported by
    /// the controller, so the profile must size SCO payloads itself (see
    /// [`Self::sco_send`]); eSCO links additionally enforce their negotiated
    /// `tx_packet_length`.
    #[must_use]
    pub fn max_sco_packet(&self) -> usize {
        if !self.hci.controller_supports_sco_over_hci() {
            return 0;
        }
        usize::from(self.hci.sco_mtu).min(SCO_MTU)
    }

    /// Returns the number of synchronous packets awaiting a completion event.
    #[must_use]
    pub const fn outstanding_sco_packets(&self) -> u16 {
        self.hci.sco_outstanding
    }

    /// Returns the number of synchronous packets outstanding on one link.
    pub fn outstanding_sco_packets_for(&self, handle: ConnHandle) -> Option<u16> {
        self.sco.link(handle).map(|link| link.outstanding)
    }

    /// Returns a snapshot of an established synchronous link.
    pub fn sco_connection(&self, handle: ConnHandle) -> Option<ScoInfo> {
        self.sco.link(handle).map(ScoLink::info)
    }

    /// Iterates over the established synchronous links.
    pub fn sco_connections(&self) -> impl Iterator<Item = ScoInfo> + '_ {
        self.sco.infos()
    }

    /// Returns whether incoming synchronous connection requests are accepted.
    #[must_use]
    pub const fn sco_acceptance(&self) -> bool {
        self.sco.accept_incoming
    }

    /// Enables or disables acceptance of incoming SCO/eSCO connection requests.
    pub fn set_sco_acceptance(&mut self, enabled: bool) {
        self.sco.accept_incoming = enabled;
    }

    /// Returns the number of malformed or orphaned synchronous packets and
    /// events observed.
    #[must_use]
    pub const fn sco_protocol_errors(&self) -> u32 {
        self.sco.protocol_errors
    }

    /// Returns the number of synchronous packets dropped because the previous
    /// RX packet had not been consumed.
    #[must_use]
    pub const fn sco_rx_overruns(&self) -> u32 {
        self.sco.rx_overruns
    }

    /// Returns whether the ACL link's encryption mode forbids SCO.
    ///
    /// Vol 4 Part E §7.1.26/§7.1.27, Vol 2 Part C §4.6.1, and Vol 2 Part B
    /// §6.5.2 forbid SCO while AES-CCM is in use. Encryption enabled without a
    /// reported cipher (the `Connection Complete` `0x01` encoding) and reserved
    /// `Encryption_Enabled` values block SCO as well: the Host cannot prove the
    /// link is not using AES-CCM, so it fails closed rather than risk sending
    /// SCO packets on an AES-CCM link.
    fn acl_blocks_sco(&self, acl_handle: ConnHandle) -> bool {
        matches!(
            self.gap
                .connection(acl_handle)
                .map(|connection| connection.security.encryption),
            Some(
                EncryptionEnabled::On | EncryptionEnabled::OnAesCcm | EncryptionEnabled::Unknown(_)
            )
        )
    }

    /// Sets up a synchronous link on an established ACL connection.
    ///
    /// The outcome is reported through [`Event::ScoConnected`] or
    /// [`Event::ScoConnectionFailed`]. Only one synchronous link per ACL
    /// connection is supported.
    ///
    /// Parameters that violate the synchronous setup constraints are refused
    /// with [`Error::InvalidParameter`] (see [`ScoParams::validate`]).
    ///
    /// Returns [`Error::Unsupported`] when the controller reported that it does
    /// not support SCO or eSCO over HCI (Vol 4 Part E §7.4.5).
    ///
    /// A request whose `Packet_Type` selects no eSCO packet type is refused
    /// with [`Error::InsufficientSecurity`] when the ACL link uses AES-CCM
    /// encryption (Vol 4 Part E §7.1.26, Vol 2 Part B §6.5.2). The basic
    /// command has no link-type field: the controller derives the transport
    /// from `Packet_Type`, so an eSCO bit keeps the request allowed, including
    /// the basic [`ScoParams::transparent_basic`] path.
    pub fn setup_sco(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        params: ScoParams,
    ) -> Result<(), Error> {
        self.now = now;
        self.require_ready()?;
        if !self.hci.controller_supports_sco_over_hci() {
            return Err(Error::Unsupported);
        }
        let Some(addr) = self
            .gap
            .connection(handle)
            .map(|connection| connection.addr)
        else {
            return Err(Error::NotFound);
        };
        params.validate()?;
        // Vol 4 Part E §7.1.26 requires the controller to reject the setup when
        // AES-CCM is active and the packet list cannot produce an eSCO
        // transport. Reject it here first so the caller sees a clear reason.
        if params.packet_type & ScoParams::ESCO_PACKET_VALID_MASK == 0
            && self.acl_blocks_sco(handle)
        {
            return Err(Error::InsufficientSecurity);
        }
        if self.sco.link_for_acl(handle).is_some()
            || self.sco.pending_setup_for_acl(handle).is_some()
        {
            return Err(Error::WouldBlock);
        }
        if !self.sco.has_free_slot() || self.sco.pending_setups.is_full() {
            return Err(Error::NoResources);
        }

        self.enqueue_command(
            CommandContext::ScoSetup { acl_handle: handle },
            Self::sco_setup_command(handle, params),
        )?;
        let _ = self.sco.pending_setups.push(PendingScoSetup {
            acl_handle: handle,
            addr,
            params,
            deadline: now.wrapping_add(self.config.connect_timeout),
        });
        Ok(())
    }

    /// Accepts an incoming synchronous connection request for an ACL link.
    ///
    /// The parameters must match the transport of the incoming request: an SCO
    /// request is accepted with basic (non-eSCO) parameters whose packet type
    /// selects an SCO packet type, and an eSCO request needs at least one eSCO
    /// packet type. Vol 4 Part E §7.1.27/§7.1.46 require the accept command to
    /// carry at least one packet type for the requested transport; the
    /// controller ignores the other transport's bits.
    ///
    /// An incoming SCO request is refused with
    /// [`Error::InsufficientSecurity`] when the ACL link uses AES-CCM
    /// encryption (Vol 4 Part E §7.1.27, Vol 2 Part C §4.6.1); eSCO requests
    /// remain allowed. The pending request is left in place so the caller can
    /// reject it with `Status::REJECTED_DUE_TO_SECURITY_REASONS`.
    ///
    /// Returns [`Error::Unsupported`] when the controller reported that it does
    /// not support SCO or eSCO over HCI (Vol 4 Part E §7.4.5).
    pub fn accept_sco(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        params: ScoParams,
    ) -> Result<(), Error> {
        self.now = now;
        self.require_ready()?;
        if !self.hci.controller_supports_sco_over_hci() {
            return Err(Error::Unsupported);
        }
        let Some(index) = self.sco.pending_incoming_for_acl(handle) else {
            return Err(Error::NotFound);
        };
        let requested = self.sco.pending_incoming[index].link_type;
        if params.link_type != requested {
            return Err(Error::InvalidParameter);
        }
        params.validate()?;
        // Vol 4 Part E §7.1.27: the Host shall not accept a SCO request while
        // the ACL link uses AES-CCM. eSCO requests are unaffected.
        if requested == ScoLinkType::Sco && self.acl_blocks_sco(handle) {
            return Err(Error::InsufficientSecurity);
        }

        let addr = self.sco.pending_incoming[index].addr;
        self.enqueue_command(
            CommandContext::ScoAccept { addr },
            Self::sco_accept_command(addr, params),
        )?;

        let deadline = self
            .now
            .wrapping_add(self.timeout_from_slots(self.config.connection_accept_timeout));
        let pending = &mut self.sco.pending_incoming[index];
        pending.params = Some(params);
        pending.deadline = deadline;
        Ok(())
    }

    /// Rejects an incoming synchronous connection request for an ACL link.
    pub fn reject_sco(
        &mut self,
        handle: ConnHandle,
        reason: HostRejectReason,
    ) -> Result<(), Error> {
        self.require_ready()?;
        let Some(index) = self.sco.pending_incoming_for_acl(handle) else {
            return Err(Error::NotFound);
        };
        let addr = self.sco.pending_incoming[index].addr;
        self.reject_sco_request(addr, reason)?;
        let _ = self.sco.pending_incoming.swap_remove(index);
        Ok(())
    }

    fn reject_sco_request(&mut self, addr: BdAddr, reason: HostRejectReason) -> Result<(), Error> {
        self.enqueue_command(
            CommandContext::ScoReject { addr },
            Command::RejectSynchronousConnectionRequest { addr, reason },
        )
    }

    /// Disconnects an established synchronous link.
    pub fn disconnect_sco(&mut self, handle: ConnHandle) -> Result<(), Error> {
        self.require_ready()?;
        let Some(link) = self.sco.link(handle) else {
            return Err(Error::NotFound);
        };
        if link.disconnecting {
            return Err(Error::WouldBlock);
        }

        self.enqueue_command(
            CommandContext::ScoDisconnect { handle },
            Command::Disconnect {
                handle,
                reason: DisconnectReason::REMOTE_USER_TERMINATED_CONNECTION,
            },
        )?;
        if let Some(link) = self.sco.link_mut(handle) {
            link.disconnecting = true;
        }
        Ok(())
    }

    fn sco_setup_command(handle: ConnHandle, params: ScoParams) -> Command {
        if params.esco.is_some() {
            Command::EnhancedSetupSynchronousConnection { handle, params }
        } else {
            Command::SetupSynchronousConnection {
                handle,
                transmit_bandwidth: DEFAULT_SCO_BANDWIDTH,
                receive_bandwidth: DEFAULT_SCO_BANDWIDTH,
                max_latency: params.max_latency,
                voice_setting: params.voice_setting,
                retransmission_effort: params.retransmission_effort,
                packet_type: params.packet_type,
            }
        }
    }

    fn sco_accept_command(addr: BdAddr, params: ScoParams) -> Command {
        if params.esco.is_some() {
            Command::EnhancedAcceptSynchronousConnectionRequest { addr, params }
        } else {
            Command::AcceptSynchronousConnectionRequest {
                addr,
                transmit_bandwidth: DEFAULT_SCO_BANDWIDTH,
                receive_bandwidth: DEFAULT_SCO_BANDWIDTH,
                max_latency: params.max_latency,
                voice_setting: params.voice_setting,
                retransmission_effort: params.retransmission_effort,
                packet_type: params.packet_type,
            }
        }
    }

    pub(super) fn handle_sco_connection_request(
        &mut self,
        addr: BdAddr,
        link_type: u8,
    ) -> Result<(), Error> {
        let Some(link_type) = ScoLinkType::from_hci(link_type) else {
            let _ =
                self.reject_sco_request(addr, HostRejectReason::REJECTED_DUE_TO_LIMITED_RESOURCES);
            return Ok(());
        };

        let Some(acl_handle) = self
            .gap
            .connection_by_addr(addr)
            .map(|connection| connection.handle)
        else {
            let _ =
                self.reject_sco_request(addr, HostRejectReason::REJECTED_DUE_TO_LIMITED_RESOURCES);
            return Ok(());
        };

        // Vol 4 Part E §7.1.28: if the ACL link uses AES-CCM, the Host shall
        // reject an incoming SCO request with Rejected due to Security Reasons.
        // Do not expose it to the profile, which would otherwise have to
        // reject a request that can never be accepted.
        if link_type == ScoLinkType::Sco && self.acl_blocks_sco(acl_handle) {
            let _ =
                self.reject_sco_request(addr, HostRejectReason::REJECTED_DUE_TO_SECURITY_REASONS);
            return Ok(());
        }

        let occupied = !self.sco.accept_incoming
            || !self.hci.controller_supports_sco_over_hci()
            || self.sco.link_for_acl(acl_handle).is_some()
            || self.sco.pending_setup_for_acl(acl_handle).is_some()
            || self.sco.pending_incoming_for_addr(addr).is_some()
            || !self.sco.has_free_slot()
            || self.sco.pending_incoming.is_full();
        if occupied {
            let _ =
                self.reject_sco_request(addr, HostRejectReason::REJECTED_DUE_TO_LIMITED_RESOURCES);
            return Ok(());
        }

        let _ = self.sco.pending_incoming.push(PendingScoIncoming {
            acl_handle,
            addr,
            link_type,
            params: None,
            deadline: self
                .now
                .wrapping_add(self.timeout_from_slots(self.config.connection_accept_timeout)),
        });
        self.push_event(EventMeta::ScoConnectionRequest { addr, link_type });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_synchronous_connection_complete(
        &mut self,
        status: Status,
        handle: ConnHandle,
        addr: BdAddr,
        link_type: u8,
        transmission_interval: u8,
        retransmission_window: u8,
        rx_packet_length: u16,
        tx_packet_length: u16,
        air_mode: u8,
    ) {
        let setup_index = self
            .sco
            .pending_setups
            .iter()
            .position(|pending| pending.addr == addr);
        let incoming_index = self.sco.pending_incoming_for_addr(addr);

        if !status.is_success() {
            let found = if let Some(index) = setup_index {
                let _ = self.sco.pending_setups.swap_remove(index);
                true
            } else if let Some(index) = incoming_index {
                let _ = self.sco.pending_incoming.swap_remove(index);
                true
            } else {
                false
            };
            if found {
                self.push_event(EventMeta::ScoConnectionFailed { addr, status });
            }
            return;
        }

        let (acl_handle, requested) = if let Some(index) = setup_index {
            let pending = self.sco.pending_setups.swap_remove(index);
            (pending.acl_handle, Some(pending.params))
        } else if let Some(index) = incoming_index {
            let pending = self.sco.pending_incoming.swap_remove(index);
            (pending.acl_handle, pending.params)
        } else {
            // No request is outstanding; the controller established an
            // unexpected link. Tear it down without exposing it.
            self.sco.protocol_errors = self.sco.protocol_errors.saturating_add(1);
            let _ = self.enqueue_command(
                CommandContext::ScoDisconnectRaw(handle),
                Command::Disconnect {
                    handle,
                    reason: DisconnectReason::UNACCEPTABLE_CONNECTION_PARAMETERS,
                },
            );
            return;
        };

        let Some(link_type) = ScoLinkType::from_hci(link_type) else {
            self.push_event(EventMeta::ScoConnectionFailed {
                addr,
                status: Status::UNSUPPORTED_FEATURE,
            });
            let _ = self.enqueue_command(
                CommandContext::ScoDisconnectRaw(handle),
                Command::Disconnect {
                    handle,
                    reason: DisconnectReason::UNACCEPTABLE_CONNECTION_PARAMETERS,
                },
            );
            return;
        };

        if self.sco.link(handle).is_some() || self.sco.link_for_acl(acl_handle).is_some() {
            let _ = self.enqueue_command(
                CommandContext::ScoDisconnectRaw(handle),
                Command::Disconnect {
                    handle,
                    reason: DisconnectReason::UNACCEPTABLE_CONNECTION_PARAMETERS,
                },
            );
            self.push_event(EventMeta::ScoConnectionFailed {
                addr,
                status: Status::REJECTED_DUE_TO_LIMITED_RESOURCES,
            });
            return;
        }

        let link = ScoLink {
            handle,
            acl_handle,
            addr,
            link_type,
            requested,
            transmission_interval,
            retransmission_window,
            rx_packet_length,
            tx_packet_length,
            air_mode,
            outstanding: 0,
            credits_reported: false,
            host_completions: 0,
            disconnecting: false,
            disconnect_deadline: None,
            tx: Deque::new(),
            rx: None,
            delivered: None,
            rx_status: PacketStatusFlag::CorrectlyReceived,
            rx_queued: false,
        };

        if self.sco.insert(link).is_none() {
            let _ = self.enqueue_command(
                CommandContext::ScoDisconnectRaw(handle),
                Command::Disconnect {
                    handle,
                    reason: DisconnectReason::REMOTE_DEVICE_TERMINATED_CONNECTION_LOW_RESOURCES,
                },
            );
            self.push_event(EventMeta::ScoConnectionFailed {
                addr,
                status: Status::MEMORY_CAPACITY_EXCEEDED,
            });
            return;
        }

        self.push_event(EventMeta::ScoConnected {
            handle,
            acl_handle,
            addr,
            link_type,
        });
        self.push_event(EventMeta::ScoTxReady { handle });
    }

    pub(super) fn handle_synchronous_connection_changed(
        &mut self,
        status: Status,
        handle: ConnHandle,
        transmission_interval: u8,
        retransmission_window: u8,
        rx_packet_length: u16,
        tx_packet_length: u16,
    ) {
        let Some(link) = self.sco.link_mut(handle) else {
            self.sco.protocol_errors = self.sco.protocol_errors.saturating_add(1);
            return;
        };
        if status.is_success() {
            link.transmission_interval = transmission_interval;
            link.retransmission_window = retransmission_window;
            link.rx_packet_length = rx_packet_length;
            link.tx_packet_length = tx_packet_length;
            self.push_event(EventMeta::ScoConnectionChanged {
                handle,
                status,
                transmission_interval,
                retransmission_window,
                rx_packet_length,
                tx_packet_length,
            });
            return;
        }
        warn!(
            "sco",
            "synchronous connection change failed",
            u16("handle", handle.raw()),
            u8("status", status.raw())
        );
        // Leave the link untouched and report its current parameters with the
        // failure status, mirroring `EncryptionChanged`.
        let transmission_interval = link.transmission_interval;
        let retransmission_window = link.retransmission_window;
        let rx_packet_length = link.rx_packet_length;
        let tx_packet_length = link.tx_packet_length;
        self.push_event(EventMeta::ScoConnectionChanged {
            handle,
            status,
            transmission_interval,
            retransmission_window,
            rx_packet_length,
            tx_packet_length,
        });
    }

    pub(super) fn fail_pending_sco_for_acl(&mut self, acl_handle: ConnHandle, status: Status) {
        let mut index = 0;
        while index < self.sco.pending_setups.len() {
            if self.sco.pending_setups[index].acl_handle == acl_handle {
                let pending = self.sco.pending_setups.swap_remove(index);
                self.push_event(EventMeta::ScoConnectionFailed {
                    addr: pending.addr,
                    status,
                });
            } else {
                index += 1;
            }
        }

        let mut index = 0;
        while index < self.sco.pending_incoming.len() {
            if self.sco.pending_incoming[index].acl_handle == acl_handle {
                let pending = self.sco.pending_incoming.swap_remove(index);
                self.push_event(EventMeta::ScoConnectionFailed {
                    addr: pending.addr,
                    status,
                });
            } else {
                index += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{sco::EscoParams, sco::RetransmissionEffort};
    use bt_core::hci::codes::event_code;

    type TestHost = Host<4, 8, 1024, 672, 16, 64>;

    fn link(handle: ConnHandle, packets: &[&[u8]]) -> ScoLink<64> {
        let mut tx = Deque::new();
        for bytes in packets {
            let mut packet = Vec::new();
            packet.extend_from_slice(bytes).unwrap();
            tx.push_back(packet).unwrap();
        }
        ScoLink {
            handle,
            acl_handle: ConnHandle::new(1).unwrap(),
            addr: BdAddr::NULL,
            link_type: ScoLinkType::Sco,
            requested: Some(ScoParams::default()),
            transmission_interval: 0x0c,
            retransmission_window: 4,
            rx_packet_length: 60,
            tx_packet_length: 60,
            air_mode: 2,
            outstanding: 0,
            credits_reported: false,
            host_completions: 0,
            disconnecting: false,
            disconnect_deadline: None,
            tx,
            rx: None,
            delivered: None,
            rx_status: PacketStatusFlag::CorrectlyReceived,
            rx_queued: false,
        }
    }

    fn complete(stack: &mut TestHost, handle: ConnHandle, count: u16) {
        let mut params: Vec<u8, 16> = Vec::new();
        params.push(1).unwrap();
        params.push(handle.raw() as u8).unwrap();
        params.push((handle.raw() >> 8) as u8).unwrap();
        params.push(count as u8).unwrap();
        params.push((count >> 8) as u8).unwrap();
        stack
            .handle_hci_event(
                Instant::from_micros(0),
                event_code::NUMBER_OF_COMPLETED_PACKETS,
                &params,
            )
            .unwrap();
    }

    fn push_packet(stack: &mut TestHost, handle: ConnHandle, bytes: &[u8]) {
        let mut packet = Vec::new();
        packet.extend_from_slice(bytes).unwrap();
        stack
            .sco
            .link_mut(handle)
            .expect("SCO link")
            .tx
            .push_back(packet)
            .unwrap();
    }

    #[test]
    fn synchronous_credit_limit_applies_from_the_first_packet() {
        let handle = ConnHandle::new(2).unwrap();
        let mut stack = TestHost::new(HostConfig::default());
        stack.hci.sco_total_packets = 1;
        stack.hci.sco_mtu = 60;
        stack.hci.sco_flow_control_enabled = true;
        stack
            .sco
            .insert(link(handle, &[&[0], &[1]]))
            .expect("free SCO slot");

        let mut out = [0u8; 64];
        {
            let tx = stack.poll_sco(&mut out).expect("first packet");
            assert_eq!(tx.data, &[0]);
        }
        assert!(
            stack.poll_sco(&mut out).is_none(),
            "the second packet must wait for a completion"
        );
        assert_eq!(stack.outstanding_sco_packets(), 1);

        complete(&mut stack, handle, 1);
        assert_eq!(stack.outstanding_sco_packets(), 0);
        {
            let tx = stack
                .poll_sco(&mut out)
                .expect("credit restored by completion");
            assert_eq!(tx.data, &[1]);
        }
    }

    #[test]
    fn missing_completion_quirk_allows_overrun_until_a_completion_is_seen() {
        let handle = ConnHandle::new(2).unwrap();
        let config = HostConfig {
            sco_missing_completion_quirk: true,
            ..HostConfig::default()
        };
        let mut stack = TestHost::new(config);
        stack.hci.sco_total_packets = 1;
        stack.hci.sco_mtu = 60;
        stack.hci.sco_flow_control_enabled = true;
        stack
            .sco
            .insert(link(handle, &[&[0], &[1]]))
            .expect("free SCO slot");

        let mut out = [0u8; 64];
        {
            let tx = stack.poll_sco(&mut out).expect("first packet");
            assert_eq!(tx.data, &[0]);
        }
        {
            let tx = stack
                .poll_sco(&mut out)
                .expect("quirk keeps the link flowing past the advertised count");
            assert_eq!(tx.data, &[1]);
        }
        assert_eq!(stack.outstanding_sco_packets(), 2);

        // A completion proves the controller accounts for the link; the
        // advertised count is enforced again once credit is restored.
        complete(&mut stack, handle, 2);
        assert_eq!(stack.outstanding_sco_packets(), 0);
        push_packet(&mut stack, handle, &[2]);
        {
            let tx = stack.poll_sco(&mut out).expect("credit restored");
            assert_eq!(tx.data, &[2]);
        }
        push_packet(&mut stack, handle, &[3]);
        assert!(
            stack.poll_sco(&mut out).is_none(),
            "after a completion the advertised count is a hard limit again"
        );

        complete(&mut stack, handle, 1);
        {
            let tx = stack.poll_sco(&mut out).expect("credit restored");
            assert_eq!(tx.data, &[3]);
        }
    }

    fn ready_host() -> TestHost {
        let mut stack = TestHost::new(HostConfig::default());
        stack.init = InitState::Complete;
        stack.hci.command_credits = 1;
        // A controller that supports SCO/eSCO over HCI, as `Read Buffer Size`
        // would have reported during initialization.
        stack.hci.sco_mtu = 60;
        stack.hci.sco_total_packets = 4;
        stack
    }

    #[test]
    fn zero_synchronous_packets_is_zero_credit_not_unlimited() {
        let handle = ConnHandle::new(2).unwrap();
        let mut stack = TestHost::new(HostConfig::default());
        // The controller reported zero synchronous packets; the length is
        // ignored even if it was non-zero (Vol 4 Part E §7.4.5).
        stack.hci.sco_total_packets = 0;
        stack.hci.sco_mtu = 60;
        stack
            .sco
            .insert(link(handle, &[&[0]]))
            .expect("free SCO slot");

        assert_eq!(stack.max_sco_packet(), 0);
        let mut out = [0u8; 64];
        assert!(
            stack.poll_sco(&mut out).is_none(),
            "zero synchronous buffers must not be treated as unlimited credit"
        );
        assert_eq!(stack.outstanding_sco_packets(), 0);
    }

    #[test]
    fn controller_without_sco_over_hci_refuses_synchronous_operations() {
        let now = Instant::from_micros(0);
        let handle = ConnHandle::new(2).unwrap();
        let mut stack = ready_host();
        let acl_handle = acl_link(&mut stack, EncryptionEnabled::Off);
        stack.hci.sco_total_packets = 0;
        stack.hci.sco_mtu = 0;

        assert_eq!(
            stack.setup_sco(now, acl_handle, ScoParams::default()),
            Err(Error::Unsupported)
        );
        let incoming_acl = pending_request(&mut stack, ScoLinkType::Sco);
        assert_eq!(
            stack.accept_sco(now, incoming_acl, ScoParams::default()),
            Err(Error::Unsupported)
        );
        assert_eq!(stack.sco_send(handle, &[0]), Err(Error::Unsupported));
        stack.sco.insert(link(handle, &[])).expect("free SCO slot");
        let mut out = [0u8; 64];
        assert!(stack.poll_sco(&mut out).is_none());
        assert!(stack.commands.is_empty(), "no command may be sent");
    }

    #[test]
    fn sco_send_caps_the_payload_at_the_negotiated_tx_length() {
        let handle = ConnHandle::new(2).unwrap();
        let mut stack = ready_host();
        stack.sco.insert(link(handle, &[])).expect("free SCO slot");
        stack.sco.link_mut(handle).unwrap().tx_packet_length = 3;

        assert_eq!(stack.sco_send(handle, &[0, 1, 2]), Ok(()));
        assert_eq!(
            stack.sco_send(handle, &[0, 1, 2, 3]),
            Err(Error::InvalidParameter),
            "the negotiated TX length bounds the payload even below max_sco_packet"
        );

        // An unreported (zero) negotiated length does not constrain the link.
        stack.sco.link_mut(handle).unwrap().tx_packet_length = 0;
        assert_eq!(stack.sco_send(handle, &[0, 1, 2, 3]), Ok(()));
    }

    #[test]
    fn sco_send_accepts_an_empty_payload() {
        let handle = ConnHandle::new(2).unwrap();
        let mut stack = ready_host();
        stack.sco.insert(link(handle, &[])).expect("free SCO slot");

        assert_eq!(stack.sco_send(handle, &[]), Ok(()));

        let mut out = [0u8; 64];
        let tx = stack.poll_sco(&mut out).expect("empty packet");
        assert_eq!(tx.header.handle, handle);
        assert_eq!(tx.data, &[]);
    }

    #[test]
    fn empty_payload_survives_an_empty_output_buffer() {
        let handle = ConnHandle::new(2).unwrap();
        let mut stack = ready_host();
        stack.sco.insert(link(handle, &[])).expect("free SCO slot");

        assert_eq!(stack.sco_send(handle, &[]), Ok(()));

        let mut out = [0u8; 0];
        let tx = stack
            .poll_sco(&mut out)
            .expect("empty packet needs no output space");
        assert_eq!(tx.data, &[]);
    }

    #[test]
    fn handle_sco_data_drops_payloads_over_the_negotiated_rx_length() {
        let handle = ConnHandle::new(2).unwrap();
        let mut stack = TestHost::new(HostConfig::default());
        stack.sco.insert(link(handle, &[])).expect("free SCO slot");
        stack.sco.link_mut(handle).unwrap().rx_packet_length = 3;
        while stack.poll_event().is_some() {}

        let header = ScoHeader::new(handle, PacketStatusFlag::CorrectlyReceived);
        stack
            .handle_sco_data(Instant::from_micros(0), header, &[1, 2, 3])
            .unwrap();
        assert!(matches!(
            stack.poll_event(),
            Some(Event::ScoData { handle: delivered, .. }) if delivered == handle
        ));

        stack
            .handle_sco_data(Instant::from_micros(0), header, &[1, 2, 3, 4])
            .unwrap();
        assert!(
            stack.poll_event().is_none(),
            "an oversized inbound payload must not be reported as audio"
        );
        assert_eq!(stack.sco_protocol_errors(), 1);
    }

    /// Queues an incoming request on one ACL link and returns that handle.
    fn pending_request(stack: &mut TestHost, link_type: ScoLinkType) -> ConnHandle {
        let acl_handle = ConnHandle::new(1).unwrap();
        stack
            .sco
            .pending_incoming
            .push(PendingScoIncoming {
                acl_handle,
                addr: BdAddr::new([1, 2, 3, 4, 5, 6]),
                link_type,
                params: None,
                deadline: Instant::from_micros(0),
            })
            .unwrap();
        acl_handle
    }

    /// Inserts an established ACL connection with the given encryption mode.
    fn acl_link(stack: &mut TestHost, encryption: EncryptionEnabled) -> ConnHandle {
        let handle = ConnHandle::new(1).unwrap();
        let security = SecurityState {
            encryption,
            ..SecurityState::NONE
        };
        stack
            .gap
            .insert_connection(Connection {
                handle,
                addr: BdAddr::new([1, 2, 3, 4, 5, 6]),
                role: Role::Central,
                encryption_enabled: encryption.is_enabled(),
                security,
                security_procedure: None,
                pairing_authorized: false,
                local_io_capability: None,
                local_authentication_requirements: None,
                local_oob_data_present: None,
                remote_io_capability: None,
                remote_oob_data_present: false,
                remote_authentication_requirements: AuthenticationRequirements::NONE,
                oob_reinitiate: false,
                features: None,
                extended_features: [None; MAX_FEATURE_PAGE as usize + 1],
                max_feature_page: 0,
                version: None,
                link_info: None,
                disconnecting: false,
                disconnect_deadline: None,
                outstanding_acl: 0,
                host_completions: 0,
                link_supervision_timeout: None,
            })
            .expect("free connection slot");
        handle
    }

    #[test]
    fn setup_rejects_sco_on_aes_ccm() {
        let now = Instant::from_micros(0);
        let mut stack = ready_host();
        let acl_handle = acl_link(&mut stack, EncryptionEnabled::OnAesCcm);

        assert_eq!(
            stack.setup_sco(now, acl_handle, ScoParams::cvsd()),
            Err(Error::InsufficientSecurity)
        );
        assert!(stack.commands.is_empty(), "no command may be sent");
        assert!(stack.sco.pending_setup_for_acl(acl_handle).is_none());
    }

    #[test]
    fn setup_allows_esco_on_aes_ccm() {
        let esco =
            EscoParams::transparent(8_000, 60, 13, RetransmissionEffort::OptimizeLinkQuality);
        for params in [
            ScoParams::transparent_esco(esco),
            // The basic command reaches an eSCO link through the packet-type
            // mask, with the intended transport reported as eSCO.
            ScoParams::transparent_basic(esco),
        ] {
            let now = Instant::from_micros(0);
            let mut stack = ready_host();
            let acl_handle = acl_link(&mut stack, EncryptionEnabled::OnAesCcm);

            assert_eq!(stack.setup_sco(now, acl_handle, params), Ok(()));
            assert!(stack.poll_command().is_some(), "setup command expected");
        }
    }

    #[test]
    fn setup_allows_sco_on_e0() {
        let now = Instant::from_micros(0);
        let mut stack = ready_host();
        let acl_handle = acl_link(&mut stack, EncryptionEnabled::OnE0);

        assert_eq!(stack.setup_sco(now, acl_handle, ScoParams::cvsd()), Ok(()));
    }

    #[test]
    fn setup_rejects_sco_for_an_unknown_encryption_mode() {
        let now = Instant::from_micros(0);
        let mut stack = ready_host();
        let acl_handle = acl_link(&mut stack, EncryptionEnabled::Unknown(0x03));

        assert_eq!(
            stack.setup_sco(now, acl_handle, ScoParams::cvsd()),
            Err(Error::InsufficientSecurity)
        );
    }

    #[test]
    fn accept_rejects_sco_on_aes_ccm() {
        let now = Instant::from_micros(0);
        let mut stack = ready_host();
        let acl_handle = pending_request(&mut stack, ScoLinkType::Sco);
        acl_link(&mut stack, EncryptionEnabled::OnAesCcm);

        assert_eq!(
            stack.accept_sco(now, acl_handle, ScoParams::cvsd()),
            Err(Error::InsufficientSecurity)
        );
        assert!(stack.commands.is_empty(), "no command may be sent");
        assert!(
            stack.sco.pending_incoming_for_acl(acl_handle).is_some(),
            "the request stays available for reject_sco"
        );
    }

    #[test]
    fn accept_allows_esco_on_aes_ccm() {
        let now = Instant::from_micros(0);
        let mut stack = ready_host();
        let acl_handle = pending_request(&mut stack, ScoLinkType::Esco);
        acl_link(&mut stack, EncryptionEnabled::OnAesCcm);

        let params = ScoParams::transparent_esco(EscoParams::transparent(
            8_000,
            60,
            13,
            RetransmissionEffort::OptimizeLinkQuality,
        ));
        assert_eq!(stack.accept_sco(now, acl_handle, params), Ok(()));
        assert!(matches!(
            stack.poll_command(),
            Some(Command::EnhancedAcceptSynchronousConnectionRequest { .. })
        ));
    }

    #[test]
    fn accept_allows_sco_on_e0() {
        let now = Instant::from_micros(0);
        let mut stack = ready_host();
        let acl_handle = pending_request(&mut stack, ScoLinkType::Sco);
        acl_link(&mut stack, EncryptionEnabled::OnE0);

        assert_eq!(stack.accept_sco(now, acl_handle, ScoParams::cvsd()), Ok(()));
    }

    #[test]
    fn accept_rejects_sco_for_an_unknown_encryption_mode() {
        let now = Instant::from_micros(0);
        let mut stack = ready_host();
        let acl_handle = pending_request(&mut stack, ScoLinkType::Sco);
        acl_link(&mut stack, EncryptionEnabled::Unknown(0x03));

        assert_eq!(
            stack.accept_sco(now, acl_handle, ScoParams::cvsd()),
            Err(Error::InsufficientSecurity)
        );
    }

    #[test]
    fn accept_rejects_parameters_for_the_other_transport() {
        let now = Instant::from_micros(0);
        let mut stack = ready_host();
        let acl_handle = pending_request(&mut stack, ScoLinkType::Esco);

        // The default SCO parameters select HV3, which is not an eSCO packet
        // type, and name the SCO transport.
        assert_eq!(
            stack.accept_sco(now, acl_handle, ScoParams::cvsd()),
            Err(Error::InvalidParameter)
        );
        assert!(stack.commands.is_empty(), "no command may be sent");
    }

    #[test]
    fn accept_rejects_sco_packet_type_on_an_esco_request() {
        let now = Instant::from_micros(0);
        let mut stack = ready_host();
        let acl_handle = pending_request(&mut stack, ScoLinkType::Esco);

        // The transport now matches, but the packet-type mask still offers no
        // eSCO packet type (Vol 4 Part E §7.1.46).
        let params = ScoParams {
            link_type: ScoLinkType::Esco,
            packet_type: ScoParams::SCO_PACKET_HV3,
            ..ScoParams::cvsd()
        };
        assert_eq!(
            stack.accept_sco(now, acl_handle, params),
            Err(Error::InvalidParameter)
        );
        assert!(stack.commands.is_empty(), "no command may be sent");
    }

    #[test]
    fn accept_rejects_esco_parameters_on_an_sco_request() {
        let now = Instant::from_micros(0);
        let mut stack = ready_host();
        let acl_handle = pending_request(&mut stack, ScoLinkType::Sco);

        // Enhanced parameters would select the Enhanced Accept command for an
        // SCO request.
        let params = ScoParams::transparent_esco(EscoParams::transparent(
            8_000,
            60,
            13,
            RetransmissionEffort::OptimizeLinkQuality,
        ));
        assert_eq!(
            stack.accept_sco(now, acl_handle, params),
            Err(Error::InvalidParameter)
        );
        assert!(stack.commands.is_empty(), "no command may be sent");
    }

    #[test]
    fn incoming_sco_on_aes_ccm_is_rejected_at_request_time() {
        let mut stack = ready_host();
        let acl_handle = acl_link(&mut stack, EncryptionEnabled::OnAesCcm);
        let addr = BdAddr::new([1, 2, 3, 4, 5, 6]);

        assert_eq!(
            stack.handle_sco_connection_request(addr, SCO_LINK_TYPE),
            Ok(())
        );
        assert!(
            stack.sco.pending_incoming_for_acl(acl_handle).is_none(),
            "the doomed request must not be queued"
        );
        assert!(matches!(
            stack.poll_command(),
            Some(Command::RejectSynchronousConnectionRequest { addr: a, reason })
                if a == addr && reason == HostRejectReason::REJECTED_DUE_TO_SECURITY_REASONS
        ));
        assert!(stack.poll_event().is_none(), "no request event expected");
    }

    #[test]
    fn incoming_esco_on_aes_ccm_is_still_reported() {
        let mut stack = ready_host();
        stack.set_sco_acceptance(true);
        let acl_handle = acl_link(&mut stack, EncryptionEnabled::OnAesCcm);
        let addr = BdAddr::new([1, 2, 3, 4, 5, 6]);

        assert_eq!(
            stack.handle_sco_connection_request(addr, ESCO_LINK_TYPE),
            Ok(())
        );
        assert!(stack.sco.pending_incoming_for_acl(acl_handle).is_some());
        assert!(matches!(
            stack.poll_event(),
            Some(Event::ScoConnectionRequest {
                addr: a,
                link_type: ScoLinkType::Esco,
            }) if a == addr
        ));
    }

    #[test]
    fn setup_rejects_invalid_parameters_before_queuing() {
        let now = Instant::from_micros(0);
        let mut stack = ready_host();
        let acl_handle = acl_link(&mut stack, EncryptionEnabled::Off);

        let mut params = ScoParams::cvsd();
        params.packet_type = 0;
        assert_eq!(
            stack.setup_sco(now, acl_handle, params),
            Err(Error::InvalidParameter)
        );

        let mut params = ScoParams::cvsd();
        params.packet_type = ScoParams::SCO_PACKET_HV3 | 0x0400;
        assert_eq!(
            stack.setup_sco(now, acl_handle, params),
            Err(Error::InvalidParameter)
        );

        let mut params = ScoParams::cvsd();
        params.voice_setting = VoiceSetting::new(0x0300);
        assert_eq!(
            stack.setup_sco(now, acl_handle, params),
            Err(Error::InvalidParameter)
        );

        let mut params = ScoParams::cvsd();
        params.max_latency = 0;
        assert_eq!(
            stack.setup_sco(now, acl_handle, params),
            Err(Error::InvalidParameter)
        );
        assert!(stack.commands.is_empty(), "no command may be sent");
    }

    #[test]
    fn accept_rejects_invalid_parameters_before_queuing() {
        let now = Instant::from_micros(0);
        let mut stack = ready_host();
        let acl_handle = pending_request(&mut stack, ScoLinkType::Sco);

        let mut params = ScoParams::cvsd();
        params.voice_setting = VoiceSetting::new(0x0400);
        assert_eq!(
            stack.accept_sco(now, acl_handle, params),
            Err(Error::InvalidParameter)
        );

        let mut params = ScoParams::cvsd();
        params.packet_type = ScoParams::SCO_PACKET_HV3 | 0x0400;
        assert_eq!(
            stack.accept_sco(now, acl_handle, params),
            Err(Error::InvalidParameter)
        );

        let mut params = ScoParams::cvsd();
        params.max_latency = 2;
        assert_eq!(
            stack.accept_sco(now, acl_handle, params),
            Err(Error::InvalidParameter)
        );
        assert!(stack.commands.is_empty(), "no command may be sent");
    }

    #[test]
    fn accept_accepts_a_valid_sco_request() {
        let now = Instant::from_micros(0);
        let mut stack = ready_host();
        let acl_handle = pending_request(&mut stack, ScoLinkType::Sco);

        assert_eq!(stack.accept_sco(now, acl_handle, ScoParams::cvsd()), Ok(()));
        assert!(matches!(
            stack.poll_command(),
            Some(Command::AcceptSynchronousConnectionRequest { packet_type, .. })
                if packet_type == ScoParams::SCO_PACKET_HV3
        ));
    }

    #[test]
    fn accept_accepts_a_valid_esco_request() {
        let now = Instant::from_micros(0);
        let mut stack = ready_host();
        let acl_handle = pending_request(&mut stack, ScoLinkType::Esco);

        let params = ScoParams::transparent_esco(EscoParams::transparent(
            8_000,
            60,
            13,
            RetransmissionEffort::OptimizeLinkQuality,
        ));
        assert_eq!(stack.accept_sco(now, acl_handle, params), Ok(()));
        assert!(matches!(
            stack.poll_command(),
            Some(Command::EnhancedAcceptSynchronousConnectionRequest { params: sent, .. })
                if sent.packet_type == params.packet_type
        ));
    }
}
