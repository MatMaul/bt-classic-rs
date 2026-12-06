//! Target-side command handling.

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
    pub(super) fn handle_target_command(
        &mut self,
        transaction: u8,
        message: AvcMessage<'_>,
    ) -> Result<(), Error> {
        match message {
            AvcMessage::UnitInfo { .. } => {
                let mut operands = [0u8; 13];
                operands[0] = 0x07;
                operands[1] = (SUBUNIT_PANEL & 0x1f) << 3;
                operands[2..5].copy_from_slice(&[0x00, 0x19, 0x58]);
                self.respond_unit_info(transaction, &operands)
            }
            AvcMessage::SubunitInfo { .. } => {
                let operands = [0x07, 0x48, 0x00, 0x00, 0x00];
                self.respond_subunit_info(transaction, &operands)
            }
            AvcMessage::Passthrough {
                operation, pressed, ..
            } => {
                let operation = PassthroughOperation::from_raw(operation);
                if let Some(handle) = self.handle {
                    self.emit(QueuedEvent::Passthrough {
                        handle,
                        operation,
                        pressed,
                    });
                }
                let mut encoded = [0u8; 8];
                let len = avc::encode_passthrough(
                    Ctype::Accepted,
                    operation.as_raw(),
                    pressed,
                    &mut encoded,
                )?;
                self.control
                    .enqueue(transaction, MessageType::Response, &encoded[..len])
            }
            AvcMessage::VendorDependent { pdu, params, .. } => {
                self.handle_target_vendor(transaction, pdu, params)
            }
            AvcMessage::Unknown { .. } => {
                self.respond_rejected(transaction, PDU_GENERAL_REJECT, AvrcpStatus::InvalidCommand)
            }
        }
    }

    pub(super) fn handle_target_vendor(
        &mut self,
        transaction: u8,
        pdu: u8,
        params: &[u8],
    ) -> Result<(), Error> {
        let command = match Command::parse(pdu, params) {
            Ok(command) => command,
            Err(_) => {
                return self.respond_rejected(transaction, pdu, AvrcpStatus::InvalidCommand);
            }
        };

        match command {
            Command::GetCapabilities { capability } => {
                self.respond_capabilities(transaction, capability)
            }
            Command::ListPlayerApplicationSettingAttributes => {
                self.respond_implemented(transaction, pdu, &[0])
            }
            Command::ListPlayerApplicationSettingValues { .. } => {
                self.respond_implemented(transaction, pdu, &[0])
            }
            Command::GetCurrentPlayerApplicationSettingValue { .. } => {
                self.respond_implemented(transaction, pdu, &[0])
            }
            Command::SetPlayerApplicationSettingValue { .. } => {
                self.respond_accepted(transaction, pdu, &[])
            }
            Command::GetPlayerApplicationSettingAttributeText { .. }
            | Command::GetPlayerApplicationSettingValueText { .. } => {
                self.respond_implemented(transaction, pdu, &[0])
            }
            Command::InformDisplayableCharacterSet { .. }
            | Command::InformBatteryStatusOfCt { .. } => {
                self.respond_accepted(transaction, pdu, &[])
            }
            Command::GetElementAttributes {
                identifier,
                attributes,
            } => self.respond_element_attributes(transaction, identifier, attributes),
            Command::GetPlayStatus => self.respond_play_status(transaction),
            Command::RegisterNotification { event, .. } => {
                self.register_notification(transaction, event)
            }
            Command::RequestContinuingResponse { .. } | Command::AbortContinuingResponse { .. } => {
                self.respond_implemented(transaction, pdu, &[])
            }
            Command::SetAbsoluteVolume { volume } => {
                self.respond_absolute_volume(transaction, volume)
            }
            Command::SetAddressedPlayer { player_id } => {
                self.target.player_id = player_id;
                self.respond_accepted(transaction, pdu, &[AvrcpStatus::Success.as_raw()])
            }
            Command::Unknown { .. } => {
                self.respond_rejected(transaction, pdu, AvrcpStatus::InvalidCommand)
            }
        }
    }

    pub(super) fn respond_capabilities(
        &mut self,
        transaction: u8,
        capability: pdu::CapabilityId,
    ) -> Result<(), Error> {
        let mut data = [0u8; 24];
        let (capability, data_len) = match capability {
            pdu::CapabilityId::CompanyId => {
                data[..3].copy_from_slice(&[0x00, 0x19, 0x58]);
                (capability, 3)
            }
            pdu::CapabilityId::Events => {
                let mut count = 0;
                for event in 1u8..=13 {
                    if self.target.supports(NotificationEvent::from_raw(event)) {
                        if count >= data.len() {
                            break;
                        }
                        data[count] = event;
                        count += 1;
                    }
                }
                (capability, count)
            }
            pdu::CapabilityId::Unknown(_) => {
                return self.respond_rejected(
                    transaction,
                    PDU_GET_CAPABILITIES,
                    AvrcpStatus::InvalidParameter,
                );
            }
        };

        let mut response = [0u8; 32];
        let len = pdu::encode_capabilities_response(capability, &data[..data_len], &mut response)?;
        self.respond_implemented(transaction, PDU_GET_CAPABILITIES, &response[..len])
    }

    pub(super) fn respond_element_attributes(
        &mut self,
        transaction: u8,
        _identifier: u64,
        requested: AttributeIds<'_>,
    ) -> Result<(), Error> {
        let all = requested.is_empty()
            || AttributeIds::new(requested.as_bytes()).any(|id| id == MEDIA_ATTRIBUTE_ALL);
        let has =
            |id| all || AttributeIds::new(requested.as_bytes()).any(|candidate| candidate == id);

        let metadata = self.target.metadata;
        let track_length_ms = self.target.track_length_ms;
        let mut track_buffer = [0u8; 10];
        let mut total_buffer = [0u8; 10];
        let mut length_buffer = [0u8; 10];
        let mut attributes = [ElementAttribute { id: 0, value: &[] }; 10];
        let mut count = 0;

        if has(MEDIA_ATTRIBUTE_TITLE) {
            attributes[count] = ElementAttribute {
                id: MEDIA_ATTRIBUTE_TITLE,
                value: metadata.title,
            };
            count += 1;
        }
        if has(MEDIA_ATTRIBUTE_ARTIST) {
            attributes[count] = ElementAttribute {
                id: MEDIA_ATTRIBUTE_ARTIST,
                value: metadata.artist,
            };
            count += 1;
        }
        if has(MEDIA_ATTRIBUTE_ALBUM) {
            attributes[count] = ElementAttribute {
                id: MEDIA_ATTRIBUTE_ALBUM,
                value: metadata.album,
            };
            count += 1;
        }
        if has(MEDIA_ATTRIBUTE_GENRE) {
            attributes[count] = ElementAttribute {
                id: MEDIA_ATTRIBUTE_GENRE,
                value: metadata.genre,
            };
            count += 1;
        }
        if has(MEDIA_ATTRIBUTE_TRACK) {
            let len = format_u16(metadata.track_number, &mut track_buffer);
            attributes[count] = ElementAttribute {
                id: MEDIA_ATTRIBUTE_TRACK,
                value: &track_buffer[..len],
            };
            count += 1;
        }
        if has(MEDIA_ATTRIBUTE_TOTAL_TRACKS) {
            let len = format_u16(metadata.total_tracks, &mut total_buffer);
            attributes[count] = ElementAttribute {
                id: MEDIA_ATTRIBUTE_TOTAL_TRACKS,
                value: &total_buffer[..len],
            };
            count += 1;
        }
        if has(MEDIA_ATTRIBUTE_SONG_LENGTH) {
            let len = format_u32(track_length_ms, &mut length_buffer);
            attributes[count] = ElementAttribute {
                id: MEDIA_ATTRIBUTE_SONG_LENGTH,
                value: &length_buffer[..len],
            };
            count += 1;
        }
        if has(MEDIA_ATTRIBUTE_DEFAULT_COVER_ART) && !self.target.default_cover_art.is_empty() {
            attributes[count] = ElementAttribute {
                id: MEDIA_ATTRIBUTE_DEFAULT_COVER_ART,
                value: self.target.default_cover_art,
            };
            count += 1;
        }

        let mut response = [0u8; CONTROL_MESSAGE];
        let len = pdu::encode_element_attributes_response(&attributes[..count], &mut response)?;
        self.respond_implemented(transaction, PDU_GET_ELEMENT_ATTRIBUTES, &response[..len])
    }

    pub(super) fn respond_play_status(&mut self, transaction: u8) -> Result<(), Error> {
        let info = PlayStatusInfo {
            duration_ms: self.target.track_length_ms,
            position_ms: self.target.track_position_ms,
            status: self.target.play_status,
        };
        let mut response = [0u8; 16];
        let len = pdu::encode_play_status_response(info, &mut response)?;
        self.respond_implemented(transaction, PDU_GET_PLAY_STATUS, &response[..len])
    }

    pub(super) fn respond_absolute_volume(
        &mut self,
        transaction: u8,
        volume: u8,
    ) -> Result<(), Error> {
        if volume > 0x7f {
            return self.respond_rejected(
                transaction,
                PDU_SET_ABSOLUTE_VOLUME,
                AvrcpStatus::InvalidParameter,
            );
        }
        self.target.volume = volume;
        let mut response = [0u8; 2];
        let len = pdu::encode_absolute_volume_response(volume, &mut response)?;
        self.respond_accepted(transaction, PDU_SET_ABSOLUTE_VOLUME, &response[..len])?;
        if let Some(handle) = self.handle {
            self.emit(QueuedEvent::Volume {
                handle,
                absolute: volume,
            });
        }
        Ok(())
    }

    pub(super) fn register_notification(
        &mut self,
        transaction: u8,
        event: NotificationEvent,
    ) -> Result<(), Error> {
        if !self.target.supports(event) {
            warn!(
                "avrcp",
                "notification registration rejected",
                u8("event", event.as_raw()),
                text("event not supported")
            );
            return self.respond_rejected(
                transaction,
                PDU_REGISTER_NOTIFICATION,
                AvrcpStatus::InvalidParameter,
            );
        }
        if !self.registrations.iter().any(|r| r.is_some()) {
            // keep the array usable even after a previous controller reset
        }
        let mut stored = false;
        for slot in &mut self.registrations {
            if slot.is_none() {
                *slot = Some(Registration { event, transaction });
                stored = true;
                break;
            }
            if let Some(registration) = slot
                && registration.event == event
                && registration.transaction == transaction
            {
                stored = true;
                break;
            }
        }
        if !stored {
            warn!(
                "avrcp",
                "notification registration rejected",
                u8("event", event.as_raw()),
                text("no free registration slot")
            );
            return self.respond_rejected(
                transaction,
                PDU_REGISTER_NOTIFICATION,
                AvrcpStatus::InternalError,
            );
        }
        debug!(
            "avrcp",
            "notification registered",
            u8("event", event.as_raw()),
            u8("transaction", transaction)
        );

        let value = self.notification_value(event);
        let mut params = [0u8; 16];
        params[0] = event.as_raw();
        let len = 1 + value.encode(&mut params[1..])?;
        self.respond_with_ctype(
            transaction,
            Ctype::Interim,
            PDU_REGISTER_NOTIFICATION,
            &params[..len],
        )
    }

    pub(super) fn notification_value(
        &self,
        event: NotificationEvent,
    ) -> NotificationValue<'static> {
        match event {
            NotificationEvent::PlaybackStatusChanged => {
                NotificationValue::PlaybackStatus(self.target.play_status)
            }
            NotificationEvent::TrackChanged => NotificationValue::TrackChanged(0),
            NotificationEvent::TrackReachedEnd => NotificationValue::TrackReachedEnd,
            NotificationEvent::TrackReachedStart => NotificationValue::TrackReachedStart,
            NotificationEvent::PlaybackPositionChanged => {
                NotificationValue::PlaybackPosition(self.target.track_position_ms)
            }
            NotificationEvent::BatteryStatusChanged => {
                NotificationValue::Battery(pdu::BatteryStatus::Normal)
            }
            NotificationEvent::SystemStatusChanged => {
                NotificationValue::System(pdu::SystemStatus::PoweredOn)
            }
            NotificationEvent::PlayerApplicationSettingChanged => {
                NotificationValue::PlayerApplicationSettingChanged { pairs: &[0] }
            }
            NotificationEvent::NowPlayingContentChanged => {
                NotificationValue::NowPlayingContentChanged
            }
            NotificationEvent::AvailablePlayersChanged => {
                NotificationValue::AvailablePlayersChanged
            }
            NotificationEvent::AddressedPlayerChanged => {
                NotificationValue::AddressedPlayerChanged {
                    player_id: self.target.player_id,
                    uid_counter: self.target.uid_counter,
                }
            }
            NotificationEvent::UidsChanged => {
                NotificationValue::UidsChanged(self.target.uid_counter)
            }
            NotificationEvent::VolumeChanged => NotificationValue::Volume(self.target.volume),
            NotificationEvent::Unknown(event) => NotificationValue::Unknown { event, params: &[] },
        }
    }

    pub(super) fn respond_unit_info(
        &mut self,
        transaction: u8,
        operands: &[u8],
    ) -> Result<(), Error> {
        let frame = avc::Frame {
            ctype: Ctype::ImplementedStable,
            subunit_type: SUBUNIT_UNIT,
            subunit_id: 0,
            opcode: OPCODE_UNIT_INFO,
            operands,
        };
        let mut encoded = [0u8; 32];
        let len = frame.encode(&mut encoded)?;
        self.control
            .enqueue(transaction, MessageType::Response, &encoded[..len])
    }

    pub(super) fn respond_subunit_info(
        &mut self,
        transaction: u8,
        operands: &[u8],
    ) -> Result<(), Error> {
        let frame = avc::Frame {
            ctype: Ctype::ImplementedStable,
            subunit_type: SUBUNIT_PANEL,
            subunit_id: SUBUNIT_ID_IGNORE,
            opcode: OPCODE_SUBUNIT_INFO,
            operands,
        };
        let mut encoded = [0u8; 16];
        let len = frame.encode(&mut encoded)?;
        self.control
            .enqueue(transaction, MessageType::Response, &encoded[..len])
    }

    pub(super) fn respond_implemented(
        &mut self,
        transaction: u8,
        pdu: u8,
        params: &[u8],
    ) -> Result<(), Error> {
        self.respond_with_ctype(transaction, Ctype::ImplementedStable, pdu, params)
    }

    pub(super) fn respond_accepted(
        &mut self,
        transaction: u8,
        pdu: u8,
        params: &[u8],
    ) -> Result<(), Error> {
        self.respond_with_ctype(transaction, Ctype::Accepted, pdu, params)
    }

    pub(super) fn respond_rejected(
        &mut self,
        transaction: u8,
        pdu: u8,
        status: AvrcpStatus,
    ) -> Result<(), Error> {
        warn!(
            "avrcp",
            "command rejected",
            u8("pdu", pdu),
            u8("status", status.as_raw())
        );
        let mut params = [0u8; 8];
        let len = pdu::encode_status_response(status, &mut params)?;
        self.respond_with_ctype(transaction, Ctype::Rejected, pdu, &params[..len])
    }

    pub(super) fn respond_with_ctype(
        &mut self,
        transaction: u8,
        ctype: Ctype,
        pdu: u8,
        params: &[u8],
    ) -> Result<(), Error> {
        let mut frame = [0u8; CONTROL_MESSAGE];
        let len = avc::encode_vendor_dependent(ctype, pdu, params, &mut frame)?;
        self.control
            .enqueue(transaction, MessageType::Response, &frame[..len])
    }
}
