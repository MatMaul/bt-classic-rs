//! Controller-side response handling.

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
    pub(super) fn handle_controller_response(
        &mut self,
        transaction: u8,
        message: AvcMessage<'_>,
    ) -> Result<(), Error> {
        match message {
            AvcMessage::UnitInfo { operands, .. } => {
                let Some(pending) = self.pending_by_transaction(transaction) else {
                    return Ok(());
                };
                if !matches!(pending.kind, PendingKind::UnitInfo) {
                    return Ok(());
                }
                self.cancel_transaction(transaction);
                let parsed = (|| -> Option<(u8, u32, [u8; 8])> {
                    let mut reader = Reader::new(operands);
                    reader.u8().ok()?;
                    let address = reader.u8().ok()?;
                    let company =
                        (u32::from(reader.u8().ok()?) << 16) | u32::from(reader.be_u16().ok()?);
                    let unit_id = reader.array::<8>().unwrap_or([0u8; 8]);
                    Some((address, company, unit_id))
                })();
                let Some((address, company_id, unit_id)) = parsed else {
                    return self.malformed_response(transaction, PduError::Malformed);
                };
                if let Some(handle) = self.handle {
                    self.emit(QueuedEvent::UnitInfo {
                        handle,
                        unit_type: address >> 3,
                        company_id,
                        unit_id,
                    });
                }
                Ok(())
            }
            AvcMessage::SubunitInfo { operands, .. } => {
                let Some(pending) = self.pending_by_transaction(transaction) else {
                    return Ok(());
                };
                if !matches!(pending.kind, PendingKind::SubunitInfo) {
                    return Ok(());
                }
                self.cancel_transaction(transaction);
                if operands.is_empty() {
                    return self.malformed_response(transaction, PduError::Malformed);
                }
                let mut data = [0u8; 4];
                let count = operands.len().saturating_sub(1).min(4);
                data[..count].copy_from_slice(&operands[1..1 + count]);
                if let Some(handle) = self.handle {
                    self.emit(QueuedEvent::SubunitInfo {
                        handle,
                        page: operands[0] >> 4,
                        data,
                    });
                }
                Ok(())
            }
            AvcMessage::Passthrough {
                ctype,
                operation,
                pressed,
            } => {
                let Some(pending) = self.pending_by_transaction(transaction) else {
                    return Ok(());
                };
                let PendingKind::Passthrough {
                    operation: expected,
                    pressed: expected_pressed,
                } = pending.kind
                else {
                    return Ok(());
                };
                self.cancel_transaction(transaction);
                let operation = PassthroughOperation::from_raw(operation);
                let operation = if expected == operation {
                    expected
                } else {
                    operation
                };
                if ctype.is_response()
                    && let Some(handle) = self.handle
                {
                    self.emit(QueuedEvent::Passthrough {
                        handle,
                        operation,
                        pressed: expected_pressed && pressed,
                    });
                }
                Ok(())
            }
            AvcMessage::VendorDependent { ctype, pdu, params } => {
                self.handle_controller_vendor(transaction, ctype, pdu, params)
            }
            AvcMessage::Unknown { .. } => Ok(()),
        }
    }

    pub(super) fn handle_controller_vendor(
        &mut self,
        transaction: u8,
        ctype: Ctype,
        pdu: u8,
        params: &[u8],
    ) -> Result<(), Error> {
        let Some(transaction) = self.resolve_response_transaction(transaction, ctype, pdu, params)
        else {
            warn!(
                "avrcp",
                "unknown transaction label",
                u8("transaction", transaction)
            );
            return Ok(());
        };
        let Some(pending) = self.pending_by_transaction(transaction) else {
            return Ok(());
        };
        if let PendingKind::Vendor {
            notification: Some(event),
            ..
        } = pending.kind
        {
            if ctype == Ctype::Rejected || ctype == Ctype::NotImplemented {
                warn!(
                    "avrcp",
                    "notification rejected by peer",
                    u8("event", event.as_raw())
                );
                self.cancel_transaction(transaction);
                return Ok(());
            }
            if ctype == Ctype::Interim || ctype == Ctype::ChangedStable {
                if pending.deadline.is_some() {
                    self.clear_deadline(transaction);
                }
                debug!("avrcp", "notification received", |line| {
                    line.u8("event", event.as_raw());
                    line.text(if ctype == Ctype::Interim {
                        "interim"
                    } else {
                        "changed"
                    });
                });
                let value = pdu::parse_notification(event, params).ok();
                if let Some(handle) = self.handle {
                    self.emit(QueuedEvent::Notification { handle, event });
                    if event == NotificationEvent::VolumeChanged
                        && let Some(NotificationValue::Volume(volume)) = value
                    {
                        self.emit(QueuedEvent::Volume {
                            handle,
                            absolute: volume,
                        });
                    }
                }
                if ctype == Ctype::ChangedStable {
                    // The update completes the registration; the application
                    // registers again for the next value.
                    debug!(
                        "avrcp",
                        "notification registration complete",
                        u8("event", event.as_raw())
                    );
                    self.cancel_transaction(transaction);
                }
                return Ok(());
            }
            return Ok(());
        }

        if ctype == Ctype::Rejected || ctype == Ctype::NotImplemented {
            warn!("avrcp", "command rejected by peer", u8("pdu", pdu));
            self.cancel_transaction(transaction);
            return Err(Error::Pdu(PduError::Unsupported));
        }

        if pdu != pending_pdu(pending.kind) {
            return Ok(());
        }

        match pdu {
            PDU_GET_CAPABILITIES => {
                let (capability, data) = match pdu::parse_capabilities(params) {
                    Ok(parsed) => parsed,
                    Err(error) => return self.malformed_response(transaction, error),
                };
                self.cancel_transaction(transaction);
                let mut buffer = [0u8; 24];
                let len = data.len().min(buffer.len());
                buffer[..len].copy_from_slice(&data[..len]);
                if let Some(handle) = self.handle {
                    self.emit(QueuedEvent::Capabilities {
                        handle,
                        capability: capability.as_raw(),
                        data: buffer,
                        len: len as u8,
                    });
                }
            }
            PDU_GET_ELEMENT_ATTRIBUTES => {
                let parsed = match pdu::parse_element_attributes(params) {
                    Ok(parsed) => parsed,
                    Err(error) => return self.malformed_response(transaction, error),
                };
                let _ = parsed.count();
                self.cancel_transaction(transaction);
                self.store_metadata(params);
            }
            PDU_GET_PLAY_STATUS => {
                let info = match pdu::parse_play_status(params) {
                    Ok(info) => info,
                    Err(error) => return self.malformed_response(transaction, error),
                };
                self.cancel_transaction(transaction);
                if let Some(handle) = self.handle {
                    self.emit(QueuedEvent::PlayStatus {
                        handle,
                        status: info.status,
                    });
                }
            }
            PDU_SET_ABSOLUTE_VOLUME => {
                let volume = match pdu::parse_absolute_volume(params) {
                    Ok(volume) => volume,
                    Err(error) => return self.malformed_response(transaction, error),
                };
                self.cancel_transaction(transaction);
                if let Some(handle) = self.handle {
                    self.emit(QueuedEvent::Volume {
                        handle,
                        absolute: volume,
                    });
                }
            }
            _ => {
                self.cancel_transaction(transaction);
            }
        }
        Ok(())
    }

    pub(super) fn store_metadata(&mut self, params: &[u8]) {
        let block = self.metadata_next;
        self.metadata_next = (self.metadata_next + 1) % MAX_METADATA_BLOCKS;
        let len = params.len().min(METADATA);
        self.metadata[block][..len].copy_from_slice(&params[..len]);
        if let Some(handle) = self.handle {
            self.emit(QueuedEvent::Metadata {
                handle,
                block: block as u8,
                len: len as u16,
            });
        }
    }
}
