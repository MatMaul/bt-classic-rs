//! Browsing-channel handling.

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
    pub(super) fn handle_target_browsing(
        &mut self,
        transaction: u8,
        payload: &[u8],
    ) -> Result<(), Error> {
        let frame = match pdu::parse_browsing_frame(payload) {
            Ok(frame) => frame,
            Err(_) => {
                return self
                    .respond_browsing_general_reject(transaction, AvrcpStatus::InvalidCommand);
            }
        };
        let command = match BrowsingCommand::parse(frame.pdu, frame.params) {
            Ok(command) => command,
            Err(_) => {
                return self
                    .respond_browsing_general_reject(transaction, AvrcpStatus::InvalidCommand);
            }
        };

        let mut body = [0u8; 32];
        let (pdu, status, body_len) = match command {
            BrowsingCommand::SetBrowsedPlayer { player_id } => {
                if player_id != self.target.browsed_player_id {
                    (PDU_SET_BROWSED_PLAYER, AvrcpStatus::InvalidPlayerId, 0)
                } else {
                    body[..2].copy_from_slice(&self.target.uid_counter.to_be_bytes());
                    body[2..6].copy_from_slice(&self.target.total_items.to_be_bytes());
                    body[6..8].copy_from_slice(&0x006au16.to_be_bytes());
                    body[8] = 0;
                    (PDU_SET_BROWSED_PLAYER, AvrcpStatus::Success, 9)
                }
            }
            BrowsingCommand::GetFolderItems { scope, .. } => {
                if scope > 3 {
                    (PDU_GET_FOLDER_ITEMS, AvrcpStatus::InvalidScope, 0)
                } else {
                    body[..2].copy_from_slice(&self.target.uid_counter.to_be_bytes());
                    body[2..4].copy_from_slice(&0u16.to_be_bytes());
                    (PDU_GET_FOLDER_ITEMS, AvrcpStatus::Success, 4)
                }
            }
            BrowsingCommand::ChangePath { direction, .. } => {
                if direction > 1 {
                    (PDU_CHANGE_PATH, AvrcpStatus::InvalidDirection, 0)
                } else {
                    body[..4].copy_from_slice(&self.target.total_items.to_be_bytes());
                    (PDU_CHANGE_PATH, AvrcpStatus::Success, 4)
                }
            }
            BrowsingCommand::GetItemAttributes { .. } => {
                body[0] = 0;
                (PDU_GET_ITEM_ATTRIBUTES, AvrcpStatus::Success, 1)
            }
            BrowsingCommand::GetTotalNumberOfItems { scope } => {
                if scope > 3 {
                    (PDU_GET_TOTAL_NUMBER_OF_ITEMS, AvrcpStatus::InvalidScope, 0)
                } else {
                    body[..2].copy_from_slice(&self.target.uid_counter.to_be_bytes());
                    body[2..6].copy_from_slice(&self.target.total_items.to_be_bytes());
                    (PDU_GET_TOTAL_NUMBER_OF_ITEMS, AvrcpStatus::Success, 6)
                }
            }
            BrowsingCommand::Search { .. } => {
                body[..2].copy_from_slice(&self.target.uid_counter.to_be_bytes());
                body[2..6].copy_from_slice(&0u32.to_be_bytes());
                (PDU_SEARCH, AvrcpStatus::Success, 6)
            }
            BrowsingCommand::Unknown { pdu, .. } => (pdu, AvrcpStatus::InvalidCommand, 0),
        };

        let mut response = [0u8; 64];
        let len = pdu::encode_browsing_response(pdu, status, &body[..body_len], &mut response)?;
        self.browsing
            .enqueue(transaction, MessageType::Response, &response[..len])
    }

    pub(super) fn respond_browsing_general_reject(
        &mut self,
        transaction: u8,
        status: AvrcpStatus,
    ) -> Result<(), Error> {
        warn!(
            "avrcp",
            "browsing command rejected",
            u8("status", status.as_raw())
        );
        let mut response = [0u8; 8];
        let len = pdu::encode_browsing_response(PDU_GENERAL_REJECT, status, &[], &mut response)?;
        self.browsing
            .enqueue(transaction, MessageType::Response, &response[..len])
    }

    pub(super) fn handle_controller_browsing(
        &mut self,
        transaction: u8,
        payload: &[u8],
    ) -> Result<(), Error> {
        let response = match pdu::parse_browsing_response(payload) {
            Ok(response) => response,
            Err(error) => return self.malformed_response(transaction, error),
        };
        let Some(pending) = self.pending_by_transaction(transaction) else {
            return Ok(());
        };
        if pending_pdu(pending.kind) != response.pdu {
            return Ok(());
        }
        self.cancel_transaction(transaction);

        let (uid_counter, item_count) = match response.pdu {
            PDU_SET_BROWSED_PLAYER
            | PDU_GET_FOLDER_ITEMS
            | PDU_GET_TOTAL_NUMBER_OF_ITEMS
            | PDU_SEARCH => {
                if response.body.len() >= 2 {
                    let mut reader = Reader::new(response.body);
                    let uid_counter = reader.be_u16().unwrap_or(0);
                    let count = match response.pdu {
                        PDU_SET_BROWSED_PLAYER => reader.be_u32().unwrap_or(0),
                        PDU_GET_FOLDER_ITEMS => u32::from(reader.be_u16().unwrap_or(0)),
                        PDU_GET_TOTAL_NUMBER_OF_ITEMS | PDU_SEARCH => reader.be_u32().unwrap_or(0),
                        _ => 0,
                    };
                    (uid_counter, count)
                } else {
                    (0, 0)
                }
            }
            PDU_CHANGE_PATH => {
                let mut reader = Reader::new(response.body);
                let count = reader.be_u32().unwrap_or(0);
                (0, count)
            }
            PDU_GET_ITEM_ATTRIBUTES => {
                let mut reader = Reader::new(response.body);
                let count = u32::from(reader.u8().unwrap_or(0));
                (0, count)
            }
            _ => (0, 0),
        };

        if let Some(handle) = self.handle {
            self.emit(QueuedEvent::BrowsingResponse {
                handle,
                pdu: response.pdu,
                status: response.status,
                uid_counter,
                item_count,
            });
        }
        Ok(())
    }
}
