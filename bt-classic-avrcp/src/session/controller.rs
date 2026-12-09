//! Controller-initiated AVRCP requests.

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
    pub(crate) fn passthrough(
        &mut self,
        now: Instant,
        operation: PassthroughOperation,
        pressed: bool,
    ) -> Result<(), Error> {
        self.now = now;
        self.require_controller_connected()?;
        let mut encoded = [0u8; 8];
        let len =
            avc::encode_passthrough(Ctype::Control, operation.as_raw(), pressed, &mut encoded)?;
        let transaction =
            self.begin_transaction(PendingKind::Passthrough { operation, pressed })?;
        if let Err(error) = self
            .control
            .enqueue(transaction, MessageType::Command, &encoded[..len])
        {
            self.cancel_transaction(transaction);
            return Err(error);
        }
        Ok(())
    }

    pub(crate) fn unit_info(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        self.require_controller_connected()?;
        let frame = avc::Frame {
            ctype: Ctype::Status,
            subunit_type: SUBUNIT_UNIT,
            subunit_id: SUBUNIT_ID_IGNORE,
            opcode: OPCODE_UNIT_INFO,
            // AV/C requires five operand octets here (all 0xff); Zephyr
            // also rejects a shorter block.
            operands: &[0xff; 5],
        };
        let mut encoded = [0u8; 8];
        let len = frame.encode(&mut encoded)?;
        let transaction = self.begin_transaction(PendingKind::UnitInfo)?;
        if let Err(error) = self
            .control
            .enqueue(transaction, MessageType::Command, &encoded[..len])
        {
            self.cancel_transaction(transaction);
            return Err(error);
        }
        Ok(())
    }

    pub(crate) fn subunit_info(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        self.require_controller_connected()?;
        let frame = avc::Frame {
            ctype: Ctype::Status,
            subunit_type: SUBUNIT_UNIT,
            subunit_id: SUBUNIT_ID_IGNORE,
            opcode: OPCODE_SUBUNIT_INFO,
            // Page 0 with extension code 7, followed by four page_data octets.
            operands: &[0x07, 0xff, 0xff, 0xff, 0xff],
        };
        let mut encoded = [0u8; 8];
        let len = frame.encode(&mut encoded)?;
        let transaction = self.begin_transaction(PendingKind::SubunitInfo)?;
        if let Err(error) = self
            .control
            .enqueue(transaction, MessageType::Command, &encoded[..len])
        {
            self.cancel_transaction(transaction);
            return Err(error);
        }
        Ok(())
    }

    pub(crate) fn send_command(&mut self, now: Instant, command: Command<'_>) -> Result<(), Error> {
        self.now = now;
        self.require_controller_connected()?;

        let mut params = [0u8; CONTROL_MESSAGE];
        let params_len = command.encode(&mut params)?;
        let pdu = command.pdu_id();
        let ctype = command_ctype(&command);
        let mut frame = [0u8; CONTROL_MESSAGE];
        let frame_len =
            avc::encode_vendor_dependent(ctype, pdu, &params[..params_len], &mut frame)?;

        let notification = match &command {
            Command::RegisterNotification { event, .. } => Some(*event),
            _ => None,
        };
        let transaction = self.begin_transaction(PendingKind::Vendor { pdu, notification })?;
        if let Err(error) =
            self.control
                .enqueue(transaction, MessageType::Command, &frame[..frame_len])
        {
            self.cancel_transaction(transaction);
            return Err(error);
        }
        Ok(())
    }

    pub(crate) fn send_browsing_command(
        &mut self,
        now: Instant,
        command: BrowsingCommand<'_>,
    ) -> Result<(), Error> {
        self.now = now;
        if self.role != AvrcpRole::Controller || !self.control.is_open() {
            return Err(Error::UnexpectedState);
        }
        if !self.browsing.is_open() {
            return Err(Error::UnexpectedState);
        }

        let mut params = [0u8; BROWSING_MESSAGE];
        let params_len = command.encode(&mut params)?;
        let pdu = command.pdu_id();
        let mut frame = [0u8; BROWSING_MESSAGE];
        let frame_len = pdu::encode_browsing_frame(pdu, &params[..params_len], &mut frame)?;

        let transaction = self.begin_transaction(PendingKind::Vendor {
            pdu,
            notification: None,
        })?;
        if let Err(error) =
            self.browsing
                .enqueue(transaction, MessageType::Command, &frame[..frame_len])
        {
            self.cancel_transaction(transaction);
            return Err(error);
        }
        Ok(())
    }
}
