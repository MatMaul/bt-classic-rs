//! Opt-in logging for the BR/EDR stack.
//!
//! The record renderer, levels, backend selection, and level macros live in
//! [`bt_core::log`]. This module keeps the BR/EDR-specific application-event
//! names used by the host's event log records.

use crate::Event;

/// Returns a short name for an application event.
#[must_use]
pub fn event_name(event: &Event<'_>) -> &'static str {
    match event {
        Event::Ready { .. } => "Ready",
        Event::InitFailed { .. } => "InitFailed",
        Event::ConfigChanged { .. } => "ConfigChanged",
        Event::DeviceDiscovered(_) => "DeviceDiscovered",
        Event::InquiryComplete { .. } => "InquiryComplete",
        Event::RemoteName { .. } => "RemoteName",
        Event::ConnectionRequest { .. } => "ConnectionRequest",
        Event::Connected { .. } => "Connected",
        Event::RoleChanged { .. } => "RoleChanged",
        Event::ConnectionFailed { .. } => "ConnectionFailed",
        Event::Disconnected { .. } => "Disconnected",
        Event::ScoConnectionRequest { .. } => "ScoConnectionRequest",
        Event::ScoConnected { .. } => "ScoConnected",
        Event::ScoConnectionFailed { .. } => "ScoConnectionFailed",
        Event::ScoDisconnected { .. } => "ScoDisconnected",
        Event::ScoData { .. } => "ScoData",
        Event::ScoTxReady { .. } => "ScoTxReady",
        Event::ScoRxOverrun { .. } => "ScoRxOverrun",
        Event::ScoConnectionChanged { .. } => "ScoConnectionChanged",
        Event::ConnectionPacketTypeChanged { .. } => "ConnectionPacketTypeChanged",
        Event::HardwareError { .. } => "HardwareError",
        Event::DataBufferOverflow { .. } => "DataBufferOverflow",
        Event::FlushOccurred { .. } => "FlushOccurred",
        Event::L2capChannelRequest { .. } => "L2capChannelRequest",
        Event::L2capChannelOpened { .. } => "L2capChannelOpened",
        Event::L2capChannelReconfiguring { .. } => "L2capChannelReconfiguring",
        Event::L2capChannelReconfigured { .. } => "L2capChannelReconfigured",
        Event::L2capData { .. } => "L2capData",
        Event::L2capChannelClosed { .. } => "L2capChannelClosed",
        Event::L2capTxReady { .. } => "L2capTxReady",
        Event::RxOverrun { .. } => "RxOverrun",
        Event::L2capChannelUnreliable { .. } => "L2capChannelUnreliable",
        Event::L2capFlush { .. } => "L2capFlush",
        Event::LinkKeyRequest { .. } => "LinkKeyRequest",
        Event::LinkKeyNotification { .. } => "LinkKeyNotification",
        Event::LinkKeyRejected { .. } => "LinkKeyRejected",
        Event::IoCapabilityRequest { .. } => "IoCapabilityRequest",
        Event::PairingRequest { .. } => "PairingRequest",
        Event::UserConfirmationRequest { .. } => "UserConfirmationRequest",
        Event::UserPasskeyRequest { .. } => "UserPasskeyRequest",
        Event::UserPasskeyNotification { .. } => "UserPasskeyNotification",
        Event::RemoteOobDataRequest { .. } => "RemoteOobDataRequest",
        Event::PinCodeRequest { .. } => "PinCodeRequest",
        Event::SimplePairingComplete { .. } => "SimplePairingComplete",
        Event::AuthenticationComplete { .. } => "AuthenticationComplete",
        Event::EncryptionChanged { .. } => "EncryptionChanged",
        Event::SecurityRequired { .. } => "SecurityRequired",
        Event::SecurityMismatch { .. } => "SecurityMismatch",
        Event::SecurityReplyFailed { .. } => "SecurityReplyFailed",
        Event::SdpServiceRecord { .. } => "SdpServiceRecord",
        Event::SdpComplete { .. } => "SdpComplete",
        Event::SdpMore { .. } => "SdpMore",
        Event::SdpError { .. } => "SdpError",
        Event::SdpRawResponse { .. } => "SdpRawResponse",
        Event::SdpServerConfigError { .. } => "SdpServerConfigError",
    }
}

#[cfg(test)]
mod tests {
    use crate::hci::Command;

    #[test]
    fn redacts_secret_hci_events() {
        assert!(crate::hci::event::carries_secret(
            bt_core::hci::codes::event_code::LINK_KEY_NOTIFICATION
        ));
        assert!(crate::hci::event::carries_secret(
            bt_core::hci::codes::event_code::USER_PASSKEY_NOTIFICATION
        ));
        assert!(!crate::hci::event::carries_secret(
            bt_core::hci::codes::event_code::LINK_KEY_REQUEST
        ));
    }

    #[test]
    fn redacts_secret_commands() {
        let key = bt_core::LinkKey::new([0x11; 16]);
        let command = Command::LinkKeyRequestReply {
            addr: bt_core::BdAddr::new([0, 1, 2, 3, 4, 5]),
            key,
        };
        assert!(command.carries_secret());
        let pin = bt_core::PinCode::new(b"1234").expect("pin fits");
        let command = Command::PinCodeRequestReply {
            addr: bt_core::BdAddr::new([0, 1, 2, 3, 4, 5]),
            pin,
        };
        assert!(command.carries_secret());
        let command = Command::RemoteOobExtendedDataRequestReply {
            addr: bt_core::BdAddr::new([0, 1, 2, 3, 4, 5]),
            c_192: [0; 16],
            r_192: [0; 16],
            c_256: [0; 16],
            r_256: [0; 16],
        };
        assert!(command.carries_secret());
        assert!(!Command::Reset.carries_secret());
    }
}
