use bt_classic_sansio::{
    AclPacket, BdAddr, BroadcastFlag, Command, PbFlag, ScanEnable, Status,
    hci::{
        HciEvent,
        codes::{event_code, op},
        event,
    },
};

#[test]
fn commands_encode_to_hci_packets() {
    let mut out = [0u8; 259];

    let len = Command::WriteScanEnable(ScanEnable::Both)
        .encode(&mut out)
        .unwrap();
    assert_eq!(&out[..len], &[0x1a, 0x0c, 0x01, 0x03]);

    let len = Command::Inquiry {
        lap: 0x9e8b33,
        duration: 0x08,
        max_responses: 0,
    }
    .encode(&mut out)
    .unwrap();
    assert_eq!(
        &out[..len],
        &[0x01, 0x04, 0x05, 0x33, 0x8b, 0x9e, 0x08, 0x00]
    );
}

#[test]
fn events_parse_through_the_public_api() {
    let params = [0x00, 0x01, 0x01, 0x04];
    let parsed = event::parse(event_code::COMMAND_STATUS, &params)
        .unwrap()
        .unwrap();
    assert_eq!(
        parsed,
        HciEvent::CommandStatus {
            status: Status::SUCCESS,
            num_hci_command_packets: 1,
            opcode: op::INQUIRY,
        }
    );
}

#[test]
fn acl_packets_parse_through_the_public_api() {
    let packet = [0x23, 0x21, 0x03, 0x00, 0xaa, 0xbb, 0xcc];
    let parsed = AclPacket::parse(&packet).unwrap();

    assert_eq!(parsed.header.handle.raw(), 0x0123);
    assert_eq!(parsed.header.pb, PbFlag::FirstFlushable);
    assert_eq!(parsed.header.bc, BroadcastFlag::PointToPoint);
    assert_eq!(parsed.data, &[0xaa, 0xbb, 0xcc]);
}

#[test]
fn addresses_are_displayed_in_conventional_order() {
    let address = BdAddr::new([0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);
    assert_eq!(address.to_string(), "11:22:33:44:55:66");
}
