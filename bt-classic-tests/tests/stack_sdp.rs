mod support;

use bt_classic_sansio::{
    Attribute, AttributeRange, BdAddr, ConnHandle, DefaultStack, ElementType, Event, Instant,
    SdpError, ServiceRecord, StackConfig, Status, Value, hci::codes::op, well_known,
};
use support::fake_controller::FakeController;

const PEER_A: BdAddr = BdAddr::new([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
const PEER_B: BdAddr = BdAddr::new([0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);
const RECORD_HANDLE: u32 = 0x0001_2345;

static SERVICE_CLASSES: &[Value<'static>] = &[Value::Uuid(well_known::SERIAL_PORT)];

static ATTRIBUTES: &[Attribute] = &[
    Attribute {
        id: 0x0001,
        value: Value::Sequence(SERVICE_CLASSES),
    },
    Attribute {
        id: 0x0100,
        value: Value::Text(b"hello"),
    },
    Attribute {
        id: 0x0101,
        value: Value::Text(b"world"),
    },
];

static RECORDS: &[ServiceRecord] = &[ServiceRecord {
    handle: RECORD_HANDLE,
    attributes: ATTRIBUTES,
}];

static RECORDS_TWO: &[ServiceRecord] = &[
    ServiceRecord {
        handle: 0x0001_1000,
        attributes: ATTRIBUTES,
    },
    ServiceRecord {
        handle: 0x0001_1001,
        attributes: ATTRIBUTES,
    },
];

type AttributeView = (u16, ElementType, Vec<u8>);

#[derive(Debug, PartialEq, Eq)]
enum TestEvent {
    Opened,
    Record {
        record_handle: u32,
        attributes: Vec<AttributeView>,
    },
    Complete {
        total_records: u16,
    },
    More,
    SdpError(SdpError),
    ConfigError(SdpError),
    Raw(Vec<u8>),
    Other,
}

fn drain(stack: &mut DefaultStack) -> Vec<TestEvent> {
    let mut events = Vec::new();
    while let Some(event) = stack.poll_event() {
        events.push(match event {
            Event::L2capChannelOpened { .. } => TestEvent::Opened,
            Event::SdpServiceRecord {
                record_handle,
                attributes,
                ..
            } => TestEvent::Record {
                record_handle,
                attributes: attributes
                    .iter()
                    .map(|(id, value)| (id, value.element_type(), value.data().to_vec()))
                    .collect(),
            },
            Event::SdpComplete { total_records, .. } => TestEvent::Complete { total_records },
            Event::SdpMore { .. } => TestEvent::More,
            Event::SdpError { error, .. } => TestEvent::SdpError(error),
            Event::SdpServerConfigError { error } => TestEvent::ConfigError(error),
            Event::SdpRawResponse { data, .. } => TestEvent::Raw(data.to_vec()),
            _ => TestEvent::Other,
        });
    }
    events
}

fn initialized(
    controller: &FakeController,
    now: Instant,
    records: Option<&'static [ServiceRecord]>,
) -> DefaultStack {
    let mut config = StackConfig::default();
    config.sdp.server = records;
    let mut stack = DefaultStack::new(config);
    stack.init(now);
    controller.run_until_ready(&mut stack, now).unwrap();
    stack
}

fn establish_link(
    stack: &mut DefaultStack,
    controller: &FakeController,
    now: Instant,
    handle: ConnHandle,
    peer: BdAddr,
) {
    controller.connection_complete(stack, now, Status::SUCCESS, handle, peer, 0x01, false);

    for _ in 0..8 {
        let commands = controller.poll_commands(stack);
        if commands.is_empty() {
            break;
        }
        for command in commands {
            match command.opcode {
                op::READ_REMOTE_SUPPORTED_FEATURES => {
                    controller.command_status(stack, now, command.opcode, Status::SUCCESS);
                    controller.read_remote_supported_features_complete(
                        stack,
                        now,
                        Status::SUCCESS,
                        handle,
                        [0x11; 8],
                    );
                }
                op::READ_REMOTE_EXTENDED_FEATURES => {
                    controller.command_status(stack, now, command.opcode, Status::SUCCESS);
                    controller.read_remote_extended_features_complete(
                        stack,
                        now,
                        Status::SUCCESS,
                        handle,
                        0,
                        0,
                        [0x22; 8],
                    );
                }
                op::READ_REMOTE_VERSION_INFORMATION => {
                    controller.command_status(stack, now, command.opcode, Status::SUCCESS);
                    controller.read_remote_version_information_complete(
                        stack,
                        now,
                        Status::SUCCESS,
                        handle,
                        0x0b,
                        0x000f,
                        0x1234,
                    );
                }
                other => panic!("unexpected link-info opcode 0x{other:04x}"),
            }
        }
    }
}

fn pump(
    a: &mut DefaultStack,
    ca: &FakeController,
    b: &mut DefaultStack,
    cb: &FakeController,
    now: Instant,
) {
    let mut buffer = [0u8; 1024];
    for _ in 0..512 {
        let mut progressed = false;
        while let Some(tx) = a.poll_acl(&mut buffer) {
            let handle = tx.handle;
            let pb = tx.pb;
            let data = tx.data.to_vec();
            b.handle_acl_data(now, handle, pb, &data).unwrap();
            ca.completed_packets(a, now, handle, 1);
            progressed = true;
        }
        while let Some(tx) = b.poll_acl(&mut buffer) {
            let handle = tx.handle;
            let pb = tx.pb;
            let data = tx.data.to_vec();
            a.handle_acl_data(now, handle, pb, &data).unwrap();
            cb.completed_packets(b, now, handle, 1);
            progressed = true;
        }
        if !progressed {
            return;
        }
    }
    panic!("simulated link did not settle");
}

struct Pair {
    client: DefaultStack,
    cc: FakeController,
    server: DefaultStack,
    cs: FakeController,
    now: Instant,
    handle: ConnHandle,
}

fn connected_pair(server_records: Option<&'static [ServiceRecord]>, acl_mtu: u16) -> Pair {
    let now = Instant::from_micros(0);
    let mut cc = FakeController::default();
    let mut cs = FakeController::default();
    cc.acl_mtu = acl_mtu;
    cs.acl_mtu = acl_mtu;

    let mut client = initialized(&cc, now, None);
    let mut server = initialized(&cs, now, server_records);
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut client, &cc, now, handle, PEER_A);
    establish_link(&mut server, &cs, now, handle, PEER_B);

    client.sdp_connect(now, handle).unwrap();
    pump(&mut client, &cc, &mut server, &cs, now);
    let client_events = drain(&mut client);
    assert!(
        client_events
            .iter()
            .any(|event| matches!(event, TestEvent::Opened)),
        "SDP channel did not open: {client_events:?}"
    );
    drain(&mut server);

    Pair {
        client,
        cc,
        server,
        cs,
        now,
        handle,
    }
}

fn record_events(events: &[TestEvent]) -> Vec<(u32, Vec<AttributeView>)> {
    events
        .iter()
        .filter_map(|event| match event {
            TestEvent::Record {
                record_handle,
                attributes,
            } => Some((*record_handle, attributes.clone())),
            _ => None,
        })
        .collect()
}

#[test]
fn search_finds_a_record() {
    let mut pair = connected_pair(Some(RECORDS), 1024);
    pair.client
        .sdp_search(pair.handle, &[well_known::SERIAL_PORT], 4)
        .unwrap();
    pump(
        &mut pair.client,
        &pair.cc,
        &mut pair.server,
        &pair.cs,
        pair.now,
    );

    let events = drain(&mut pair.client);
    let records = record_events(&events);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].0, RECORD_HANDLE);
    assert!(
        records[0].1.is_empty(),
        "search responses carry no attributes"
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::Complete { total_records: 1 }))
    );
}

#[test]
fn get_attributes_returns_a_complete_record() {
    let mut pair = connected_pair(Some(RECORDS), 1024);
    pair.client
        .sdp_get_attributes(
            pair.handle,
            RECORD_HANDLE,
            &[AttributeRange::range(0x0000, 0xffff).unwrap()],
            256,
        )
        .unwrap();
    pump(
        &mut pair.client,
        &pair.cc,
        &mut pair.server,
        &pair.cs,
        pair.now,
    );

    let events = drain(&mut pair.client);
    let records = record_events(&events);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].0, RECORD_HANDLE);
    let attributes = &records[0].1;
    assert_eq!(attributes[0].0, 0x0000);
    assert_eq!(attributes[0].1, ElementType::Uint);
    assert_eq!(
        u64::from_be_bytes([
            0,
            0,
            0,
            0,
            attributes[0].2[0],
            attributes[0].2[1],
            attributes[0].2[2],
            attributes[0].2[3],
        ]),
        u64::from(RECORD_HANDLE)
    );
    assert!(
        attributes.iter().any(|(id, kind, data)| *id == 0x0100
            && *kind == ElementType::Text
            && data == b"hello")
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::Complete { total_records: 1 }))
    );
}

#[test]
fn continuation_retrieves_a_large_attribute_list() {
    let mut pair = connected_pair(Some(RECORDS), 1024);
    pair.client
        .sdp_get_attributes(
            pair.handle,
            RECORD_HANDLE,
            &[
                AttributeRange::single(0x0001),
                AttributeRange::single(0x0100),
                AttributeRange::single(0x0101),
            ],
            20,
        )
        .unwrap();
    pump(
        &mut pair.client,
        &pair.cc,
        &mut pair.server,
        &pair.cs,
        pair.now,
    );

    let events = drain(&mut pair.client);
    let records = record_events(&events);
    assert_eq!(records.len(), 1, "first partial response");
    assert!(events.iter().any(|event| matches!(event, TestEvent::More)));

    pair.client.sdp_continue(pair.handle).unwrap();
    pump(
        &mut pair.client,
        &pair.cc,
        &mut pair.server,
        &pair.cs,
        pair.now,
    );

    let events = drain(&mut pair.client);
    let records = record_events(&events);
    assert_eq!(records.len(), 1, "second partial response");
    assert_eq!(records[0].1[0].0, 0x0101);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::Complete { total_records: 1 }))
    );
}

#[test]
fn search_attributes_continues_across_records() {
    let mut pair = connected_pair(Some(RECORDS_TWO), 1024);
    pair.client
        .sdp_search_attributes(
            pair.handle,
            &[well_known::SERIAL_PORT],
            &[
                AttributeRange::single(0x0000),
                AttributeRange::single(0x0001),
                AttributeRange::single(0x0100),
            ],
            34,
        )
        .unwrap();
    pump(
        &mut pair.client,
        &pair.cc,
        &mut pair.server,
        &pair.cs,
        pair.now,
    );

    let first = drain(&mut pair.client);
    let first_records = record_events(&first);
    assert_eq!(first_records.len(), 1);
    assert!(first.iter().any(|event| matches!(event, TestEvent::More)));

    pair.client.sdp_continue(pair.handle).unwrap();
    pump(
        &mut pair.client,
        &pair.cc,
        &mut pair.server,
        &pair.cs,
        pair.now,
    );

    let second = drain(&mut pair.client);
    let second_records = record_events(&second);
    assert_eq!(second_records.len(), 1);
    assert!(
        second
            .iter()
            .any(|event| matches!(event, TestEvent::Complete { total_records: 2 }))
    );
    assert_ne!(first_records[0].0, second_records[0].0);
}

#[test]
fn request_timeout_is_reported() {
    let mut pair = connected_pair(Some(RECORDS), 1024);
    pair.client
        .sdp_search(pair.handle, &[well_known::SERIAL_PORT], 4)
        .unwrap();
    let deadline = pair.client.next_deadline().expect("SDP request deadline");
    pair.client
        .handle_timeout(deadline.wrapping_add(bt_classic_sansio::Duration::from_micros(1)));
    let events = drain(&mut pair.client);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::SdpError(SdpError::Timeout)))
    );
}

#[test]
fn malformed_request_gets_an_error_response() {
    let mut pair = connected_pair(Some(RECORDS), 1024);
    // Service Search Request with an empty parameter length.
    pair.client
        .sdp_send_raw_pdu(pair.handle, &[0x02, 0x00, 0x2a, 0x00, 0x00])
        .unwrap();
    pump(
        &mut pair.client,
        &pair.cc,
        &mut pair.server,
        &pair.cs,
        pair.now,
    );

    let events = drain(&mut pair.client);
    let raw = events
        .iter()
        .find_map(|event| match event {
            TestEvent::Raw(data) => Some(data.clone()),
            _ => None,
        })
        .expect("raw response");
    assert_eq!(raw[0], 0x01, "error response PDU");
    assert_eq!(&raw[1..3], &[0x00, 0x2a], "transaction id");
    assert_eq!(&raw[5..7], &[0x00, 0x04], "invalid PDU size");
}

#[test]
fn missing_record_reports_invalid_handle() {
    let mut pair = connected_pair(Some(RECORDS), 1024);
    pair.client
        .sdp_get_attributes(
            pair.handle,
            0xdead_beef,
            &[AttributeRange::single(0x0000)],
            64,
        )
        .unwrap();
    pump(
        &mut pair.client,
        &pair.cc,
        &mut pair.server,
        &pair.cs,
        pair.now,
    );

    let events = drain(&mut pair.client);
    assert!(events.iter().any(|event| matches!(
        event,
        TestEvent::SdpError(SdpError::InvalidServiceRecordHandle)
    )));
}

#[test]
fn invalid_server_configuration_is_reported() {
    static DUPLICATE: &[ServiceRecord] = &[
        ServiceRecord {
            handle: 0x1000,
            attributes: ATTRIBUTES,
        },
        ServiceRecord {
            handle: 0x1000,
            attributes: ATTRIBUTES,
        },
    ];
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut config = StackConfig::default();
    config.sdp.server = Some(DUPLICATE);
    let mut stack = DefaultStack::new(config);
    let events = drain(&mut stack);
    assert!(events.iter().any(|event| matches!(
        event,
        TestEvent::ConfigError(SdpError::InvalidServiceRecordHandle)
    )));
    assert_eq!(
        stack.sdp_config_error(),
        Some(SdpError::InvalidServiceRecordHandle)
    );
    stack.init(now);
    controller.run_until_ready(&mut stack, now).unwrap();
}
