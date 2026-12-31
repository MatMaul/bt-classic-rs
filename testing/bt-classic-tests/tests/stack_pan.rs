//! Two-stack Personal Area Networking tests: SDP discovery, role validation,
//! the BNEP setup handshake, Ethernet frame exchange, filter enforcement, and
//! compressed-header resolution.

mod support;

use bt_classic_core::{Event, HostConfig, SdpConfig, ServiceSet, sdp_services};
use bt_classic_pan::{
    EthernetFrame, FilterResponse, MacAddr, NET_PROTOCOL_ARP, NET_PROTOCOL_IPV4, NetTypeRange, Pan,
    PanConfig, PanEvent, PanRole, SetupResponse, sdp::NAP_SERVICE,
};
use bt_core::{ConnHandle, Instant, Role, Status};
use support::action_queue::ActionQueue;
use support::stack::{PEER_A, PEER_B, Pair};

type TestPan = Pan<2, 512, 16, 16, 8, 8>;

const CLIENT_MAC: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
const SERVER_MAC: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
const THIRD_MAC: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x03]);

#[derive(Clone, Debug, PartialEq, Eq)]
enum AppEvent {
    Connected(PanRole),
    Frame {
        destination: MacAddr,
        source: MacAddr,
        protocol: u16,
        payload: Vec<u8>,
    },
    FilterChanged,
    FilterResponse {
        multicast: bool,
        code: FilterResponse,
    },
    SetupFailed(SetupResponse),
    Disconnected(Status),
    SecurityRequired,
    Error(bt_classic_pan::Error),
}

impl AppEvent {
    fn from_pan(event: PanEvent<'_>) -> Self {
        match event {
            PanEvent::Connected { peer_role, .. } => Self::Connected(peer_role),
            PanEvent::Frame { frame, .. } => Self::Frame {
                destination: frame.destination,
                source: frame.source,
                protocol: frame.protocol,
                payload: frame.payload.to_vec(),
            },
            PanEvent::FilterChanged { .. } => Self::FilterChanged,
            PanEvent::FilterResponse {
                multicast, code, ..
            } => Self::FilterResponse { multicast, code },
            PanEvent::SetupFailed { code, .. } => Self::SetupFailed(code),
            PanEvent::Disconnected { reason, .. } => Self::Disconnected(reason),
            PanEvent::SecurityRequired { .. } => Self::SecurityRequired,
            PanEvent::Error(error) => Self::Error(error),
        }
    }
}

struct Harness {
    pair: Pair,
    client: TestPan,
    server: TestPan,
    client_actions: ActionQueue,
    server_actions: ActionQueue,
    client_events: Vec<AppEvent>,
    server_events: Vec<AppEvent>,
    now: Instant,
}

impl Harness {
    fn new(server_record: ServiceSet) -> Self {
        let now = Instant::from_micros(0);
        let server_stack = HostConfig {
            sdp: SdpConfig {
                services: server_record,
                ..SdpConfig::default()
            },
            ..HostConfig::default()
        };
        let mut pair = Pair::with_configs(1024, HostConfig::default(), server_stack);

        let client = TestPan::new(PanConfig {
            role: PanRole::Panu,
            peer_role: PanRole::Nap,
            security: Some(bt_classic_core::SecurityRequirements::NONE),
            ..PanConfig::default()
        })
        .unwrap();
        let server = TestPan::new(PanConfig {
            role: PanRole::Nap,
            security: Some(bt_classic_core::SecurityRequirements::NONE),
            ..PanConfig::default()
        })
        .unwrap();

        client
            .register_psms(&mut pair.a, bt_classic_core::OwnerId::UNOWNED)
            .unwrap();
        server
            .register_psms(&mut pair.b, bt_classic_core::OwnerId::UNOWNED)
            .unwrap();

        let mut harness = Self {
            pair,
            client,
            server,
            client_actions: ActionQueue::default(),
            server_actions: ActionQueue::default(),
            client_events: Vec::new(),
            server_events: Vec::new(),
            now,
        };
        harness.feed_ready();
        harness.feed_connected();
        harness
    }

    fn handle(&self) -> bt_core::ConnHandle {
        self.pair.handle
    }

    fn feed_ready(&mut self) {
        self.client
            .handle_core_event(
                self.now,
                &Event::Ready {
                    bd_addr: PEER_B,
                    acl_mtu: 1024,
                },
            )
            .unwrap();
        self.server
            .handle_core_event(
                self.now,
                &Event::Ready {
                    bd_addr: PEER_A,
                    acl_mtu: 1024,
                },
            )
            .unwrap();
    }

    fn feed_connected(&mut self) {
        self.client
            .handle_core_event(
                self.now,
                &Event::Connected {
                    handle: self.pair.handle,
                    addr: PEER_A,
                    role: Role::Central,
                    encryption: Default::default(),
                },
            )
            .unwrap();
        self.server
            .handle_core_event(
                self.now,
                &Event::Connected {
                    handle: self.pair.handle,
                    addr: PEER_B,
                    role: Role::Peripheral,
                    encryption: Default::default(),
                },
            )
            .unwrap();
    }

    fn connect(&mut self) {
        self.client.connect(self.now, self.pair.handle).unwrap();
        self.server.listen(self.now).unwrap();
        self.settle();
        assert!(
            self.client.is_connected(self.pair.handle),
            "client did not connect: {:?}",
            self.client_events
        );
        assert!(
            self.server.is_connected(self.pair.handle),
            "server did not connect: {:?}",
            self.server_events
        );
    }

    /// Drops the link and connects the same two devices again as `handle`.
    fn reconnect(&mut self, handle: ConnHandle) {
        self.pair.disconnect();
        self.settle();
        self.pair.reconnect(handle);
        self.feed_connected();
    }

    fn settle(&mut self) {
        for _ in 0..4096 {
            let mut progress = false;
            progress |= self.client_actions.flush(&mut self.pair.a, "client");
            progress |= self.service_client_actions();
            progress |= self.server_actions.flush(&mut self.pair.b, "server");
            progress |= self.service_server_actions();
            self.pair.pump();
            progress |= self.service_client_core();
            progress |= self.service_server_core();
            if !progress {
                break;
            }
        }
    }

    fn service_client_actions(&mut self) -> bool {
        self.client_actions
            .retry_connects(&mut self.pair.a, self.now);
        let mut progress = false;
        while let Some(action) = self.client.poll_action() {
            self.client_actions
                .apply(&mut self.pair.a, self.now, action);
            progress = true;
        }
        progress
    }

    fn service_server_actions(&mut self) -> bool {
        self.server_actions
            .retry_connects(&mut self.pair.b, self.now);
        let mut progress = false;
        while let Some(action) = self.server.poll_action() {
            self.server_actions
                .apply(&mut self.pair.b, self.now, action);
            progress = true;
        }
        progress
    }

    fn service_client_core(&mut self) -> bool {
        let mut progress = false;
        while let Some(event) = self.pair.a.poll_event() {
            progress = true;
            self.client
                .handle_core_event(self.now, &event)
                .unwrap_or_else(|error| panic!("client rejected event: {error:?}"));
        }
        while let Some(event) = self.client.poll_event() {
            progress = true;
            self.client_events.push(AppEvent::from_pan(event));
        }
        progress
    }

    fn service_server_core(&mut self) -> bool {
        let mut progress = false;
        while let Some(event) = self.pair.b.poll_event() {
            progress = true;
            self.server
                .handle_core_event(self.now, &event)
                .unwrap_or_else(|error| panic!("server rejected event: {error:?}"));
        }
        while let Some(event) = self.server.poll_event() {
            progress = true;
            self.server_events.push(AppEvent::from_pan(event));
        }
        progress
    }

    fn client_send(&mut self, protocol: u16, payload: &[u8]) -> Result<(), bt_classic_pan::Error> {
        self.client.send(
            self.now,
            self.pair.handle,
            EthernetFrame {
                destination: SERVER_MAC,
                source: CLIENT_MAC,
                protocol,
                payload,
            },
        )?;
        self.settle();
        Ok(())
    }

    fn server_send(&mut self, protocol: u16, payload: &[u8]) -> Result<(), bt_classic_pan::Error> {
        self.server.send(
            self.now,
            self.pair.handle,
            EthernetFrame {
                destination: CLIENT_MAC,
                source: SERVER_MAC,
                protocol,
                payload,
            },
        )?;
        self.settle();
        Ok(())
    }

    fn last_frame(events: &[AppEvent]) -> Option<&AppEvent> {
        events
            .iter()
            .rev()
            .find(|event| matches!(event, AppEvent::Frame { .. }))
    }
}

#[test]
fn links_without_pan_do_not_use_up_the_link_table() {
    let mut harness = Harness::new(sdp_services![NAP_SERVICE]);
    // More links than PAN can track at once, none of them used for PAN.
    for raw in [2, 3, 4] {
        harness.reconnect(ConnHandle::new(raw).unwrap());
    }
    harness.connect();
    harness
        .client_send(NET_PROTOCOL_IPV4, &[0x45, 0x00])
        .unwrap();
    assert!(Harness::last_frame(&harness.server_events).is_some());
}

#[test]
fn panu_discovers_nap_and_exchanges_frames() {
    let mut harness = Harness::new(sdp_services![NAP_SERVICE]);
    harness.connect();

    assert!(
        harness
            .client_events
            .iter()
            .any(|event| matches!(event, AppEvent::Connected(PanRole::Nap)))
    );
    assert!(
        harness
            .server_events
            .iter()
            .any(|event| matches!(event, AppEvent::Connected(PanRole::Panu)))
    );
    assert_eq!(
        harness.client.peer_role(harness.handle()),
        Some(PanRole::Nap)
    );
    assert_eq!(
        harness.server.peer_role(harness.handle()),
        Some(PanRole::Panu)
    );
    assert_eq!(
        harness
            .client
            .record(harness.handle())
            .map(|info| info.role),
        Some(PanRole::Nap)
    );

    let client_payload = b"hello from the PAN user";
    harness
        .client_send(NET_PROTOCOL_IPV4, client_payload)
        .unwrap();
    let frame = Harness::last_frame(&harness.server_events).expect("server frame");
    match frame {
        AppEvent::Frame {
            destination,
            source,
            protocol,
            payload,
        } => {
            assert_eq!(*destination, SERVER_MAC);
            assert_eq!(*source, CLIENT_MAC);
            assert_eq!(*protocol, NET_PROTOCOL_IPV4);
            assert_eq!(payload.as_slice(), client_payload);
        }
        _ => unreachable!(),
    }

    let server_payload = b"hello from the NAP";
    harness
        .server_send(NET_PROTOCOL_IPV4, server_payload)
        .unwrap();
    let frame = Harness::last_frame(&harness.client_events).expect("client frame");
    match frame {
        AppEvent::Frame {
            destination,
            source,
            protocol,
            payload,
        } => {
            assert_eq!(*destination, CLIENT_MAC);
            assert_eq!(*source, SERVER_MAC);
            assert_eq!(*protocol, NET_PROTOCOL_IPV4);
            assert_eq!(payload.as_slice(), server_payload);
        }
        _ => unreachable!(),
    }
}

#[test]
fn peer_network_type_filters_are_enforced() {
    let mut harness = Harness::new(sdp_services![NAP_SERVICE]);
    harness.connect();
    harness.server_events.clear();
    harness.client_events.clear();

    let ranges = [NetTypeRange {
        start: NET_PROTOCOL_IPV4,
        end: NET_PROTOCOL_IPV4,
    }];
    harness
        .server
        .set_net_type_filter(harness.now, harness.handle(), &ranges)
        .unwrap();
    harness.settle();

    assert_eq!(
        harness.client.peer_net_type_filters(harness.handle()),
        Some(ranges.as_slice())
    );
    assert!(
        harness
            .client_events
            .iter()
            .any(|event| matches!(event, AppEvent::FilterChanged))
    );
    assert!(
        harness.server_events.iter().any(|event| matches!(
            event,
            AppEvent::FilterResponse {
                multicast: false,
                code: FilterResponse::Success
            }
        )),
        "server did not receive a filter response: {:?}",
        harness.server_events
    );

    assert_eq!(
        harness.client_send(NET_PROTOCOL_ARP, b"filtered"),
        Err(bt_classic_pan::Error::Filtered)
    );
    harness.client_send(NET_PROTOCOL_IPV4, b"allowed").unwrap();
    let AppEvent::Frame { payload, .. } =
        Harness::last_frame(&harness.server_events).expect("allowed frame")
    else {
        unreachable!()
    };
    assert_eq!(payload.as_slice(), b"allowed");
}

#[test]
fn compressed_frames_resolve_the_link_addresses() {
    let mut harness = Harness::new(sdp_services![NAP_SERVICE]);
    harness.connect();

    harness.server_send(NET_PROTOCOL_IPV4, b"general").unwrap();
    harness.client_events.clear();

    let channel = harness
        .server
        .channel_id(harness.handle())
        .expect("server channel");
    let mut packet = Vec::new();
    packet.push(0x03); // Compressed Ethernet, source address only.
    packet.extend_from_slice(THIRD_MAC.as_bytes());
    packet.extend_from_slice(&NET_PROTOCOL_IPV4.to_be_bytes());
    packet.extend_from_slice(b"compressed");
    harness.pair.b.l2cap_send(channel, &packet).unwrap();
    harness.pair.pump();
    harness.service_client_core();

    let AppEvent::Frame {
        destination,
        source,
        protocol,
        payload,
    } = Harness::last_frame(&harness.client_events).expect("compressed frame")
    else {
        unreachable!()
    };
    // The omitted destination is the client's local BD_ADDR, not an address
    // remembered from the previous frame.
    assert_eq!(*destination, mac(PEER_B));
    assert_eq!(*source, THIRD_MAC);
    assert_eq!(*protocol, NET_PROTOCOL_IPV4);
    assert_eq!(payload.as_slice(), b"compressed");
}

fn mac(addr: bt_core::BdAddr) -> MacAddr {
    let octets = addr.octets();
    MacAddr::new([
        octets[5], octets[4], octets[3], octets[2], octets[1], octets[0],
    ])
}

#[test]
fn an_acceptor_that_is_not_listening_rejects_the_channel() {
    let now = Instant::from_micros(0);
    let server_stack = HostConfig {
        sdp: SdpConfig {
            services: sdp_services![NAP_SERVICE],
            ..SdpConfig::default()
        },
        ..HostConfig::default()
    };
    let mut pair = Pair::with_configs(1024, HostConfig::default(), server_stack);

    let mut client = TestPan::new(PanConfig {
        role: PanRole::Panu,
        peer_role: PanRole::Nap,
        security: Some(bt_classic_core::SecurityRequirements::NONE),
        ..PanConfig::default()
    })
    .unwrap();
    let mut server = TestPan::new(PanConfig {
        role: PanRole::Nap,
        security: Some(bt_classic_core::SecurityRequirements::NONE),
        ..PanConfig::default()
    })
    .unwrap();
    client
        .register_psms(&mut pair.a, bt_classic_core::OwnerId::UNOWNED)
        .unwrap();
    server
        .register_psms(&mut pair.b, bt_classic_core::OwnerId::UNOWNED)
        .unwrap();
    client
        .handle_core_event(
            now,
            &Event::Connected {
                handle: pair.handle,
                addr: PEER_A,
                role: Role::Central,
                encryption: Default::default(),
            },
        )
        .unwrap();
    server
        .handle_core_event(
            now,
            &Event::Connected {
                handle: pair.handle,
                addr: PEER_B,
                role: Role::Peripheral,
                encryption: Default::default(),
            },
        )
        .unwrap();

    // Deliberately skip `server.listen`.
    client.connect(now, pair.handle).unwrap();

    let mut client_actions = ActionQueue::default();
    let mut server_actions = ActionQueue::default();
    for _ in 0..512 {
        while let Some(action) = client.poll_action() {
            client_actions.apply(&mut pair.a, now, action);
        }
        client_actions.flush(&mut pair.a, "client");
        while let Some(action) = server.poll_action() {
            server_actions.apply(&mut pair.b, now, action);
        }
        server_actions.flush(&mut pair.b, "server");
        pair.pump();
        while let Some(event) = pair.a.poll_event() {
            client.handle_core_event(now, &event).unwrap();
        }
        while let Some(event) = pair.b.poll_event() {
            server.handle_core_event(now, &event).unwrap();
        }
    }

    assert!(!server.is_connected(pair.handle));
    assert!(!client.is_connected(pair.handle));
}
