//! Two-stack Serial Port Profile tests: SDP discovery, inbound acceptance,
//! credit-controlled data exchange, write readiness, security gating, and
//! teardown.

mod support;

use bt_classic_core::{
    Driver, EncryptionEnabled, Event, HostConfig, SdpConfig, SecurityRequirements, SecurityState,
    ServiceRecord, ServiceSet, sdp_services_from_records,
};
use bt_classic_rfcomm::{RfcommConfig, ServerChannel};
use bt_classic_spp::{DefaultSpp, Error as SppError, SppConfig, SppEvent, SppState, spp_record};
use bt_classic_tests::support::{
    pending::PendingL2cap,
    record::{CoreRecord, drain_core},
    spp as shared_spp,
};
use bt_core::{Duration, Instant, Role, Status};
use support::stack::{PEER_A, PEER_B, Pair};

const SERVER_CHANNEL: u8 = 3;

fn channel(raw: u8) -> ServerChannel {
    ServerChannel::new(raw).unwrap()
}
const PAYLOAD_LEN: usize = 300;

static SERVER_RECORDS: [ServiceRecord; 1] = [spp_record!(SERVER_CHANNEL)];
static SERVER_DATABASE: ServiceSet = sdp_services_from_records![SERVER_RECORDS[0]];

#[derive(Clone, Debug, PartialEq, Eq)]
enum AppEvent {
    Connected { dlci: u8, server_channel: u8 },
    Incoming { dlci: u8, server_channel: u8 },
    Data { dlci: u8, data: Vec<u8> },
    WriteReady { dlci: u8 },
    Disconnected { reason: Status },
    SecurityRequired(SecurityRequirements),
    Error(SppError),
}

impl AppEvent {
    fn from_spp(event: SppEvent<'_>) -> Self {
        match event {
            SppEvent::Connected {
                dlci,
                server_channel,
                ..
            } => Self::Connected {
                dlci,
                server_channel: server_channel.get(),
            },
            SppEvent::Incoming {
                dlci,
                server_channel,
                ..
            } => Self::Incoming {
                dlci,
                server_channel: server_channel.get(),
            },
            SppEvent::Data { dlci, data, .. } => Self::Data {
                dlci,
                data: data.to_vec(),
            },
            SppEvent::WriteReady { dlci, .. } => Self::WriteReady { dlci },
            SppEvent::Disconnected { reason, .. } => Self::Disconnected { reason },
            SppEvent::SecurityRequired { requirements, .. } => Self::SecurityRequired(requirements),
            SppEvent::Error(error) => Self::Error(error),
        }
    }
}

struct Harness {
    pair: Pair,
    client: DefaultSpp,
    server: DefaultSpp,
    client_events: Vec<AppEvent>,
    server_events: Vec<AppEvent>,
    pending_a: PendingL2cap,
    pending_b: PendingL2cap,
    accepted: bool,
}

impl Harness {
    fn new(mut client_config: SppConfig, mut server_config: SppConfig) -> Self {
        client_config.server_channel = channel(SERVER_CHANNEL);
        server_config.server_channel = channel(SERVER_CHANNEL);

        let server_stack = HostConfig {
            sdp: SdpConfig {
                services: SERVER_DATABASE,
                ..SdpConfig::default()
            },
            ..HostConfig::default()
        };
        let mut pair = Pair::with_configs(1024, HostConfig::default(), server_stack);

        let mut client = DefaultSpp::new(client_config).unwrap();
        let mut server = DefaultSpp::new(server_config).unwrap();
        client
            .register_psms(&mut pair.a, bt_classic_core::OwnerId::UNOWNED)
            .unwrap();
        server
            .register_psms(&mut pair.b, bt_classic_core::OwnerId::UNOWNED)
            .unwrap();

        let handle = pair.handle;
        let now = pair.now;
        client
            .handle_core_event(
                now,
                &Event::Connected {
                    handle,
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
                    handle,
                    addr: PEER_B,
                    role: Role::Central,
                    encryption: Default::default(),
                },
            )
            .unwrap();

        let mut harness = Self {
            pair,
            client,
            server,
            client_events: Vec::new(),
            server_events: Vec::new(),
            pending_a: PendingL2cap::default(),
            pending_b: PendingL2cap::default(),
            accepted: false,
        };
        harness.collect();
        harness
    }

    fn connect(&mut self, accept_incoming: bool) {
        let now = self.pair.now;
        self.client.connect(now, PEER_A).unwrap();
        self.server.listen(now).unwrap();

        let mut now = now;
        for _ in 0..4000 {
            self.step(now);
            if accept_incoming
                && !self.accepted
                && let Some(dlci) = self.server_events.iter().find_map(|event| match event {
                    AppEvent::Incoming { dlci, .. } => Some(*dlci),
                    _ => None,
                })
            {
                self.server.accept(now, dlci).unwrap();
                self.accepted = true;
            }
            if self.client_connected() && self.server_connected() {
                return;
            }
            now = now.wrapping_add(Duration::from_micros(1_000));
        }

        panic!(
            "SPP did not connect; client={:?} server={:?}",
            self.client_events, self.server_events
        );
    }

    fn exchange_client_to_server(&mut self) {
        let payload: Vec<u8> = (0..PAYLOAD_LEN).map(|index| index as u8).collect();
        let dlci = self.client_dlci().expect("client DLCI");
        let mut now = self.pair.now;
        let mut offset = 0;

        for _ in 0..4000 {
            while offset < payload.len() {
                let accepted = self.client.send(&payload[offset..]).unwrap();
                if accepted == 0 {
                    break;
                }
                offset += accepted;
            }
            self.step(now);
            if self.received(&self.server_events, dlci).len() >= payload.len() {
                break;
            }
            now = now.wrapping_add(Duration::from_micros(1_000));
        }

        assert_eq!(offset, payload.len(), "client did not queue the payload");
        assert_eq!(
            self.received(&self.server_events, dlci),
            payload,
            "server received different bytes"
        );
        assert!(
            self.client_events
                .iter()
                .any(|event| matches!(event, AppEvent::WriteReady { .. })),
            "client never reported write readiness"
        );
    }

    fn exchange_server_to_client(&mut self) {
        let payload: Vec<u8> = (0..PAYLOAD_LEN).map(|index| (index * 3) as u8).collect();
        let dlci = self.server_dlci().expect("server DLCI");
        let mut now = self.pair.now;
        let mut offset = 0;

        for _ in 0..4000 {
            while offset < payload.len() {
                let accepted = self.server.send(&payload[offset..]).unwrap();
                if accepted == 0 {
                    break;
                }
                offset += accepted;
            }
            self.step(now);
            if self.received(&self.client_events, dlci).len() >= payload.len() {
                break;
            }
            now = now.wrapping_add(Duration::from_micros(1_000));
        }

        assert_eq!(offset, payload.len(), "server did not queue the payload");
        assert_eq!(
            self.received(&self.client_events, dlci),
            payload,
            "client received different bytes"
        );
    }

    fn close(&mut self) {
        let now = self.pair.now;
        self.client.close(now).unwrap();

        let mut now = now;
        for _ in 0..4000 {
            self.step(now);
            if self.client_events.iter().any(is_disconnected)
                && self.server_events.iter().any(is_disconnected)
            {
                break;
            }
            now = now.wrapping_add(Duration::from_micros(1_000));
        }

        assert!(
            self.client_events.iter().any(is_disconnected),
            "client did not report the close: {:?}",
            self.client_events
        );
        assert!(
            self.server_events.iter().any(is_disconnected),
            "server did not report the close: {:?}",
            self.server_events
        );
        assert!(!self.client.is_connected());
        assert!(!self.server.is_connected());
    }

    fn step(&mut self, now: Instant) {
        self.pair.now = now;
        self.pending_a.retry(&mut self.pair.a, now).unwrap();
        self.pending_b.retry(&mut self.pair.b, now).unwrap();
        self.apply_actions();
        self.forward();
        self.pair.pump();
        self.client.handle_timeout(now);
        self.server.handle_timeout(now);
        self.collect();
    }

    fn apply_actions(&mut self) {
        let now = self.pair.now;
        while let Some(action) = self.client.poll_action() {
            shared_spp::apply_action(&mut self.pair.a, now, action, &mut self.pending_a).unwrap();
        }
        while let Some(action) = self.server.poll_action() {
            shared_spp::apply_action(&mut self.pair.b, now, action, &mut self.pending_b).unwrap();
        }
    }

    fn forward(&mut self) {
        let now = self.pair.now;
        for record in drain_core(&mut self.pair.a) {
            self.feed_client(now, &record);
        }
        for record in drain_core(&mut self.pair.b) {
            self.feed_server(now, &record);
        }
        self.collect();
    }

    fn feed_client(&mut self, now: Instant, record: &CoreRecord) {
        let event = record.event();
        if let Err(error) = self.client.handle_core_event(now, &event) {
            panic!("SPP client rejected {event:?}: {error:?}");
        }
    }

    fn feed_server(&mut self, now: Instant, record: &CoreRecord) {
        let event = record.event();
        if let Err(error) = self.server.handle_core_event(now, &event) {
            panic!("SPP server rejected {event:?}: {error:?}");
        }
    }

    fn collect(&mut self) {
        while let Some(event) = self.client.poll_event() {
            self.client_events.push(AppEvent::from_spp(event));
        }
        while let Some(event) = self.server.poll_event() {
            self.server_events.push(AppEvent::from_spp(event));
        }
    }

    fn client_connected(&self) -> bool {
        self.client.is_connected()
    }

    fn server_connected(&self) -> bool {
        self.server.is_connected()
    }

    fn client_dlci(&self) -> Option<u8> {
        self.client_events.iter().find_map(|event| match event {
            AppEvent::Connected { dlci, .. } => Some(*dlci),
            _ => None,
        })
    }

    fn server_dlci(&self) -> Option<u8> {
        self.server_events.iter().find_map(|event| match event {
            AppEvent::Connected { dlci, .. } => Some(*dlci),
            _ => None,
        })
    }

    fn received(&self, events: &[AppEvent], dlci: u8) -> Vec<u8> {
        let mut bytes = Vec::new();
        for event in events {
            if let AppEvent::Data {
                dlci: event_dlci,
                data,
            } = event
                && *event_dlci == dlci
            {
                bytes.extend_from_slice(data);
            }
        }
        bytes
    }
}

fn is_disconnected(event: &AppEvent) -> bool {
    matches!(event, AppEvent::Disconnected { .. })
}

#[test]
fn client_discovers_the_server_record_and_exchanges_data() {
    let mut harness = Harness::new(
        SppConfig::default(),
        SppConfig::server(channel(SERVER_CHANNEL)),
    );
    harness.connect(false);

    assert!(harness.client_events.iter().any(|event| matches!(
        event,
        AppEvent::Connected {
            server_channel: SERVER_CHANNEL,
            ..
        }
    )));
    assert!(harness.server_events.iter().any(|event| matches!(
        event,
        AppEvent::Connected {
            server_channel: SERVER_CHANNEL,
            ..
        }
    )));

    harness.exchange_client_to_server();
    harness.exchange_server_to_client();
    harness.close();
}

/// The harness defers sends in an unbounded test queue. This test hands over to
/// the bounded queue of the library, which is what an application runs.
#[test]
fn a_long_write_arrives_in_order_through_the_library_driver() {
    let mut harness = Harness::new(
        SppConfig::default(),
        SppConfig::server(channel(SERVER_CHANNEL)),
    );
    harness.connect(false);
    let dlci = harness.client_dlci().unwrap();
    let payload: Vec<u8> = (0..5000u32).map(|index| (index / 7) as u8).collect();
    let mut offset = 0;
    let (mut client, mut server) = (Driver::new(), Driver::new());
    let owner = bt_classic_core::OwnerId::UNOWNED;
    for _ in 0..4000 {
        harness.pair.now = harness.pair.now.wrapping_add(Duration::from_millis(1));
        let now = harness.pair.now;
        harness.forward();
        offset += harness.client.send(&payload[offset..]).unwrap();
        client
            .service(&mut harness.client, &mut harness.pair.a, owner, now)
            .unwrap();
        server
            .service(&mut harness.server, &mut harness.pair.b, owner, now)
            .unwrap();
        harness.pair.pump();
    }
    assert_eq!(offset, payload.len());
    assert_eq!(harness.received(&harness.server_events, dlci), payload);
}

#[test]
fn a_server_with_manual_acceptance_reports_and_accepts_the_channel() {
    let server_config = SppConfig {
        rfcomm: RfcommConfig {
            auto_accept: false,
            ..RfcommConfig::default()
        },
        ..SppConfig::server(channel(SERVER_CHANNEL))
    };
    let mut harness = Harness::new(SppConfig::default(), server_config);
    harness.connect(true);

    assert!(
        harness
            .server_events
            .iter()
            .any(|event| matches!(event, AppEvent::Incoming { .. })),
        "manual server did not report the inbound channel: {:?}",
        harness.server_events
    );

    harness.exchange_client_to_server();
    harness.close();
}

#[test]
fn security_gates_discovery_and_connection() {
    let client_config = SppConfig::default().with_security(Some(SecurityRequirements {
        authentication: true,
        encryption: true,
        ..SecurityRequirements::NONE
    }));
    let mut harness = Harness::new(client_config, SppConfig::server(channel(SERVER_CHANNEL)));

    let now = harness.pair.now;
    harness.client.connect(now, PEER_A).unwrap();
    harness.server.listen(now).unwrap();
    harness.step(now);

    assert_eq!(harness.client.state(), SppState::WaitingForSecurity);
    assert!(
        harness
            .client_events
            .iter()
            .any(|event| matches!(event, AppEvent::SecurityRequired(requirements) if requirements.authentication && requirements.encryption)),
        "client did not request the configured security: {:?}",
        harness.client_events
    );

    let handle = harness.pair.handle;
    let now = harness.pair.now;
    harness
        .client
        .handle_core_event(
            now,
            &Event::EncryptionChanged {
                handle,
                status: Status::SUCCESS,
                encryption: EncryptionEnabled::OnAesCcm,
                key_size: Some(16),
                security: SecurityState {
                    authenticated: true,
                    encryption: EncryptionEnabled::OnAesCcm,
                    key_size: 16,
                    ..SecurityState::NONE
                },
            },
        )
        .unwrap();

    let mut now = now;
    for _ in 0..4000 {
        harness.step(now);
        if harness.client_connected() && harness.server_connected() {
            break;
        }
        now = now.wrapping_add(Duration::from_micros(1_000));
    }

    assert!(
        harness.client_connected() && harness.server_connected(),
        "connection did not start after security was satisfied; client={:?} server={:?}",
        harness.client_events,
        harness.server_events
    );
    harness.exchange_client_to_server();
}

#[test]
fn direct_channel_connection_skips_sdp() {
    let mut harness = Harness::new(
        SppConfig::default(),
        SppConfig::server(channel(SERVER_CHANNEL)),
    );
    let now = harness.pair.now;
    harness
        .client
        .connect_channel(now, PEER_A, channel(SERVER_CHANNEL))
        .unwrap();
    harness.server.listen(now).unwrap();

    let mut now = now;
    for _ in 0..4000 {
        harness.step(now);
        if harness.client_connected() && harness.server_connected() {
            break;
        }
        now = now.wrapping_add(Duration::from_micros(1_000));
    }

    assert!(
        harness.client_connected() && harness.server_connected(),
        "direct connection did not open; client={:?} server={:?}",
        harness.client_events,
        harness.server_events
    );
    harness.exchange_client_to_server();
}

#[test]
fn link_loss_closes_the_serial_port() {
    let mut harness = Harness::new(
        SppConfig::default(),
        SppConfig::server(channel(SERVER_CHANNEL)),
    );
    harness.connect(false);

    let now = harness.pair.now;
    harness.pair.ca.disconnection_complete(
        &mut harness.pair.a,
        now,
        Status::SUCCESS,
        harness.pair.handle,
        Status::REMOTE_USER_TERMINATED_CONNECTION,
    );
    harness.step(now);

    assert!(
        harness.client_events.iter().any(is_disconnected),
        "client did not report the lost link: {:?}",
        harness.client_events
    );
    assert_eq!(harness.client.state(), SppState::Idle);
}

#[test]
fn the_default_record_advertises_rfcomm_and_the_spp_version() {
    assert_eq!(SERVER_RECORDS[0].handle, bt_classic_spp::SERIAL_PORT_HANDLE);
    let channel = bt_classic_rfcomm::sdp::server_channel_from_record(&SERVER_RECORDS[0]);
    assert_eq!(channel, Some(ServerChannel::new(SERVER_CHANNEL).unwrap()));
    assert!(
        SERVER_RECORDS[0]
            .service_class_ids()
            .any(|uuid| uuid.matches(bt_classic_spp::SPP_PROFILE))
    );
}

#[test]
fn server_channels_are_validated_at_the_type_boundary() {
    assert_eq!(ServerChannel::new(0), None);
    assert_eq!(ServerChannel::new(31), None);
    assert!(ServerChannel::new(1).is_some());
    assert!(ServerChannel::new(30).is_some());
}
