//! Two-stack MAP Message Notification Service integration tests.
//!
//! The MSE discovers the MCE's MNS record, opens the MNS OBEX connection, and
//! sends an event report. The MCE parses the report and acknowledges it.

mod support;

use bt_classic_core::{
    Event as CoreEvent, HostConfig, PsmPolicy, SdpConfig, SecurityRequirements, sdp_services,
};
use bt_classic_map::{
    EventReport, EventType, MapConfig, MapNotificationClient, MapNotificationL2capServer,
    MapRequest, NotificationClientEvent, NotificationServerEvent, ObjectType, sdp::MNS_SERVICE,
};
use bt_classic_obex::{ObexAction, ObexConfig, ResponseCode, RfcommObexAction};
use bt_core::{Instant, Role, Status};
use support::action_queue::ActionQueue;
use support::stack::{PEER_A, PEER_B, Pair};

type TestClient = MapNotificationClient<1024, 512, 16, 16, 8>;
type TestServer = MapNotificationL2capServer<1024, 512, 16, 16, 8>;

const MNS_PSM: u16 = 0x1003;

const EVENT: &[u8] = b"<?xml version=\"1.0\"?>\r\n\
<MAP-event-report version=\"1.0\">\r\n\
<event type=\"NewMessage\" handle=\"42\" folder=\"telecom/msg/inbox\" subject=\"Hello\"/>\r\n\
</MAP-event-report>";

#[derive(Clone, Debug, PartialEq, Eq)]
enum ClientApp {
    Connected,
    Response(ResponseCode),
    Complete(ResponseCode),
    Disconnected(Status),
    Error(bt_classic_map::Error),
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
enum ServerApp {
    Connected,
    Request(MapRequest),
    Data(Vec<u8>, bool),
    Complete(ResponseCode),
    Disconnected(Status),
    Error(bt_classic_map::Error),
}

struct Harness {
    pair: Pair,
    client: TestClient,
    server: TestServer,
    client_actions: ActionQueue,
    server_actions: ActionQueue,
    client_events: Vec<ClientApp>,
    server_events: Vec<ServerApp>,
    report: Vec<u8>,
    now: Instant,
}

impl Harness {
    fn new() -> Self {
        let now = Instant::from_micros(0);
        let server_stack = HostConfig {
            sdp: SdpConfig {
                services: sdp_services![MNS_SERVICE],
                ..SdpConfig::default()
            },
            ..HostConfig::default()
        };
        let mut pair = Pair::with_configs(1024, server_stack, HostConfig::default());
        pair.a
            .register_psm(
                bt_classic_core::Psm::new(MNS_PSM).unwrap(),
                PsmPolicy::manual(1024),
            )
            .unwrap();

        let client = TestClient::new(MapConfig {
            obex: ObexConfig::default(),
            security: Some(SecurityRequirements::NONE),
            ..MapConfig::DEFAULT
        })
        .unwrap();
        let server = TestServer::new(MapConfig {
            obex: ObexConfig::default(),
            security: Some(SecurityRequirements::NONE),
            ..MapConfig::DEFAULT
        })
        .unwrap();

        Self {
            pair,
            client,
            server,
            client_actions: ActionQueue::default(),
            server_actions: ActionQueue::default(),
            client_events: Vec::new(),
            server_events: Vec::new(),
            report: Vec::new(),
            now,
        }
    }

    fn start(&mut self) {
        self.client
            .handle_core_event(
                self.now,
                &CoreEvent::Connected {
                    handle: self.pair.handle,
                    addr: PEER_B,
                    role: Role::Central,
                    encryption: Default::default(),
                },
            )
            .unwrap();
        self.server
            .handle_core_event(
                self.now,
                &CoreEvent::Connected {
                    handle: self.pair.handle,
                    addr: PEER_A,
                    role: Role::Central,
                    encryption: Default::default(),
                },
            )
            .unwrap();
        self.server.listen(self.now).unwrap();
        self.client.connect(self.now, self.pair.handle).unwrap();
        self.settle();
    }

    fn settle(&mut self) {
        for _ in 0..4096 {
            let mut progress = false;
            progress |= self.client_actions.flush(&mut self.pair.b, "client");
            self.client_actions
                .retry_connects(&mut self.pair.b, self.now);
            while let Some(action) = self.client.poll_action() {
                match action {
                    ObexAction::L2cap(action) => {
                        self.client_actions
                            .apply(&mut self.pair.b, self.now, action);
                    }
                    ObexAction::Rfcomm(RfcommObexAction::Listen { .. }) => {}
                    ObexAction::Rfcomm(_) => panic!("unexpected RFCOMM action"),
                }
                progress = true;
            }

            progress |= self.server_actions.flush(&mut self.pair.a, "server");
            self.server_actions
                .retry_connects(&mut self.pair.a, self.now);
            while let Some(action) = self.server.poll_action() {
                match action {
                    ObexAction::L2cap(action) => {
                        self.server_actions
                            .apply(&mut self.pair.a, self.now, action);
                    }
                    ObexAction::Rfcomm(RfcommObexAction::Listen { .. }) => {}
                    ObexAction::Rfcomm(_) => panic!("unexpected RFCOMM action"),
                }
                progress = true;
            }

            self.pair.pump();

            while let Some(event) = self.pair.b.poll_event() {
                progress = true;
                self.client.handle_core_event(self.now, &event).unwrap();
            }
            while let Some(event) = self.client.poll_event() {
                progress = true;
                self.client_events.push(match event {
                    NotificationClientEvent::Connected { .. } => ClientApp::Connected,
                    NotificationClientEvent::Response { code, .. } => ClientApp::Response(code),
                    NotificationClientEvent::Complete { response, .. } => {
                        ClientApp::Complete(response)
                    }
                    NotificationClientEvent::Disconnected { reason, .. } => {
                        ClientApp::Disconnected(reason)
                    }
                    NotificationClientEvent::Error(error) => ClientApp::Error(error),
                    NotificationClientEvent::Data { .. }
                    | NotificationClientEvent::SecurityRequired { .. } => continue,
                });
            }

            while let Some(event) = self.pair.a.poll_event() {
                progress = true;
                self.server.handle_core_event(self.now, &event).unwrap();
            }
            while let Some(event) = self.server.poll_event() {
                progress = true;
                match event {
                    NotificationServerEvent::Connected { .. } => {
                        self.server_events.push(ServerApp::Connected);
                    }
                    NotificationServerEvent::Request { request, .. } => {
                        self.server_events.push(ServerApp::Request(request));
                    }
                    NotificationServerEvent::Data { data, end, .. } => {
                        self.report.extend_from_slice(data);
                        self.server_events.push(ServerApp::Data(data.to_vec(), end));
                        if end {
                            self.server
                                .respond_event_report(self.now, ResponseCode::Success)
                                .unwrap();
                        }
                    }
                    NotificationServerEvent::Complete { response, .. } => {
                        self.server_events.push(ServerApp::Complete(response));
                    }
                    NotificationServerEvent::Disconnected { reason, .. } => {
                        self.server_events.push(ServerApp::Disconnected(reason));
                    }
                    NotificationServerEvent::Error(error) => {
                        self.server_events.push(ServerApp::Error(error));
                    }
                    NotificationServerEvent::SecurityRequired { .. } => continue,
                }
            }

            if !progress {
                break;
            }
        }
    }

    fn requests(&self) -> impl Iterator<Item = &MapRequest> {
        self.server_events.iter().filter_map(|event| match event {
            ServerApp::Request(request) => Some(request),
            _ => None,
        })
    }
}

#[test]
fn mse_sends_an_event_report_to_the_mce_mns() {
    let mut harness = Harness::new();
    harness.start();

    assert!(harness.client.is_connected());
    assert!(harness.server.is_connected());
    assert!(harness.client_events.contains(&ClientApp::Connected));
    assert!(harness.server_events.contains(&ServerApp::Connected));

    harness
        .client
        .send_event(harness.now, 1, EVENT, true)
        .unwrap();
    harness.settle();

    let request = harness
        .requests()
        .find(|request| request.object_type == Some(ObjectType::EventReport))
        .expect("event report request");
    assert_eq!(request.parameters.mas_instance_id, Some(1));

    let report = EventReport::new(&harness.report).event().unwrap();
    assert_eq!(report.kind(), Some(EventType::NewMessage));
    assert_eq!(report.handle(), b"42");
    assert_eq!(report.folder(), b"telecom/msg/inbox");
    assert_eq!(report.subject(), b"Hello");

    assert!(
        harness
            .client_events
            .contains(&ClientApp::Complete(ResponseCode::Success))
    );
    harness.client.disconnect(harness.now).unwrap();
    harness.settle();
    assert!(
        harness
            .client_events
            .iter()
            .any(|event| matches!(event, ClientApp::Disconnected(_)))
    );
    assert!(
        harness
            .server_events
            .iter()
            .any(|event| matches!(event, ServerApp::Disconnected(_)))
    );
}
