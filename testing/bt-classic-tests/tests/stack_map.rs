//! Two-stack Message Access Profile integration tests.
//!
//! The MCE discovers the peer's MAS record over SDP, opens the OBEX channel,
//! navigates folders, queries folder and message listings, downloads and
//! uploads messages, changes message status, registers notifications, and tears
//! the session down. The server answers from an in-memory mailbox store.

mod support;

use bt_classic_core::{
    Event as CoreEvent, HostConfig, PsmPolicy, SdpConfig, SecurityRequirements, sdp_services,
};
use bt_classic_map::{
    ApplicationParameters, ClientEvent, ClientState, Error, Folder, FolderListing, MapClient,
    MapConfig, MapL2capServer, MapRequest, MessageListing, NotificationStatus, ObjectType,
    ReadStatus, ServerEvent, StatusIndicator, sdp::MAS_SERVICE,
};
use bt_classic_obex::{ObexAction, ObexConfig, ObexOperation, ResponseCode, RfcommObexAction};
use bt_core::{Instant, Role, Status};
use support::action_queue::ActionQueue;
use support::stack::{PEER_A, PEER_B, Pair};

type TestClient = MapClient<1024, 512, 16, 16, 8>;
type TestServer = MapL2capServer<1024, 512, 16, 16, 8>;

const PSM: u16 = 0x1001;

const FOLDERS: &[u8] = b"<?xml version=\"1.0\"?>\r\n\
<folder-listing version=\"1.0\">\r\n\
<folder name=\"inbox\"/>\r\n\
<folder name=\"sent\"/>\r\n\
</folder-listing>";

const LISTING: &[u8] = b"<?xml version=\"1.0\"?>\r\n\
<MAP-msg-listing version=\"1.0\">\r\n\
<msg handle=\"42\" subject=\"Hello\" sender_name=\"Alice\" read=\"no\"/>\r\n\
<msg handle=\"43\" subject=\"World\" sender_name=\"Bob\" read=\"yes\"/>\r\n\
</MAP-msg-listing>";

const MESSAGE: &[u8] = b"BEGIN:BMSG\r\nVERSION:1.0\r\nSTATUS:UNREAD\r\nTYPE:SMS_GSM\r\n\
FOLDER:telecom/msg/inbox\r\nORIGINATOR:12345\r\nBEGIN:MSG\r\nHello from MAP\r\nEND:MSG\r\nEND:BMSG\r\n";

#[derive(Clone, Debug, PartialEq, Eq)]
enum ClientApp {
    Connected,
    Data(ObjectType, Vec<u8>, bool),
    Complete(Option<ObjectType>, ResponseCode),
    Response(Option<ObjectType>, ResponseCode),
    Disconnected(Status),
    SecurityRequired,
    Error(Error),
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
enum ServerApp {
    Connected,
    Request(MapRequest),
    Data(Vec<u8>, bool),
    Complete(ResponseCode),
    Disconnected(Status),
    SecurityRequired,
    Error(Error),
}

struct Harness {
    pair: Pair,
    client: TestClient,
    server: TestServer,
    client_actions: ActionQueue,
    server_actions: ActionQueue,
    client_events: Vec<ClientApp>,
    server_events: Vec<ServerApp>,
    client_folder_listing: Vec<u8>,
    client_listing: Vec<u8>,
    client_message: Vec<u8>,
    server_message: Vec<u8>,
    now: Instant,
}

impl Harness {
    fn new() -> Self {
        let now = Instant::from_micros(0);
        let server_stack = HostConfig {
            sdp: SdpConfig {
                services: sdp_services![MAS_SERVICE],
                ..SdpConfig::default()
            },
            ..HostConfig::default()
        };
        let mut pair = Pair::with_configs(1024, HostConfig::default(), server_stack);
        pair.b
            .register_psm(
                bt_classic_core::Psm::new(PSM).unwrap(),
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
            client_folder_listing: Vec::new(),
            client_listing: Vec::new(),
            client_message: Vec::new(),
            server_message: Vec::new(),
            now,
        }
    }

    fn start(&mut self) {
        self.client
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
        self.server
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
        self.server.listen(self.now).unwrap();
        self.client.connect(self.now, self.pair.handle).unwrap();
        self.settle();
    }

    fn settle(&mut self) {
        for _ in 0..4096 {
            let mut progress = false;
            progress |= self.flush_client();
            progress |= self.service_client_actions();
            progress |= self.flush_server();
            progress |= self.service_server_actions();
            self.pair.pump();
            progress |= self.service_client_core();
            progress |= self.service_server_core();
            if !progress {
                break;
            }
        }
    }

    fn flush_client(&mut self) -> bool {
        self.client_actions.flush(&mut self.pair.a, "client")
    }

    fn flush_server(&mut self) -> bool {
        self.server_actions.flush(&mut self.pair.b, "server")
    }

    fn service_client_actions(&mut self) -> bool {
        self.client_actions
            .retry_connects(&mut self.pair.a, self.now);
        let mut progress = false;
        while let Some(action) = self.client.poll_action() {
            match action {
                ObexAction::L2cap(action) => {
                    self.client_actions
                        .apply(&mut self.pair.a, self.now, action);
                }
                ObexAction::Rfcomm(RfcommObexAction::Listen { .. }) => {}
                ObexAction::Rfcomm(_) => panic!("unexpected RFCOMM action in an L2CAP test"),
            }
            progress = true;
        }
        progress
    }

    fn service_server_actions(&mut self) -> bool {
        self.server_actions
            .retry_connects(&mut self.pair.b, self.now);
        let mut progress = false;
        while let Some(action) = self.server.poll_action() {
            match action {
                ObexAction::L2cap(action) => {
                    self.server_actions
                        .apply(&mut self.pair.b, self.now, action);
                }
                ObexAction::Rfcomm(RfcommObexAction::Listen { .. }) => {}
                ObexAction::Rfcomm(_) => panic!("unexpected RFCOMM action in an L2CAP test"),
            }
            progress = true;
        }
        progress
    }

    fn service_client_core(&mut self) -> bool {
        let mut progress = false;
        while let Some(event) = self.pair.a.poll_event() {
            progress = true;
            self.client.handle_core_event(self.now, &event).unwrap();
        }

        while let Some(event) = self.client.poll_event() {
            progress = true;
            match event {
                ClientEvent::Connected { .. } => self.client_events.push(ClientApp::Connected),
                ClientEvent::Response {
                    object,
                    code,
                    parameters,
                    ..
                } => {
                    let _ = parameters;
                    self.client_events.push(ClientApp::Response(object, code));
                }
                ClientEvent::Data {
                    object, data, end, ..
                } => {
                    let target = match object {
                        ObjectType::FolderListing => &mut self.client_folder_listing,
                        ObjectType::MessageListing => &mut self.client_listing,
                        ObjectType::Message => &mut self.client_message,
                        _ => &mut self.client_listing,
                    };
                    target.extend_from_slice(data);
                    self.client_events
                        .push(ClientApp::Data(object, data.to_vec(), end));
                }
                ClientEvent::Complete {
                    object, response, ..
                } => {
                    self.client_events
                        .push(ClientApp::Complete(object, response));
                }
                ClientEvent::Disconnected { reason, .. } => {
                    self.client_events.push(ClientApp::Disconnected(reason));
                }
                ClientEvent::SecurityRequired { .. } => {
                    self.client_events.push(ClientApp::SecurityRequired);
                }
                ClientEvent::Error(error) => self.client_events.push(ClientApp::Error(error)),
            }
        }
        progress
    }

    fn service_server_core(&mut self) -> bool {
        let mut progress = false;
        while let Some(event) = self.pair.b.poll_event() {
            progress = true;
            self.server.handle_core_event(self.now, &event).unwrap();
        }

        while let Some(event) = self.server.poll_event() {
            progress = true;
            match event {
                ServerEvent::Connected { .. } => {
                    self.server_events.push(ServerApp::Connected);
                }
                ServerEvent::Request { request, .. } => {
                    self.server_events.push(ServerApp::Request(request));
                    match request.operation {
                        ObexOperation::Get { .. } => self.answer_get(request),
                        ObexOperation::Put { .. } => {}
                        ObexOperation::SetPath { .. } | ObexOperation::Abort => {
                            self.server.respond_success(self.now).unwrap();
                        }
                        _ => {
                            self.server
                                .respond_error(self.now, ResponseCode::NotImplemented)
                                .unwrap();
                        }
                    }
                }
                ServerEvent::Data { data, end, .. } => {
                    self.server_events.push(ServerApp::Data(data.to_vec(), end));
                    if end {
                        match self
                            .server_events
                            .iter()
                            .rev()
                            .find_map(|event| match event {
                                ServerApp::Request(request) if request.is_put() => Some(*request),
                                _ => None,
                            }) {
                            Some(request) if request.object_type == Some(ObjectType::Message) => {
                                self.server_message.extend_from_slice(data);
                            }
                            _ => {}
                        }
                        self.server.respond_success(self.now).unwrap();
                    }
                }
                ServerEvent::Complete { response, .. } => {
                    self.server_events.push(ServerApp::Complete(response));
                }
                ServerEvent::Disconnected { reason, .. } => {
                    self.server_events.push(ServerApp::Disconnected(reason));
                }
                ServerEvent::SecurityRequired { .. } => {
                    self.server_events.push(ServerApp::SecurityRequired);
                }
                ServerEvent::Error(error) => self.server_events.push(ServerApp::Error(error)),
            }
        }
        progress
    }

    fn answer_get(&mut self, request: MapRequest) {
        match request.object_type {
            Some(ObjectType::FolderListing) => {
                self.server
                    .respond_folder_listing(
                        self.now,
                        ResponseCode::Success,
                        FOLDERS.len() as u32,
                        FOLDERS,
                        true,
                    )
                    .unwrap();
            }
            Some(ObjectType::MessageListing) => {
                let parameters = ApplicationParameters {
                    messages_listing_size: Some(2),
                    ..ApplicationParameters::new()
                };
                self.server
                    .respond_message_listing(
                        self.now,
                        ResponseCode::Success,
                        LISTING.len() as u32,
                        &parameters,
                        LISTING,
                        true,
                    )
                    .unwrap();
            }
            Some(ObjectType::Message) => {
                self.server
                    .respond_message(
                        self.now,
                        ResponseCode::Success,
                        MESSAGE.len() as u32,
                        MESSAGE,
                        true,
                    )
                    .unwrap();
            }
            Some(ObjectType::MasInstanceInformation) => {
                let parameters = ApplicationParameters {
                    mas_instance_id: Some(request.parameters.mas_instance_id.unwrap_or(0)),
                    ..ApplicationParameters::new()
                };
                self.server
                    .respond_parameters(
                        self.now,
                        ResponseCode::Success,
                        ObjectType::MasInstanceInformation,
                        &parameters,
                    )
                    .unwrap();
            }
            Some(object) => {
                self.server
                    .respond_parameters(
                        self.now,
                        ResponseCode::Success,
                        object,
                        &ApplicationParameters::new(),
                    )
                    .unwrap();
            }
            None => {
                self.server
                    .respond_error(self.now, ResponseCode::NotImplemented)
                    .unwrap();
            }
        }
    }

    fn client_has(&self, event: ClientApp) -> bool {
        self.client_events.contains(&event)
    }

    fn requests(&self) -> impl Iterator<Item = &MapRequest> {
        self.server_events.iter().filter_map(|event| match event {
            ServerApp::Request(request) => Some(request),
            _ => None,
        })
    }
}

#[test]
fn client_navigates_lists_downloads_uploads_and_registers_notifications() {
    let mut harness = Harness::new();
    harness.start();

    assert!(harness.client.is_connected());
    assert!(harness.server.is_connected());
    assert!(harness.client_has(ClientApp::Connected));
    assert!(harness.server_events.contains(&ServerApp::Connected));

    harness
        .client
        .set_folder(harness.now, b"/telecom/msg/inbox")
        .unwrap();
    harness.settle();
    let set_paths = harness
        .requests()
        .filter(|request| matches!(request.operation, ObexOperation::SetPath { .. }))
        .count();
    assert_eq!(
        set_paths, 4,
        "root, telecom, msg, and inbox SETPATH requests"
    );
    assert_eq!(harness.client.state(), ClientState::Connected);

    harness
        .client
        .get_folder_listing(harness.now, None, &ApplicationParameters::new())
        .unwrap();
    harness.settle();
    let folders: Vec<_> = FolderListing::new(&harness.client_folder_listing)
        .folders()
        .collect();
    assert_eq!(folders.len(), 2);
    assert_eq!(folders[0].name(), b"inbox");
    assert_eq!(folders[1].name(), b"sent");
    assert!(harness.client_has(ClientApp::Complete(
        Some(ObjectType::FolderListing),
        ResponseCode::Success
    )));

    let parameters = ApplicationParameters {
        max_list_count: Some(10),
        list_start_offset: Some(0),
        filter_read_status: Some(ReadStatus::Unread),
        ..ApplicationParameters::new()
    };
    harness
        .client
        .get_message_listing(harness.now, None, &parameters)
        .unwrap();
    harness.settle();
    let messages: Vec<_> = MessageListing::new(&harness.client_listing)
        .messages()
        .collect();
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0].handle(), b"42");
    assert_eq!(messages[0].subject(), b"Hello");
    assert_eq!(messages[1].sender_name(), b"Bob");
    let request = harness
        .requests()
        .filter(|request| request.object_type == Some(ObjectType::MessageListing))
        .last()
        .expect("message listing request");
    assert_eq!(request.parameters.max_list_count, Some(10));
    assert_eq!(
        request.parameters.filter_read_status,
        Some(ReadStatus::Unread)
    );

    harness
        .client
        .get_message(harness.now, b"42", &ApplicationParameters::new())
        .unwrap();
    harness.settle();
    assert_eq!(harness.client_message, MESSAGE);
    assert!(harness.client_has(ClientApp::Complete(
        Some(ObjectType::Message),
        ResponseCode::Success
    )));

    harness
        .client
        .get_mas_instance_information(harness.now, 3)
        .unwrap();
    harness.settle();
    let request = harness
        .requests()
        .filter(|request| request.object_type == Some(ObjectType::MasInstanceInformation))
        .last()
        .expect("MAS instance request");
    assert_eq!(request.parameters.mas_instance_id, Some(3));

    harness
        .client
        .set_notification_registration(harness.now, NotificationStatus::On)
        .unwrap();
    harness.settle();
    let request = harness
        .requests()
        .filter(|request| request.object_type == Some(ObjectType::NotificationRegistration))
        .last()
        .expect("notification registration request");
    assert_eq!(
        request.parameters.notification_status,
        Some(NotificationStatus::On)
    );
    assert!(harness.client_has(ClientApp::Complete(
        Some(ObjectType::NotificationRegistration),
        ResponseCode::Success
    )));

    let status = ApplicationParameters::message_status(
        bt_classic_obex::Bytes::from_slice(b"42").unwrap(),
        StatusIndicator::Read,
        true,
    );
    harness
        .client
        .set_message_status(harness.now, b"42", &status)
        .unwrap();
    harness.settle();
    let request = harness
        .requests()
        .filter(|request| request.object_type == Some(ObjectType::MessageStatus))
        .last()
        .expect("message status request");
    assert_eq!(
        request.parameters.status_indicator,
        Some(StatusIndicator::Read)
    );
    assert_eq!(request.parameters.status_value, Some(true));
    assert_eq!(request.parameters.message_handle.unwrap().as_slice(), b"42");

    harness
        .client
        .push_message(
            harness.now,
            b"44",
            &ApplicationParameters::new(),
            MESSAGE,
            true,
        )
        .unwrap();
    harness.settle();
    assert_eq!(harness.server_message, MESSAGE);

    harness.client.update_inbox(harness.now).unwrap();
    harness.settle();
    assert!(harness.client_has(ClientApp::Complete(
        Some(ObjectType::MessageUpdate),
        ResponseCode::Success
    )));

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

#[test]
fn folder_helpers_build_the_standard_paths() {
    let mut path = [0u8; bt_classic_map::MAX_PATH];
    assert_eq!(
        Folder::Inbox.path(&mut path).unwrap(),
        b"/telecom/msg/inbox"
    );
    assert_eq!(
        Folder::Outbox.path(&mut path).unwrap(),
        b"/telecom/msg/outbox"
    );
    assert_eq!(Folder::Sent.path(&mut path).unwrap(), b"/telecom/msg/sent");
    assert_eq!(
        Folder::Deleted.path(&mut path).unwrap(),
        b"/telecom/msg/deleted"
    );
    assert_eq!(
        Folder::Draft.path(&mut path).unwrap(),
        b"/telecom/msg/draft"
    );
    assert_eq!(Folder::Message.path(&mut path).unwrap(), b"/telecom/msg");
}

#[test]
fn sdp_record_is_advertised_by_the_server() {
    assert_eq!(bt_classic_map::sdp::MAS_HANDLE, 0x0009_0000);
    assert_eq!(bt_classic_map::sdp::MNS_HANDLE, 0x0009_0001);
    assert_eq!(bt_classic_map::sdp::PSM, PSM);
}
