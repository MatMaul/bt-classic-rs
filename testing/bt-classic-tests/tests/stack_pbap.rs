//! Two-stack Phonebook Access Profile integration tests.
//!
//! The client discovers the peer's PSE record over SDP, opens the OBEX
//! channel, navigates folders, queries the phonebook size, pulls a phonebook,
//! pulls a vCard listing, fetches one vCard, looks up a number, and tears the
//! session down. The server answers from an in-memory phonebook store.

mod support;

use bt_classic_core::{
    Event as CoreEvent, HostConfig, PsmPolicy, SdpConfig, SecurityRequirements, sdp_services,
};
use bt_classic_obex::{ObexAction, ObexConfig, ObexOperation, ResponseCode, RfcommObexAction};
use bt_classic_pbap::{
    ApplicationParameters, ClientEvent, ClientState, Error, Listing, ObjectType, PbapClient,
    PbapConfig, PbapL2capServer, PbapRequest, Phonebook, PropertyMask, Repository, SearchProperty,
    ServerEvent, sdp::PSE_SERVICE,
};
use bt_core::{Instant, Role, Status};
use support::action_queue::ActionQueue;
use support::stack::{PEER_A, PEER_B, Pair};

type TestClient = PbapClient<1024, 512, 16, 16, 8>;
type TestServer = PbapL2capServer<1024, 512, 16, 16, 8>;

const PSM: u16 = 0x1001;
const PHONEBOOK_SIZE: u16 = 2;

const PHONEBOOK: &[u8] = b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Alice\r\nTEL:12345\r\nEND:VCARD\r\n\
BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Bob\r\nTEL:67890\r\nEND:VCARD\r\n";

const LISTING: &[u8] = b"<?xml version=\"1.0\"?>\r\n\
<!DOCTYPE vcard-listing SYSTEM \"vcard-listing.dtd\">\r\n\
<vCard-listing version=\"1.0\">\r\n\
<card handle = \"1.vcf\" name = \"Alice\"/>\r\n\
<card handle = \"2.vcf\" name = \"Bob\"/>\r\n\
</vCard-listing>";

const VCARD: &[u8] = b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Alice\r\nTEL:12345\r\nEND:VCARD\r\n";

#[derive(Clone, Debug, PartialEq, Eq)]
enum ClientApp {
    Connected,
    Data(ObjectType, Vec<u8>, bool),
    Complete(Option<ObjectType>, ResponseCode),
    Size(Option<ObjectType>, Option<u16>),
    Disconnected(Status),
    SecurityRequired,
    Error(Error),
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
enum ServerApp {
    Connected,
    Request(PbapRequest),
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
    client_phonebook: Vec<u8>,
    client_listing: Vec<u8>,
    client_vcard: Vec<u8>,
    now: Instant,
}

impl Harness {
    fn new() -> Self {
        let now = Instant::from_micros(0);
        let server_stack = HostConfig {
            sdp: SdpConfig {
                services: sdp_services![PSE_SERVICE],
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

        let client = TestClient::new(PbapConfig {
            obex: ObexConfig::default(),
            security: Some(SecurityRequirements::NONE),
            ..PbapConfig::DEFAULT
        })
        .unwrap();
        let server = TestServer::new(PbapConfig {
            obex: ObexConfig::default(),
            security: Some(SecurityRequirements::NONE),
            ..PbapConfig::DEFAULT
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
            client_phonebook: Vec::new(),
            client_listing: Vec::new(),
            client_vcard: Vec::new(),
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
                    if let Some(parameters) = parameters {
                        self.client_events
                            .push(ClientApp::Size(object, parameters.phonebook_size));
                    } else {
                        self.client_events.push(ClientApp::Complete(object, code));
                    }
                }
                ClientEvent::Data {
                    object, data, end, ..
                } => {
                    let target = match object {
                        ObjectType::Phonebook => &mut self.client_phonebook,
                        ObjectType::VCardListing => &mut self.client_listing,
                        ObjectType::VCard => &mut self.client_vcard,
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

        let mut pending = Vec::new();
        while let Some(event) = self.server.poll_event() {
            progress = true;
            pending.push(match event {
                ServerEvent::Connected { .. } => ServerApp::Connected,
                ServerEvent::Request { request, .. } => ServerApp::Request(request),
                ServerEvent::Data { .. } => continue,
                ServerEvent::Complete { response, .. } => ServerApp::Complete(response),
                ServerEvent::Disconnected { reason, .. } => ServerApp::Disconnected(reason),
                ServerEvent::SecurityRequired { .. } => ServerApp::SecurityRequired,
                ServerEvent::Error(error) => ServerApp::Error(error),
            });
        }

        for event in &pending {
            if let ServerApp::Request(request) = event {
                self.answer_request(*request);
            }
        }
        self.server_events.extend(pending);
        progress
    }

    fn answer_request(&mut self, request: PbapRequest) {
        match request.operation {
            ObexOperation::Get { .. } => {}
            ObexOperation::SetPath { .. } | ObexOperation::Abort => {
                let _ = self.server.respond_error(self.now, ResponseCode::Success);
                return;
            }
            ObexOperation::Put { .. } => {
                let _ = self
                    .server
                    .respond_error(self.now, ResponseCode::MethodNotAllowed);
                return;
            }
            _ => {
                let _ = self
                    .server
                    .respond_error(self.now, ResponseCode::NotImplemented);
                return;
            }
        }

        if request.is_size_request() {
            let object = request.object_type.unwrap_or(ObjectType::Phonebook);
            self.server
                .respond_size(self.now, object, PHONEBOOK_SIZE)
                .unwrap();
            return;
        }

        match request.object_type {
            Some(ObjectType::Phonebook) => {
                self.server
                    .respond_phonebook(
                        self.now,
                        ResponseCode::Success,
                        PHONEBOOK.len() as u32,
                        PHONEBOOK,
                        true,
                    )
                    .unwrap();
            }
            Some(ObjectType::VCardListing) => {
                let parameters = ApplicationParameters {
                    phonebook_size: Some(PHONEBOOK_SIZE),
                    ..ApplicationParameters::new()
                };
                self.server
                    .respond_listing(
                        self.now,
                        ResponseCode::Success,
                        LISTING.len() as u32,
                        &parameters,
                        LISTING,
                        true,
                    )
                    .unwrap();
            }
            Some(ObjectType::VCard) => {
                self.server
                    .respond_vcard(
                        self.now,
                        ResponseCode::Success,
                        VCARD.len() as u32,
                        VCARD,
                        true,
                    )
                    .unwrap();
            }
            None => {
                let _ = self
                    .server
                    .respond_error(self.now, ResponseCode::NotImplemented);
            }
        }
    }

    fn client_has(&self, event: ClientApp) -> bool {
        self.client_events.contains(&event)
    }

    fn requests(&self) -> impl Iterator<Item = &PbapRequest> {
        self.server_events.iter().filter_map(|event| match event {
            ServerApp::Request(request) => Some(request),
            _ => None,
        })
    }
}

#[test]
fn client_navigates_and_pulls_phonebook_listing_and_vcard() {
    let mut harness = Harness::new();
    harness.start();

    assert!(harness.client.is_connected());
    assert!(harness.server.is_connected());
    assert!(harness.client_has(ClientApp::Connected));
    assert!(harness.server_events.contains(&ServerApp::Connected));

    harness
        .client
        .set_folder(harness.now, b"/telecom/pb")
        .unwrap();
    harness.settle();
    let set_paths = harness
        .requests()
        .filter(|request| matches!(request.operation, ObexOperation::SetPath { .. }))
        .count();
    assert_eq!(set_paths, 3, "root, telecom, and pb SETPATH requests");
    assert_eq!(harness.client.state(), ClientState::Connected);
    assert!(harness.client_has(ClientApp::Complete(None, ResponseCode::Success)));

    harness
        .client
        .get_phonebook_size(harness.now, b"/telecom/pb.vcf")
        .unwrap();
    harness.settle();
    assert!(harness.client_has(ClientApp::Size(
        Some(ObjectType::Phonebook),
        Some(PHONEBOOK_SIZE)
    )));

    let parameters = ApplicationParameters {
        max_list_count: Some(10),
        property_selector: Some(PropertyMask::from_bits(
            PropertyMask::FN.bits() | PropertyMask::TEL.bits(),
        )),
        format: Some(bt_classic_pbap::VCardFormat::VCard30),
        ..ApplicationParameters::new()
    };
    harness
        .client
        .pull_phonebook(harness.now, b"/telecom/pb.vcf", &parameters)
        .unwrap();
    harness.settle();
    assert_eq!(harness.client_phonebook, PHONEBOOK);
    assert!(harness.client_has(ClientApp::Complete(
        Some(ObjectType::Phonebook),
        ResponseCode::Success
    )));
    let request = harness
        .requests()
        .filter(|request| request.object_type == Some(ObjectType::Phonebook))
        .last()
        .expect("phonebook request");
    assert_eq!(request.parameters.max_list_count, Some(10));
    assert_eq!(
        request.parameters.property_selector,
        Some(PropertyMask::from_bits(
            PropertyMask::FN.bits() | PropertyMask::TEL.bits()
        ))
    );

    harness
        .client
        .pull_vcard_listing(harness.now, None, &ApplicationParameters::new())
        .unwrap();
    harness.settle();
    let cards: Vec<_> = Listing::new(&harness.client_listing).cards().collect();
    assert_eq!(cards.len(), 2);
    assert_eq!(cards[0].handle(), b"1.vcf");
    assert_eq!(cards[0].name(), b"Alice");
    assert_eq!(cards[1].handle(), b"2.vcf");
    assert_eq!(cards[1].name(), b"Bob");
    assert!(harness.client_has(ClientApp::Complete(
        Some(ObjectType::VCardListing),
        ResponseCode::Success
    )));

    harness
        .client
        .pull_vcard(harness.now, b"1.vcf", &ApplicationParameters::new())
        .unwrap();
    harness.settle();
    assert_eq!(harness.client_vcard, VCARD);
    assert!(harness.client_has(ClientApp::Complete(
        Some(ObjectType::VCard),
        ResponseCode::Success
    )));

    harness
        .client
        .lookup_by_number(harness.now, b"12345", &ApplicationParameters::new())
        .unwrap();
    harness.settle();
    let lookup = harness
        .requests()
        .filter(|request| request.object_type == Some(ObjectType::VCardListing))
        .last()
        .expect("number lookup listing request");
    assert_eq!(
        lookup.parameters.search_property,
        Some(SearchProperty::Number)
    );
    assert_eq!(lookup.parameters.search_value.unwrap().as_slice(), b"12345");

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
fn phonebook_helpers_build_the_standard_paths() {
    let mut path = [0u8; bt_classic_pbap::MAX_PATH];
    assert_eq!(
        Phonebook::Phonebook
            .path(Repository::Telecom, &mut path)
            .unwrap(),
        b"/telecom/pb.vcf"
    );
    assert_eq!(
        Phonebook::IncomingCalls
            .folder_path(Repository::Sim1, &mut path)
            .unwrap(),
        b"/sim1/telecom/ich"
    );
    assert_eq!(
        Phonebook::Phonebook
            .path(Repository::Sim1, &mut path)
            .unwrap(),
        b"/sim1/telecom/pb.vcf"
    );
    assert_eq!(
        Phonebook::Favorite
            .path(Repository::Telecom, &mut path)
            .unwrap(),
        b"/telecom/fav.vcf"
    );
}

#[test]
fn sdp_record_is_advertised_by_the_server() {
    assert_eq!(bt_classic_pbap::sdp::PSE_HANDLE, 0x0008_0000);
    assert_eq!(bt_classic_pbap::sdp::PSM, PSM);
}
