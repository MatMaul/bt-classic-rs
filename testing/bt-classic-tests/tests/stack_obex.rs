//! Two-stack OBEX/GOEP and BIP Image Pull integration tests.
//!
//! The client discovers the peer's BIP Imaging Responder over SDP, opens the
//! OBEX channel, and fetches image properties, a chunked image, and a linked
//! thumbnail. The tests cover single-response mode, normal `GET` continuation,
//! malformed headers, security gating, and teardown.

mod support;

use std::collections::VecDeque;

use bt_classic_core::{
    ChannelId, ConnHandle, Event as CoreEvent, Instant, PsmPolicy, SdpConfig, SecurityRequirements,
    StackConfig, Status,
};
use bt_classic_obex::{
    BipClient, BipClientEvent, BipObjectType, BipRequest, BipServer, BipServerEvent, Error,
    ImageHandle, ImageProperties, ObexAction, ObexConfig, ObexInput, ObexOperation, ResponseCode,
    sdp::{self, IMAGING_RESPONDER_RECORD},
};
use support::stack::{PEER_A, PEER_B, Pair};

type TestClient = BipClient<1024, 512, 16, 16, 8>;
type TestServer = BipServer<1024, 512, 16, 16, 8>;

const PSM: u16 = 0x1001;
const CHUNK: usize = 256;
const IMAGE_SIZE: usize = 700;
const THUMBNAIL: &[u8] = b"\xff\xd8linked-thumbnail\xff\xd9";
const PROPERTIES: &[u8] = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<image-properties version=\"1.0\">\n<handle>1234567</handle>\n<name>cover.jpg</name>\n<format>JPEG</format>\n<size>700</size>\n<width>300</width>\n<height>300</height>\n<bits-per-pixel>24</bits-per-pixel>\n<encoding>JPEG</encoding>\n</image-properties>";

#[derive(Clone, Debug, PartialEq, Eq)]
enum ClientApp {
    Connected,
    Data(BipObjectType, Vec<u8>, bool),
    Complete(BipObjectType, ResponseCode),
    Disconnected(Status),
    SecurityRequired,
    Error(Error),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ServerApp {
    Connected,
    Request(BipRequest),
    Continue(BipObjectType),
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
    client_pending: VecDeque<(ChannelId, Vec<u8>)>,
    server_pending: VecDeque<(ChannelId, Vec<u8>)>,
    client_connect_retry: VecDeque<(ConnHandle, u16, bt_classic_core::L2capChannelParams)>,
    server_connect_retry: VecDeque<(ConnHandle, u16, bt_classic_core::L2capChannelParams)>,
    client_events: Vec<ClientApp>,
    server_events: Vec<ServerApp>,
    client_properties: Vec<u8>,
    client_image: Vec<u8>,
    client_thumbnail: Vec<u8>,
    image: Vec<u8>,
    image_offset: usize,
    server_srm: bool,
    now: Instant,
}

impl Harness {
    fn new(client_srm: bool, server_srm: bool) -> Self {
        let now = Instant::from_micros(0);
        let server_stack = StackConfig {
            sdp: SdpConfig {
                server: Some(IMAGING_RESPONDER_RECORD),
                ..SdpConfig::default()
            },
            ..StackConfig::default()
        };
        let mut pair = Pair::with_configs(1024, StackConfig::default(), server_stack);
        pair.b.register_psm(PSM, PsmPolicy::manual(1024)).unwrap();

        let client = TestClient::new(ObexConfig {
            security: Some(SecurityRequirements::NONE),
            srm: client_srm,
            ..ObexConfig::default()
        })
        .unwrap();
        let server = TestServer::new(ObexConfig {
            security: Some(SecurityRequirements::NONE),
            srm: server_srm,
            ..ObexConfig::default()
        })
        .unwrap();

        let image = (0..IMAGE_SIZE).map(|index| (index % 251) as u8).collect();

        Self {
            pair,
            client,
            server,
            client_pending: VecDeque::new(),
            server_pending: VecDeque::new(),
            client_connect_retry: VecDeque::new(),
            server_connect_retry: VecDeque::new(),
            client_events: Vec::new(),
            server_events: Vec::new(),
            client_properties: Vec::new(),
            client_image: Vec::new(),
            client_thumbnail: Vec::new(),
            image,
            image_offset: 0,
            server_srm,
            now,
        }
    }

    fn handle(&self) -> ConnHandle {
        self.pair.handle
    }

    fn start(&mut self) {
        self.client
            .handle_core_event(
                self.now,
                ObexInput::Connected {
                    handle: self.pair.handle,
                    addr: PEER_A,
                },
            )
            .unwrap();
        self.server
            .handle_core_event(
                self.now,
                ObexInput::Connected {
                    handle: self.pair.handle,
                    addr: PEER_B,
                },
            )
            .unwrap();
        self.server.listen(self.now).unwrap();
        self.client.connect(self.now, self.pair.handle).unwrap();
        self.settle();
    }

    fn start_direct(&mut self) {
        self.client
            .handle_core_event(
                self.now,
                ObexInput::Connected {
                    handle: self.pair.handle,
                    addr: PEER_A,
                },
            )
            .unwrap();
        self.server
            .handle_core_event(
                self.now,
                ObexInput::Connected {
                    handle: self.pair.handle,
                    addr: PEER_B,
                },
            )
            .unwrap();
        self.server.listen(self.now).unwrap();
        self.client
            .connect_direct(self.now, self.pair.handle, PSM)
            .unwrap();
        self.settle();
    }

    fn settle(&mut self) {
        for _ in 0..2048 {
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
        let mut progress = false;
        while let Some((cid, data)) = self.client_pending.front().cloned() {
            match self.pair.a.l2cap_send(cid, &data) {
                Ok(()) => {
                    self.client_pending.pop_front();
                    progress = true;
                }
                Err(bt_classic_core::Error::WouldBlock) => break,
                Err(bt_classic_core::Error::NotFound) => {
                    self.client_pending.pop_front();
                    progress = true;
                }
                Err(error) => panic!("client l2cap_send failed: {error:?}"),
            }
        }
        progress
    }

    fn flush_server(&mut self) -> bool {
        let mut progress = false;
        while let Some((cid, data)) = self.server_pending.front().cloned() {
            match self.pair.b.l2cap_send(cid, &data) {
                Ok(()) => {
                    self.server_pending.pop_front();
                    progress = true;
                }
                Err(bt_classic_core::Error::WouldBlock) => break,
                Err(bt_classic_core::Error::NotFound) => {
                    self.server_pending.pop_front();
                    progress = true;
                }
                Err(error) => panic!("server l2cap_send failed: {error:?}"),
            }
        }
        progress
    }

    fn service_client_actions(&mut self) -> bool {
        let mut progress = false;
        let now = self.now;
        self.client_connect_retry.retain(|(handle, psm, params)| {
            matches!(
                self.pair
                    .a
                    .l2cap_connect_with_params(now, *handle, *psm, *params),
                Err(bt_classic_core::Error::WouldBlock)
            )
        });
        while let Some(action) = self.client.poll_action() {
            progress = true;
            match action {
                ObexAction::SdpConnect { handle } => {
                    self.pair.a.sdp_connect(self.now, handle).unwrap();
                }
                ObexAction::SdpSearch {
                    handle,
                    pattern,
                    attributes,
                    max_bytes,
                } => {
                    self.pair
                        .a
                        .sdp_search_attributes(handle, pattern, attributes, max_bytes)
                        .unwrap();
                }
                ObexAction::SdpContinue { handle } => {
                    self.pair.a.sdp_continue(handle).unwrap();
                }
                ObexAction::SdpDisconnect { handle } => {
                    let _ = self.pair.a.sdp_disconnect(handle);
                }
                ObexAction::L2capConnect {
                    handle,
                    psm,
                    params,
                } => {
                    if self
                        .pair
                        .a
                        .l2cap_connect_with_params(self.now, handle, psm, params)
                        == Err(bt_classic_core::Error::WouldBlock)
                    {
                        self.client_connect_retry.push_back((handle, psm, params));
                    }
                }
                ObexAction::L2capAccept { cid, params } => {
                    self.pair.a.l2cap_accept_with_params(cid, params).unwrap();
                }
                ObexAction::L2capReject { cid, result } => {
                    self.pair.a.l2cap_reject(cid, result).unwrap();
                }
                ObexAction::L2capSend { cid, data } => {
                    self.client_pending.push_back((cid, data.to_vec()));
                }
                ObexAction::L2capDisconnect { cid } => {
                    let _ = self.pair.a.l2cap_disconnect(cid);
                }
            }
        }
        progress
    }

    fn service_server_actions(&mut self) -> bool {
        let mut progress = false;
        let now = self.now;
        self.server_connect_retry.retain(|(handle, psm, params)| {
            matches!(
                self.pair
                    .b
                    .l2cap_connect_with_params(now, *handle, *psm, *params),
                Err(bt_classic_core::Error::WouldBlock)
            )
        });
        while let Some(action) = self.server.poll_action() {
            progress = true;
            match action {
                ObexAction::SdpConnect { handle } => {
                    self.pair.b.sdp_connect(self.now, handle).unwrap();
                }
                ObexAction::SdpSearch {
                    handle,
                    pattern,
                    attributes,
                    max_bytes,
                } => {
                    self.pair
                        .b
                        .sdp_search_attributes(handle, pattern, attributes, max_bytes)
                        .unwrap();
                }
                ObexAction::SdpContinue { handle } => {
                    self.pair.b.sdp_continue(handle).unwrap();
                }
                ObexAction::SdpDisconnect { handle } => {
                    let _ = self.pair.b.sdp_disconnect(handle);
                }
                ObexAction::L2capConnect {
                    handle,
                    psm,
                    params,
                } => {
                    if self
                        .pair
                        .b
                        .l2cap_connect_with_params(self.now, handle, psm, params)
                        == Err(bt_classic_core::Error::WouldBlock)
                    {
                        self.server_connect_retry.push_back((handle, psm, params));
                    }
                }
                ObexAction::L2capAccept { cid, params } => {
                    self.pair.b.l2cap_accept_with_params(cid, params).unwrap();
                }
                ObexAction::L2capReject { cid, result } => {
                    self.pair.b.l2cap_reject(cid, result).unwrap();
                }
                ObexAction::L2capSend { cid, data } => {
                    self.server_pending.push_back((cid, data.to_vec()));
                }
                ObexAction::L2capDisconnect { cid } => {
                    let _ = self.pair.b.l2cap_disconnect(cid);
                }
            }
        }
        progress
    }

    fn service_client_core(&mut self) -> bool {
        let mut progress = false;
        while let Some(event) = self.pair.a.poll_event() {
            progress = true;
            match event {
                CoreEvent::L2capChannelOpened {
                    handle,
                    cid,
                    psm,
                    mtu,
                    direction,
                } => {
                    self.client
                        .handle_core_event(
                            self.now,
                            ObexInput::L2capChannelOpened {
                                handle,
                                cid,
                                psm,
                                mtu,
                                direction,
                            },
                        )
                        .unwrap();
                }
                CoreEvent::L2capData { handle, cid, data } => {
                    self.client
                        .handle_core_event(self.now, ObexInput::L2capData { handle, cid, data })
                        .unwrap();
                }
                CoreEvent::L2capChannelClosed {
                    handle,
                    cid,
                    reason,
                } => {
                    self.client
                        .handle_core_event(
                            self.now,
                            ObexInput::L2capChannelClosed {
                                handle,
                                cid,
                                reason,
                            },
                        )
                        .unwrap();
                }
                CoreEvent::Disconnected { handle, reason, .. } => {
                    self.client
                        .handle_core_event(self.now, ObexInput::Disconnected { handle, reason })
                        .unwrap();
                }
                CoreEvent::SecurityRequired {
                    handle,
                    requirements,
                    ..
                } => {
                    self.client
                        .handle_core_event(
                            self.now,
                            ObexInput::SecurityRequired {
                                handle,
                                requirements,
                            },
                        )
                        .unwrap();
                }
                CoreEvent::SdpServiceRecord {
                    handle,
                    record_handle,
                    attributes,
                } => {
                    self.client
                        .handle_core_event(
                            self.now,
                            ObexInput::SdpServiceRecord {
                                handle,
                                record_handle,
                                attributes,
                            },
                        )
                        .unwrap();
                }
                CoreEvent::SdpComplete {
                    handle,
                    total_records,
                } => {
                    self.client
                        .handle_core_event(
                            self.now,
                            ObexInput::SdpComplete {
                                handle,
                                total_records,
                            },
                        )
                        .unwrap();
                }
                CoreEvent::SdpMore { handle } => {
                    self.client
                        .handle_core_event(self.now, ObexInput::SdpMore { handle })
                        .unwrap();
                }
                CoreEvent::SdpError { handle, error } => {
                    self.client
                        .handle_core_event(self.now, ObexInput::SdpError { handle, error })
                        .unwrap();
                }
                _ => {}
            }
        }

        while let Some(event) = self.client.poll_event() {
            progress = true;
            match event {
                BipClientEvent::Connected { .. } => self.client_events.push(ClientApp::Connected),
                BipClientEvent::Data {
                    object, data, end, ..
                } => {
                    let target = match object {
                        BipObjectType::ImageProperties => &mut self.client_properties,
                        BipObjectType::Image => &mut self.client_image,
                        BipObjectType::LinkedThumbnail => &mut self.client_thumbnail,
                    };
                    target.extend_from_slice(data);
                    self.client_events
                        .push(ClientApp::Data(object, data.to_vec(), end));
                }
                BipClientEvent::Complete {
                    object, response, ..
                } => {
                    self.client_events
                        .push(ClientApp::Complete(object, response));
                }
                BipClientEvent::Disconnected { reason, .. } => {
                    self.client_events.push(ClientApp::Disconnected(reason));
                }
                BipClientEvent::SecurityRequired { .. } => {
                    self.client_events.push(ClientApp::SecurityRequired);
                }
                BipClientEvent::Error(error) => {
                    self.client_events.push(ClientApp::Error(error));
                }
                BipClientEvent::Response { .. } => {}
            }
        }
        progress
    }

    fn service_server_core(&mut self) -> bool {
        let mut progress = false;
        while let Some(event) = self.pair.b.poll_event() {
            progress = true;
            match event {
                CoreEvent::L2capChannelRequest { handle, cid, psm } => {
                    self.server
                        .handle_core_event(
                            self.now,
                            ObexInput::L2capChannelRequest { handle, cid, psm },
                        )
                        .unwrap();
                }
                CoreEvent::L2capChannelOpened {
                    handle,
                    cid,
                    psm,
                    mtu,
                    direction,
                } => {
                    self.server
                        .handle_core_event(
                            self.now,
                            ObexInput::L2capChannelOpened {
                                handle,
                                cid,
                                psm,
                                mtu,
                                direction,
                            },
                        )
                        .unwrap();
                }
                CoreEvent::L2capData { handle, cid, data } => {
                    self.server
                        .handle_core_event(self.now, ObexInput::L2capData { handle, cid, data })
                        .unwrap();
                }
                CoreEvent::L2capChannelClosed {
                    handle,
                    cid,
                    reason,
                } => {
                    self.server
                        .handle_core_event(
                            self.now,
                            ObexInput::L2capChannelClosed {
                                handle,
                                cid,
                                reason,
                            },
                        )
                        .unwrap();
                }
                CoreEvent::Disconnected { handle, reason, .. } => {
                    self.server
                        .handle_core_event(self.now, ObexInput::Disconnected { handle, reason })
                        .unwrap();
                }
                CoreEvent::SecurityRequired {
                    handle,
                    requirements,
                    ..
                } => {
                    self.server
                        .handle_core_event(
                            self.now,
                            ObexInput::SecurityRequired {
                                handle,
                                requirements,
                            },
                        )
                        .unwrap();
                }
                _ => {}
            }
        }

        let mut pending = Vec::new();
        while let Some(event) = self.server.poll_event() {
            progress = true;
            pending.push(match event {
                BipServerEvent::Connected { .. } => ServerApp::Connected,
                BipServerEvent::Request { request, .. } => ServerApp::Request(request),
                BipServerEvent::Continue { object, .. } => ServerApp::Continue(object),
                BipServerEvent::Data { data, end, .. } => ServerApp::Data(data.to_vec(), end),
                BipServerEvent::Complete { response, .. } => ServerApp::Complete(response),
                BipServerEvent::Disconnected { reason, .. } => ServerApp::Disconnected(reason),
                BipServerEvent::SecurityRequired { .. } => ServerApp::SecurityRequired,
                BipServerEvent::Error(error) => ServerApp::Error(error),
            });
        }

        for event in &pending {
            match event {
                ServerApp::Request(request) => self.answer_request(*request),
                ServerApp::Continue(object) => self.answer_continue(*object),
                _ => {}
            }
        }
        self.server_events.extend(pending);
        progress
    }

    fn answer_request(&mut self, request: BipRequest) {
        match request.operation {
            ObexOperation::Get { .. } => {}
            ObexOperation::Put { .. } | ObexOperation::SetPath { .. } | ObexOperation::Abort => {
                let _ = self.server.respond_error(self.now, ResponseCode::Success);
                return;
            }
            _ => {
                let _ = self
                    .server
                    .respond_error(self.now, ResponseCode::NotImplemented);
                return;
            }
        }
        match request.object {
            Some(BipObjectType::ImageProperties) => {
                self.server
                    .respond_properties(
                        self.now,
                        ResponseCode::Success,
                        PROPERTIES.len() as u32,
                        PROPERTIES,
                        true,
                    )
                    .unwrap();
            }
            Some(BipObjectType::Image) => {
                self.image_offset = 0;
                if request.srm && self.server_srm {
                    while self.image_offset < self.image.len() {
                        self.send_next_chunk();
                    }
                } else {
                    self.send_next_chunk();
                }
            }
            Some(BipObjectType::LinkedThumbnail) => {
                self.server
                    .respond_image(
                        self.now,
                        BipObjectType::LinkedThumbnail,
                        THUMBNAIL.len() as u32,
                        THUMBNAIL,
                        true,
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

    fn answer_continue(&mut self, object: BipObjectType) {
        if object == BipObjectType::Image && self.image_offset < self.image.len() {
            self.send_next_chunk();
        }
    }

    fn send_next_chunk(&mut self) {
        let remaining = self.image.len() - self.image_offset;
        let length = remaining.min(CHUNK);
        let mut chunk = [0u8; CHUNK];
        chunk[..length].copy_from_slice(&self.image[self.image_offset..self.image_offset + length]);
        let end = self.image_offset + length == self.image.len();
        self.image_offset += length;
        self.server
            .respond_image(
                self.now,
                BipObjectType::Image,
                self.image.len() as u32,
                &chunk[..length],
                end,
            )
            .unwrap();
    }

    fn client_has(&self, event: ClientApp) -> bool {
        self.client_events.contains(&event)
    }

    fn server_has(&self, event: ServerApp) -> bool {
        self.server_events.contains(&event)
    }
}

fn client_completed(harness: &Harness, object: BipObjectType) -> bool {
    harness.client_events.iter().any(|event| {
        matches!(event, ClientApp::Complete(complete, ResponseCode::Success) if *complete == object)
    })
}

#[test]
fn bip_client_fetches_properties_image_and_thumbnail_with_srm() {
    let mut harness = Harness::new(true, true);
    harness.start();

    assert!(harness.client.is_connected());
    assert!(harness.server.is_connected());
    assert!(harness.client_has(ClientApp::Connected));
    assert!(harness.server_has(ServerApp::Connected));

    let handle = ImageHandle::new("1234567").unwrap();
    harness
        .client
        .get_image_properties(harness.now, handle)
        .unwrap();
    harness.settle();
    assert!(client_completed(&harness, BipObjectType::ImageProperties));
    let properties = ImageProperties::parse(&harness.client_properties).unwrap();
    assert_eq!(properties.handle.unwrap().as_str(), "1234567");
    assert_eq!(properties.size, Some(IMAGE_SIZE as u32));
    assert_eq!(properties.format.unwrap().as_str(), Some("JPEG"));

    harness.client.get_image(harness.now, handle, None).unwrap();
    harness.settle();
    assert_eq!(harness.client_image, harness.image);
    assert!(client_completed(&harness, BipObjectType::Image));
    // The image needs three chunks at 256 octets.
    let chunks = harness
        .client_events
        .iter()
        .filter(|event| matches!(event, ClientApp::Data(BipObjectType::Image, _, _)))
        .count();
    assert_eq!(chunks, 3);

    harness
        .client
        .get_linked_thumbnail(harness.now, handle)
        .unwrap();
    harness.settle();
    assert_eq!(harness.client_thumbnail, THUMBNAIL);
    assert!(client_completed(&harness, BipObjectType::LinkedThumbnail));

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
fn client_can_connect_directly_to_the_cover_art_psm() {
    let mut harness = Harness::new(true, true);
    harness.start_direct();
    assert!(harness.client.is_connected());
    assert!(harness.server.is_connected());
    assert!(harness.client_has(ClientApp::Connected));
    assert!(harness.server_has(ServerApp::Connected));
}

#[test]
fn bip_get_continuation_works_without_srm() {
    let mut harness = Harness::new(false, false);
    harness.start();

    let handle = ImageHandle::new("42").unwrap();
    harness.client.get_image(harness.now, handle, None).unwrap();
    harness.settle();

    assert_eq!(harness.client_image, harness.image);
    assert!(client_completed(&harness, BipObjectType::Image));
    assert!(
        harness
            .server_events
            .iter()
            .any(|event| matches!(event, ServerApp::Continue(BipObjectType::Image)))
    );
}

#[test]
fn malformed_headers_are_reported_without_panicking() {
    let mut harness = Harness::new(false, false);
    harness.start();

    let cid = harness.client.channel().expect("OBEX channel");
    let malformed = [0x83, 0x00, 0x05, 0x48, 0x00, 0x09, 0x01];
    harness
        .client
        .handle_core_event(
            harness.now,
            ObexInput::L2capData {
                handle: harness.handle(),
                cid,
                data: &malformed,
            },
        )
        .unwrap();
    assert_eq!(harness.client.protocol_errors(), 1);
    harness.service_client_core();
    assert!(
        harness
            .client_events
            .iter()
            .any(|event| matches!(event, ClientApp::Error(Error::Malformed)))
    );
}

#[test]
fn security_requirements_block_connection_until_satisfied() {
    let now = Instant::from_micros(0);
    let pair = Pair::new(1024);
    let mut client = TestClient::new(ObexConfig {
        security: Some(SecurityRequirements {
            authentication: true,
            encryption: true,
            mitm_protection: false,
            authorization: false,
        }),
        ..ObexConfig::default()
    })
    .unwrap();
    client
        .handle_core_event(
            now,
            ObexInput::Connected {
                handle: pair.handle,
                addr: PEER_A,
            },
        )
        .unwrap();
    client.connect(now, pair.handle).unwrap();
    let mut events = Vec::new();
    while let Some(event) = client.poll_event() {
        if let BipClientEvent::SecurityRequired { .. } = event {
            events.push(ClientApp::SecurityRequired);
        }
    }
    assert_eq!(events, [ClientApp::SecurityRequired]);
    assert!(!client.is_connected());
    assert!(client.channel().is_none());

    let security = bt_classic_core::SecurityState {
        authenticated: true,
        encrypted: true,
        ..bt_classic_core::SecurityState::NONE
    };
    client
        .handle_core_event(
            now,
            ObexInput::SecurityState {
                handle: pair.handle,
                state: security,
            },
        )
        .unwrap();
    assert_eq!(client.state(), bt_classic_obex::ObexState::Discovering);
}

#[test]
fn sdp_record_is_advertised_by_the_server() {
    // The server stack in `Harness` serves `IMAGING_RESPONDER_RECORD`; the
    // successful discovery in the first test is the behavioural assertion. This
    // test keeps the record import and its handle visible to the integration
    // suite.
    assert_eq!(sdp::RESPONDER_HANDLE, 0x0005_0000);
    assert_eq!(sdp::PSM, PSM);
}
