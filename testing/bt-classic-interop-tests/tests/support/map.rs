//! Shared harness for the live MAP interoperability tests.
//!
//! Zephyr v4.5 implements both MAP roles: an MSE MAS server and an MCE MAS
//! client. The suite runs both directions over L2CAP:
//!
//! - our [`MapClient`] discovers Zephyr's MAS record, walks the mailbox, pulls
//!   the folder and message listings and one bMessage, changes status, uploads
//!   a message, registers notifications, and disconnects;
//! - Zephyr's MAS client discovers our MAS record and drives the same session
//!   against our [`MapServer`].
//!
//! Bumble and BTstack have no MAP profile in the pinned peers. The simulated
//! `stack_map` suite covers the remaining MAS and MNS combinations.
#![allow(dead_code)]

use std::os::unix::net::UnixStream;
use std::thread;
use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_core::{
    ChannelId, DEFAULT_MTU, DefaultHost, ErtmParams, Event as CoreEvent, HostConfig, Instant,
    L2capAction, L2capChannelParams, ScanEnable, SdpConfig, SecurityRequirements, Status,
    sdp_services,
};
use bt_classic_map::{
    ApplicationParameters, ClientEvent, DefaultMapClient, DefaultMapServer, Folder, FolderListing,
    MapClient, MapConfig, MapRequest, MapServer, MessageListing, NotificationStatus, ObjectType,
    ReadStatus, ServerEvent, StatusIndicator, sdp::MAS_SERVICE,
};
use bt_classic_obex::{
    Bytes, ObexAction, ObexConfig, ObexOperation, ResponseCode, RfcommObexAction,
};
use bt_classic_tests::support::l2cap as shared_l2cap;

use super::interop::{
    Clock, HciLink, PEER_ADDR, Peer, PeerOptions, PeerOutcome, PeerRole, PeerScenario,
    connect_encrypted, wait_initialized,
};

/// The folder-listing body served by our MSE.
pub const FOLDER_LISTING: &[u8] = b"<?xml version=\"1.0\"?>\r\n\
<folder-listing version=\"1.0\">\r\n\
<folder name=\"inbox\"/>\r\n\
<folder name=\"sent\"/>\r\n\
</folder-listing>";

/// The message-listing body served by our MSE.
pub const MESSAGE_LISTING: &[u8] = b"<?xml version=\"1.0\"?>\r\n\
<MAP-msg-listing version=\"1.0\">\r\n\
<msg handle=\"1\" subject=\"Hello\" sender_name=\"Alice\" read=\"no\"/>\r\n\
<msg handle=\"2\" subject=\"World\" sender_name=\"Bob\" read=\"yes\"/>\r\n\
</MAP-msg-listing>";

/// The bMessage body served by our MSE and uploaded by the peers.
pub const MESSAGE: &[u8] = b"BEGIN:BMSG\r\nVERSION:1.0\r\nSTATUS:UNREAD\r\nTYPE:SMS_GSM\r\n\
FOLDER:telecom/msg/inbox\r\nORIGINATOR:12345\r\nBEGIN:MSG\r\nHello from MAP\r\nEND:MSG\r\nEND:BMSG\r\n";

/// The bMessage fixture Zephyr serves and uploads.
pub const PEER_MESSAGE: &[u8] = b"BEGIN:BMSG\r\nVERSION:1.0\r\nSTATUS:UNREAD\r\nTYPE:SMS_GSM\r\n\
FOLDER:telecom/msg/inbox\r\nORIGINATOR:12345\r\nBEGIN:MSG\r\nHello from Zephyr MAP\r\n\
END:MSG\r\nEND:BMSG\r\n";

const CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(25);
const OPERATION_TIMEOUT: StdDuration = StdDuration::from_secs(25);
const FINISH_TIMEOUT: StdDuration = StdDuration::from_secs(60);
const PEER_DURATION: StdDuration = StdDuration::from_secs(60);

fn client_host_config() -> HostConfig {
    HostConfig {
        scan_enable: ScanEnable::Page,
        auto_accept_connections: true,
        ..HostConfig::default()
    }
}

fn server_host_config() -> HostConfig {
    HostConfig {
        scan_enable: ScanEnable::Page,
        auto_accept_connections: true,
        sdp: SdpConfig {
            services: sdp_services![MAS_SERVICE],
            ..SdpConfig::default()
        },
        ..HostConfig::default()
    }
}

fn map_config() -> MapConfig {
    MapConfig {
        obex: ObexConfig {
            srm: false,
            ..ObexConfig::default()
        },
        security: Some(SecurityRequirements::NONE),
        l2cap_params: L2capChannelParams::enhanced_retransmission(DEFAULT_MTU, ErtmParams::new()),
        ..MapConfig::DEFAULT
    }
}

fn apply_actions(
    link: &mut HciLink,
    client: &mut DefaultMapClient,
    now: Instant,
) -> Result<(), String> {
    while let Some(action) = client.poll_action() {
        match action {
            ObexAction::L2cap(action) => {
                shared_l2cap::apply_action(&mut link.stack, now, action, &mut link.pending)?;
            }
            ObexAction::Rfcomm(RfcommObexAction::Listen { .. }) => {}
            ObexAction::Rfcomm(_) => {
                return Err("unexpected RFCOMM action on the L2CAP interop link".into());
            }
        }
    }
    Ok(())
}

fn apply_server_actions(
    link: &mut HciLink,
    server: &mut DefaultMapServer,
    now: Instant,
    deferred_disconnect: &mut Option<ChannelId>,
) -> Result<(), String> {
    while let Some(action) = server.poll_action() {
        match action {
            ObexAction::L2cap(L2capAction::Disconnect { cid }) => {
                // Let the final OBEX response reach the ACL TX path before the
                // L2CAP Disconnection Request overtakes it.
                *deferred_disconnect = Some(cid);
                break;
            }
            ObexAction::L2cap(action) => {
                shared_l2cap::apply_action(&mut link.stack, now, action, &mut link.pending)?;
            }
            ObexAction::Rfcomm(RfcommObexAction::Listen { .. }) => {}
            ObexAction::Rfcomm(_) => {
                return Err("unexpected RFCOMM action on the L2CAP interop link".into());
            }
        }
    }
    Ok(())
}

/// A spawned Zephyr MSE and our MAS client.
pub struct MapClientHarness {
    peer: Peer,
    link: HciLink,
    clock: Clock,
    client: DefaultMapClient,
    events: Vec<ClientEventRecord>,
    folder_listing: Vec<u8>,
    message_listing: Vec<u8>,
    message: Vec<u8>,
    last_complete: Option<(Option<ObjectType>, ResponseCode)>,
    handle: Option<bt_classic_core::ConnHandle>,
    connected: bool,
    disconnected: bool,
}

/// An owned MAP client event for assertions and diagnostics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientEventRecord {
    Connected,
    Response(Option<ObjectType>, ResponseCode),
    Data(ObjectType, Vec<u8>, bool),
    Complete(Option<ObjectType>, ResponseCode),
    Disconnected(Status),
    SecurityRequired,
    Error(bt_classic_map::Error),
}

impl MapClientHarness {
    /// Spawns Zephyr's MSE MAS server and connects our client.
    pub fn start() -> Result<Self, String> {
        let clock = Clock::new();
        let mut peer = Peer::spawn_encrypted(PeerOptions {
            role: PeerRole::MapMessageServer,
            scenario: PeerScenario::MapSession,
            packets: 1,
            duration: PEER_DURATION,
            wideband: false,
            acl_mtu: None,
            tuning: Default::default(),
        })
        .map_err(|error| format!("spawn peer: {error}"))?;
        peer.wait_ready(StdDuration::from_secs(20))?;

        let stream = UnixStream::connect(peer.socket_path())
            .map_err(|error| format!("connect to peer HCI socket: {error}"))?;
        let mut link = HciLink::new(stream, DefaultHost::new(client_host_config()))
            .map_err(|error| format!("wrap HCI socket: {error}"))?;
        link.stack.init(clock.now());
        wait_initialized(&mut link, &clock, StdDuration::from_secs(10))?;

        let client = MapClient::new(map_config())
            .map_err(|error| format!("create the MAP client: {error:?}"))?;
        let mut harness = Self {
            peer,
            link,
            clock,
            client,
            events: Vec::new(),
            folder_listing: Vec::new(),
            message_listing: Vec::new(),
            message: Vec::new(),
            last_complete: None,
            handle: None,
            connected: false,
            disconnected: false,
        };
        harness
            .client
            .register_psms(&mut harness.link.stack, bt_classic_core::OwnerId::UNOWNED)
            .map_err(|error| format!("register the OBEX PSM: {error:?}"))?;
        harness
            .peer
            .signal_rust_ready()
            .map_err(|error| format!("signal rust ready: {error}"))?;

        let handle = connect_encrypted(
            &mut harness.link,
            &harness.clock,
            PEER_ADDR,
            StdDuration::from_secs(25),
        )?;
        harness.handle = Some(handle);
        harness
            .client
            .connect(harness.clock.now(), handle)
            .map_err(|error| format!("cannot start MAP discovery: {error:?}"))?;
        harness.wait_until(CONNECT_TIMEOUT, |harness| harness.connected)?;
        Ok(harness)
    }

    /// The current time used by the profile.
    pub fn now(&self) -> Instant {
        self.clock.now()
    }

    /// Returns the events observed so far.
    pub fn events(&self) -> &[ClientEventRecord] {
        &self.events
    }

    /// Returns the folder-listing body collected from the peer.
    pub fn folder_listing(&self) -> &[u8] {
        &self.folder_listing
    }

    /// Returns the message-listing body collected from the peer.
    pub fn message_listing(&self) -> &[u8] {
        &self.message_listing
    }

    /// Returns the bMessage collected from the peer.
    pub fn message(&self) -> &[u8] {
        &self.message
    }

    /// Walks the mailbox and returns after the OBEX disconnect.
    pub fn exercise(&mut self) -> Result<(), String> {
        let now = self.now();
        let mut path = [0u8; bt_classic_map::MAX_PATH];
        let folder = Folder::Inbox
            .path(&mut path)
            .map_err(|error| format!("cannot build the MAP folder path: {error:?}"))?;
        self.client
            .set_folder(now, folder)
            .map_err(|error| format!("cannot set the MAP folder: {error:?}"))?;
        self.wait_connected_state()?;

        self.last_complete = None;
        self.client
            .get_folder_listing(now, None, &ApplicationParameters::new())
            .map_err(|error| format!("cannot request the folder listing: {error:?}"))?;
        self.expect_complete(ObjectType::FolderListing)?;

        let parameters = ApplicationParameters {
            max_list_count: Some(10),
            list_start_offset: Some(0),
            filter_read_status: Some(ReadStatus::Unread),
            ..ApplicationParameters::new()
        };
        self.last_complete = None;
        self.client
            .get_message_listing(now, None, &parameters)
            .map_err(|error| format!("cannot request the message listing: {error:?}"))?;
        self.expect_complete(ObjectType::MessageListing)?;

        let message_parameters = ApplicationParameters {
            attachment: Some(false),
            charset: Some(bt_classic_map::Charset::Utf8),
            ..ApplicationParameters::new()
        };
        self.last_complete = None;
        self.client
            .get_message(now, b"1", &message_parameters)
            .map_err(|error| format!("cannot request the MAP message: {error:?}"))?;
        self.expect_complete(ObjectType::Message)?;

        self.last_complete = None;
        self.client
            .set_notification_registration(now, NotificationStatus::On)
            .map_err(|error| format!("cannot register MAP notifications: {error:?}"))?;
        self.expect_complete(ObjectType::NotificationRegistration)?;

        let status = ApplicationParameters::message_status(
            Bytes::from_slice(b"1").map_err(|error| format!("bad handle: {error:?}"))?,
            StatusIndicator::Read,
            true,
        );
        self.last_complete = None;
        self.client
            .set_message_status(now, b"1", &status)
            .map_err(|error| format!("cannot set MAP message status: {error:?}"))?;
        self.expect_complete(ObjectType::MessageStatus)?;

        let upload_parameters = ApplicationParameters {
            charset: Some(bt_classic_map::Charset::Utf8),
            ..ApplicationParameters::new()
        };
        self.last_complete = None;
        self.client
            .push_message(now, b"2", &upload_parameters, MESSAGE, true)
            .map_err(|error| format!("cannot upload a MAP message: {error:?}"))?;
        self.expect_complete(ObjectType::Message)?;

        self.last_complete = None;
        self.client
            .update_inbox(now)
            .map_err(|error| format!("cannot update the MAP inbox: {error:?}"))?;
        self.expect_complete(ObjectType::MessageUpdate)?;

        self.client
            .disconnect(now)
            .map_err(|error| format!("cannot disconnect MAP: {error:?}"))?;
        self.wait_until(OPERATION_TIMEOUT, |harness| harness.disconnected)?;
        Ok(())
    }

    /// Waits for the peer to exit while still servicing the link.
    pub fn finish(&mut self) -> Result<PeerOutcome, String> {
        let deadline = StdInstant::now() + FINISH_TIMEOUT;
        loop {
            if let Err(error) = self.pump() {
                if let Some(outcome) = self.peer.try_finish()? {
                    return Ok(outcome);
                }
                return Err(error);
            }
            if let Some(outcome) = self.peer.try_finish()? {
                return Ok(outcome);
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "the peer did not exit; peer log:\n{}",
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(5));
        }
    }

    fn wait_connected_state(&mut self) -> Result<(), String> {
        self.wait_until(OPERATION_TIMEOUT, |harness| {
            harness.client.state() == bt_classic_map::ClientState::Connected
                && harness.client.is_connected()
        })
    }

    fn expect_complete(&mut self, object: ObjectType) -> Result<(), String> {
        self.wait_until(OPERATION_TIMEOUT, |harness| {
            harness.last_complete.is_some_and(|(completed, code)| {
                completed == Some(object) && code == ResponseCode::Success
            })
        })
        .map_err(|error| {
            format!(
                "the peer did not complete {object:?}: {error}; events: {:?}",
                self.events
            )
        })
    }

    fn wait_until<F>(&mut self, timeout: StdDuration, mut predicate: F) -> Result<(), String>
    where
        F: FnMut(&Self) -> bool,
    {
        let deadline = StdInstant::now() + timeout;
        loop {
            self.pump()?;
            if predicate(self) {
                return Ok(());
            }
            if self.link.is_closed() {
                return Err(format!(
                    "the peer closed the transport; events: {:?}; peer log:\n{}",
                    self.events,
                    self.peer.log_tail()
                ));
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "timed out after {timeout:?}; events: {:?}; peer log:\n{}",
                    self.events,
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(1));
        }
    }

    fn pump(&mut self) -> Result<(), String> {
        let now = self.clock.now();
        let Self {
            link,
            client,
            events,
            folder_listing,
            message_listing,
            message,
            last_complete,
            handle,
            connected,
            disconnected,
            ..
        } = self;

        let mut failure = None;
        link.service(now, |now, event| {
            match &event {
                CoreEvent::InitFailed { stage, status } => {
                    failure = Some(format!(
                        "HCI initialization failed at {stage:?}: {status:?}"
                    ));
                }
                CoreEvent::ConnectionFailed { addr, status } => {
                    failure = Some(format!("connection to {addr} failed: {status:?}"));
                }
                CoreEvent::Connected {
                    handle: connection, ..
                } => *handle = Some(*connection),
                _ => {}
            }
            client
                .handle_core_event(now, &event)
                .map_err(|error| format!("the MAP client rejected a core event: {error:?}"))?;
            Ok(())
        })?;
        if let Some(error) = failure {
            return Err(error);
        }

        link.pending
            .retry(&mut link.stack, now)
            .map_err(|error| format!("cannot retry L2CAP: {error:?}"))?;
        apply_actions(link, client, now)?;
        client.handle_timeout(now);
        link.pending
            .retry(&mut link.stack, now)
            .map_err(|error| format!("cannot retry L2CAP: {error:?}"))?;
        apply_actions(link, client, now)?;

        loop {
            let record = match client.poll_event() {
                Some(ClientEvent::Connected { .. }) => {
                    *connected = true;
                    ClientEventRecord::Connected
                }
                Some(ClientEvent::Response { object, code, .. }) => {
                    ClientEventRecord::Response(object, code)
                }
                Some(ClientEvent::Data {
                    object, data, end, ..
                }) => {
                    let target = match object {
                        ObjectType::FolderListing => &mut *folder_listing,
                        ObjectType::MessageListing => &mut *message_listing,
                        ObjectType::Message => &mut *message,
                        _ => &mut *message_listing,
                    };
                    target.extend_from_slice(data);
                    ClientEventRecord::Data(object, data.to_vec(), end)
                }
                Some(ClientEvent::Complete {
                    object, response, ..
                }) => {
                    *last_complete = Some((object, response));
                    ClientEventRecord::Complete(object, response)
                }
                Some(ClientEvent::Disconnected { reason, .. }) => {
                    *disconnected = true;
                    ClientEventRecord::Disconnected(reason)
                }
                Some(ClientEvent::SecurityRequired { .. }) => ClientEventRecord::SecurityRequired,
                Some(ClientEvent::Error(error)) => {
                    events.push(ClientEventRecord::Error(error));
                    return Err(format!("the MAP client reported an error: {error:?}"));
                }
                None => break,
            };
            events.push(record);
        }
        Ok(())
    }
}

/// A spawned Zephyr MAS client and our MAS server.
pub struct MapServerHarness {
    peer: Peer,
    link: HciLink,
    clock: Clock,
    server: DefaultMapServer,
    events: Vec<ServerEventRecord>,
    requests: Vec<MapRequest>,
    uploaded: Vec<u8>,
    pending_put: Option<MapRequest>,
    deferred_disconnect: Option<ChannelId>,
    connected: bool,
    disconnected: bool,
}

/// An owned MAP server event for assertions and diagnostics.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerEventRecord {
    Connected,
    Request(MapRequest),
    Data(Vec<u8>, bool),
    Complete(ResponseCode),
    Disconnected(Status),
    SecurityRequired,
    Error(bt_classic_map::Error),
}

impl MapServerHarness {
    /// Spawns Zephyr's MCE MAS client and starts our MAS server.
    pub fn start() -> Result<Self, String> {
        let clock = Clock::new();
        let mut peer = Peer::spawn_encrypted(PeerOptions {
            role: PeerRole::MapMessageClient,
            scenario: PeerScenario::MapSession,
            packets: 1,
            duration: PEER_DURATION,
            wideband: false,
            acl_mtu: None,
            tuning: Default::default(),
        })
        .map_err(|error| format!("spawn peer: {error}"))?;
        peer.wait_ready(StdDuration::from_secs(20))?;

        let stream = UnixStream::connect(peer.socket_path())
            .map_err(|error| format!("connect to peer HCI socket: {error}"))?;
        let mut link = HciLink::new(stream, DefaultHost::new(server_host_config()))
            .map_err(|error| format!("wrap HCI socket: {error}"))?;
        link.stack.init(clock.now());
        wait_initialized(&mut link, &clock, StdDuration::from_secs(10))?;
        link.answer_security(true);

        let mut server = MapServer::new(map_config())
            .map_err(|error| format!("create the MAP server: {error:?}"))?;
        server
            .register_psms(&mut link.stack, bt_classic_core::OwnerId::UNOWNED)
            .map_err(|error| format!("cannot register the OBEX PSM: {error:?}"))?;
        server
            .listen(clock.now())
            .map_err(|error| format!("cannot listen for MAP: {error:?}"))?;

        let mut harness = Self {
            peer,
            link,
            clock,
            server,
            events: Vec::new(),
            requests: Vec::new(),
            uploaded: Vec::new(),
            pending_put: None,
            deferred_disconnect: None,
            connected: false,
            disconnected: false,
        };
        harness
            .peer
            .signal_rust_ready()
            .map_err(|error| format!("signal rust ready: {error}"))?;
        harness.wait_until(CONNECT_TIMEOUT, |harness| harness.connected)?;
        Ok(harness)
    }

    /// The current time used by the profile.
    pub fn now(&self) -> Instant {
        self.clock.now()
    }

    /// Returns the events observed so far.
    pub fn events(&self) -> &[ServerEventRecord] {
        &self.events
    }

    /// Returns the normalized requests seen by our server.
    pub fn requests(&self) -> &[MapRequest] {
        &self.requests
    }

    /// Returns the message body uploaded by the peer.
    pub fn uploaded(&self) -> &[u8] {
        &self.uploaded
    }

    /// Services the session until the peer disconnects.
    pub fn serve(&mut self) -> Result<(), String> {
        self.wait_until(FINISH_TIMEOUT, |harness| harness.disconnected)
    }

    /// Waits for the peer to exit while continuing to service the link.
    pub fn finish(&mut self) -> Result<PeerOutcome, String> {
        let deadline = StdInstant::now() + FINISH_TIMEOUT;
        loop {
            if let Err(error) = self.pump() {
                if let Some(outcome) = self.peer.try_finish()? {
                    return Ok(outcome);
                }
                return Err(error);
            }
            if let Some(outcome) = self.peer.try_finish()? {
                return Ok(outcome);
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "the peer did not exit; peer log:\n{}",
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(5));
        }
    }

    fn wait_until<F>(&mut self, timeout: StdDuration, mut predicate: F) -> Result<(), String>
    where
        F: FnMut(&Self) -> bool,
    {
        let deadline = StdInstant::now() + timeout;
        loop {
            self.pump()?;
            if predicate(self) {
                return Ok(());
            }
            if self.link.is_closed() {
                return Err(format!(
                    "the peer closed the transport; events: {:?}; peer log:\n{}",
                    self.events,
                    self.peer.log_tail()
                ));
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "timed out after {timeout:?}; events: {:?}; peer log:\n{}",
                    self.events,
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(1));
        }
    }

    fn pump(&mut self) -> Result<(), String> {
        let now = self.clock.now();
        let Self {
            link,
            server,
            events,
            requests,
            uploaded,
            pending_put,
            deferred_disconnect,
            connected,
            disconnected,
            ..
        } = self;

        let mut failure = None;
        link.service(now, |now, event| {
            match &event {
                CoreEvent::InitFailed { stage, status } => {
                    failure = Some(format!(
                        "HCI initialization failed at {stage:?}: {status:?}"
                    ));
                }
                CoreEvent::ConnectionFailed { addr, status } => {
                    failure = Some(format!("connection to {addr} failed: {status:?}"));
                }
                _ => {}
            }
            server
                .handle_core_event(now, &event)
                .map_err(|error| format!("the MAP server rejected a core event: {error:?}"))?;
            Ok(())
        })?;
        if let Some(error) = failure {
            return Err(error);
        }

        if let Some(cid) = deferred_disconnect.take() {
            shared_l2cap::apply_action(
                &mut link.stack,
                now,
                L2capAction::Disconnect { cid },
                &mut link.pending,
            )?;
        }
        link.pending
            .retry(&mut link.stack, now)
            .map_err(|error| format!("cannot retry L2CAP: {error:?}"))?;
        apply_server_actions(link, server, now, deferred_disconnect)?;
        server.handle_timeout(now);
        link.pending
            .retry(&mut link.stack, now)
            .map_err(|error| format!("cannot retry L2CAP: {error:?}"))?;
        apply_server_actions(link, server, now, deferred_disconnect)?;

        let mut pending = Vec::new();
        while let Some(event) = server.poll_event() {
            match event {
                ServerEvent::Connected { .. } => {
                    *connected = true;
                    events.push(ServerEventRecord::Connected);
                }
                ServerEvent::Request { request, .. } => {
                    requests.push(request);
                    events.push(ServerEventRecord::Request(request));
                    match request.operation {
                        ObexOperation::Get { .. } => pending.push(Answer::Get(request)),
                        ObexOperation::Put { .. } => *pending_put = Some(request),
                        ObexOperation::SetPath { .. } | ObexOperation::Abort => {
                            pending.push(Answer::Success);
                        }
                        _ => pending.push(Answer::NotImplemented),
                    }
                }
                ServerEvent::Data { data, end, .. } => {
                    if end && pending_put.as_ref().is_some_and(|request| request.is_put()) {
                        if pending_put
                            .as_ref()
                            .is_some_and(|request| request.object_type == Some(ObjectType::Message))
                        {
                            uploaded.extend_from_slice(data);
                        }
                        *pending_put = None;
                        pending.push(Answer::Success);
                    }
                    events.push(ServerEventRecord::Data(data.to_vec(), end));
                }
                ServerEvent::Complete { response, .. } => {
                    events.push(ServerEventRecord::Complete(response));
                }
                ServerEvent::Disconnected { reason, .. } => {
                    *disconnected = true;
                    events.push(ServerEventRecord::Disconnected(reason));
                }
                ServerEvent::SecurityRequired { .. } => {
                    events.push(ServerEventRecord::SecurityRequired);
                }
                ServerEvent::Error(error) => {
                    events.push(ServerEventRecord::Error(error));
                    return Err(format!("the MAP server reported an error: {error:?}"));
                }
            }
        }

        for answer in pending {
            answer.apply(server, now)?;
        }
        Ok(())
    }
}

#[allow(clippy::large_enum_variant)]
enum Answer {
    Get(MapRequest),
    Success,
    NotImplemented,
}

impl Answer {
    fn apply(self, server: &mut DefaultMapServer, now: Instant) -> Result<(), String> {
        match self {
            Self::Get(request) => answer_get(server, now, request),
            Self::Success => server
                .respond_success(now)
                .map_err(|error| format!("cannot acknowledge MAP request: {error:?}")),
            Self::NotImplemented => server
                .respond_error(now, ResponseCode::NotImplemented)
                .map_err(|error| format!("cannot reject MAP request: {error:?}")),
        }
    }
}

fn answer_get(
    server: &mut DefaultMapServer,
    now: Instant,
    request: MapRequest,
) -> Result<(), String> {
    match request.object_type {
        Some(ObjectType::FolderListing) => server
            .respond_folder_listing(
                now,
                ResponseCode::Success,
                FOLDER_LISTING.len() as u32,
                FOLDER_LISTING,
                true,
            )
            .map_err(|error| format!("cannot answer the folder listing: {error:?}")),
        Some(ObjectType::MessageListing) => {
            let parameters = ApplicationParameters {
                messages_listing_size: Some(2),
                ..ApplicationParameters::new()
            };
            server
                .respond_message_listing(
                    now,
                    ResponseCode::Success,
                    MESSAGE_LISTING.len() as u32,
                    &parameters,
                    MESSAGE_LISTING,
                    true,
                )
                .map_err(|error| format!("cannot answer the message listing: {error:?}"))
        }
        Some(ObjectType::Message) => server
            .respond_message(
                now,
                ResponseCode::Success,
                MESSAGE.len() as u32,
                MESSAGE,
                true,
            )
            .map_err(|error| format!("cannot answer the MAP message: {error:?}")),
        Some(ObjectType::MasInstanceInformation) => server
            .respond_parameters(
                now,
                ResponseCode::Success,
                ObjectType::MasInstanceInformation,
                &ApplicationParameters::new(),
            )
            .map_err(|error| format!("cannot answer MAS instance information: {error:?}")),
        Some(object) => server
            .respond_parameters(
                now,
                ResponseCode::Success,
                object,
                &ApplicationParameters::new(),
            )
            .map_err(|error| format!("cannot answer MAP object {object:?}: {error:?}")),
        None => server
            .respond_error(now, ResponseCode::NotImplemented)
            .map_err(|error| format!("cannot reject the MAP request: {error:?}")),
    }
}

/// Runs our MAS client against Zephyr's MSE MAS server.
pub fn client_lists_messages_from_a_peer_mse() -> Result<(), String> {
    let mut harness = MapClientHarness::start()?;
    harness.exercise()?;
    let outcome = harness.finish()?;
    assert_peer(&outcome)?;

    if harness.folder_listing() != FOLDER_LISTING {
        return Err(format!(
            "our client received an unexpected folder listing: {:?}",
            String::from_utf8_lossy(harness.folder_listing())
        ));
    }
    let messages: Vec<_> = MessageListing::new(harness.message_listing())
        .messages()
        .collect();
    if messages.len() != 2 || messages[0].handle() != b"1" || messages[1].handle() != b"2" {
        return Err(format!(
            "our client parsed an unexpected message listing: {:?}",
            String::from_utf8_lossy(harness.message_listing())
        ));
    }
    if harness.message() != PEER_MESSAGE {
        return Err(format!(
            "our client received an unexpected bMessage: {:?}",
            String::from_utf8_lossy(harness.message())
        ));
    }
    let folders: Vec<_> = FolderListing::new(harness.folder_listing())
        .folders()
        .collect();
    if folders.len() != 2 || folders[0].name() != b"inbox" || folders[1].name() != b"sent" {
        return Err("our client parsed an unexpected folder listing".into());
    }
    Ok(())
}

/// Runs Zephyr's MCE MAS client against our MAS server.
pub fn server_serves_a_peer_mce() -> Result<(), String> {
    let mut harness = MapServerHarness::start()?;
    harness.serve()?;
    let outcome = harness.finish()?;
    assert_peer(&outcome)?;

    let requests = harness.requests();
    if !requests
        .iter()
        .any(|request| request.object_type == Some(ObjectType::FolderListing))
    {
        return Err("our MAS server saw no folder-listing request".into());
    }
    if !requests
        .iter()
        .any(|request| request.object_type == Some(ObjectType::MessageListing))
    {
        return Err("our MAS server saw no message-listing request".into());
    }
    if !requests.iter().any(|request| {
        request.object_type == Some(ObjectType::Message)
            && request
                .name
                .as_ref()
                .is_some_and(|name| name.as_slice() == b"1")
    }) {
        return Err("our MAS server saw no message download for handle 1".into());
    }
    if !requests
        .iter()
        .any(|request| request.object_type == Some(ObjectType::NotificationRegistration))
    {
        return Err("our MAS server saw no notification-registration request".into());
    }
    if !requests
        .iter()
        .any(|request| request.object_type == Some(ObjectType::MessageStatus))
    {
        return Err("our MAS server saw no status request".into());
    }
    if !requests.iter().any(|request| {
        request.object_type == Some(ObjectType::Message)
            && request
                .name
                .as_ref()
                .is_some_and(|name| name.as_slice() == b"2")
    }) {
        return Err("our MAS server saw no message upload".into());
    }
    if harness.uploaded() != PEER_MESSAGE {
        return Err(format!(
            "our MAS server received an unexpected upload: {:?}",
            String::from_utf8_lossy(harness.uploaded())
        ));
    }
    if !requests
        .iter()
        .any(|request| request.object_type == Some(ObjectType::MessageUpdate))
    {
        return Err("our MAS server saw no inbox update".into());
    }
    let set_paths = requests
        .iter()
        .filter(|request| matches!(request.operation, ObexOperation::SetPath { .. }))
        .count();
    if set_paths < 3 {
        return Err(format!(
            "expected three SETPATH requests for /telecom/msg/inbox, saw {set_paths}"
        ));
    }
    Ok(())
}

fn assert_peer(outcome: &PeerOutcome) -> Result<(), String> {
    outcome.require_success()?;
    for field in [
        "map_connected",
        "map_folder",
        "map_listing",
        "map_message",
        "map_notification",
        "map_status",
        "map_upload",
        "map_update",
        "map_disconnect",
        "map_valid",
    ] {
        if !outcome.bool(field)? {
            return Err(format!(
                "the peer did not observe {field}; result: {:?}; peer log:\n{}",
                outcome.fields, outcome.log_tail
            ));
        }
    }
    Ok(())
}
