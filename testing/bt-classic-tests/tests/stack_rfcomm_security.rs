//! The security requirement of a standalone RFCOMM server applies to every
//! ACL link, whatever handle the controller assigns to it.

mod support;

use bt_classic_core::{
    ActionSource, CoreEventHandler, DefaultHost, EncryptionEnabled, Event, HostOps, L2capAction,
    Listening, ListeningProfile, OwnerId, PendingActions, Psm, PsmPolicy, Registrar,
    SecurityRequirements, Timeline, drive,
};
use bt_classic_hfp::{
    DefaultHfpAudioGateway, DefaultHfpHandsFree, HfpConfig, HfpEvent, HfpFacade as _,
};
use bt_classic_hsp::{
    DefaultHspAudioGateway, DefaultHspHeadset, HspConfig, HspEvent, HspFacade as _,
};
use bt_classic_obex::ObexAction;
use bt_classic_pbap::{PbapConfig, PbapRfcommServer, ServerEvent};
use bt_classic_rfcomm::{DefaultRfcommSession, RfcommConfig, ServerChannel};
use bt_classic_spp::{DefaultSpp, SppConfig, SppEvent};
use bt_classic_tests::support::pcm::{pcm_i16, pcm_u8};
use bt_core::{BdAddr, ConnHandle, Instant, PbFlag, Role, Status};
use support::{
    fake_controller::FakeController,
    stack::{PEER_A, establish_link, initialized, l2cap_pdu, signal_command},
};

const RFCOMM_PSM: u16 = 0x0003;
/// A service next to the facade that needs security.
const OTHER_PSM: u16 = 0x1003;
const CONNECTION_REQUEST: u8 = 0x02;
const CONNECTION_RESPONSE: u8 = 0x03;
const NOW: Instant = Instant::from_micros(0);

fn server_channel() -> ServerChannel {
    ServerChannel::new(4).unwrap()
}

fn required() -> Option<SecurityRequirements> {
    Some(SecurityRequirements {
        authentication: true,
        encryption: true,
        ..SecurityRequirements::NONE
    })
}

/// A listening facade on its own host. The peer is a scripted L2CAP client.
struct Server<F> {
    host: DefaultHost,
    controller: FakeController,
    facade: F,
    pending: PendingActions,
    next_cid: u16,
}

impl<F: ListeningProfile + ActionSource> Server<F> {
    fn new(mut facade: F) -> Self {
        let controller = FakeController::default();
        let mut host = initialized(&controller, NOW);
        let other = PsmPolicy::manual(1024).with_security(required().unwrap());
        host.register_psm(Psm::new(OTHER_PSM).unwrap(), other)
            .unwrap();
        assert!(facade.register(&mut host, OwnerId::UNOWNED).is_ok());
        assert!(facade.listen(NOW).is_ok());
        Self {
            host,
            controller,
            facade,
            pending: PendingActions::new(),
            next_cid: 0x0040,
        }
    }

    fn link_up(&mut self, handle: ConnHandle) {
        // Each device has its own address.
        let mut raw = PEER_A.octets();
        raw[0] ^= handle.raw() as u8;
        let addr = BdAddr::new(raw);
        establish_link(&mut self.host, &self.controller, NOW, handle, addr);
        // `establish_link` consumes the events of the host.
        let connected = Event::Connected {
            handle,
            addr,
            role: Role::Central,
            encryption: EncryptionEnabled::Off,
        };
        assert!(self.facade.handle_core_event(NOW, &connected).is_ok());
        self.service();
    }

    fn secure(&mut self, handle: ConnHandle) {
        let (host, controller) = (&mut self.host, &self.controller);
        controller.authentication_complete(host, NOW, Status::SUCCESS, handle);
        controller.encryption_change_v2(
            host,
            NOW,
            Status::SUCCESS,
            handle,
            EncryptionEnabled::OnAesCcm,
            16,
        );
        self.service();
    }

    fn link_down(&mut self, handle: ConnHandle) {
        self.controller.disconnection_complete(
            &mut self.host,
            NOW,
            Status::SUCCESS,
            handle,
            Status::REMOTE_USER_TERMINATED_CONNECTION,
        );
        self.service();
    }

    fn service(&mut self) {
        while let Some(event) = self.host.poll_event() {
            assert!(self.facade.handle_core_event(NOW, &event).is_ok());
        }
        assert!(drive(&mut self.facade, &mut self.host, NOW, &mut self.pending).is_ok());
    }

    /// Requests the RFCOMM channel and returns whether the server accepts it.
    fn accepts(&mut self, handle: ConnHandle) -> bool {
        let result = self.request(handle, RFCOMM_PSM);
        assert_ne!(result, 0x0001, "the request was left pending");
        result == 0
    }

    /// Requests a channel and returns the result that the host answers.
    fn request(&mut self, handle: ConnHandle, psm: u16) -> u16 {
        let cid = self.next_cid;
        self.next_cid += 1;
        let identifier = cid as u8;
        let mut request = Vec::from(psm.to_le_bytes());
        request.extend_from_slice(&cid.to_le_bytes());
        let request = l2cap_pdu(1, &signal_command(CONNECTION_REQUEST, identifier, &request));
        self.host
            .handle_acl_data(NOW, handle, PbFlag::Complete, &request)
            .unwrap();
        self.service();

        // The last answer counts: the host may send Pending first.
        let mut result = None;
        let mut buffer = [0u8; 1024];
        while let Some(tx) = self.host.poll_acl(&mut buffer) {
            if tx.data[4..6] == [CONNECTION_RESPONSE, identifier] {
                result = Some(u16::from_le_bytes([tx.data[12], tx.data[13]]));
            }
            let sent_on = tx.handle;
            self.controller
                .completed_packets(&mut self.host, NOW, sent_on, 1);
        }
        result.expect("the request was not answered")
    }
}

/// The controller may assign the same handle to the next link or a new one.
const LINKS: [[u16; 2]; 2] = [[1, 1], [1, 2]];

fn serves_every_link<F: ListeningProfile + ActionSource>(name: &str, facade: impl Fn() -> F) {
    for links in LINKS {
        let mut server = Server::new(facade());
        for handle in links.map(|raw| ConnHandle::new(raw).unwrap()) {
            server.link_up(handle);
            assert!(server.accepts(handle), "{name}: refused, links {links:?}");
            server.link_down(handle);
        }
    }
}

fn secures_every_link<F: ListeningProfile + ActionSource>(name: &str, facade: impl Fn() -> F) {
    for links in LINKS {
        let mut server = Server::new(facade());
        for handle in links.map(|raw| ConnHandle::new(raw).unwrap()) {
            server.link_up(handle);
            assert!(
                !server.accepts(handle),
                "{name}: accepted without security, links {links:?}"
            );
            server.secure(handle);
            assert!(
                server.accepts(handle),
                "{name}: refused with security, links {links:?}"
            );
            server.link_down(handle);
        }
    }
}

fn spp(security: Option<SecurityRequirements>) -> DefaultSpp {
    DefaultSpp::new(SppConfig::server(server_channel()).with_security(security)).unwrap()
}

fn hfp_gateway(security: Option<SecurityRequirements>) -> DefaultHfpAudioGateway<'static> {
    let mut config = HfpConfig::audio_gateway(server_channel());
    config.security = security;
    DefaultHfpAudioGateway::new(config, pcm_i16()).unwrap()
}

fn hfp_hands_free(security: Option<SecurityRequirements>) -> DefaultHfpHandsFree<'static> {
    let mut config = HfpConfig::hands_free();
    config.server_channel = server_channel();
    config.security = security;
    DefaultHfpHandsFree::new(config, pcm_i16()).unwrap()
}

fn hsp_gateway(security: Option<SecurityRequirements>) -> DefaultHspAudioGateway<'static> {
    let mut config = HspConfig::audio_gateway(server_channel());
    config.security = security;
    DefaultHspAudioGateway::new(config, pcm_u8()).unwrap()
}

fn hsp_headset(security: Option<SecurityRequirements>) -> DefaultHspHeadset<'static> {
    let mut config = HspConfig::headset();
    config.server_channel = server_channel();
    config.security = security;
    DefaultHspHeadset::new(config, pcm_u8()).unwrap()
}

/// A PBAP server and the RFCOMM session that the application shares with it.
struct PhoneBook {
    server: PbapRfcommServer,
    session: DefaultRfcommSession,
}

impl PhoneBook {
    fn poll_event(&mut self) -> Option<ServerEvent<'_>> {
        self.server.poll_event()
    }
}

impl CoreEventHandler for PhoneBook {
    type Error = bt_classic_pbap::Error;

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
        self.session.handle_core_event(now, event).unwrap();
        while let Some(event) = self.session.poll_event() {
            self.server.handle_rfcomm_event(now, &event)?;
        }
        self.server.handle_core_event(now, event)
    }
}

impl Registrar for PhoneBook {
    fn register<S: HostOps>(&self, stack: &mut S, owner: OwnerId) -> Result<(), Self::Error> {
        let psm = Psm::new(RFCOMM_PSM).unwrap();
        stack
            .register_psm_for(psm, owner, PsmPolicy::manual(1024))
            .unwrap();
        Ok(())
    }
}

impl Listening for PhoneBook {
    fn listen(&mut self, now: Instant) -> Result<(), Self::Error> {
        self.server.listen(now)
    }

    fn is_listening(&self) -> bool {
        self.server.is_listening()
    }
}

impl Timeline for PhoneBook {
    fn handle_timeout(&mut self, now: Instant) {
        self.session.handle_timeout(now);
        self.server.handle_timeout(now);
    }

    fn next_deadline(&self) -> Option<Instant> {
        bt_core::earliest([self.session.next_deadline(), self.server.next_deadline()])
    }
}

impl ActionSource for PhoneBook {
    type Action<'a> = L2capAction<'a>;

    fn poll_action(&mut self) -> Option<Self::Action<'_>> {
        while let Some(action) = self.server.poll_action() {
            match action {
                ObexAction::Rfcomm(action) => action.apply(&mut self.session, NOW).unwrap(),
                ObexAction::L2cap(action) => panic!("unexpected action {action:?}"),
            }
        }
        self.session.poll_action()
    }
}

fn phone_book(security: Option<SecurityRequirements>) -> PhoneBook {
    let config = PbapConfig {
        security,
        rfcomm_server_channel: server_channel(),
        ..PbapConfig::DEFAULT
    };
    PhoneBook {
        server: PbapRfcommServer::new(config).unwrap(),
        session: DefaultRfcommSession::new(RfcommConfig::default()).unwrap(),
    }
}

#[test]
fn spp_server_serves_every_link() {
    serves_every_link("SPP", || spp(None));
}

#[test]
fn spp_server_secures_every_link() {
    secures_every_link("SPP", || spp(required()));
}

#[test]
fn hfp_servers_serve_every_link() {
    serves_every_link("HFP gateway", || hfp_gateway(None));
    serves_every_link("HFP hands-free", || hfp_hands_free(None));
}

#[test]
fn hfp_servers_secure_every_link() {
    secures_every_link("HFP gateway", || hfp_gateway(required()));
    secures_every_link("HFP hands-free", || hfp_hands_free(required()));
}

#[test]
fn hsp_servers_serve_every_link() {
    serves_every_link("HSP gateway", || hsp_gateway(None));
    serves_every_link("HSP headset", || hsp_headset(None));
}

#[test]
fn hsp_servers_secure_every_link() {
    secures_every_link("HSP gateway", || hsp_gateway(required()));
    secures_every_link("HSP headset", || hsp_headset(required()));
}

#[test]
fn pbap_server_serves_every_link() {
    serves_every_link("PBAP", || phone_book(None));
}

#[test]
fn pbap_server_secures_every_link() {
    secures_every_link("PBAP", || phone_book(required()));
}

/// The first link ends while a second one is up. The second one is secured, and
/// then a third device connects.
fn secures_a_link_next_to_another<F: ListeningProfile + ActionSource>(name: &str, facade: F) {
    let [first, second, third] = [1, 2, 3].map(|raw| ConnHandle::new(raw).unwrap());
    let mut server = Server::new(facade);
    server.link_up(first);
    server.secure(first);
    server.link_up(second);
    server.link_down(first);
    server.secure(second);
    server.link_up(third);
    assert!(
        !server.accepts(third),
        "{name}: accepted the third link without security"
    );
    server.secure(third);
    assert!(
        server.accepts(third),
        "{name}: refused the third link with security"
    );
}

#[test]
fn the_security_of_another_link_does_not_count() {
    secures_a_link_next_to_another("SPP", spp(required()));
    secures_a_link_next_to_another("HFP gateway", hfp_gateway(required()));
    secures_a_link_next_to_another("HFP hands-free", hfp_hands_free(required()));
    secures_a_link_next_to_another("HSP gateway", hsp_gateway(required()));
    secures_a_link_next_to_another("HSP headset", hsp_headset(required()));
    secures_a_link_next_to_another("PBAP", phone_book(required()));
}

/// Drains the events of a facade and returns the links that it wants secured.
trait SecurityRequests {
    fn security_requests(&mut self) -> Vec<ConnHandle>;
}

macro_rules! security_requests {
    ($($facade:ty => $event:ident),* $(,)?) => {$(
        impl SecurityRequests for $facade {
            fn security_requests(&mut self) -> Vec<ConnHandle> {
                let mut links = Vec::new();
                while let Some(event) = self.poll_event() {
                    if let $event::SecurityRequired { handle, .. } = event {
                        links.push(handle);
                    }
                }
                links
            }
        }
    )*};
}

security_requests! {
    DefaultSpp => SppEvent,
    DefaultHfpAudioGateway<'_> => HfpEvent,
    DefaultHfpHandsFree<'_> => HfpEvent,
    DefaultHspAudioGateway<'_> => HspEvent,
    DefaultHspHeadset<'_> => HspEvent,
    PhoneBook => ServerEvent,
}

/// The first link ends while a second one is up. The second device requests
/// another service that needs security, and then a third device connects.
fn asks_for_the_security_of_its_own_link<F>(name: &str, facade: F)
where
    F: ListeningProfile + ActionSource + SecurityRequests,
{
    let [first, second, third] = [1, 2, 3].map(|raw| ConnHandle::new(raw).unwrap());
    let mut server = Server::new(facade);
    server.link_up(first);
    server.link_up(second);
    server.link_down(first);
    assert_eq!(server.facade.security_requests(), [first], "{name}");
    server.request(second, OTHER_PSM);
    assert_eq!(server.facade.security_requests(), [second], "{name}");

    server.link_up(third);
    assert_eq!(
        server.facade.security_requests(),
        [third],
        "{name}: did not ask for the security of the third link"
    );
    server.secure(third);
    assert!(
        server.accepts(third),
        "{name}: refused the third link with security"
    );
}

#[test]
fn a_security_request_for_another_link_does_not_count() {
    asks_for_the_security_of_its_own_link("SPP", spp(required()));
    asks_for_the_security_of_its_own_link("HFP gateway", hfp_gateway(required()));
    asks_for_the_security_of_its_own_link("HFP hands-free", hfp_hands_free(required()));
    asks_for_the_security_of_its_own_link("HSP gateway", hsp_gateway(required()));
    asks_for_the_security_of_its_own_link("HSP headset", hsp_headset(required()));
    asks_for_the_security_of_its_own_link("PBAP", phone_book(required()));
}
