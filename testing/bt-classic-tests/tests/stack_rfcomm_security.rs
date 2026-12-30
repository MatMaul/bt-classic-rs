//! The security requirement of a standalone RFCOMM server applies to every
//! ACL link, whatever handle the controller assigns to it, and to the audio link
//! of a call as well.

mod support;

use bt_classic_core::{
    ActionSource, DefaultHost, EncryptionEnabled, Event, HostConfig, ListeningProfile, OwnerId,
    PendingActions, SecurityRequirements, drive,
};
use bt_classic_hfp::{DefaultHfpAudioGateway, DefaultHfpHandsFree, HfpConfig};
use bt_classic_hsp::{DefaultHspAudioGateway, DefaultHspHeadset, HspConfig};
use bt_classic_rfcomm::ServerChannel;
use bt_classic_spp::{DefaultSpp, SppConfig};
use bt_classic_tests::support::pcm::{pcm_i16, pcm_u8};
use bt_core::{BdAddr, ClassOfDevice, ConnHandle, Instant, PbFlag, Role, Status};
use support::{
    fake_controller::FakeController,
    stack::{PEER_A, establish_link, initialized_with, l2cap_pdu, signal_command},
};

const RFCOMM_PSM: u16 = 0x0003;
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
        let config = HostConfig {
            accept_incoming_sco: true,
            ..HostConfig::default()
        };
        let mut host = initialized_with(&controller, config, NOW);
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

    /// Each device has its own address.
    fn addr(handle: ConnHandle) -> BdAddr {
        let mut raw = PEER_A.octets();
        raw[0] ^= handle.raw() as u8;
        BdAddr::new(raw)
    }

    fn link_up(&mut self, handle: ConnHandle) {
        let addr = Self::addr(handle);
        establish_link(&mut self.host, &self.controller, NOW, handle, addr);
        // `establish_link` consumes the events of the host.
        let connected = Event::Connected {
            handle,
            addr,
            role: Role::Central,
            encryption: EncryptionEnabled::Off,
        };
        assert!(self.facade.handle_core_event(NOW, &connected).is_ok());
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
        let cid = self.next_cid;
        self.next_cid += 1;
        let identifier = cid as u8;
        let mut request = Vec::from(RFCOMM_PSM.to_le_bytes());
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
        let result = result.expect("the request was not answered");
        assert_ne!(result, 0x0001, "the request was left pending");
        result == 0
    }
}

impl<F: ListeningProfile + ActionSource> Server<F> {
    /// Requests an eSCO link and returns whether the server accepts it.
    fn accepts_audio(&mut self, handle: ConnHandle) -> bool {
        const ESCO: u8 = 2;
        let class = ClassOfDevice::UNSPECIFIED;
        let addr = Self::addr(handle);
        let (host, controller) = (&mut self.host, &self.controller);
        controller.connection_request(host, NOW, addr, class, ESCO);
        self.service();
        let answers: Vec<_> = self
            .controller
            .poll_commands(&mut self.host)
            .iter()
            .filter_map(|command| match command.opcode {
                0x0429 | 0x043e => Some(true),
                0x042a => Some(false),
                _ => None,
            })
            .collect();
        assert_eq!(answers.len(), 1, "the request needs one answer");
        answers[0]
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
}

/// A device can ask for the audio link without opening RFCOMM first.
fn secures_audio<F: ListeningProfile + ActionSource>(name: &str, facade: impl Fn() -> F) {
    let handle = ConnHandle::new(1).unwrap();
    let mut server = Server::new(facade());
    server.link_up(handle);
    assert!(
        !server.accepts_audio(handle),
        "{name}: audio without security"
    );

    let mut server = Server::new(facade());
    server.link_up(handle);
    server.secure(handle);
    assert!(
        server.accepts_audio(handle),
        "{name}: no audio with security"
    );
}

#[test]
fn incoming_audio_needs_the_security_of_the_profile() {
    secures_audio("HFP gateway", || hfp_gateway(required()));
    secures_audio("HFP hands-free", || hfp_hands_free(required()));
    secures_audio("HSP gateway", || hsp_gateway(required()));
    secures_audio("HSP headset", || hsp_headset(required()));
}
