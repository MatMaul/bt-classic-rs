//! Composed-facade tests for `bt_classic::stack`.

#[cfg(feature = "map")]
use bt_classic::stack::MAP_NOTIFICATION_OWNER;
use bt_classic::stack::{
    A2DP_OWNER, AUDIO_OWNER, AVRCP_OWNER, ComposedStack, Config, DefaultComposedStack, HFP_OWNER,
    HSP_OWNER, HfpRoleConfig, HspRoleConfig, Media, RFCOMM_OWNER, SPP_OWNER,
};
#[cfg(feature = "sink")]
use bt_classic::stack::{A2dpRoleConfig, AvrcpRoleConfig};
#[cfg(any(feature = "pbap", feature = "map"))]
use bt_classic::stack::{OBEX_OWNER, ObexServerConfig};
#[cfg(feature = "sink")]
use bt_classic_a2dp::SinkConfig;
#[cfg(feature = "sink")]
use bt_classic_avrcp::AvrcpConfig;
#[cfg(feature = "sink")]
use bt_classic_core::AttributeList;
use bt_classic_core::{
    AttributeRange, ChannelDirection, ChannelId, ConnectionResult, HostOps, L2capAction,
    L2capChannelParams, OwnerId, PendingActions, PsmPolicy, RoutedEvent, ScoParams,
};
use bt_classic_core::{pcm::PcmBuffers, pcm::PcmRing};
#[cfg(feature = "sink")]
use bt_classic_hfp::HfpRole;
use bt_classic_hfp::{HfpConfig, HfpState};
#[cfg(feature = "sink")]
use bt_classic_hsp::HspRole;
use bt_classic_hsp::{HspConfig, HspState};
use bt_classic_rfcomm::{MccType, Pn, ServerChannel, frame, mcc};
use bt_core::{ConnHandle, Error, HostRejectReason, Role, Status, Uuid};

const HFP_CHANNEL: u8 = 3;
const HSP_CHANNEL: u8 = 4;
const SPP_CHANNEL: u8 = 5;

fn channel(raw: u8) -> ServerChannel {
    ServerChannel::new(raw).unwrap()
}

fn handle() -> ConnHandle {
    ConnHandle::new(1).unwrap()
}

fn cid() -> ChannelId {
    ChannelId::new(0x40).unwrap()
}

/// A recording `HostOps` double.
///
/// It claims every channel for the manager that first accepts or connects it,
/// so the core's owner checks behave as they do on a real stack.
struct FakeStack {
    psm_owners: [Option<(u16, OwnerId)>; 8],
    registered: usize,
    channel_owner: Option<OwnerId>,
    sends: usize,
    connects: usize,
    accepts: usize,
    rejects: usize,
    disconnects: usize,
    sco_accepts: usize,
    sdp_connect_owners: Vec<OwnerId>,
    sdp_disconnect_owners: Vec<OwnerId>,
    sdp_search_owners: Vec<OwnerId>,
    sdp_continue_owners: Vec<OwnerId>,
}

impl FakeStack {
    fn new() -> Self {
        Self {
            psm_owners: [None; 8],
            registered: 0,
            // An inbound channel starts unowned so an owner may claim it.
            channel_owner: Some(OwnerId::UNOWNED),
            sends: 0,
            connects: 0,
            accepts: 0,
            rejects: 0,
            disconnects: 0,
            sco_accepts: 0,
            sdp_connect_owners: Vec::new(),
            sdp_disconnect_owners: Vec::new(),
            sdp_search_owners: Vec::new(),
            sdp_continue_owners: Vec::new(),
        }
    }

    fn owner_of(&self, psm: u16) -> Option<OwnerId> {
        self.psm_owners
            .iter()
            .flatten()
            .find(|(candidate, _)| *candidate == psm)
            .map(|(_, owner)| *owner)
    }
}

impl HostOps for FakeStack {
    fn register_psm(
        &mut self,
        _psm: bt_classic_core::Psm,
        _policy: PsmPolicy,
    ) -> Result<(), Error> {
        self.registered += 1;
        Ok(())
    }

    fn register_psm_for(
        &mut self,
        psm: bt_classic_core::Psm,
        owner: OwnerId,
        _policy: PsmPolicy,
    ) -> Result<(), Error> {
        self.registered += 1;
        if let Some(slot) = self.psm_owners.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some((psm.get(), owner));
        }
        Ok(())
    }

    fn psm_owner(&self, psm: bt_classic_core::Psm) -> Option<OwnerId> {
        self.owner_of(psm.get())
    }

    fn set_psm_owner(&mut self, psm: bt_classic_core::Psm, owner: OwnerId) -> Result<(), Error> {
        if let Some(slot) = self.psm_owners.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some((psm.get(), owner));
        }
        Ok(())
    }

    fn sdp_connect(&mut self, _now: bt_core::Instant, _handle: ConnHandle) -> Result<(), Error> {
        Ok(())
    }

    fn sdp_disconnect(&mut self, _handle: ConnHandle) -> Result<(), Error> {
        Ok(())
    }

    fn sdp_search_attributes(
        &mut self,
        _handle: ConnHandle,
        _pattern: &[Uuid],
        _attributes: &[AttributeRange],
        _max_bytes: u16,
    ) -> Result<(), Error> {
        Ok(())
    }

    fn sdp_continue(&mut self, _handle: ConnHandle) -> Result<(), Error> {
        Ok(())
    }

    fn sdp_connect_for(
        &mut self,
        _now: bt_core::Instant,
        _handle: ConnHandle,
        owner: OwnerId,
    ) -> Result<(), Error> {
        self.sdp_connect_owners.push(owner);
        Ok(())
    }

    fn sdp_disconnect_for(&mut self, _handle: ConnHandle, owner: OwnerId) -> Result<(), Error> {
        self.sdp_disconnect_owners.push(owner);
        Ok(())
    }

    fn sdp_search_attributes_for(
        &mut self,
        _handle: ConnHandle,
        _pattern: &[Uuid],
        _attributes: &[AttributeRange],
        _max_bytes: u16,
        owner: OwnerId,
    ) -> Result<(), Error> {
        self.sdp_search_owners.push(owner);
        Ok(())
    }

    fn sdp_continue_for(&mut self, _handle: ConnHandle, owner: OwnerId) -> Result<(), Error> {
        self.sdp_continue_owners.push(owner);
        Ok(())
    }

    fn l2cap_owner(&self, _cid: ChannelId) -> Option<OwnerId> {
        self.channel_owner
    }

    fn l2cap_set_owner(&mut self, _cid: ChannelId, owner: OwnerId) -> Result<(), Error> {
        self.channel_owner = Some(owner);
        Ok(())
    }

    fn l2cap_connect_with_params(
        &mut self,
        _now: bt_core::Instant,
        _handle: ConnHandle,
        _psm: bt_classic_core::Psm,
        _params: L2capChannelParams,
    ) -> Result<ChannelId, Error> {
        self.connects += 1;
        Ok(cid())
    }

    fn l2cap_accept_with_params(
        &mut self,
        _cid: ChannelId,
        _params: L2capChannelParams,
    ) -> Result<(), Error> {
        self.accepts += 1;
        Ok(())
    }

    fn l2cap_reject(&mut self, _cid: ChannelId, _result: ConnectionResult) -> Result<(), Error> {
        self.rejects += 1;
        Ok(())
    }

    fn l2cap_send(&mut self, _cid: ChannelId, _data: &[u8]) -> Result<(), Error> {
        self.sends += 1;
        Ok(())
    }

    fn l2cap_disconnect(&mut self, _cid: ChannelId) -> Result<(), Error> {
        self.disconnects += 1;
        Ok(())
    }

    fn sco_send(&mut self, _handle: ConnHandle, _data: &[u8]) -> Result<(), Error> {
        Ok(())
    }

    fn setup_sco(
        &mut self,
        _now: bt_core::Instant,
        _handle: ConnHandle,
        _params: ScoParams,
    ) -> Result<(), Error> {
        Ok(())
    }

    fn accept_sco(
        &mut self,
        _now: bt_core::Instant,
        _handle: ConnHandle,
        _params: ScoParams,
    ) -> Result<(), Error> {
        self.sco_accepts += 1;
        Ok(())
    }

    fn reject_sco(&mut self, _handle: ConnHandle, _reason: HostRejectReason) -> Result<(), Error> {
        Ok(())
    }

    fn disconnect_sco(&mut self, _handle: ConnHandle) -> Result<(), Error> {
        Ok(())
    }
}

struct Fixture {
    stack: ComposedStack<'static>,
    fake: FakeStack,
}

fn fixture() -> Fixture {
    let mut fixture = fixture_unlistened();
    fixture.stack.listen(bt_core::Instant::ZERO).unwrap();
    fixture
}

fn fixture_unlistened() -> Fixture {
    fixture_unlistened_with(|_| {})
}

fn fixture_unlistened_with(configure: impl FnOnce(&mut Config)) -> Fixture {
    // Leak the PCM storage so the stack can borrow it for the test's lifetime.
    let a2dp = std::boxed::Box::leak(std::boxed::Box::new([0i16; 512]));
    let hfp_tx = std::boxed::Box::leak(std::boxed::Box::new([0i16; 256]));
    let hfp_rx = std::boxed::Box::leak(std::boxed::Box::new([0i16; 256]));
    let hsp_tx = std::boxed::Box::leak(std::boxed::Box::new([0u8; 256]));
    let hsp_rx = std::boxed::Box::leak(std::boxed::Box::new([0u8; 256]));

    let mut config = Config::default();
    config.hfp = Some(HfpRoleConfig::AudioGateway(HfpConfig::audio_gateway(
        channel(HFP_CHANNEL),
    )));
    config.hsp = Some(HspRoleConfig::AudioGateway(HspConfig::audio_gateway(
        channel(HSP_CHANNEL),
    )));
    config.spp = Some(bt_classic_spp::SppConfig::server(channel(SPP_CHANNEL)));
    configure(&mut config);
    let media = Media::new()
        .with_a2dp(PcmRing::new(a2dp))
        .with_hfp(PcmBuffers::new(hfp_tx, hfp_rx))
        .with_hsp(PcmBuffers::new(hsp_tx, hsp_rx));

    let stack = ComposedStack::new(config, media).unwrap();
    let mut fake = FakeStack::new();
    stack.register(&mut fake).unwrap();
    Fixture { stack, fake }
}

fn control_frame(dlci: u8, command: bool, control: u8) -> std::vec::Vec<u8> {
    let mut buffer = [0u8; 8];
    let len = frame::encode(&mut buffer, dlci, command, control, None, &[]).unwrap();
    buffer[..len].to_vec()
}

fn pn_frame(dlci: u8) -> std::vec::Vec<u8> {
    let pn = Pn {
        dlci,
        flow_control: 0,
        priority: 0,
        ack_timer: 0,
        max_frame_size: 127,
        max_retransmissions: 0,
        credits: 0,
    };
    let mut value = [0u8; Pn::LEN];
    pn.encode(&mut value);
    let mut info = [0u8; 16];
    let len = mcc::encode_info(&mut info, MccType::Pn, true, &value).unwrap();
    let mut buffer = [0u8; 32];
    let frame_len = frame::encode(
        &mut buffer,
        0,
        true,
        frame::control(frame::FrameType::Uih, false),
        None,
        &info[..len],
    )
    .unwrap();
    buffer[..frame_len].to_vec()
}

fn data_frame(dlci: u8, data: &[u8]) -> std::vec::Vec<u8> {
    let mut buffer = [0u8; 128];
    let len = frame::encode(
        &mut buffer,
        dlci,
        true,
        frame::control(frame::FrameType::Uih, false),
        None,
        data,
    )
    .unwrap();
    buffer[..len].to_vec()
}

fn open_dlc(fixture: &mut Fixture, dlci: u8) {
    let now = bt_core::Instant::ZERO;
    let pn = pn_frame(dlci);
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&pn), Some(RFCOMM_OWNER)))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    let sabm = control_frame(dlci, true, frame::control(frame::FrameType::Sabm, true));
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&sabm), Some(RFCOMM_OWNER)))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
}

fn connected_event() -> bt_classic_core::Event<'static> {
    bt_classic_core::Event::Connected {
        handle: handle(),
        addr: bt_core::BdAddr::NULL,
        role: Role::Central,
        encryption: Default::default(),
    }
}

fn l2cap_data(data: &[u8]) -> bt_classic_core::Event<'_> {
    bt_classic_core::Event::L2capData {
        handle: handle(),
        cid: cid(),
        data,
    }
}

fn open_inbound_mux(fixture: &mut Fixture) {
    let now = bt_core::Instant::ZERO;
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::L2capChannelRequest {
                    handle: handle(),
                    cid: cid(),
                    psm: bt_classic_rfcomm::PSM,
                },
                Some(RFCOMM_OWNER),
            ),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::L2capChannelOpened {
                    handle: handle(),
                    cid: cid(),
                    psm: bt_classic_rfcomm::PSM,
                    mtu: 672,
                    direction: ChannelDirection::Inbound,
                },
                Some(RFCOMM_OWNER),
            ),
        )
        .unwrap();

    let sabm = control_frame(0, true, frame::control(frame::FrameType::Sabm, true));
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&sabm), Some(RFCOMM_OWNER)))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
}

#[test]
fn register_assigns_one_owner_per_profile() {
    let fixture = fixture();
    assert!(fixture.fake.registered >= 2);
    assert_eq!(
        fixture.fake.owner_of(bt_classic_rfcomm::PSM),
        Some(RFCOMM_OWNER)
    );
    assert_eq!(fixture.fake.owner_of(0x0019), Some(A2DP_OWNER));
    assert_eq!(fixture.fake.owner_of(0x0017), Some(AVRCP_OWNER));
    assert_eq!(fixture.fake.owner_of(0x0100), None);
    assert_ne!(A2DP_OWNER, AVRCP_OWNER);
    assert_ne!(A2DP_OWNER, RFCOMM_OWNER);
    assert_ne!(SPP_OWNER, AUDIO_OWNER);
    assert_ne!(HFP_OWNER, HSP_OWNER);
    assert_eq!(HFP_OWNER, AUDIO_OWNER);
}

#[test]
fn listen_registers_every_server_channel_once_the_link_is_up() {
    let mut fixture = fixture();
    fixture
        .stack
        .handle_event(
            bt_core::Instant::ZERO,
            RoutedEvent::new(connected_event(), None),
        )
        .unwrap();
    assert!(fixture.stack.is_listening_on(channel(HFP_CHANNEL)));
    assert!(fixture.stack.is_listening_on(channel(HSP_CHANNEL)));
    assert!(fixture.stack.is_listening_on(channel(SPP_CHANNEL)));
    assert!(!fixture.stack.is_listening_on(channel(9)));
}

#[cfg(feature = "pbap")]
#[test]
fn pbap_server_registers_its_psm_and_server_channel() {
    let mut fixture = fixture_unlistened_with(|config| {
        config.obex_server = Some(ObexServerConfig::Pbap(bt_classic_pbap::PbapConfig {
            security: Some(bt_classic_core::SecurityRequirements::NONE),
            rfcomm_server_channel: channel(6),
            ..bt_classic_pbap::PbapConfig::DEFAULT
        }));
    });

    assert!(fixture.stack.uses_rfcomm());
    assert_eq!(
        fixture.fake.owner_of(bt_classic_pbap::PSM),
        Some(OBEX_OWNER)
    );
    assert!(fixture.stack.pbap().is_some());

    let now = bt_core::Instant::ZERO;
    fixture.stack.listen(now).unwrap();
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert!(fixture.stack.is_listening_on(channel(6)));
}

#[cfg(feature = "map")]
#[test]
fn map_servers_register_their_psms_and_server_channels() {
    let map_config = bt_classic_map::MapConfig {
        security: Some(bt_classic_core::SecurityRequirements::NONE),
        mas_rfcomm_server_channel: channel(7),
        mns_rfcomm_server_channel: channel(8),
        ..bt_classic_map::MapConfig::DEFAULT
    };
    let mut fixture = fixture_unlistened_with(|config| {
        config.obex_server = Some(ObexServerConfig::Map(map_config));
        config.map_notification = Some(map_config);
    });

    assert_eq!(fixture.fake.owner_of(bt_classic_map::PSM), Some(OBEX_OWNER));
    assert_eq!(
        fixture.fake.owner_of(bt_classic_map::MNS_PSM),
        Some(MAP_NOTIFICATION_OWNER)
    );
    assert!(fixture.stack.map().is_some());
    assert!(fixture.stack.map_notification().is_some());

    let now = bt_core::Instant::ZERO;
    fixture.stack.listen(now).unwrap();
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert!(fixture.stack.is_listening_on(channel(7)));
    assert!(fixture.stack.is_listening_on(channel(8)));
}

#[cfg(feature = "sink")]
#[test]
fn config_selects_sink_roles() {
    let mut fixture = fixture_unlistened_with(|config| {
        config.a2dp = Some(A2dpRoleConfig::Sink(SinkConfig::default()));
        config.avrcp = Some(AvrcpRoleConfig::Controller(AvrcpConfig::default()));
        config.hfp = Some(HfpRoleConfig::HandsFree(HfpConfig::hands_free()));
        let mut hsp = HspConfig::headset();
        hsp.server_channel = channel(HSP_CHANNEL);
        config.hsp = Some(HspRoleConfig::Headset(hsp));
        config.spp = None;
    });

    assert!(fixture.stack.a2dp_sink().is_some());
    assert!(fixture.stack.a2dp_source().is_none());
    assert!(fixture.stack.avrcp_controller().is_some());
    assert!(fixture.stack.avrcp_target().is_none());
    assert_eq!(fixture.stack.hfp().unwrap().role(), HfpRole::HandsFree);
    assert_eq!(fixture.stack.hsp().unwrap().role(), HspRole::Headset);

    let now = bt_core::Instant::ZERO;
    fixture.stack.listen(now).unwrap();
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    assert!(fixture.stack.is_listening_on(channel(HFP_CHANNEL)));
    assert!(fixture.stack.is_listening_on(channel(HSP_CHANNEL)));
}

#[test]
fn config_selects_audio_profiles_at_listen() {
    let mut fixture = fixture_unlistened_with(|config| {
        config.hsp = None;
    });
    let now = bt_core::Instant::ZERO;
    fixture.stack.listen(now).unwrap();
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    assert!(fixture.stack.is_listening_on(channel(HFP_CHANNEL)));
    assert!(!fixture.stack.is_listening_on(channel(HSP_CHANNEL)));
    // Non-audio RFCOMM profiles still listen.
    assert!(fixture.stack.is_listening_on(channel(SPP_CHANNEL)));
    assert!(fixture.stack.hfp().is_some());
    assert!(fixture.stack.hsp().is_none());
}

#[test]
fn a_foreign_action_on_an_owned_channel_is_rejected() {
    let mut fake = FakeStack::new();
    fake.l2cap_set_owner(cid(), A2DP_OWNER).unwrap();
    let mut pending = PendingActions::new();
    let result = L2capAction::Disconnect { cid: cid() }.apply_for(
        AVRCP_OWNER,
        &mut fake,
        bt_core::Instant::ZERO,
        &mut pending,
    );
    assert_eq!(result, Err(Error::NotOwner));
    assert_eq!(fake.disconnects, 0);
}

#[test]
fn rfcomm_routes_each_inbound_dlc_to_the_owning_profile() {
    let mut fixture = fixture();
    let now = bt_core::Instant::ZERO;
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    open_inbound_mux(&mut fixture);

    // DLCI 6 is server channel 3: the HFP Audio Gateway.
    let pn = pn_frame(6);
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&pn), Some(RFCOMM_OWNER)))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    let sabm = control_frame(6, true, frame::control(frame::FrameType::Sabm, true));
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&sabm), Some(RFCOMM_OWNER)))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    assert_eq!(fixture.stack.hfp().unwrap().dlci(), Some(6));
    // The SPP facade must not answer another profile's DLC.
    assert!(!fixture.stack.spp().unwrap().is_connected());

    // DLCI 8 is server channel 4: the HSP Audio Gateway.
    let pn = pn_frame(8);
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&pn), Some(RFCOMM_OWNER)))
        .unwrap();
    let sabm = control_frame(8, true, frame::control(frame::FrameType::Sabm, true));
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&sabm), Some(RFCOMM_OWNER)))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert_eq!(fixture.stack.hsp().unwrap().dlci(), Some(8));

    // DLCI 10 is server channel 5: SPP.
    let pn = pn_frame(10);
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&pn), Some(RFCOMM_OWNER)))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    let sabm = control_frame(10, true, frame::control(frame::FrameType::Sabm, true));
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&sabm), Some(RFCOMM_OWNER)))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert!(fixture.stack.spp().unwrap().is_connected());
    // HFP still owns only its own DLC.
    assert_eq!(fixture.stack.hfp().unwrap().dlci(), Some(6));
}

#[test]
fn hfp_and_hsp_share_one_rfcomm_session() {
    let mut fixture = fixture();
    let now = bt_core::Instant::ZERO;
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    open_inbound_mux(&mut fixture);

    open_dlc(&mut fixture, 6);
    open_dlc(&mut fixture, 8);

    assert_eq!(fixture.stack.hfp().unwrap().dlci(), Some(6));
    assert_eq!(fixture.stack.hsp().unwrap().dlci(), Some(8));

    // HSP data on DLCI 8 reaches only the HSP engine. `AT+CKPD` makes the HSP
    // Audio Gateway emit a button event and queue one `OK`.
    let before = fixture.fake.sends;
    let frame = data_frame(8, b"AT+CKPD=200\r");
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(l2cap_data(&frame), Some(RFCOMM_OWNER)),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    let hsp_events: std::vec::Vec<_> =
        std::iter::from_fn(|| fixture.stack.hsp().and_then(|hsp| hsp.poll_event())).collect();
    assert!(
        hsp_events
            .iter()
            .any(|event| matches!(event, bt_classic_hsp::HspEvent::ButtonPressed { .. }))
    );
    assert_eq!(
        fixture.fake.sends,
        before + 1,
        "only the HSP engine answered the HSP command"
    );

    // HFP data on DLCI 6 reaches only the HFP engine. The Audio Gateway answers
    // `AT+BRSF` without producing an HSP button event.
    let before = fixture.fake.sends;
    let frame = data_frame(6, b"AT+BRSF=0\r");
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(l2cap_data(&frame), Some(RFCOMM_OWNER)),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert!(
        fixture.fake.sends > before,
        "the HFP engine answered the HFP command"
    );
    assert!(
        !std::iter::from_fn(|| fixture.stack.hsp().and_then(|hsp| hsp.poll_event()))
            .any(|event| matches!(event, bt_classic_hsp::HspEvent::ButtonPressed { .. }))
    );

    // The first opened audio profile owns the single SCO link. A broadcast SCO
    // request must reach only HFP, not both engines.
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::ScoConnectionRequest {
                    addr: bt_core::BdAddr::NULL,
                    link_type: bt_classic_core::ScoLinkType::Sco,
                },
                None,
            ),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert_eq!(fixture.fake.sco_accepts, 1);

    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::ScoConnected {
                    handle: ConnHandle::new(2).unwrap(),
                    acl_handle: handle(),
                    addr: bt_core::BdAddr::NULL,
                    link_type: bt_classic_core::ScoLinkType::Sco,
                },
                None,
            ),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert!(fixture.stack.hfp().unwrap().is_audio_active());
    assert!(!fixture.stack.hsp().unwrap().is_audio_active());
}

#[cfg(feature = "sink")]
fn hands_free_fixture() -> Fixture {
    let mut fixture = fixture_unlistened_with(|config| {
        let mut hfp = HfpConfig::hands_free();
        hfp.server_channel = channel(HFP_CHANNEL);
        config.hfp = Some(HfpRoleConfig::HandsFree(hfp));
        let mut hsp = HspConfig::headset();
        hsp.server_channel = channel(HSP_CHANNEL);
        config.hsp = Some(HspRoleConfig::Headset(hsp));
    });
    fixture.stack.listen(bt_core::Instant::ZERO).unwrap();
    fixture
}

fn close_dlc(fixture: &mut Fixture, dlci: u8) {
    let now = bt_core::Instant::ZERO;
    let disc = control_frame(dlci, true, frame::control(frame::FrameType::Disc, true));
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&disc), Some(RFCOMM_OWNER)))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
}

fn voice_dlcis(fixture: &mut Fixture) -> [Option<u8>; 2] {
    let hfp = fixture.stack.hfp().unwrap().dlci();
    [hfp, fixture.stack.hsp().unwrap().dlci()]
}

const VOICE_DLCIS: [Option<u8>; 2] = [Some(HFP_CHANNEL << 1), Some(HSP_CHANNEL << 1)];

fn serves_a_channel_that_opens_again(mut fixture: Fixture) {
    let now = bt_core::Instant::ZERO;
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    open_inbound_mux(&mut fixture);
    for _ in 0..2 {
        for dlci in VOICE_DLCIS.into_iter().flatten() {
            open_dlc(&mut fixture, dlci);
        }
        assert_eq!(voice_dlcis(&mut fixture), VOICE_DLCIS);
        for dlci in VOICE_DLCIS.into_iter().flatten() {
            close_dlc(&mut fixture, dlci);
        }
        assert_eq!(voice_dlcis(&mut fixture), [None, None]);
    }
}

#[test]
fn the_gateways_serve_a_channel_that_opens_again() {
    serves_a_channel_that_opens_again(fixture());
}

#[cfg(feature = "sink")]
#[test]
fn the_hands_free_units_serve_a_channel_that_opens_again() {
    serves_a_channel_that_opens_again(hands_free_fixture());
}

/// Starts a search on both voice profiles, and opens their channels meanwhile.
fn open_during_the_search(fixture: &mut Fixture) {
    let now = bt_core::Instant::ZERO;
    let peer = bt_core::BdAddr::NULL;
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    open_inbound_mux(fixture);
    fixture.stack.hfp().unwrap().connect(now, peer).unwrap();
    fixture.stack.hsp().unwrap().connect(now, peer).unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert_eq!(fixture.stack.hfp().unwrap().state(), HfpState::Discovering);
    assert_eq!(fixture.stack.hsp().unwrap().state(), HspState::Discovering);
    for dlci in VOICE_DLCIS.into_iter().flatten() {
        open_dlc(fixture, dlci);
    }
    assert_eq!(voice_dlcis(fixture), VOICE_DLCIS);
}

#[test]
fn the_gateways_serve_a_channel_that_opens_during_the_search() {
    open_during_the_search(&mut fixture());
}

#[cfg(feature = "sink")]
#[test]
fn a_late_search_result_does_not_replace_the_exchanged_features() {
    const EXCHANGED: u32 = 0x0beb;
    // The Audio Gateway class, the RFCOMM channel, and the features 0x0001. A
    // record has no bit for the features that only the exchange carries.
    const RECORD: &[u8] = &[
        0x09, 0x00, 0x01, 0x35, 0x03, 0x19, 0x11, 0x1f, // ServiceClassIDList
        0x09, 0x00, 0x04, 0x35, 0x0c, // ProtocolDescriptorList
        0x35, 0x03, 0x19, 0x01, 0x00, // L2CAP
        0x35, 0x05, 0x19, 0x00, 0x03, 0x08, 0x09, // RFCOMM, channel 9
        0x09, 0x03, 0x11, 0x09, 0x00, 0x01, // SupportedFeatures
    ];
    let mut fixture = hands_free_fixture();
    let now = bt_core::Instant::ZERO;
    open_during_the_search(&mut fixture);

    let answer = data_frame(HFP_CHANNEL << 1, b"\r\n+BRSF: 3051\r\n\r\nOK\r\n");
    let search_done = [
        (l2cap_data(&answer), RFCOMM_OWNER),
        (
            bt_classic_core::Event::L2capChannelOpened {
                handle: handle(),
                cid: ChannelId::new(0x41).unwrap(),
                psm: bt_classic_core::Psm::SDP.get(),
                mtu: 672,
                direction: ChannelDirection::Outbound,
            },
            HFP_OWNER,
        ),
        (
            bt_classic_core::Event::SdpServiceRecord {
                handle: handle(),
                record_handle: 0x1_0001,
                attributes: AttributeList::new(RECORD),
            },
            HFP_OWNER,
        ),
        (
            bt_classic_core::Event::SdpComplete {
                handle: handle(),
                total_records: 1,
            },
            HFP_OWNER,
        ),
    ];
    for (event, owner) in search_done {
        fixture
            .stack
            .handle_event(now, RoutedEvent::new(event, Some(owner)))
            .unwrap();
        fixture.stack.service(now, &mut fixture.fake).unwrap();
        assert_eq!(fixture.stack.hfp().unwrap().peer_features(), EXCHANGED);
    }
    assert_eq!(voice_dlcis(&mut fixture), VOICE_DLCIS);
}

#[test]
fn audio_profiles_tag_their_sdp_transactions_with_distinct_owners() {
    let mut fixture = fixture();
    let now = bt_core::Instant::ZERO;
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();

    fixture
        .stack
        .hfp()
        .unwrap()
        .connect(now, bt_core::BdAddr::NULL)
        .unwrap();
    fixture
        .stack
        .hsp()
        .unwrap()
        .connect(now, bt_core::BdAddr::NULL)
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    assert_eq!(
        fixture.fake.sdp_connect_owners,
        std::vec![HFP_OWNER, HSP_OWNER],
        "each audio profile starts its own SDP transaction"
    );
}

#[test]
fn link_teardown_resets_every_rfcomm_profile() {
    let mut fixture = fixture();
    let now = bt_core::Instant::ZERO;
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    open_inbound_mux(&mut fixture);

    let pn = pn_frame(10);
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&pn), Some(RFCOMM_OWNER)))
        .unwrap();
    let sabm = control_frame(10, true, frame::control(frame::FrameType::Sabm, true));
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&sabm), Some(RFCOMM_OWNER)))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert!(fixture.stack.spp().unwrap().is_connected());

    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::Disconnected {
                    handle: handle(),
                    addr: bt_core::BdAddr::NULL,
                    reason: Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                },
                None,
            ),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    assert!(!fixture.stack.spp().unwrap().is_connected());
    assert_eq!(
        (
            fixture.stack.hfp().unwrap().dlci(),
            fixture.stack.hsp().unwrap().dlci()
        ),
        (None, None)
    );
    assert_eq!(fixture.stack.rfcomm_handle(), None);
}

#[test]
fn disconnect_rfcomm_tears_down_every_rfcomm_profile() {
    let mut fixture = fixture();
    let now = bt_core::Instant::ZERO;
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    open_inbound_mux(&mut fixture);

    let pn = pn_frame(10);
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&pn), Some(RFCOMM_OWNER)))
        .unwrap();
    let sabm = control_frame(10, true, frame::control(frame::FrameType::Sabm, true));
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&sabm), Some(RFCOMM_OWNER)))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert!(fixture.stack.spp().unwrap().is_connected());

    fixture.stack.disconnect_rfcomm(now).unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    assert!(!fixture.stack.spp().unwrap().is_connected());
    assert_eq!(
        (
            fixture.stack.hfp().unwrap().dlci(),
            fixture.stack.hsp().unwrap().dlci()
        ),
        (None, None)
    );

    // A second teardown on an already-closing session is a no-op.
    fixture.stack.disconnect_rfcomm(now).unwrap();
}

#[test]
fn custom_const_capacities_and_default_alias_construct() {
    type Small = ComposedStack<'static, 4, 512, 512, 8, 60, 8, 8>;
    let stack: Small = ComposedStack::new(Config::empty(), Media::new()).unwrap();
    assert!(!stack.uses_rfcomm());

    let _: DefaultComposedStack<'static> =
        ComposedStack::new(Config::empty(), Media::new()).unwrap();
}

#[test]
fn deadlines_aggregate_the_session_and_profiles() {
    let mut fixture = fixture();
    let now = bt_core::Instant::ZERO;
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    assert_eq!(fixture.stack.next_deadline(), None);

    // Start an outbound SPP DLC. RFCOMM opens its multiplexer and arms the
    // SABM response timer, so the session contributes a deadline.
    fixture
        .stack
        .spp()
        .unwrap()
        .connect_channel(now, bt_core::BdAddr::NULL, channel(1))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::L2capChannelOpened {
                    handle: handle(),
                    cid: cid(),
                    psm: bt_classic_rfcomm::PSM,
                    mtu: 672,
                    direction: ChannelDirection::Outbound,
                },
                Some(RFCOMM_OWNER),
            ),
        )
        .unwrap();

    let session_deadline = fixture.stack.next_deadline();
    assert!(
        session_deadline.is_some(),
        "an in-flight multiplexer procedure has a deadline"
    );

    // Every profile's own deadline is also considered; none of the idle
    // profiles has one yet, so the aggregate is the session deadline.
    let aggregate = fixture.stack.next_deadline();
    assert_eq!(aggregate, session_deadline);
}

#[test]
fn avrcp_events_do_not_touch_the_a2dp_source() {
    let mut fixture = fixture();
    let now = bt_core::Instant::ZERO;
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();

    // An AVRCP-owned channel closes; A2DP never sees it.
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::L2capChannelClosed {
                    handle: handle(),
                    cid: ChannelId::new(0x41).unwrap(),
                    psm: 0x0017,
                    direction: bt_classic_core::ChannelDirection::Outbound,
                    reason: Status::SUCCESS,
                },
                Some(AVRCP_OWNER),
            ),
        )
        .unwrap();

    assert!(fixture.stack.a2dp_source().is_some());
    // The A2DP source is still constructed and idle after an AVRCP-only event.
    assert_eq!(
        fixture.stack.a2dp_source().unwrap().state(),
        bt_classic_a2dp::SourceState::Idle
    );
}
