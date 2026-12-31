//! Two-stack RFCOMM tests for the composed stack.
//!
//! The composed stack and a phone run on a host each. Their controllers have a
//! few ACL buffers and a slow link, so the frames of a long transfer have to wait
//! for room.

mod support;

use std::collections::{BTreeMap, VecDeque};

use bt_classic::stack::{ComposedStack, Config, HfpRoleConfig, Media};
use bt_classic_core::{Driver, Event, HostConfig, OwnerId, RoutedEvent, pcm::PcmBuffers};
use bt_classic_hfp::HfpConfig;
use bt_classic_rfcomm::{RfcommConfig, RfcommEvent, RfcommSession, ServerChannel};
use bt_classic_spp::{SppConfig, SppEvent};
use bt_core::{ConnHandle, Duration, PbFlag, Role};
use support::{
    fake_controller::FakeController,
    stack::{PEER_B, Pair},
};

const HFP_CHANNEL: u8 = 3;
const SPP_CHANNEL: u8 = 5;
/// The octets of one transfer.
const TRANSFER: usize = 20_000;

fn channel(raw: u8) -> ServerChannel {
    ServerChannel::new(raw).unwrap()
}

/// A hands-free gateway and a serial port that share one RFCOMM session.
fn composed_stack() -> ComposedStack<'static> {
    // Leak the PCM storage so the stack can borrow it for the test's lifetime.
    let tx = Box::leak(Box::new([0i16; 256]));
    let rx = Box::leak(Box::new([0i16; 256]));
    let mut config = Config::empty();
    config.hfp = Some(HfpRoleConfig::AudioGateway(HfpConfig::audio_gateway(
        channel(HFP_CHANNEL),
    )));
    config.spp = Some(SppConfig::server(channel(SPP_CHANNEL)));
    ComposedStack::new(config, Media::new().with_hfp(PcmBuffers::new(tx, rx))).unwrap()
}

fn pattern(range: std::ops::Range<usize>) -> Vec<u8> {
    range.map(|index| (index / 7) as u8).collect()
}

/// The composed stack and a phone, each on its own host.
///
/// The controllers have four buffers for packets of 1021 octets, and the air
/// carries one packet each way in a millisecond.
struct Transfer {
    pair: Pair,
    stack: ComposedStack<'static>,
    phone: RfcommSession<8, 2048, 8192, 64>,
    phone_driver: Driver,
    /// What waits in the controllers, for the phone and for the stack.
    in_controller: [VecDeque<(ConnHandle, PbFlag, Vec<u8>)>; 2],
    /// Octets that the serial ports of the stack and of the phone still send.
    to_send: [usize; 2],
    opened: Vec<u8>,
    phone_received: BTreeMap<u8, Vec<u8>>,
    stack_received: Vec<u8>,
}

impl Transfer {
    fn new() -> Self {
        let mut controller = FakeController::default();
        controller.acl_mtu = 1021;
        controller.acl_packets = 4;
        let mut pair =
            Pair::with_controller(controller, HostConfig::default(), HostConfig::default());
        let mut stack = composed_stack();
        stack.register(&mut pair.a).unwrap();
        stack.listen(pair.now).unwrap();
        let connected = Event::Connected {
            handle: pair.handle,
            addr: PEER_B,
            role: Role::Central,
            encryption: Default::default(),
        };
        stack
            .handle_event(pair.now, RoutedEvent::new(connected, None))
            .unwrap();
        let phone = RfcommSession::new(RfcommConfig {
            initial_credits: 33,
            ..RfcommConfig::default()
        })
        .unwrap();
        let phone_driver = Driver::new();
        phone_driver
            .register(&phone, &mut pair.b, OwnerId::UNOWNED)
            .unwrap();
        Self {
            pair,
            stack,
            phone,
            phone_driver,
            in_controller: Default::default(),
            to_send: [0; 2],
            opened: Vec::new(),
            phone_received: BTreeMap::new(),
            stack_received: Vec::new(),
        }
    }

    /// The octets that a side sends next, in a piece of up to 500.
    fn piece(&self, side: usize) -> Vec<u8> {
        let at = TRANSFER - self.to_send[side];
        pattern(at..TRANSFER.min(at + 500))
    }

    fn serve_stack(&mut self) {
        let now = self.pair.now;
        self.pair.a.handle_timeout(now);
        self.stack.handle_timeout(now).unwrap();
        loop {
            while let Some(event) = self.pair.a.poll_routed_event() {
                self.stack.handle_event(now, event).unwrap();
            }
            let piece = self.piece(0);
            let mut spp = self.stack.spp().unwrap();
            while let Some(event) = spp.poll_event() {
                if let SppEvent::Data { data, .. } = event {
                    self.stack_received.extend_from_slice(data);
                }
            }
            if !piece.is_empty() {
                self.to_send[0] -= spp.send(&piece).unwrap();
            }
            self.stack.service(now, &mut self.pair.a).unwrap();
            let mut buffer = [0; 1021];
            let Some(tx) = self.pair.a.poll_acl(&mut buffer) else {
                break;
            };
            self.in_controller[0].push_back((tx.handle, tx.pb, tx.data.to_vec()));
        }
    }

    fn serve_phone(&mut self) {
        let now = self.pair.now;
        self.pair.b.handle_timeout(now);
        self.phone.handle_timeout(now);
        loop {
            while let Some(event) = self.pair.b.poll_event() {
                self.phone.handle_core_event(now, &event).unwrap();
            }
            while let Some(event) = self.phone.poll_event() {
                match event {
                    RfcommEvent::ChannelOpened { dlci, .. } => self.opened.push(dlci),
                    RfcommEvent::Data { dlci, data, .. } => self
                        .phone_received
                        .entry(dlci)
                        .or_default()
                        .extend_from_slice(data),
                    _ => {}
                }
            }
            let piece = self.piece(1);
            if !piece.is_empty() {
                match self.phone.send(SPP_CHANNEL << 1, &piece) {
                    Ok(()) => self.to_send[1] -= piece.len(),
                    Err(error) => assert!(error.is_would_block(), "{error:?}"),
                }
            }
            self.phone_driver
                .service(&mut self.phone, &mut self.pair.b, OwnerId::UNOWNED, now)
                .unwrap();
            let mut buffer = [0; 1021];
            let Some(tx) = self.pair.b.poll_acl(&mut buffer) else {
                break;
            };
            self.in_controller[1].push_back((tx.handle, tx.pb, tx.data.to_vec()));
        }
    }

    /// Opens a channel from the phone and returns how many milliseconds that took.
    fn connect(&mut self, server_channel: u8) -> usize {
        self.phone
            .connect(self.pair.now, self.pair.handle, channel(server_channel))
            .unwrap();
        self.run_until(|transfer| transfer.opened.contains(&(server_channel << 1)))
    }

    fn phone_received(&self, dlci: u8) -> usize {
        self.phone_received.get(&dlci).map_or(0, Vec::len)
    }

    /// Runs until `done` and returns how many milliseconds that took.
    fn run_until(&mut self, done: impl Fn(&Self) -> bool) -> usize {
        for elapsed_ms in 0..1000 {
            if done(self) {
                return elapsed_ms;
            }
            self.pair.now = self.pair.now.wrapping_add(Duration::from_millis(1));
            let now = self.pair.now;
            if let Some((handle, pb, data)) = self.in_controller[0].pop_front() {
                let Pair { a, ca, b, .. } = &mut self.pair;
                ca.completed_packets(a, now, handle, 1);
                b.handle_acl_data(now, handle, pb, &data).unwrap();
            }
            if let Some((handle, pb, data)) = self.in_controller[1].pop_front() {
                let Pair { a, b, cb, .. } = &mut self.pair;
                cb.completed_packets(b, now, handle, 1);
                a.handle_acl_data(now, handle, pb, &data).unwrap();
            }
            self.serve_stack();
            self.serve_phone();
        }
        panic!("not done after a second");
    }
}

#[test]
fn a_long_transfer_arrives_complete_and_uses_the_whole_link() {
    let mut transfer = Transfer::new();
    transfer.connect(SPP_CHANNEL);
    transfer.to_send[0] = TRANSFER;
    let serial = SPP_CHANNEL << 1;
    let elapsed_ms = transfer.run_until(|transfer| transfer.phone_received(serial) == TRANSFER);
    assert_eq!(transfer.phone_received[&serial], pattern(0..TRANSFER));
    let frames = TRANSFER.div_ceil(127);
    assert!(
        elapsed_ms < frames + 5,
        "{frames} frames in {elapsed_ms} ms"
    );
}

#[test]
fn a_channel_opens_during_a_transfer_in_both_directions() {
    let mut transfer = Transfer::new();
    transfer.connect(SPP_CHANNEL);
    transfer.to_send = [TRANSFER; 2];
    transfer.run_until(|transfer| transfer.stack_received.len() > TRANSFER / 4);

    let elapsed_ms = transfer.connect(HFP_CHANNEL);
    assert!(elapsed_ms < 50, "open after {elapsed_ms} ms");
    let hands_free = HFP_CHANNEL << 1;
    transfer.phone.send(hands_free, b"AT+BRSF=0\r").unwrap();
    transfer.run_until(|transfer| transfer.phone_received(hands_free) > 0);
    assert!(transfer.to_send.iter().all(|&left| left > 0));

    let serial = SPP_CHANNEL << 1;
    transfer.run_until(|transfer| {
        transfer.phone_received(serial) == TRANSFER && transfer.stack_received.len() == TRANSFER
    });
    assert_eq!(transfer.phone_received[&serial], pattern(0..TRANSFER));
    assert_eq!(transfer.stack_received, pattern(0..TRANSFER));
}
