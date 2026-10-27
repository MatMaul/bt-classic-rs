//! Two-stack HIDP host/device integration tests.
//!
//! The host discovers the device's HID service over SDP, opens the control and
//! interrupt channels, and exchanges boot-protocol and report-protocol traffic.
//! The tests cover input/output/feature reports, GET/SET report, protocol and
//! idle requests, report IDs, malformed messages, virtual-cable unplug,
//! security gating, and teardown.

mod support;

use std::collections::VecDeque;

use bt_classic_core::{
    ChannelId, ConnHandle, Instant, L2capAction, SdpConfig, SecurityRequirements, SecurityState,
    ServiceRecord, StackConfig, Status,
};
use bt_classic_hid::{
    CONTROL_PSM, HandshakeStatus, HidChannels, HidDevice, HidDeviceConfig, HidEvent, HidHost,
    HidHostConfig, HidInput, HidReportRequest, HidState, INTERRUPT_PSM, KEYBOARD_RECORD,
    MOUSE_RECORD, Protocol, ReportType,
};
use support::stack::{PEER_A, PEER_B, Pair};

type TestHost = HidHost<2, 160, 160, 24, 24, 12>;
type TestDevice = HidDevice<160, 24, 24, 12>;

const KEYBOARD_REPORT: &[u8] = &[0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00];
const MOUSE_REPORT: &[u8] = &[0x01, 0x00, 0x00];

const REPORT_ID_DESCRIPTOR: &[u8] = &[
    0x05, 0x01, 0x09, 0x30, 0x85, 0x01, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0xc0,
];

static REPORT_ID_RECORD: &[ServiceRecord] = bt_classic_hid::hid_device_record! {
    handle: 0x0007_0010,
    name: b"Report ID Device",
    descriptor: REPORT_ID_DESCRIPTOR,
    subclass: 0,
    country_code: 0,
    virtual_cable: true,
    reconnect_initiate: false,
    remote_wake: false,
    normally_connectable: false,
    boot_device: false,
};

#[derive(Clone, Debug, PartialEq, Eq)]
enum HostApp {
    Connected(HidChannels),
    InputReport(ReportType, u8, Vec<u8>),
    OutputReport(u8, Vec<u8>),
    FeatureReport(u8, Vec<u8>),
    Handshake(HandshakeStatus),
    ProtocolChanged(Protocol),
    IdleChanged(u8),
    VirtualCableUnplug,
    Disconnected(Status),
    SecurityRequired,
    Error(bt_classic_hid::Error),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum DeviceApp {
    Connected(HidChannels),
    InputReport(ReportType, u8, Vec<u8>),
    OutputReport(u8, Vec<u8>),
    FeatureReport(u8, Vec<u8>),
    ReportRequest(HidReportRequest),
    Handshake(HandshakeStatus),
    ProtocolChanged(Protocol),
    IdleChanged(u8),
    VirtualCableUnplug,
    Disconnected(Status),
    SecurityRequired,
    Error(bt_classic_hid::Error),
}

struct Harness {
    pair: Pair,
    host: TestHost,
    device: TestDevice,
    host_pending: VecDeque<(ChannelId, Vec<u8>)>,
    device_pending: VecDeque<(ChannelId, Vec<u8>)>,
    host_connect_retry: VecDeque<(ConnHandle, u16, bt_classic_core::L2capChannelParams)>,
    device_connect_retry: VecDeque<(ConnHandle, u16, bt_classic_core::L2capChannelParams)>,
    host_events: Vec<HostApp>,
    device_events: Vec<DeviceApp>,
    report_reply: Vec<u8>,
    now: Instant,
}

impl Harness {
    fn new(record: &'static [ServiceRecord], device_protocol: Protocol, report_ids: bool) -> Self {
        let now = Instant::from_micros(0);
        let device_stack = StackConfig {
            sdp: SdpConfig {
                server: Some(record),
                ..SdpConfig::default()
            },
            ..StackConfig::default()
        };
        let mut pair = Pair::with_configs(1024, StackConfig::default(), device_stack);

        let host = TestHost::new(HidHostConfig {
            security: Some(SecurityRequirements::NONE),
            ..HidHostConfig::default()
        })
        .unwrap();
        let device = TestDevice::new(HidDeviceConfig {
            security: Some(SecurityRequirements::NONE),
            protocol: device_protocol,
            report_ids,
            ..HidDeviceConfig::default()
        })
        .unwrap();

        host.register_psms(&mut pair.a).unwrap();
        device.register_psms(&mut pair.b).unwrap();

        Self {
            pair,
            host,
            device,
            host_pending: VecDeque::new(),
            device_pending: VecDeque::new(),
            host_connect_retry: VecDeque::new(),
            device_connect_retry: VecDeque::new(),
            host_events: Vec::new(),
            device_events: Vec::new(),
            report_reply: KEYBOARD_REPORT.to_vec(),
            now,
        }
    }

    fn handle(&self) -> ConnHandle {
        self.pair.handle
    }

    fn start(&mut self) {
        self.connect_inputs();
        self.host.connect(self.now, self.pair.handle).unwrap();
        self.settle();
    }

    fn start_from_device(&mut self) {
        self.connect_inputs();
        self.device.connect(self.now, self.pair.handle).unwrap();
        self.host.connect(self.now, self.pair.handle).unwrap();
        self.settle();
    }

    fn connect_inputs(&mut self) {
        self.host
            .handle_core_event(
                self.now,
                HidInput::Connected {
                    handle: self.pair.handle,
                    addr: PEER_A,
                },
            )
            .unwrap();
        self.device
            .handle_core_event(
                self.now,
                HidInput::Connected {
                    handle: self.pair.handle,
                    addr: PEER_B,
                },
            )
            .unwrap();
    }

    fn settle(&mut self) {
        for _ in 0..4096 {
            let mut progress = false;
            progress |= self.flush_host();
            progress |= self.service_host_actions();
            progress |= self.flush_device();
            progress |= self.service_device_actions();
            self.pair.pump();
            progress |= self.service_host_core();
            progress |= self.service_device_core();
            if !progress {
                break;
            }
        }
    }

    fn flush_host(&mut self) -> bool {
        let mut progress = false;
        while let Some((cid, data)) = self.host_pending.front().cloned() {
            match self.pair.a.l2cap_send(cid, &data) {
                Ok(()) => {
                    self.host_pending.pop_front();
                    progress = true;
                }
                Err(bt_classic_core::Error::WouldBlock) => break,
                Err(bt_classic_core::Error::NotFound) => {
                    self.host_pending.pop_front();
                    progress = true;
                }
                Err(error) => panic!("host l2cap_send failed: {error:?}"),
            }
        }
        progress
    }

    fn flush_device(&mut self) -> bool {
        let mut progress = false;
        while let Some((cid, data)) = self.device_pending.front().cloned() {
            match self.pair.b.l2cap_send(cid, &data) {
                Ok(()) => {
                    self.device_pending.pop_front();
                    progress = true;
                }
                Err(bt_classic_core::Error::WouldBlock) => break,
                Err(bt_classic_core::Error::NotFound) => {
                    self.device_pending.pop_front();
                    progress = true;
                }
                Err(error) => panic!("device l2cap_send failed: {error:?}"),
            }
        }
        progress
    }

    fn service_host_actions(&mut self) -> bool {
        let mut progress = false;
        let now = self.now;
        self.host_connect_retry.retain(|(handle, psm, params)| {
            matches!(
                self.pair
                    .a
                    .l2cap_connect_with_params(now, *handle, *psm, *params),
                Err(bt_classic_core::Error::WouldBlock)
            )
        });
        while let Some(action) = self.host.poll_action() {
            progress = true;
            match action {
                L2capAction::SdpConnect { handle } => {
                    self.pair.a.sdp_connect(self.now, handle).unwrap();
                }
                L2capAction::SdpSearch {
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
                L2capAction::SdpContinue { handle } => {
                    self.pair.a.sdp_continue(handle).unwrap();
                }
                L2capAction::SdpDisconnect { handle } => {
                    let _ = self.pair.a.sdp_disconnect(handle);
                }
                L2capAction::Connect {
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
                        self.host_connect_retry.push_back((handle, psm, params));
                    }
                }
                L2capAction::Accept { cid, params } => {
                    self.pair.a.l2cap_accept_with_params(cid, params).unwrap();
                }
                L2capAction::Reject { cid, result } => {
                    self.pair.a.l2cap_reject(cid, result).unwrap();
                }
                L2capAction::Send { cid, data } => {
                    self.host_pending.push_back((cid, data.to_vec()));
                }
                L2capAction::Disconnect { cid } => {
                    let _ = self.pair.a.l2cap_disconnect(cid);
                }
            }
        }
        progress
    }

    fn service_device_actions(&mut self) -> bool {
        let mut progress = false;
        let now = self.now;
        self.device_connect_retry.retain(|(handle, psm, params)| {
            matches!(
                self.pair
                    .b
                    .l2cap_connect_with_params(now, *handle, *psm, *params),
                Err(bt_classic_core::Error::WouldBlock)
            )
        });
        while let Some(action) = self.device.poll_action() {
            progress = true;
            match action {
                L2capAction::SdpConnect { handle } => {
                    self.pair.b.sdp_connect(self.now, handle).unwrap();
                }
                L2capAction::SdpSearch {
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
                L2capAction::SdpContinue { handle } => {
                    self.pair.b.sdp_continue(handle).unwrap();
                }
                L2capAction::SdpDisconnect { handle } => {
                    let _ = self.pair.b.sdp_disconnect(handle);
                }
                L2capAction::Connect {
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
                        self.device_connect_retry.push_back((handle, psm, params));
                    }
                }
                L2capAction::Accept { cid, params } => {
                    self.pair.b.l2cap_accept_with_params(cid, params).unwrap();
                }
                L2capAction::Reject { cid, result } => {
                    self.pair.b.l2cap_reject(cid, result).unwrap();
                }
                L2capAction::Send { cid, data } => {
                    self.device_pending.push_back((cid, data.to_vec()));
                }
                L2capAction::Disconnect { cid } => {
                    let _ = self.pair.b.l2cap_disconnect(cid);
                }
            }
        }
        progress
    }

    fn service_host_core(&mut self) -> bool {
        let mut progress = false;
        while let Some(event) = self.pair.a.poll_event() {
            progress = true;
            if let Some(input) = HidInput::from_event(&event) {
                self.host
                    .handle_core_event(self.now, input)
                    .unwrap_or_else(|error| panic!("host profile rejected event: {error:?}"));
            }
        }
        while let Some(event) = self.host.poll_event() {
            progress = true;
            let record = match event {
                HidEvent::Connected { channels, .. } => HostApp::Connected(channels),
                HidEvent::InputReport {
                    report_type,
                    report_id,
                    data,
                    ..
                } => HostApp::InputReport(report_type, report_id, data.to_vec()),
                HidEvent::OutputReport {
                    report_id, data, ..
                } => HostApp::OutputReport(report_id, data.to_vec()),
                HidEvent::FeatureReport {
                    report_id, data, ..
                } => HostApp::FeatureReport(report_id, data.to_vec()),
                HidEvent::ReportRequest { .. } => continue,
                HidEvent::Handshake { status, .. } => HostApp::Handshake(status),
                HidEvent::ProtocolChanged { protocol, .. } => HostApp::ProtocolChanged(protocol),
                HidEvent::IdleChanged { idle, .. } => HostApp::IdleChanged(idle),
                HidEvent::VirtualCableUnplug { .. } => HostApp::VirtualCableUnplug,
                HidEvent::Disconnected { reason, .. } => HostApp::Disconnected(reason),
                HidEvent::SecurityRequired { .. } => HostApp::SecurityRequired,
                HidEvent::Error(error) => HostApp::Error(error),
            };
            self.host_events.push(record);
        }
        progress
    }

    fn service_device_core(&mut self) -> bool {
        let mut progress = false;
        while let Some(event) = self.pair.b.poll_event() {
            progress = true;
            if let Some(input) = HidInput::from_event(&event) {
                self.device
                    .handle_core_event(self.now, input)
                    .unwrap_or_else(|error| panic!("device profile rejected event: {error:?}"));
            }
        }

        let mut records = Vec::new();
        let mut requests = Vec::new();
        while let Some(event) = self.device.poll_event() {
            progress = true;
            let record = match event {
                HidEvent::Connected { channels, .. } => DeviceApp::Connected(channels),
                HidEvent::InputReport {
                    report_type,
                    report_id,
                    data,
                    ..
                } => DeviceApp::InputReport(report_type, report_id, data.to_vec()),
                HidEvent::OutputReport {
                    report_id, data, ..
                } => DeviceApp::OutputReport(report_id, data.to_vec()),
                HidEvent::FeatureReport {
                    report_id, data, ..
                } => DeviceApp::FeatureReport(report_id, data.to_vec()),
                HidEvent::ReportRequest { request, .. } => {
                    requests.push(request);
                    DeviceApp::ReportRequest(request)
                }
                HidEvent::Handshake { status, .. } => DeviceApp::Handshake(status),
                HidEvent::ProtocolChanged { protocol, .. } => DeviceApp::ProtocolChanged(protocol),
                HidEvent::IdleChanged { idle, .. } => DeviceApp::IdleChanged(idle),
                HidEvent::VirtualCableUnplug { .. } => DeviceApp::VirtualCableUnplug,
                HidEvent::Disconnected { reason, .. } => DeviceApp::Disconnected(reason),
                HidEvent::SecurityRequired { .. } => DeviceApp::SecurityRequired,
                HidEvent::Error(error) => DeviceApp::Error(error),
            };
            records.push(record);
        }
        for request in requests {
            let reply = self.report_reply.clone();
            self.device
                .respond_report(self.now, request.report_type, request.report_id, &reply)
                .unwrap();
        }
        self.device_events.extend(records);
        progress
    }

    fn host_has(&self, event: &HostApp) -> bool {
        self.host_events.contains(event)
    }

    fn device_has(&self, event: &DeviceApp) -> bool {
        self.device_events.contains(event)
    }
}

#[test]
fn host_and_device_exchange_boot_and_report_protocol_traffic() {
    let mut harness = Harness::new(KEYBOARD_RECORD, Protocol::Report, false);
    harness.start();

    let handle = harness.handle();
    let channels = harness.host.channels(handle).expect("host channels");
    assert_eq!(harness.device.channels(), Some(channels));
    assert!(harness.host_has(&HostApp::Connected(channels)));
    assert!(harness.device_has(&DeviceApp::Connected(channels)));
    assert_eq!(harness.host.state(handle), Some(HidState::Connected));
    assert_eq!(harness.device.state(), HidState::Connected);
    assert_eq!(harness.host.protocol(handle), Some(Protocol::Report));
    assert!(!harness.host.uses_report_ids(handle));
    assert_eq!(
        harness.host.report_descriptor(handle),
        Some(bt_classic_hid::descriptor::BOOT_KEYBOARD_DESCRIPTOR)
    );

    // Device-to-host input report.
    harness
        .device
        .send_input_report(harness.now, 0, KEYBOARD_REPORT)
        .unwrap();
    harness.settle();
    assert!(harness.host_has(&HostApp::InputReport(
        ReportType::Input,
        0,
        KEYBOARD_REPORT.to_vec()
    )));

    // Host-to-device output report (keyboard LEDs).
    harness
        .host
        .set_report(harness.now, handle, ReportType::Output, 0, &[0x02])
        .unwrap();
    harness.settle();
    assert!(harness.device_has(&DeviceApp::OutputReport(0, vec![0x02])));
    assert!(harness.host_has(&HostApp::Handshake(HandshakeStatus::Success)));

    // Feature reports travel in both directions.
    harness
        .device
        .send_report(harness.now, ReportType::Feature, 0, &[0xaa])
        .unwrap();
    harness.settle();
    assert!(harness.host_has(&HostApp::FeatureReport(0, vec![0xaa])));

    harness
        .host
        .set_report(harness.now, handle, ReportType::Feature, 0, &[0xbb])
        .unwrap();
    harness.settle();
    assert!(harness.device_has(&DeviceApp::FeatureReport(0, vec![0xbb])));

    // GET_REPORT is surfaced to the application and answered with report data.
    harness
        .host
        .get_report(harness.now, handle, ReportType::Input, 0)
        .unwrap();
    harness.settle();
    assert!(
        harness.device_has(&DeviceApp::ReportRequest(HidReportRequest {
            report_type: ReportType::Input,
            report_id: 0,
        }))
    );
    assert!(harness.host_has(&HostApp::InputReport(
        ReportType::Input,
        0,
        KEYBOARD_REPORT.to_vec()
    )));

    // Idle handling.
    harness.host.set_idle(harness.now, handle, 10).unwrap();
    harness.settle();
    assert!(harness.device_has(&DeviceApp::IdleChanged(10)));
    assert_eq!(harness.device.idle(), 10);
    assert!(harness.host_has(&HostApp::Handshake(HandshakeStatus::Success)));

    harness.host.get_idle(harness.now, handle).unwrap();
    harness.settle();
    assert!(harness.host_has(&HostApp::IdleChanged(10)));

    // Boot protocol.
    harness
        .host
        .set_protocol(harness.now, handle, Protocol::Boot)
        .unwrap();
    harness.settle();
    assert!(harness.device_has(&DeviceApp::ProtocolChanged(Protocol::Boot)));
    assert_eq!(harness.host.protocol(handle), Some(Protocol::Boot));
    assert_eq!(harness.device.protocol(), Protocol::Boot);

    harness
        .device
        .send_input_report(harness.now, 0, KEYBOARD_REPORT)
        .unwrap();
    harness.settle();
    assert!(harness.host_has(&HostApp::InputReport(
        ReportType::Input,
        0,
        KEYBOARD_REPORT.to_vec()
    )));

    // Back to report protocol.
    harness
        .host
        .set_protocol(harness.now, handle, Protocol::Report)
        .unwrap();
    harness.settle();
    assert!(harness.device_has(&DeviceApp::ProtocolChanged(Protocol::Report)));
    assert_eq!(harness.host.protocol(handle), Some(Protocol::Report));

    // Virtual cable unplug.
    harness
        .host
        .virtual_cable_unplug(harness.now, handle)
        .unwrap();
    harness.settle();
    assert!(harness.device_has(&DeviceApp::VirtualCableUnplug));
}

#[test]
fn boot_mouse_reports_are_delivered() {
    let mut harness = Harness::new(MOUSE_RECORD, Protocol::Boot, false);
    harness.start();

    let handle = harness.handle();
    assert_eq!(harness.host.protocol(handle), Some(Protocol::Boot));
    harness
        .device
        .send_input_report(harness.now, 0, MOUSE_REPORT)
        .unwrap();
    harness.settle();
    assert!(harness.host_has(&HostApp::InputReport(
        ReportType::Input,
        0,
        MOUSE_REPORT.to_vec()
    )));
}

#[test]
fn report_protocol_uses_report_ids() {
    let mut harness = Harness::new(REPORT_ID_RECORD, Protocol::Report, true);
    harness.report_reply = vec![0xab, 0xcd];
    harness.start();

    let handle = harness.handle();
    assert!(harness.host.uses_report_ids(handle));

    harness
        .device
        .send_input_report(harness.now, 7, &[0x01])
        .unwrap();
    harness.settle();
    assert!(harness.host_has(&HostApp::InputReport(ReportType::Input, 7, vec![0x01])));

    harness
        .host
        .get_report(harness.now, handle, ReportType::Input, 7)
        .unwrap();
    harness.settle();
    assert!(
        harness.device_has(&DeviceApp::ReportRequest(HidReportRequest {
            report_type: ReportType::Input,
            report_id: 7,
        }))
    );
    assert!(harness.host_has(&HostApp::InputReport(
        ReportType::Input,
        7,
        vec![0xab, 0xcd]
    )));

    harness
        .host
        .set_report(harness.now, handle, ReportType::Output, 3, &[0x22])
        .unwrap();
    harness.settle();
    assert!(harness.device_has(&DeviceApp::OutputReport(3, vec![0x22])));
}

#[test]
fn malformed_and_unsupported_hidp_messages_are_contained() {
    let mut harness = Harness::new(KEYBOARD_RECORD, Protocol::Report, false);
    harness.start();

    let device_control = harness.device.channels().expect("device channels").control;
    // GET_REPORT with the buffer-size flag but no two-octet size.
    harness
        .pair
        .b
        .l2cap_send(device_control, &[0x49, 0x01])
        .unwrap();
    harness.settle();
    assert!(harness.host.protocol_errors() >= 1);
    assert!(
        harness
            .host_events
            .contains(&HostApp::Error(bt_classic_hid::Error::Malformed))
    );

    // An unassigned transaction gets an unsupported handshake from the host.
    harness.pair.b.l2cap_send(device_control, &[0xf0]).unwrap();
    harness.settle();
    assert!(harness.device_has(&DeviceApp::Handshake(HandshakeStatus::UnsupportedRequest)));
}

#[test]
fn device_answers_malformed_control_requests_with_a_handshake() {
    let mut harness = Harness::new(KEYBOARD_RECORD, Protocol::Report, false);
    harness.start();
    let host_control = harness.host.channels(harness.handle()).unwrap().control;

    for packet in [
        // GET_REPORT with the reserved "Other" report type.
        &[0x40u8][..],
        // GET_PROTOCOL with a non-zero reserved parameter.
        &[0x61][..],
        // SET_IDLE without its idle-rate octet.
        &[0x90][..],
    ] {
        harness.pair.a.l2cap_send(host_control, packet).unwrap();
        harness.settle();
        assert!(
            harness
                .host_events
                .contains(&HostApp::Handshake(HandshakeStatus::InvalidParameter)),
            "no handshake for {packet:02x?}"
        );
        harness.host_events.clear();
    }
}

#[test]
fn device_reports_a_missing_report_id() {
    // The descriptor declares report IDs, so a GET_REPORT without the ID octet
    // is an invalid report ID rather than a generic malformed request.
    let mut harness = Harness::new(REPORT_ID_RECORD, Protocol::Report, true);
    harness.start();
    let host_control = harness.host.channels(harness.handle()).unwrap().control;
    harness.pair.a.l2cap_send(host_control, &[0x41]).unwrap();
    harness.settle();
    assert!(
        harness
            .host_events
            .contains(&HostApp::Handshake(HandshakeStatus::InvalidReportId))
    );
}

#[test]
fn device_can_initiate_the_connection() {
    let mut harness = Harness::new(KEYBOARD_RECORD, Protocol::Report, false);
    harness.start_from_device();

    let handle = harness.handle();
    assert!(harness.host.channels(handle).is_some());
    assert!(harness.device.channels().is_some());
    assert_eq!(harness.device.state(), HidState::Connected);

    harness
        .device
        .send_input_report(harness.now, 0, KEYBOARD_REPORT)
        .unwrap();
    harness.settle();
    assert!(harness.host_has(&HostApp::InputReport(
        ReportType::Input,
        0,
        KEYBOARD_REPORT.to_vec()
    )));
}

#[test]
fn disconnect_tears_down_both_channels() {
    let mut harness = Harness::new(KEYBOARD_RECORD, Protocol::Report, false);
    harness.start();

    let handle = harness.handle();
    harness.host.disconnect(harness.now, handle).unwrap();
    harness.settle();

    assert_eq!(harness.host.state(handle), Some(HidState::Idle));
    assert_eq!(harness.device.state(), HidState::Idle);
    assert!(harness.host.channels(handle).is_none());
    assert!(
        harness
            .host_events
            .iter()
            .any(|event| matches!(event, HostApp::Disconnected(_)))
    );
    assert!(
        harness
            .device_events
            .iter()
            .any(|event| matches!(event, DeviceApp::Disconnected(_)))
    );
}

#[test]
fn security_requirements_block_discovery() {
    let now = Instant::from_micros(0);
    let pair = Pair::new(1024);
    let mut host = TestHost::new(HidHostConfig {
        security: Some(SecurityRequirements {
            authentication: true,
            encryption: true,
            mitm_protection: false,
            authorization: false,
        }),
        ..HidHostConfig::default()
    })
    .unwrap();

    host.handle_core_event(
        now,
        HidInput::Connected {
            handle: pair.handle,
            addr: PEER_A,
        },
    )
    .unwrap();
    host.connect(now, pair.handle).unwrap();
    let mut required = false;
    while let Some(event) = host.poll_event() {
        if matches!(event, HidEvent::SecurityRequired { .. }) {
            required = true;
        }
    }
    assert!(required);
    assert_eq!(host.state(pair.handle), Some(HidState::WaitingForSecurity));

    host.handle_core_event(
        now,
        HidInput::SecurityState {
            handle: pair.handle,
            state: SecurityState::NONE,
        },
    )
    .unwrap();
    assert_eq!(host.state(pair.handle), Some(HidState::WaitingForSecurity));

    host.handle_core_event(
        now,
        HidInput::SecurityState {
            handle: pair.handle,
            state: SecurityState {
                authenticated: true,
                encrypted: true,
                ..SecurityState::NONE
            },
        },
    )
    .unwrap();
    assert_eq!(host.state(pair.handle), Some(HidState::Discovering));
    assert!(matches!(
        host.poll_action(),
        Some(L2capAction::SdpConnect { handle }) if handle == pair.handle
    ));
}

#[test]
fn psms_and_service_uuid_are_advertised() {
    assert_eq!(CONTROL_PSM, 0x0011);
    assert_eq!(INTERRUPT_PSM, 0x0013);
    assert_eq!(
        bt_classic_hid::HID_SERVICE_UUID,
        bt_classic_core::well_known::HUMAN_INTERFACE_DEVICE
    );
    assert_eq!(
        KEYBOARD_RECORD[0].handle,
        bt_classic_hid::sdp::KEYBOARD_HANDLE
    );
    assert_eq!(MOUSE_RECORD[0].handle, bt_classic_hid::sdp::MOUSE_HANDLE);
}
