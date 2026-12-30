# HID (`bt-classic-hid`)

The crate implements the HID Profile (HIDP): the message codec, boot and report
protocols, the `HidHost`/`HidDevice` facades, a bounded report-descriptor
walker, and HID SDP records.

## Channels

HIDP uses two L2CAP channels:

- Control channel PSM `0x0011` for HID_CONTROL transactions.
- Interrupt channel PSM `0x0013` for HID_DATA transactions and input reports.

Host role:

- Resolve the HID Device SDP record, read the report descriptor and device
  flags, then open the control and interrupt channels.
- Send GET_REPORT, SET_REPORT, GET_PROTOCOL, SET_PROTOCOL, GET_IDLE, and
  SET_IDLE requests as needed.
- Set boot protocol or report protocol; handle protocol-change responses and
  idle behavior.
- Receive input reports and surface them to the application; handle HANDSHAKE
  and HID_CONTROL responses.
- Support virtual-cable unplug, reconnect-initiate, normally-connectable,
  remote-wake, and supervision-timeout policy.

Device role:

- Advertise the HID SDP record with the report descriptor, subclass, country
  code, boot-device flag, and virtual-cable/reconnect flags.
- Accept control and interrupt channels and respond to GET/SET requests.
- Send input reports on the interrupt channel; apply output and feature reports
  supplied by the application.
- Support boot protocol and report protocol, including the standard boot
  keyboard/mouse report formats.

Protocol details:

- HIDP header: transaction type and parameter, with the report type, report ID,
  and data size where applicable.
- HANDSHAKE responses: success, not-ready, invalid report ID, unsupported
  request, invalid parameter, unknown, and fatal.
- HID_CONTROL operations: NOP, HARD_RESET, SOFT_RESET, SUSPEND, EXIT_SUSPEND,
  and VIRTUAL_CABLE_UNPLUG (the profile follows the HIDP 1.1 operation values
  used by BTstack).
- Report descriptor parsing is application-owned. Optionally provide a bounded
  descriptor walker for common usages, but never require a heap or an unbounded
  parser.
- Security: HID normally requires an authenticated/encrypted link; apply the
  configured PSM policy.
- Bound the number of HID devices a host can track and the report size per
  channel.

## Service records

A HID Device advertises the Human Interface Device service (`0x1124`) through
`hid_device_record!` (plus `hid_boot_keyboard_record!` and
`hid_boot_mouse_record!`). The `name:` field is optional and defaults to
`HID Device`:

- `ServiceClassIDList` contains `0x1124`.
- `ProtocolDescriptorList` contains L2CAP with the HID control PSM `0x0011`.
- `AdditionalProtocolDescriptorList` contains L2CAP with the HID interrupt PSM
  `0x0013`.
- `BluetoothProfileDescriptorList` contains the HID profile UUID and version
  (1.1).
- HID-specific attributes include the report descriptor (`HIDDescriptorList`,
  `0x0206`), device release number (`0x0200`), parser version (`0x0201`),
  device subclass (`0x0202`), country code (`0x0203`), virtual cable (`0x0204`),
  reconnect-initiate (`0x0205`), SDP-disable (`0x0208`), battery-power
  (`0x0209`), remote-wake (`0x020A`), profile version (`0x020B`), supervision
  timeout (`0x020C`), normally-connectable (`0x020D`), and boot-device
  (`0x020E`) as applicable.
- The report descriptor is a static or application-supplied SDP data element;
  it is not inferred from the HIDP traffic.

## Known pitfalls

- **HID:** HIDP uses separate L2CAP control (`0x0011`) and interrupt (`0x0013`)
  channels. Keep boot and report protocol paths separate, and treat the report
  descriptor as application data with an optional bounded walker. Both PSMs
  are registered with manual policies so the device facade sees every inbound
  channel request; a reconnect-initiating device can open the channels before
  the host completes SDP discovery.
- **HID channels share one queue:** an SDU that waits for room in the core holds
  back everything that its facade queued later, for both channels and, on a
  host, for all devices. In basic mode this makes no difference, because all
  channels wait for the same ACL buffers. In ERTM mode, an interrupt channel
  whose peer is not ready also delays the answers on the control channel and a
  disconnect. An application that cannot wait ends the ACL link.
- **HIDP report IDs:** HIDP does not signal report IDs on the wire. The peer's
  report descriptor decides whether the first byte of SET_REPORT, GET_REPORT,
  and DATA is a report ID. The host detects this with
  `descriptor::uses_report_ids` from the SDP `HIDDescriptorList` (or an
  explicit `HidHostConfig::report_ids`), and the device uses
  `HidDeviceConfig::report_ids`. Report type `Other` (GET_PROTOCOL/GET_IDLE
  responses) never carries a report ID, even when report IDs are in use.
- **HID data before discovery:** a device can send an input report as soon as
  both channels open, before the host has read the report descriptor. The host
  drops HIDP data until discovery completes, because parsing it without the
  descriptor's report-ID declaration would hand the application misparsed
  bytes. Do not treat that as an error; the connection is still valid.
- **HID header layout:** HID_CONTROL, HANDSHAKE, GET/SET_PROTOCOL, and
  GET_IDLE use the low header nibble as their parameter; SET_PROTOCOL carries
  the protocol in bit 0 with no payload; GET_REPORT/SET_REPORT put the report
  type in bits 1..0 and the GET_REPORT buffer-size flag in bit 3; SET_IDLE
  carries the idle rate as a separate octet. DATC is deprecated and reported as
  an unsupported transaction.
- **HID GET_REPORT responses:** a device surfaces GET_REPORT as
  `HidEvent::ReportRequest` and must answer with `respond_report` or
  `respond_handshake`. When a second request arrives while one is pending, the
  facade replies `NotReady` instead of overwriting the pending request. A host
  receives the device's DATA response as `InputReport`/`OutputReport`/
  `FeatureReport`.
- **HID malformed control requests:** a device answers a malformed
  GET_REPORT/SET_REPORT/GET_PROTOCOL/SET_PROTOCOL/GET_IDLE/SET_IDLE instead of
  dropping it. A missing report ID in a descriptor that declares one maps to
  `InvalidReportId`; other parse errors map to `InvalidParameter`, and an
  unsupported transaction maps to `UnsupportedRequest`. Silent drops leave the
  host waiting for its response timeout.
- **HID SDP records:** use `hid_device_record!` with a static descriptor. The
  control PSM lives in `ProtocolDescriptorList`; the interrupt PSM lives in
  `AdditionalProtocolDescriptorList`. The descriptor is encoded as an SDP
  text/octet string with descriptor type `0x22`. Keep the record handle inside
  `HID_HANDLE_RANGE` and the attributes strictly ascending.
- **HID SDP PSM fallback:** HIDP fixes the control and interrupt PSMs, and the
  Linux kernel's HIDP transport ignores the record's copies and uses the
  well-known values. Some devices therefore ship an incomplete record. A
  missing control PSM defaults to `0x0011`, and a missing or echoed interrupt
  PSM defaults to `0x0013`; honour a different, explicit interrupt PSM.
