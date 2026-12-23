# PAN (`bt-classic-pan`)

The crate implements the Personal Area Networking profile over the Bluetooth
Network Encapsulation Protocol (BNEP). It provides the `Pan` facade, the BNEP
codec, NAP/GN/PANU service records, client-side SDP discovery, the setup
handshake, Ethernet frame transport, and filters.

## Layers

- **BNEP** (`bnep.rs`) runs over one L2CAP channel on PSM `0x000F` and
  multiplexes Ethernet frames and control messages.
- **SDP** (`sdp.rs`) provides the NAP (`0x1116`), GN (`0x1117`), and PANU
  (`0x1115`) records, record parsing, and the core declarative SDP probe
  descriptor.
- **`Pan`** (`session.rs`) owns the SDP/L2CAP lifecycle, the setup handshake,
  filters, and the application event/action queues.

The application owns IP configuration, routing, bridging, ARP, DHCP, and the
network interface. The profile transports Ethernet frames and does not
implement a network stack.

## Roles

BNEP setup requests carry the destination and source service UUIDs. A peer
accepts a connection only for an allowed role pair, matching the Linux and
BlueZ implementations:

| Destination | Allowed source |
|---|---|
| NAP (`0x1116`) | PANU |
| GN (`0x1117`) | PANU |
| PANU (`0x1115`) | PANU, GN, or NAP |

A PAN user normally initiates a connection to a phone or router acting as a
NAP. A NAP or GN accepts inbound connections. The facade's `PanConfig::role` is
the local role advertised in the setup handshake; `PanConfig::peer_role` is the
role searched by `connect`.

## BNEP packets

The first octet is a type: bit 7 is the extension flag and bits 6..0 select the
packet:

- `0x00` general Ethernet: destination MAC, source MAC, network protocol, and
  payload.
- `0x01` control: a control type followed by its payload.
- `0x02` compressed Ethernet: network protocol and payload; both addresses are
  omitted.
- `0x03` compressed Ethernet, source only: source address, network protocol,
  payload.
- `0x04` compressed Ethernet, destination only: destination address, network
  protocol, payload.

All multi-octet fields are big-endian. A general header is 15 octets; the L2CAP
MTU should be at least 1691 octets. The codec decodes every packet type, and
the facade always encodes general frames, which every peer accepts.

Compressed frames omit the addresses that equal the link endpoints: the
destination is the local BD_ADDR and the source is the remote BD_ADDR. The
facade learns the local address from `Event::Ready` and the remote address from
`Event::Connected`, then resolves a `None` address before reporting the frame.
A compressed frame that arrives before both endpoints are known is a protocol
error. This matches the Linux/BlueZ and BTstack implementations.

Extension headers are skipped. They follow the type-specific header for
Ethernet frames and the control payload for control packets, so an extension
must be parsed after the fixed portion rather than immediately after the type
octet.

## Control messages

Setup connection:

- Request: UUID size (2, 4, or 16) followed by the destination and source
  service UUIDs.
- Response: success, invalid destination service, invalid source service,
  invalid UUID size, or not allowed.

Filters:

- `FilterNetTypeSet` carries a length and a list of `(start, end)` 16-bit
  protocol ranges. The receiver applies the filter to the frames it sends to
  the requester and answers with `FilterNetTypeResponse`.
- `FilterMulticastSet` carries a length and a list of `(start, end)` MAC
  address ranges and is answered with `FilterMulticastResponse`.
- An empty range list means no filtering (accept all).
- The facade stores the peer's filters per link and applies them in `send`.
  A filtered frame returns `Error::Filtered` rather than being silently
  dropped.

The facade answers an unassigned control type with command-not-understood and
ignores an unexpected response.

## Service records

A PAN service record advertises one role UUID:

- `ServiceClassIDList` contains the role UUID (`0x1115`, `0x1116`, or
  `0x1117`).
- `ProtocolDescriptorList` contains L2CAP with PSM `0x000F` and BNEP with
  version `0x0100` plus the supported network protocols (IPv4 `0x0800` and ARP
  `0x0806`).
- `BluetoothProfileDescriptorList` contains the role UUID and PAN version
  `0x0100`.
- NAP records also carry `SecurityDescription` (`0x030A`), `NetAccessType`
  (`0x030B`), and `MaxNetAccessRate` (`0x030C`). `IPv4Subnet` (`0x030D`) and
  `IPv6Subnet` (`0x030E`) are optional string attributes.

Build records with `pan_record!`:

```rust
use bt_classic_core::sdp::Value;
use bt_classic_pan::{pan_record, sdp};

static NAP: &[bt_classic_core::ServiceRecord] = pan_record! {
    handle: bt_classic_core::PAN_HANDLE_RANGE.0,
    role: nap,
    name: b"PAN Network Access Point",
    attributes: [
        (sdp::SECURITY_DESCRIPTION, Value::Uint16(0)),
        (sdp::NET_ACCESS_TYPE, Value::Uint16(sdp::NET_ACCESS_TYPE_OTHER)),
        (sdp::MAX_NET_ACCESS_RATE, Value::Uint32(0)),
    ],
};
```

`NAP_RECORD`, `GN_RECORD`, and `PANU_RECORD` provide default records. The
`name:` field is optional; without it the role-specific default is used
(`PAN User`, `PAN Network Access Point`, or `PAN Group Network`). Keep custom
handles inside `PAN_HANDLE_RANGE` and attributes in strictly ascending ID order.

## Facade contract

The application drives the core `Host` as usual and forwards the relevant
events through `Pan::handle_core_event`. The facade returns
`bt_classic_core::L2capAction` values. Register the BNEP PSM with
`Pan::register_psms` after `Event::Ready`.

Client (`PanConfig::role = Panu`):

1. Call `connect(now, handle)` after the ACL link is known.
2. The facade discovers `PanConfig::peer_role`, opens the BNEP channel, and
   sends the setup request.
3. `PanEvent::Connected` reports the negotiated peer role.
4. Exchange frames with `send` and `PanEvent::Frame`.

Server (`PanConfig::role = Nap` or `Gn`):

1. Call `listen(now)`.
2. Inbound channel requests are accepted and the facade waits for the setup
   request.
3. A valid request is answered and `PanEvent::Connected` is reported.
4. Frames flow in both directions.

The setup handshake and discovery have a `connect_timeout` deadline. A
timeout, a rejected setup, or a closed channel reports `SetupFailed` or
`Disconnected` and tears the connection down.

## Known pitfalls

- **Extension header position:** the extension flag is in the type octet, but
  the extension headers come after the type-specific header or control
  payload. Parsing them immediately after the type octet misreads every
  general frame with an extension.
- **Compressed frames:** a compressed frame only carries the header fields
  that differ from the link endpoints. Forward `Event::Ready` and
  `Event::Connected` so the facade knows the local and remote BD_ADDRs; do not
  resolve omitted addresses from a previous frame. Do not deliver a compressed
  frame before the session is fully set up.
- **Big-endian fields:** network protocol types, setup UUIDs, filter lengths,
  ranges, and response codes are big-endian. MAC addresses are raw octet
  strings.
- **Filter direction:** a filter request asks the receiver to filter the frames
  it sends *to the requester*. Applying an incoming filter to incoming frames,
  or ignoring it on outgoing frames, breaks the peer's policy. The facade
  applies the peer's filter in `send` and returns `Error::Filtered`.
- **Role validation:** a NAP or GN accepts PANU as the source only; a PANU
  accepts any source role. Rejecting a valid PANU connection or accepting
  NAP-to-NAP breaks interoperability.
- **MTU:** use at least 1691 octets. A smaller MTU truncates large Ethernet
  frames; the general header alone consumes 15 octets.
- **Security:** PAN deployments normally require an encrypted link. Set
  `PanConfig::security` for production use; the default accepts any link so a
  unit-test harness can drive the profile directly.
- **Application ownership:** the facade does not answer ARP, run DHCP, or
  assign IP addresses. Those belong to the application's network stack.

## Interoperability

The simulated two-stack suite covers SDP discovery, role validation, the
setup handshake, bidirectional frame exchange, network-type filter enforcement,
and compressed-frame resolution. Live interoperability against BTstack covers
PANU-to-NAP, PANU-to-GN, NAP-to-PANU, and GN-to-PANU in both directions,
including general and all three compressed header forms, filters, and teardown;
see
[`testing/bt-classic-interop-tests/README.md`](../../testing/bt-classic-interop-tests/README.md).
Bumble and Zephyr do not expose a native PAN role.
