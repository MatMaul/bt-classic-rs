"""A2DP source and sink sessions for the Bumble peer."""

import asyncio
import time

from bumble import avdtp, hci
from bumble.a2dp import A2DP_SBC_CODEC_TYPE
from bumble.core import PhysicalTransport
from bumble.device import Device

from peer_common import Result, wait_for_path

from .capabilities import (
    FRAGMENTATION_FILLER,
    aac_sink_capabilities,
    broad_sink_capabilities,
    configured_codec,
    narrow_sink_capabilities,
    narrow_source_capabilities,
)
from .constants import NARROW_FRAME_SAMPLES, STREAMING_SINK_SCENARIOS
from .media import packet_series, validate_rtp
from .sdp import probe_remote_sdp


def sink_error(state: dict, args) -> str | None:
    """Returns the sink failure to report, if any."""
    if not state["valid"]:
        return state["error"]
    if (
        args.scenario in STREAMING_SINK_SCENARIOS
        and state["packets"] < args.packets
    ):
        return f"received {state['packets']} of {args.packets} packets"
    return None


def publish_sink_result(result: Result, state: dict, events=None) -> None:
    """Writes the A2DP sink fields the Rust harness asserts on."""
    result.set("streaming", state["streaming"])
    result.set("rtp_packets", state["packets"])
    result.set("sbc_frames", state["frames"])
    result.set("configured_seid", state["configured_seid"])
    result.set("configured_codec", state["configured_codec"])
    result.set("valid", state["valid"])
    if events is not None:
        result.set("events", ",".join(events))


def publish_source_result(result: Result, state: dict, events=None) -> None:
    """Writes the A2DP source fields the Rust harness asserts on."""
    configured = state.get("configured", False)
    result.set("streaming", state.get("streaming", False))
    result.set("packets_sent", state.get("packets_sent", 0))
    result.set("configured", configured)
    result.set(
        "configured_codec",
        state.get("configured_codec") or ("sbc" if configured else ""),
    )
    if "sdp_version" in state:
        result.set("sdp_version", state["sdp_version"])
    if "remote_endpoints" in state:
        result.set("remote_endpoints", state["remote_endpoints"])
    if "valid" in state:
        result.set("valid", state["valid"])
    result.set(
        "events",
        ",".join(state.get("events", []) if events is None else events),
    )


def serve_sink(peer_device: Device, args, result: Result):
    """Configures the peer as an A2DP sink and starts waiting for a connection."""
    state = {
        "last_sequence": None,
        "last_timestamp": 0,
        "last_frames": 0,
        "last_frame_samples": 0,
        "valid": True,
        "error": "",
        "streaming": False,
        "events": [],
        "frames": 0,
        "packets": 0,
        "configured_seid": 0,
        "configured_codec": "",
        "sdp_probed": False,
    }

    def on_rtp(packet):
        state["packets"] += 1
        if packet.payload:
            state["frames"] += packet.payload[0] & 0x0F
        validate_rtp(packet, state)
        result.set("rtp_packets", state["packets"])
        if not state["valid"]:
            result.set("error", state["error"])

    def on_connection(server):
        endpoints = []
        if args.scenario == "multi-endpoint":
            # The first endpoint is deliberately incompatible with the Rust
            # source, which must skip it and configure the SBC endpoint below.
            endpoints.append(server.add_sink(aac_sink_capabilities()))
        capabilities = (
            narrow_sink_capabilities()
            if args.scenario == "narrow-sink"
            else broad_sink_capabilities()
        )
        sink = server.add_sink(capabilities)
        if args.scenario == "fragmented":
            # A large capability makes GetCapabilities responses exceed the
            # peer's small L2CAP MTU, exercising AVDTP reassembly on our side.
            sink.capabilities = list(sink.capabilities) + [FRAGMENTATION_FILLER]
        endpoints.append(sink)

        for endpoint in endpoints:
            def on_configuration(endpoint=endpoint):
                state["configured_seid"] = endpoint.seid
                state["configured_codec"] = configured_codec(endpoint)

            endpoint.on(endpoint.EVENT_CONFIGURATION, on_configuration)

        sink.on("start", lambda: state["events"].append("start"))
        sink.on("suspend", lambda: state["events"].append("suspend"))
        sink.on("close", lambda: state["events"].append("close"))
        sink.on("abort", lambda: state["events"].append("abort"))
        sink.on("rtp_packet", on_rtp)
        state["streaming"] = True

        # Our source performs SDP discovery before it opens AVDTP, so this
        # point is safe for a concurrent SDP client: the Rust-side profile is
        # no longer in its discovery phase and will ignore the server channel.
        if not state["sdp_probed"]:
            state["sdp_probed"] = True
            asyncio.create_task(
                probe_remote_sdp(server.l2cap_channel.connection, result)
            )

    listener = avdtp.Listener.for_device(peer_device)
    listener.on("connection", on_connection)

    # `accept` parses a bare address string as a random address, which never
    # matches the public address in an HCI connection request. Pass an explicit
    # public address so the future resolves instead of falling through to
    # `classic_accept_any`.
    rust_address = hci.Address(args.rust_address, hci.Address.PUBLIC_DEVICE_ADDRESS)
    accept_task = asyncio.create_task(peer_device.accept(rust_address))
    return state, accept_task


def serve_source(peer_device: Device, args, result: Result):
    """Configures the peer as a passive A2DP source for a sink-initiated setup.

    The Rust sink resolves our Audio Source record through SDP, then drives
    Discover, GetCapabilities, SetConfiguration, Open, and Start. Bumble's
    LocalSource starts its packet pump when Start arrives, so the peer only has
    to expose a source endpoint and observe the inbound commands.
    """
    state = {
        "configured": False,
        "streaming": False,
        "packets_sent": 0,
        "events": [],
        "configured_codec": "",
        "pump": None,
    }

    async def counted_packets():
        async for packet in packet_series(0, 0, args.packets):
            state["packets_sent"] += 1
            yield packet

    def on_connection(server):
        source = server.add_source(
            narrow_source_capabilities(), avdtp.MediaPacketPump(counted_packets())
        )
        state["pump"] = source.packet_pump

        def on_configuration():
            state["configured"] = True
            state["configured_codec"] = configured_codec(source)

        source.on(source.EVENT_CONFIGURATION, on_configuration)

        original_start = source.on_start_command
        original_suspend = source.on_suspend_command
        original_close = source.on_close_command

        async def on_start_command():
            state["streaming"] = True
            state["events"].append("start")
            return await original_start()

        async def on_suspend_command():
            state["events"].append("suspend")
            return await original_suspend()

        async def on_close_command():
            state["events"].append("close")
            return await original_close()

        source.on_start_command = on_start_command
        source.on_suspend_command = on_suspend_command
        source.on_close_command = on_close_command

    listener = avdtp.Listener.for_device(peer_device)
    listener.on("connection", on_connection)

    rust_address = hci.Address(args.rust_address, hci.Address.PUBLIC_DEVICE_ADDRESS)
    accept_task = asyncio.create_task(peer_device.accept(rust_address))
    return state, accept_task


async def open_source_stream(peer_device: Device, args, state: dict):
    """Pages the Rust sink, discovers it through SDP, and configures a stream.

    Shared by the plain source and the combined source + Audio Gateway role.
    The caller owns the packet pump and the stream's start/suspend lifecycle.
    """
    connection = await peer_device.connect(
        args.rust_address, transport=PhysicalTransport.BR_EDR
    )
    state["connection"] = "connected"

    # A real source locates the sink through SDP before opening AVDTP. This also
    # validates the Rust side's Audio Sink service record.
    version = await avdtp.find_avdtp_service_with_connection(connection)
    if version is None:
        raise RuntimeError("the Rust sink advertises no A2DP service through SDP")
    state["sdp_version"] = f"{version[0]}.{version[1]}"

    protocol = await avdtp.Protocol.connect(connection, version)
    endpoints = await protocol.discover_remote_endpoints()
    state["remote_endpoints"] = len(endpoints)
    if not endpoints:
        raise RuntimeError("the Rust sink exposed no AVDTP endpoints")

    sink = protocol.find_remote_sink_by_codec(
        avdtp.MediaType.AUDIO, A2DP_SBC_CODEC_TYPE
    )
    if sink is None:
        raise RuntimeError("the Rust sink exposed no SBC sink endpoint")
    state["remote_seid"] = sink.seid

    source = protocol.add_source(
        narrow_source_capabilities(), avdtp.MediaPacketPump(packet_series(0, 0, 0))
    )
    stream = await protocol.create_stream(source, sink)
    state["configured"] = True
    return protocol, source, stream


async def run_source(peer_device: Device, args, result: Result, state: dict) -> None:
    """The peer is an A2DP source; the Rust side is a sink.

    ``state`` starts populated and ends with ``done`` set, so the supervisor can
    poll it like every other session.
    """
    try:
        _protocol, source, stream = await open_source_stream(peer_device, args, state)
        result.set("sdp_version", state["sdp_version"])
        result.set("configured", True)

        if args.scenario == "source-lifecycle":
            total = args.packets
            first = max(1, total // 2)
            second = max(0, total - first)

            pump = avdtp.MediaPacketPump(packet_series(0, 0, first))
            source.packet_pump = pump
            await stream.start()
            state["streaming"] = True
            result.set("streaming", True)
            state["events"].append("start")
            await asyncio.wait_for(pump.completed.wait(), timeout=args.duration)

            await asyncio.sleep(0.2)
            await stream.stop()
            state["events"].append("suspend")
            await asyncio.sleep(0.2)

            pump = avdtp.MediaPacketPump(
                packet_series(first, first * NARROW_FRAME_SAMPLES, second)
            )
            source.packet_pump = pump
            await stream.start()
            state["events"].append("start")
            await asyncio.wait_for(pump.completed.wait(), timeout=args.duration)

            state["packets_sent"] = total
            await asyncio.sleep(0.2)
            await stream.close()
            state["events"].append("close")
            return

        pump = avdtp.MediaPacketPump(packet_series(0, 0, args.packets))
        source.packet_pump = pump
        await stream.start()
        state["streaming"] = True
        result.set("streaming", True)
        await asyncio.wait_for(pump.completed.wait(), timeout=args.duration)
        state["packets_sent"] = args.packets
        await asyncio.sleep(0.2)
        await stream.stop()
        await asyncio.sleep(0.05)
        await stream.close()
    finally:
        state["done"] = True


def run_source_ag(peer_device: Device, args, result: Result, hfp_state: dict):
    """Runs the A2DP source half of the combined source + Audio Gateway role.

    The peer pages the Rust side, streams A2DP into its sink, then suspends the
    stream while our Hands-Free unit runs the call through the Audio Gateway.
    Closing the SLC is the cue to resume A2DP and send two more packets before
    releasing the stream.
    """
    state = {
        "streaming": False,
        "configured": False,
        "sdp_version": "",
        "error": "",
        "packets_sent": 0,
        "events": [],
        "done": False,
        "valid": True,
    }

    async def run() -> None:
        try:
            await wait_for_path(args.rust_ready, args.duration)
            _protocol, source, stream = await open_source_stream(
                peer_device, args, state
            )

            pump = avdtp.MediaPacketPump(packet_series(0, 0, args.packets))
            source.packet_pump = pump
            await stream.start()
            state["streaming"] = True
            result.set("streaming", True)
            state["events"].append("start")
            await asyncio.wait_for(pump.completed.wait(), timeout=args.duration)
            state["packets_sent"] = args.packets

            await asyncio.sleep(0.2)
            await stream.stop()
            state["events"].append("suspend")

            # The Rust Hands-Free unit hangs up, then closes the SLC. That is
            # the signal to resume A2DP; SCO teardown alone is not enough.
            deadline = time.monotonic() + args.duration
            while not hfp_state["done"] and time.monotonic() < deadline:
                await asyncio.sleep(0.01)
            if not hfp_state["done"]:
                raise RuntimeError("the HFP session did not close")

            pump = avdtp.MediaPacketPump(
                packet_series(
                    args.packets, args.packets * NARROW_FRAME_SAMPLES, 2
                )
            )
            source.packet_pump = pump
            await stream.start()
            state["events"].append("start")
            await asyncio.wait_for(pump.completed.wait(), timeout=args.duration)
            state["packets_sent"] += 2

            await asyncio.sleep(0.2)
            await stream.close()
            state["events"].append("close")
        except Exception as error:  # noqa: BLE001 - report the exact failure
            state["valid"] = False
            state["error"] = f"{type(error).__name__}: {error}"
        finally:
            state["done"] = True

    return state, asyncio.create_task(run())
