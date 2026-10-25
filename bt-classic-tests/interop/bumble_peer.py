#!/usr/bin/env python3
"""Bumble peer for the bt-classic-rs A2DP interoperability tests.

This script runs one independent Bumble device and exposes its controller as a
raw H4 transport over a Unix socket. The Rust test process connects that socket
and drives `bt-classic-core` against the Bumble controller.

The peer can act as an A2DP sink (the Rust side is a source) or as an A2DP
source (the Rust side is a sink). It validates RTP framing semantically and
records stream lifecycle events in a `key=value` result file.

This is test infrastructure, not a product. Bumble is pinned by
`bt-classic-tests/scripts/install-interop-bumble.sh` because its API is still evolving.
"""

# -----------------------------------------------------------------------------
# Imports
# -----------------------------------------------------------------------------
import argparse
import asyncio
import logging
import os
import sys
import time

from bumble import a2dp, avdtp, core, hci, rfcomm, sdp
from bumble.a2dp import (
    A2DP_SBC_CODEC_TYPE,
    SbcMediaCodecInformation,
    make_audio_sink_service_sdp_records,
    make_audio_source_service_sdp_records,
)
from bumble.core import PhysicalTransport
from bumble.device import Device
from bumble.host import Host
from bumble.link import LocalLink
from bumble.rtp import MediaPacket
from bumble.transport import open_transport
from bumble.transport.common import AsyncPipeSink

from peer_common import (
    Result,
    add_common_arguments,
    classic_controller_class,
    run_supervisor,
    wait_for_path,
    write_marker,
)

# -----------------------------------------------------------------------------
# AVDTP Start packet order workaround
# -----------------------------------------------------------------------------
def _install_avdtp_start_packet_order_workaround() -> None:
    """Make the pinned Bumble AVDTP implementation use the spec Start layout.

    AVDTP 1.3 section 8.4 lays out a Start packet as
    ``[header][number of signal packets][signal identifier][data]``. The pinned
    Bumble version instead uses ``[header][signal identifier][number of
    packets][data]`` in both its assembler and its sender, which breaks
    fragmented signaling with conforming peers.

    Swap the two middle octets at the Bumble boundary in both directions so the
    peer interoperates without patching the installed package.
    """

    packet_type_start = avdtp.Protocol.PacketType.START_PACKET

    def is_start_packet(pdu: bytes) -> bool:
        return len(pdu) >= 3 and ((pdu[0] >> 2) & 0x03) == packet_type_start

    original_assembler_on_pdu = avdtp.MessageAssembler.on_pdu

    def on_pdu(self, pdu: bytes) -> None:
        if is_start_packet(pdu):
            pdu = bytes([pdu[0], pdu[2], pdu[1]]) + pdu[3:]
        original_assembler_on_pdu(self, pdu)

    original_protocol_init = avdtp.Protocol.__init__

    def protocol_init(self, *args, **kwargs) -> None:
        original_protocol_init(self, *args, **kwargs)
        channel = self.l2cap_channel
        if getattr(channel, "_bt_classic_start_order_workaround", False):
            return
        original_write = channel.write

        def write(pdu: bytes) -> None:
            if is_start_packet(pdu):
                pdu = bytes([pdu[0], pdu[2], pdu[1]]) + pdu[3:]
            original_write(pdu)

        channel.write = write
        channel._bt_classic_start_order_workaround = True

    avdtp.MessageAssembler.on_pdu = on_pdu
    avdtp.Protocol.__init__ = protocol_init


_install_avdtp_start_packet_order_workaround()

# -----------------------------------------------------------------------------
# Logging
# -----------------------------------------------------------------------------
logger = logging.getLogger("bumble-peer")

# The peer's SBC frames come from the committed FFmpeg-generated
# `bt-classic-test-vectors/vectors/sbc.jsonl` corpus (44.1 kHz, joint stereo,
# 16 blocks, 4 subbands, bitpool 41). Two frames are enough: the test only needs
# a valid, non-silent stream, and repeating a frame exercises decoder state.
SBC_FRAMES = [
    bytes.fromhex(
        "9cbc2998ec65900097ff7efbfbfc013e81fdfe02dd3cfafb06931979798a52e8"
        "b232524aeece4e6f29fbe56579f4fe22323df17af9393f53bf7cd8dbc69fbe9c"
        "9de96fdf6c6cf417efc5c5f833f7e9a9ba99f3f6d6dc5cf9fb7b70"
    ),
    bytes.fromhex(
        "9cbc2920cc10c000cda92109e13e8fcf80500b266b3cb79783429c1b83ba0a2c"
        "bd97d95915aeb5eace728250546b4d1c2389aaa680500c87543c478a184e1e13"
        "c2f4475002006d73a8f51eb0423530a614fd23096129128dc638c0"
    ),
]

# The committed narrowband frames are 44.1 kHz, joint stereo, 16 blocks,
# 4 subbands, bitpool 41. A 16×4 SBC frame carries 64 PCM samples.
SBC_BLOCKS = 16
SBC_SUBBANDS = 4
NARROW_FRAME_SAMPLES = SBC_BLOCKS * SBC_SUBBANDS
SAMPLE_RATE = 44100
PAYLOAD_TYPE = 96

# RFCOMM interoperability parameters. The Rust test uses the same fixed server
# channel, frame size, credit grant, and ``--packets * 64`` payload length.
RFCOMM_SERVER_CHANNEL = 3
RFCOMM_MAX_FRAME_SIZE = 127
RFCOMM_INITIAL_CREDITS = 7
RFCOMM_CHUNK_BYTES = 64


def rfcomm_payload(length: int) -> bytes:
    """Returns the deterministic payload both RFCOMM sides exchange."""
    return bytes(index & 0xFF for index in range(length))


# -----------------------------------------------------------------------------
# Codec capabilities
# -----------------------------------------------------------------------------
def narrow_source_capabilities():
    """The exact configuration of `SBC_FRAMES`."""
    return avdtp.MediaCodecCapabilities(
        media_type=avdtp.MediaType.AUDIO,
        media_codec_type=A2DP_SBC_CODEC_TYPE,
        media_codec_information=SbcMediaCodecInformation(
            sampling_frequency=SbcMediaCodecInformation.SamplingFrequency.SF_44100,
            channel_mode=SbcMediaCodecInformation.ChannelMode.JOINT_STEREO,
            block_length=SbcMediaCodecInformation.BlockLength.BL_16,
            subbands=SbcMediaCodecInformation.Subbands.S_4,
            allocation_method=SbcMediaCodecInformation.AllocationMethod.LOUDNESS,
            minimum_bitpool_value=41,
            maximum_bitpool_value=41,
        ),
    )


def broad_sink_capabilities():
    """The mandatory A2DP SBC capability set."""
    return avdtp.MediaCodecCapabilities(
        media_type=avdtp.MediaType.AUDIO,
        media_codec_type=A2DP_SBC_CODEC_TYPE,
        media_codec_information=SbcMediaCodecInformation(
            sampling_frequency=SbcMediaCodecInformation.SamplingFrequency.SF_44100
            | SbcMediaCodecInformation.SamplingFrequency.SF_48000
            | SbcMediaCodecInformation.SamplingFrequency.SF_32000
            | SbcMediaCodecInformation.SamplingFrequency.SF_16000,
            channel_mode=SbcMediaCodecInformation.ChannelMode.MONO
            | SbcMediaCodecInformation.ChannelMode.DUAL_CHANNEL
            | SbcMediaCodecInformation.ChannelMode.STEREO
            | SbcMediaCodecInformation.ChannelMode.JOINT_STEREO,
            block_length=SbcMediaCodecInformation.BlockLength.BL_4
            | SbcMediaCodecInformation.BlockLength.BL_8
            | SbcMediaCodecInformation.BlockLength.BL_12
            | SbcMediaCodecInformation.BlockLength.BL_16,
            subbands=SbcMediaCodecInformation.Subbands.S_4
            | SbcMediaCodecInformation.Subbands.S_8,
            allocation_method=SbcMediaCodecInformation.AllocationMethod.LOUDNESS
            | SbcMediaCodecInformation.AllocationMethod.SNR,
            minimum_bitpool_value=2,
            maximum_bitpool_value=53,
        ),
    )


def narrow_sink_capabilities():
    """A 16-block/4-subband sink, forcing 64 samples per SBC frame."""
    return avdtp.MediaCodecCapabilities(
        media_type=avdtp.MediaType.AUDIO,
        media_codec_type=A2DP_SBC_CODEC_TYPE,
        media_codec_information=SbcMediaCodecInformation(
            sampling_frequency=SbcMediaCodecInformation.SamplingFrequency.SF_44100,
            channel_mode=SbcMediaCodecInformation.ChannelMode.JOINT_STEREO,
            block_length=SbcMediaCodecInformation.BlockLength.BL_16,
            subbands=SbcMediaCodecInformation.Subbands.S_4,
            allocation_method=SbcMediaCodecInformation.AllocationMethod.LOUDNESS,
            minimum_bitpool_value=41,
            maximum_bitpool_value=41,
        ),
    )


def aac_sink_capabilities():
    """An AAC sink endpoint used to test endpoint selection."""
    return avdtp.MediaCodecCapabilities(
        media_type=avdtp.MediaType.AUDIO,
        media_codec_type=a2dp.A2DP_MPEG_2_4_AAC_CODEC_TYPE,
        media_codec_information=a2dp.AacMediaCodecInformation(
            object_type=a2dp.AacMediaCodecInformation.ObjectType.MPEG_4_AAC_LC,
            sampling_frequency=a2dp.AacMediaCodecInformation.SamplingFrequency.SF_44100,
            channels=a2dp.AacMediaCodecInformation.Channels.STEREO,
            vbr=0,
            bitrate=320_000,
        ),
    )


# A large unknown service capability used to force fragmented AVDTP responses.
# Category 0x06 (Multiplexing) is unused by A2DP, so the Rust side ignores it.
FRAGMENTATION_FILLER = avdtp.ServiceCapabilities(0x06, bytes(40))


def configured_codec(endpoint) -> str:
    """Returns the codec type a local endpoint received in SetConfiguration."""
    for capability in endpoint.configuration:
        if isinstance(capability, avdtp.MediaCodecCapabilities):
            if capability.media_codec_type == A2DP_SBC_CODEC_TYPE:
                return "sbc"
            if capability.media_codec_type == a2dp.A2DP_MPEG_2_4_AAC_CODEC_TYPE:
                return "aac"
            return str(int(capability.media_codec_type))
    return ""


# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------
def sdp_records(role: str):
    handle = 0x00010001
    if role == "sink":
        return {handle: make_audio_sink_service_sdp_records(handle)}
    return {handle: make_audio_source_service_sdp_records(handle)}


def validate_rtp(packet: MediaPacket, state: dict) -> None:
    """Checks the semantic RTP properties the Rust source must provide."""
    if packet.version != 2:
        state["error"] = f"version={packet.version}"
        return
    if packet.payload_type != PAYLOAD_TYPE:
        state["error"] = f"payload_type={packet.payload_type}"
        return
    if not packet.payload:
        state["error"] = "empty payload"
        return

    header = packet.payload[0]
    fragmented = header >> 7
    frames = header & 0x0F
    if fragmented:
        state["error"] = "unexpected fragmented media packet"
        return
    if frames == 0:
        state["error"] = "zero-frame media packet"
        return
    if len(packet.payload) < 1 + frames:
        state["error"] = "payload shorter than its frame count"
        return
    if packet.payload[1] != 0x9C:
        state["error"] = f"missing SBC sync word: {packet.payload[1]:02x}"
        return

    # Derive the timestamp step from the SBC frame header instead of assuming
    # the common 16×8 configuration. header[1] carries the block count in bits
    # 5:4 and the subband count in bit 0.
    sbc_header = packet.payload[2] if len(packet.payload) > 2 else 0
    blocks = 4 * (1 + ((sbc_header >> 4) & 0x03))
    subbands = 8 if (sbc_header & 0x01) else 4
    frame_samples = blocks * subbands

    if state["last_sequence"] is not None:
        expected_sequence = (state["last_sequence"] + 1) & 0xFFFF
        if packet.sequence_number != expected_sequence:
            state["error"] = (
                f"sequence {packet.sequence_number} != {expected_sequence}"
            )
            return
        expected_timestamp = (
            state["last_timestamp"]
            + state["last_frame_samples"] * state["last_frames"]
        ) & 0xFFFFFFFF
        if packet.timestamp != expected_timestamp:
            state["error"] = (
                f"timestamp {packet.timestamp} != {expected_timestamp}"
            )
            return

    state["last_sequence"] = packet.sequence_number
    state["last_timestamp"] = packet.timestamp
    state["last_frames"] = frames
    state["last_frame_samples"] = frame_samples


def _profile_version(profile_descriptors) -> str:
    """Returns the A2DP profile version from a profile descriptor list."""
    if profile_descriptors is None or profile_descriptors.type != sdp.DataElement.SEQUENCE:
        return ""
    for descriptor in profile_descriptors.value:
        if descriptor.type != sdp.DataElement.SEQUENCE or len(descriptor.value) < 2:
            continue
        uuid, version = descriptor.value[0], descriptor.value[1]
        if (
            uuid.type == sdp.DataElement.UUID
            and uuid.value == core.BT_ADVANCED_AUDIO_DISTRIBUTION_SERVICE
            and version.type == sdp.DataElement.UNSIGNED_INTEGER
        ):
            return f"{version.value >> 8}.{version.value & 0xFF}"
    return ""


def _avdtp_psm(protocol_descriptors) -> int:
    """Returns the AVDTP PSM from a protocol descriptor list."""
    if protocol_descriptors is None or protocol_descriptors.type != sdp.DataElement.SEQUENCE:
        return 0
    for descriptor in protocol_descriptors.value:
        if descriptor.type != sdp.DataElement.SEQUENCE or len(descriptor.value) < 2:
            continue
        protocol, psm = descriptor.value[0], descriptor.value[1]
        if (
            protocol.type == sdp.DataElement.UUID
            and protocol.value == core.BT_L2CAP_PROTOCOL_ID
            and psm.type == sdp.DataElement.UNSIGNED_INTEGER
        ):
            return psm.value
    return 0


def _supported_features(features) -> int:
    """Returns a SupportedFeatures attribute value, or zero when absent."""
    if features is None or features.type != sdp.DataElement.UNSIGNED_INTEGER:
        return 0
    return features.value


async def probe_remote_sdp(connection, result: Result) -> None:
    """Validates the A2DP Audio Source record the Rust stack advertises.

    A Bumble sink normally consumes our Audio Sink record (when it initiates)
    or connects without SDP (when our source initiates). Searching our Audio
    Source record here checks the service classes, AVDTP PSM, profile version,
    and supported features an independent stack actually sees.
    """
    client = sdp.Client(connection)
    try:
        logger.debug("SDP probe: connecting")
        await client.connect()
        logger.debug("SDP probe: searching A2DP records")
        records = await client.search_attributes(
            [core.BT_ADVANCED_AUDIO_DISTRIBUTION_SERVICE],
            [
                sdp.SDP_SERVICE_CLASS_ID_LIST_ATTRIBUTE_ID,
                sdp.SDP_PROTOCOL_DESCRIPTOR_LIST_ATTRIBUTE_ID,
                sdp.SDP_BLUETOOTH_PROFILE_DESCRIPTOR_LIST_ATTRIBUTE_ID,
                sdp.SDP_SUPPORTED_FEATURES_ATTRIBUTE_ID,
            ],
        )
        logger.debug("SDP probe: %d A2DP record(s)", len(records))
    except Exception as error:  # noqa: BLE001 - the test needs the exact failure
        logger.debug("SDP probe failed: %s", error)
        result.set("sdp_error", f"{type(error).__name__}: {error}")
        return
    finally:
        await client.disconnect()

    for attributes in records:
        class_ids = sdp.ServiceAttribute.find_attribute_in_list(
            attributes, sdp.SDP_SERVICE_CLASS_ID_LIST_ATTRIBUTE_ID
        )
        if class_ids is None or not sdp.ServiceAttribute.is_uuid_in_value(
            core.BT_AUDIO_SOURCE_SERVICE, class_ids
        ):
            continue

        result.set(
            "sdp_version",
            _profile_version(
                sdp.ServiceAttribute.find_attribute_in_list(
                    attributes,
                    sdp.SDP_BLUETOOTH_PROFILE_DESCRIPTOR_LIST_ATTRIBUTE_ID,
                )
            ),
        )
        result.set("sdp_source_class", True)
        result.set(
            "sdp_sink_class",
            sdp.ServiceAttribute.is_uuid_in_value(
                core.BT_AUDIO_SINK_SERVICE, class_ids
            ),
        )
        result.set(
            "sdp_avdtp_psm",
            _avdtp_psm(
                sdp.ServiceAttribute.find_attribute_in_list(
                    attributes, sdp.SDP_PROTOCOL_DESCRIPTOR_LIST_ATTRIBUTE_ID
                )
            ),
        )
        result.set(
            "sdp_features",
            _supported_features(
                sdp.ServiceAttribute.find_attribute_in_list(
                    attributes, sdp.SDP_SUPPORTED_FEATURES_ATTRIBUTE_ID
                )
            ),
        )
        return

    result.set("sdp_source_class", False)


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


async def packet_series(start_sequence: int, start_timestamp: int, count: int):
    """Generates valid RTP/SBC packets, continuing an existing sequence."""
    sequence = start_sequence
    timestamp = start_timestamp
    for index in range(count):
        frame = SBC_FRAMES[index % len(SBC_FRAMES)]
        payload = bytes([1]) + frame
        packet = MediaPacket(
            2, 0, 0, 0, sequence, timestamp, 0x12345678, [], PAYLOAD_TYPE, payload
        )
        packet.timestamp_seconds = timestamp / SAMPLE_RATE
        sequence = (sequence + 1) & 0xFFFF
        timestamp = (timestamp + NARROW_FRAME_SAMPLES) & 0xFFFFFFFF
        yield packet


def run_rfcomm(peer_device: Device, args, result: Result):
    """Serves or initiates one RFCOMM DLC and echoes the Rust payload.

    ``--role rfcomm-server`` registers channel 3 and waits for the Rust client;
    ``--role rfcomm-client`` pages the Rust server and opens channel 3 itself.
    In both cases the peer verifies the bytes it receives, echoes them back, and
    reports the byte counts once the DLC and L2CAP channel are gone.
    """
    expected_length = args.packets * RFCOMM_CHUNK_BYTES
    expected = rfcomm_payload(expected_length)
    state = {
        "open": False,
        "received": 0,
        "sent": 0,
        "valid": True,
        "done": False,
        "events": [],
        "error": "",
    }

    async def exchange(dlc) -> None:
        buffer = bytearray()
        complete = asyncio.Event()

        def on_data(data: bytes) -> None:
            buffer.extend(data)
            state["received"] = len(buffer)
            result.set("rfcomm_bytes_received", state["received"])
            if len(buffer) < expected_length or complete.is_set():
                return
            if bytes(buffer[:expected_length]) != expected:
                state["valid"] = False
                state["error"] = "the Rust payload did not match"
                state["done"] = True
                complete.set()
                return
            dlc.write(bytes(buffer[:expected_length]))
            state["sent"] = len(buffer[:expected_length])
            result.set("rfcomm_bytes_sent", state["sent"])
            complete.set()

        dlc.sink = on_data
        await asyncio.wait_for(complete.wait(), timeout=args.duration)
        await dlc.drain()

    async def run() -> None:
        try:
            if args.role == "rfcomm-server":
                server = rfcomm.Server(peer_device)
                dlc_future = asyncio.get_running_loop().create_future()
                l2cap_closed = asyncio.Event()

                def on_start(multiplexer) -> None:
                    multiplexer.l2cap_channel.on(
                        multiplexer.l2cap_channel.EVENT_CLOSE, l2cap_closed.set
                    )

                def on_dlc(dlc) -> None:
                    state["open"] = True
                    state["events"].append("open")
                    result.set("rfcomm_open", True)
                    if not dlc_future.done():
                        dlc_future.set_result(dlc)

                server.on(server.EVENT_START, on_start)
                server.listen(
                    on_dlc,
                    channel=RFCOMM_SERVER_CHANNEL,
                    max_frame_size=RFCOMM_MAX_FRAME_SIZE,
                    initial_credits=RFCOMM_INITIAL_CREDITS,
                )
                rust_address = hci.Address(
                    args.rust_address, hci.Address.PUBLIC_DEVICE_ADDRESS
                )
                accept_task = asyncio.create_task(peer_device.accept(rust_address))
                dlc = await asyncio.wait_for(dlc_future, timeout=args.duration)
                await exchange(dlc)
                if not state["valid"]:
                    return
                await asyncio.wait_for(l2cap_closed.wait(), timeout=args.duration)
                state["events"].append("close")
                state["done"] = True
                return

            await wait_for_path(args.rust_ready, args.duration)
            connection = await peer_device.connect(
                args.rust_address, transport=PhysicalTransport.BR_EDR
            )
            client = rfcomm.Client(connection)
            multiplexer = await client.start()
            l2cap_closed = asyncio.Event()
            multiplexer.l2cap_channel.on(
                multiplexer.l2cap_channel.EVENT_CLOSE, l2cap_closed.set
            )
            dlc = await multiplexer.open_dlc(
                RFCOMM_SERVER_CHANNEL,
                max_frame_size=RFCOMM_MAX_FRAME_SIZE,
                initial_credits=RFCOMM_INITIAL_CREDITS,
            )
            state["open"] = True
            state["events"].append("open")
            result.set("rfcomm_open", True)
            await exchange(dlc)
            if not state["valid"]:
                return
            # The Rust server closes the DLC and multiplexer after checking the
            # echo. Wait for the L2CAP channel to go away before reporting
            # success, so the peer cannot exit mid-teardown.
            await asyncio.wait_for(l2cap_closed.wait(), timeout=args.duration)
            state["events"].append("close")
            state["done"] = True
        except Exception as error:  # noqa: BLE001 - the test needs the exact failure
            state["valid"] = False
            state["error"] = f"{type(error).__name__}: {error}"
            state["done"] = True

    task = asyncio.create_task(run())
    return state, task


async def run_source(peer_device: Device, args, result: Result) -> dict:
    """The peer is an A2DP source; the Rust side is a sink."""
    state = {
        "streaming": False,
        "error": "",
        "packets_sent": 0,
        "events": [],
        "sdp_version": "",
    }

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
    result.set("sdp_version", state["sdp_version"])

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
        return state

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
    return state


# -----------------------------------------------------------------------------
# Main
# -----------------------------------------------------------------------------
async def async_main(args) -> int:
    result = Result(args.result)
    result.set("role", args.role)
    result.set("scenario", args.scenario)

    link = LocalLink()
    controller_class = classic_controller_class(v2_encryption_change=True)
    peer_controller = controller_class(
        "peer-controller", link=link, public_address=args.peer_address
    )
    rust_controller = controller_class(
        "rust-controller", link=link, public_address=args.rust_address
    )

    peer_device = Device(
        address=args.peer_address,
        host=Host(peer_controller, AsyncPipeSink(peer_controller)),
    )
    peer_device.classic_enabled = True
    peer_device.sdp_service_records = sdp_records(args.role)

    def on_connection(connection):
        result.set("encrypted", False)
        result.set("encryption_key_size", 0)

        def on_encryption_change():
            result.set("encrypted", bool(connection.encryption))
            result.set("encryption_key_size", connection.encryption_key_size)

        connection.on(
            connection.EVENT_CONNECTION_ENCRYPTION_CHANGE, on_encryption_change
        )

    peer_device.on(peer_device.EVENT_CONNECTION, on_connection)

    await peer_device.power_on()
    await peer_device.set_connectable(True)

    sink_state = None
    source_state = None
    accept_task = None
    rfcomm_state = None
    rfcomm_task = None
    if args.role in ("rfcomm-server", "rfcomm-client"):
        rfcomm_state, rfcomm_task = run_rfcomm(peer_device, args, result)
    elif args.role == "sink":
        sink_state, accept_task = serve_sink(peer_device, args, result)
    elif args.scenario == "acceptor":
        source_state, accept_task = serve_source(peer_device, args, result)

    # Create the HCI server last so the peer is fully configured before the
    # Rust process can connect and begin initialization.
    transport = await open_transport(f"unix-server:{args.socket}")
    transport.source.set_packet_sink(rust_controller)
    rust_controller.set_packet_sink(transport.sink)

    write_marker(args.ready)

    try:
        if rfcomm_state is not None:
            assert rfcomm_task is not None
            deadline = time.monotonic() + args.duration
            while time.monotonic() < deadline:
                if rfcomm_state["done"]:
                    break
                if rfcomm_task.done() and not rfcomm_task.cancelled():
                    exception = rfcomm_task.exception()
                    if exception is not None:
                        raise exception
                if transport.source.terminated.done():
                    break
                await asyncio.sleep(0.01)

            result.set("rfcomm_open", rfcomm_state["open"])
            result.set("rfcomm_bytes_received", rfcomm_state["received"])
            result.set("rfcomm_bytes_sent", rfcomm_state["sent"])
            result.set(
                "rfcomm_valid", rfcomm_state["valid"] and rfcomm_state["done"]
            )
            result.set("events", ",".join(rfcomm_state["events"]))
            if rfcomm_state["error"]:
                result.set("error", rfcomm_state["error"])
            elif not rfcomm_state["done"]:
                result.set("error", "the RFCOMM exchange did not complete")
        elif args.role == "sink":
            assert accept_task is not None and sink_state is not None
            await wait_for_path(args.rust_ready, args.duration)

            deadline = time.monotonic() + args.duration
            while time.monotonic() < deadline:
                if (
                    args.scenario in (
                        "stream",
                        "fragmented",
                        "narrow-sink",
                        "multi-endpoint",
                    )
                    and sink_state["packets"] >= args.packets
                ):
                    break
                if args.scenario == "lifecycle" and "close" in sink_state["events"]:
                    break
                if accept_task.done() and not accept_task.cancelled():
                    exception = accept_task.exception()
                    if exception is not None:
                        raise exception
                if transport.source.terminated.done():
                    break
                await asyncio.sleep(0.01)

            result.set("streaming", sink_state["streaming"])
            result.set("rtp_packets", sink_state["packets"])
            result.set("sbc_frames", sink_state["frames"])
            result.set("events", ",".join(sink_state["events"]))
            result.set("configured_seid", sink_state["configured_seid"])
            result.set("configured_codec", sink_state["configured_codec"])
            result.set("valid", sink_state["valid"])
            if not sink_state["valid"]:
                result.set("error", sink_state["error"])
            elif (
                args.scenario in (
                    "stream",
                    "fragmented",
                    "narrow-sink",
                    "multi-endpoint",
                )
                and sink_state["packets"] < args.packets
            ):
                # The Rust side may have produced its last packet just as the
                # deadline expired; report the shortfall instead of hanging.
                result.set(
                    "error",
                    f"received {sink_state['packets']} of {args.packets} packets",
                )
        elif args.scenario == "acceptor":
            assert source_state is not None and accept_task is not None
            await wait_for_path(args.rust_ready, args.duration)

            deadline = time.monotonic() + args.duration
            while time.monotonic() < deadline:
                pump = source_state["pump"]
                if pump is not None and pump.completed.is_set():
                    break
                if accept_task.done() and not accept_task.cancelled():
                    exception = accept_task.exception()
                    if exception is not None:
                        raise exception
                if transport.source.terminated.done():
                    break
                await asyncio.sleep(0.01)

            result.set("configured", source_state["configured"])
            result.set("streaming", source_state["streaming"])
            result.set("packets_sent", source_state["packets_sent"])
            result.set("configured_codec", source_state["configured_codec"])
            result.set("events", ",".join(source_state["events"]))
        else:
            await wait_for_path(args.rust_ready, args.duration)
            state = await run_source(peer_device, args, result)
            result.set("streaming", state["streaming"])
            result.set("packets_sent", state["packets_sent"])
            result.set("remote_endpoints", state.get("remote_endpoints", 0))
            result.set("configured", state.get("configured", False))
            result.set("sdp_version", state.get("sdp_version", ""))
            result.set("events", ",".join(state["events"]))
    finally:
        result.flush()
        await transport.close()
        if accept_task is not None and not accept_task.done():
            accept_task.cancel()
        if rfcomm_task is not None and not rfcomm_task.done():
            rfcomm_task.cancel()

    return 0


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    add_common_arguments(parser)
    parser.add_argument(
        "--role",
        choices=("sink", "source", "rfcomm-server", "rfcomm-client"),
        required=True,
    )
    parser.add_argument(
        "--scenario",
        choices=(
            "stream",
            "lifecycle",
            "fragmented",
            "narrow-sink",
            "multi-endpoint",
            "source-lifecycle",
            "acceptor",
            "rfcomm-exchange",
        ),
        default="stream",
    )
    return parser.parse_args(argv)


def main(argv) -> int:
    args = parse_args(argv)
    return run_supervisor(async_main, args, "BUMBLE_LOGLEVEL")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
