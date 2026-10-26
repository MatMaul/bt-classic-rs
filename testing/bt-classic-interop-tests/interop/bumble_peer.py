#!/usr/bin/env python3
"""Bumble peer for the bt-classic-rs A2DP interoperability tests.

This script runs one independent Bumble device and exposes its controller as a
raw H4 transport over a Unix socket. The Rust test process connects that socket
and drives `bt-classic-core` against the Bumble controller.

The peer can act as an A2DP sink (the Rust side is a source), an A2DP
source (the Rust side is a sink), an RFCOMM server or client, or an HSP/HFP
Audio Gateway or Headset/Hands-Free unit. It validates RTP framing semantically
and records protocol events in a `key=value` result file.

This is test infrastructure, not a product. Bumble is pinned by
`testing/bt-classic-interop-tests/scripts/install-interop-bumble.sh` because its API is still evolving.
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

from bumble import a2dp, avctp, avc, avdtp, avrcp, core, hci, hfp, l2cap, rfcomm, sdp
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
# `testing/bt-classic-test-vectors/vectors/sbc.jsonl` corpus (44.1 kHz, joint stereo,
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

# HSP interoperability parameters. The Rust harness uses the same server
# channel, packet count, and PCM byte sequence.
HSP_SERVER_CHANNEL = 3
HSP_AUDIO_SAMPLES = 60
HSP_PROFILE_UUID = core.UUID.from_16_bits(0x1108, 'Headset')
HSP_AUDIO_GATEWAY_UUID = core.UUID.from_16_bits(0x1112, 'HeadsetAudioGateway')
HSP_VERSION = 0x0102

# HFP interoperability parameters. The Rust harness uses the same server
# channel, packet count, and PCM byte sequence.
HFP_SERVER_CHANNEL = 3
HFP_AUDIO_SAMPLES = 60


def rfcomm_payload(length: int) -> bytes:
    """Returns the deterministic payload both RFCOMM sides exchange."""
    return bytes(index & 0xFF for index in range(length))


def hsp_audio_payload(length: int) -> bytes:
    """Returns the deterministic PCM bytes both HSP sides exchange."""
    return bytes((index * 3) & 0xFF for index in range(length))


def hfp_audio_payload(length: int) -> bytes:
    """Returns the deterministic PCM bytes both HFP sides exchange."""
    return bytes((index * 3) & 0xFF for index in range(length))


def hfp_hf_configuration(wideband: bool = False) -> hfp.HfConfiguration:
    """The Hands-Free capabilities the peer advertises."""
    codecs = [hfp.AudioCodec.CVSD]
    features = [
        hfp.HfFeature.EC_NR,
        hfp.HfFeature.THREE_WAY_CALLING,
        hfp.HfFeature.CLI_PRESENTATION_CAPABILITY,
        hfp.HfFeature.REMOTE_VOLUME_CONTROL,
        hfp.HfFeature.ENHANCED_CALL_STATUS,
        hfp.HfFeature.ENHANCED_CALL_CONTROL,
    ]
    if wideband:
        codecs.append(hfp.AudioCodec.MSBC)
        features.append(hfp.HfFeature.CODEC_NEGOTIATION)
    return hfp.HfConfiguration(
        supported_hf_features=features,
        supported_hf_indicators=[],
        supported_audio_codecs=codecs,
    )


def hfp_ag_configuration(wideband: bool = False) -> hfp.AgConfiguration:
    """The Audio Gateway capabilities the peer advertises."""
    codecs = [hfp.AudioCodec.CVSD]
    features = [
        hfp.AgFeature.THREE_WAY_CALLING,
        hfp.AgFeature.EC_NR,
        hfp.AgFeature.IN_BAND_RING_TONE_CAPABILITY,
        hfp.AgFeature.REJECT_CALL,
        hfp.AgFeature.ENHANCED_CALL_STATUS,
        hfp.AgFeature.ENHANCED_CALL_CONTROL,
        hfp.AgFeature.EXTENDED_ERROR_RESULT_CODES,
    ]
    if wideband:
        codecs.append(hfp.AudioCodec.MSBC)
        features.append(hfp.AgFeature.CODEC_NEGOTIATION)
    return hfp.AgConfiguration(
        supported_ag_features=features,
        supported_ag_indicators=[
            hfp.AgIndicatorState.service(),
            hfp.AgIndicatorState.call(),
            hfp.AgIndicatorState.callsetup(),
            hfp.AgIndicatorState.callheld(),
            hfp.AgIndicatorState.signal(),
            hfp.AgIndicatorState.roam(),
            hfp.AgIndicatorState.battchg(),
        ],
        supported_hf_indicators=[],
        supported_ag_call_hold_operations=[
            hfp.CallHoldOperation.RELEASE_ALL_HELD_CALLS,
            hfp.CallHoldOperation.HOLD_ALL_ACTIVE_CALLS,
            hfp.CallHoldOperation.ADD_HELD_CALL,
        ],
        supported_audio_codecs=codecs,
    )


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
def hsp_sdp_record(role: str):
    """Builds the HSP Headset or Audio Gateway service record."""
    handle = 0x00010003
    is_ag = role == "hsp-ag"
    service_class = HSP_AUDIO_GATEWAY_UUID if is_ag else HSP_PROFILE_UUID
    return [
        sdp.ServiceAttribute(
            sdp.SDP_SERVICE_RECORD_HANDLE_ATTRIBUTE_ID,
            sdp.DataElement.unsigned_integer_32(handle),
        ),
        sdp.ServiceAttribute(
            sdp.SDP_BROWSE_GROUP_LIST_ATTRIBUTE_ID,
            sdp.DataElement.sequence(
                [sdp.DataElement.uuid(sdp.SDP_PUBLIC_BROWSE_ROOT)]
            ),
        ),
        sdp.ServiceAttribute(
            sdp.SDP_SERVICE_CLASS_ID_LIST_ATTRIBUTE_ID,
            sdp.DataElement.sequence([sdp.DataElement.uuid(service_class)]),
        ),
        sdp.ServiceAttribute(
            sdp.SDP_PROTOCOL_DESCRIPTOR_LIST_ATTRIBUTE_ID,
            sdp.DataElement.sequence(
                [
                    sdp.DataElement.sequence(
                        [
                            sdp.DataElement.uuid(core.BT_L2CAP_PROTOCOL_ID),
                            sdp.DataElement.unsigned_integer_16(0x0003),
                        ]
                    ),
                    sdp.DataElement.sequence(
                        [
                            sdp.DataElement.uuid(core.BT_RFCOMM_PROTOCOL_ID),
                            sdp.DataElement.unsigned_integer_8(HSP_SERVER_CHANNEL),
                        ]
                    ),
                ]
            ),
        ),
        sdp.ServiceAttribute(
            sdp.SDP_BLUETOOTH_PROFILE_DESCRIPTOR_LIST_ATTRIBUTE_ID,
            sdp.DataElement.sequence(
                [
                    sdp.DataElement.sequence(
                        [
                            sdp.DataElement.uuid(HSP_PROFILE_UUID),
                            sdp.DataElement.unsigned_integer_16(HSP_VERSION),
                        ]
                    )
                ]
            ),
        ),
        sdp.ServiceAttribute(
            0x0302, sdp.DataElement.boolean(True)
        ),
        sdp.ServiceAttribute(
            0x0100,  # ServiceName (base language offset zero)
            sdp.DataElement.text_string(
                b'Headset Audio Gateway' if is_ag else b'Headset'
            ),
        ),
    ]


def avrcp_sdp_records(role: str):
    """Builds the AVRCP Target or Controller service record."""
    handle = 0x00010005
    if role == "avrcp-target":
        features = (
            avrcp.TargetFeatures.CATEGORY_1
            | avrcp.TargetFeatures.PLAYER_APPLICATION_SETTINGS
            | avrcp.TargetFeatures.SUPPORTS_COVER_ART
        )
        records = {
            handle: avrcp.TargetServiceSdpRecord(
                handle,
                avrcp_version=(1, 6),
                supported_features=features,
            ).to_service_attributes()
        }
        records[BIP_HANDLE] = bip_sdp_record()
        return records
    return {
        handle: avrcp.ControllerServiceSdpRecord(
            handle,
            avrcp_version=(1, 5),
            supported_features=avrcp.ControllerFeatures.CATEGORY_1,
        ).to_service_attributes()
    }


def sdp_records(role: str, wideband: bool = False):
    if role in ("avrcp-target", "avrcp-controller"):
        return avrcp_sdp_records(role)
    if role in ("hsp-ag", "hsp-hs"):
        return {0x00010003: hsp_sdp_record(role)}
    if role == "hfp-ag":
        return {
            0x00010003: hfp.make_ag_sdp_records(
                0x00010003, HFP_SERVER_CHANNEL, hfp_ag_configuration(wideband)
            )
        }
    if role == "hfp-hf":
        return {
            0x00010004: hfp.make_hf_sdp_records(
                0x00010004, HFP_SERVER_CHANNEL, hfp_hf_configuration(wideband)
            )
        }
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


async def hsp_find_rfcomm_channel(connection) -> int | None:
    """Finds the Audio Gateway's RFCOMM channel via its service class.

    Bumble's generic RFCOMM helper searches for the RFCOMM *protocol* UUID,
    but SDP service search patterns match the ServiceClassIDList. Search for
    the HSP Audio Gateway service class directly so the peer interoperates
    with a spec-conforming SDP server.
    """
    async with sdp.Client(connection) as sdp_client:
        records = await sdp_client.search_attributes(
            uuids=[HSP_AUDIO_GATEWAY_UUID],
            attribute_ids=[sdp.SDP_PROTOCOL_DESCRIPTOR_LIST_ATTRIBUTE_ID],
        )
        for attributes in records:
            for attribute in attributes:
                if attribute.id != sdp.SDP_PROTOCOL_DESCRIPTOR_LIST_ATTRIBUTE_ID:
                    continue
                for protocol in attribute.value.value:
                    fields = protocol.value
                    if (
                        len(fields) >= 2
                        and fields[0].value == core.BT_RFCOMM_PROTOCOL_ID
                    ):
                        return int(fields[1].value)
    return None


def run_hsp(peer_device: Device, args, result: Result):
    """Runs a complete HSP session in the role selected by ``--role``.

    The peer speaks the HSP AT commands directly over Bumble's RFCOMM
    implementation and establishes or accepts the SCO link through Bumble's
    virtual controller. ``--role hsp-ag`` waits for our Headset; ``--role
    hsp-hs`` pages our Audio Gateway after the Rust host is ready.
    """
    is_ag = args.role == "hsp-ag"
    expected = hsp_audio_payload(args.packets * HSP_AUDIO_SAMPLES)
    state = {
        "slc": False,
        "ring": False,
        "button": False,
        "volume": False,
        "audio": False,
        "audio_active": False,
        "audio_rx": 0,
        "audio_tx": 0,
        "audio_valid": True,
        "answered": False,
        "done": False,
        "valid": True,
        "error": "",
        "events": [],
    }
    done = asyncio.Event()
    acl_connection = {"connection": None}
    dlc_ref = {"dlc": None}

    def record(name: str) -> None:
        state["events"].append(name)

    def on_connection(connection) -> None:
        acl_connection["connection"] = connection

    peer_device.on(peer_device.EVENT_CONNECTION, on_connection)

    def send_line(text: str) -> None:
        dlc = dlc_ref["dlc"]
        if dlc is None:
            return

        async def write() -> None:
            try:
                dlc.write((text + "\r").encode("ascii"))
                await dlc.drain()
            except Exception:  # noqa: BLE001 - teardown races are expected
                pass

        asyncio.create_task(write())

    def on_sco_packet(packet: hci.HCI_SynchronousDataPacket) -> None:
        offset = state["audio_rx"]
        state["audio_rx"] = offset + len(packet.data)
        if offset + len(packet.data) <= len(expected):
            if packet.data != expected[offset : offset + len(packet.data)]:
                state["audio_valid"] = False
        result.set("hsp_audio_rx", state["audio_rx"])

    async def send_audio(sco_link) -> None:
        try:
            for offset in range(0, len(expected), HSP_AUDIO_SAMPLES):
                chunk = expected[offset : offset + HSP_AUDIO_SAMPLES]
                peer_device.host.send_sco_sdu(sco_link.handle, chunk)
                state["audio_tx"] += len(chunk)
                result.set("hsp_audio_tx", state["audio_tx"])
                await asyncio.sleep(0.0075)
        except Exception as error:  # noqa: BLE001 - the link may close mid-burst
            state["error"] = f"{type(error).__name__}: {error}"

    def on_sco_connection(sco_link) -> None:
        state["audio"] = True
        state["audio_active"] = True
        state["events"].append("audio")
        result.set("hsp_audio", True)
        sco_link.sink = on_sco_packet

        def on_disconnection(_reason) -> None:
            state["audio_active"] = False

        sco_link.on(sco_link.EVENT_DISCONNECTION, on_disconnection)
        asyncio.create_task(send_audio(sco_link))

    peer_device.on(peer_device.EVENT_SCO_CONNECTION, on_sco_connection)

    async def establish_sco() -> None:
        connection = acl_connection["connection"]
        if connection is None:
            state["error"] = "no ACL connection for SCO setup"
            return
        try:
            await peer_device.send_command(
                hci.HCI_Enhanced_Setup_Synchronous_Connection_Command(
                    connection_handle=connection.handle,
                    transmit_bandwidth=8000,
                    receive_bandwidth=8000,
                    transmit_coding_format=hci.CodingFormat(
                        codec_id=hci.CodecID.CVSD
                    ),
                    receive_coding_format=hci.CodingFormat(
                        codec_id=hci.CodecID.CVSD
                    ),
                    transmit_codec_frame_size=HSP_AUDIO_SAMPLES,
                    receive_codec_frame_size=HSP_AUDIO_SAMPLES,
                    input_bandwidth=8000,
                    output_bandwidth=8000,
                    input_coding_format=hci.CodingFormat(
                        codec_id=hci.CodecID.LINEAR_PCM
                    ),
                    output_coding_format=hci.CodingFormat(
                        codec_id=hci.CodecID.LINEAR_PCM
                    ),
                    input_coded_data_size=8,
                    output_coded_data_size=8,
                    input_pcm_data_format=hci.PcmDataFormat.TWOS_COMPLEMENT,
                    output_pcm_data_format=hci.PcmDataFormat.TWOS_COMPLEMENT,
                    input_pcm_sample_payload_msb_position=0,
                    output_pcm_sample_payload_msb_position=0,
                    input_data_path=0,
                    output_data_path=0,
                    input_transport_unit_size=0,
                    output_transport_unit_size=0,
                    max_latency=0xFFFF,
                    packet_type=0x0008,
                    retransmission_effort=0xFF,
                )
            )
        except Exception as error:  # noqa: BLE001 - report the exact failure
            state["error"] = f"{type(error).__name__}: {error}"

    def on_sco_request(connection, link_type) -> None:
        del connection, link_type

        async def accept() -> None:
            try:
                await peer_device.send_command(
                    hci.HCI_Accept_Synchronous_Connection_Request_Command(
                        bd_addr=hci.Address(
                            args.rust_address, hci.Address.PUBLIC_DEVICE_ADDRESS
                        ),
                        transmit_bandwidth=8000,
                        receive_bandwidth=8000,
                        max_latency=0xFFFF,
                        voice_setting=0x0060,
                        retransmission_effort=0xFF,
                        packet_type=0x0004,
                    )
                )
            except Exception as error:  # noqa: BLE001
                state["error"] = f"{type(error).__name__}: {error}"

        asyncio.create_task(accept())

    if not is_ag:
        peer_device.on(peer_device.EVENT_SCO_REQUEST, on_sco_request)

    def make_line_handler():
        buffer = bytearray()

        def on_line(line: str) -> None:
            upper = line.strip().upper()
            if not upper:
                return
            if is_ag:
                if upper.startswith("AT+CKPD="):
                    state["button"] = True
                    result.set("hsp_button", True)
                    record("button")
                    send_line("OK")
                    try:
                        duration = int(upper[len("AT+CKPD=") :])
                    except ValueError:
                        duration = 0
                    # A later AT+CKPD=200 is the Rust side's hang-up; only the
                    # first one answers the call and creates SCO audio.
                    if duration >= 200 and not state["answered"]:
                        state["answered"] = True
                        asyncio.create_task(establish_sco())
                elif upper.startswith("AT+VGS="):
                    state["volume"] = True
                    result.set("hsp_volume", True)
                    record("volume")
                    send_line("OK")
                elif upper.startswith("AT+VGM="):
                    state["volume"] = True
                    result.set("hsp_volume", True)
                    record("volume")
                    send_line("OK")
                elif upper == "AT":
                    send_line("OK")
                return

            if upper == "RING":
                state["ring"] = True
                result.set("hsp_ring", True)
                record("ring")
                send_line("AT+CKPD=200")
                state["button"] = True
                result.set("hsp_button", True)
                record("button")
            elif upper.startswith("+VGS=") or upper.startswith("+VGM="):
                state["volume"] = True
                result.set("hsp_volume", True)
                record("volume")

        def feed(data: bytes) -> None:
            buffer.extend(data)
            while True:
                positions = [
                    index for index in (buffer.find(b"\r"), buffer.find(b"\n")) if index >= 0
                ]
                if not positions:
                    return
                index = min(positions)
                line = bytes(buffer[:index]).decode("ascii", "replace")
                del buffer[: index + 1]
                on_line(line)

        return feed

    def service_opened(dlc) -> None:
        dlc_ref["dlc"] = dlc
        dlc.sink = make_line_handler()
        state["slc"] = True
        result.set("hsp_slc", True)
        record("slc")

        def on_close() -> None:
            record("close")

            async def finish_later() -> None:
                await asyncio.sleep(0.1)
                state["done"] = True
                done.set()

            asyncio.create_task(finish_later())

        dlc.on(dlc.EVENT_CLOSE, on_close)

        if is_ag:
            send_line("+VGS=7")
            send_line("+VGM=7")
            send_line("RING")
            state["ring"] = True
            result.set("hsp_ring", True)
            record("ring")
        else:
            send_line("AT+VGS=5")
            send_line("AT+VGM=12")

    async def run() -> None:
        try:
            if is_ag:
                server = rfcomm.Server(peer_device)
                dlc_future = asyncio.get_running_loop().create_future()

                def on_dlc(dlc) -> None:
                    if not dlc_future.done():
                        dlc_future.set_result(dlc)

                server.listen(
                    on_dlc,
                    channel=HSP_SERVER_CHANNEL,
                    max_frame_size=RFCOMM_MAX_FRAME_SIZE,
                    initial_credits=RFCOMM_INITIAL_CREDITS,
                )
                rust_address = hci.Address(
                    args.rust_address, hci.Address.PUBLIC_DEVICE_ADDRESS
                )
                asyncio.create_task(peer_device.accept(rust_address))
                dlc = await asyncio.wait_for(dlc_future, timeout=args.duration)
                service_opened(dlc)
            else:
                await wait_for_path(args.rust_ready, args.duration)
                connection = await peer_device.connect(
                    args.rust_address, transport=PhysicalTransport.BR_EDR
                )
                channel = await hsp_find_rfcomm_channel(connection)
                if channel is None:
                    raise RuntimeError(
                        "the Rust Audio Gateway advertises no HSP service"
                    )
                client = rfcomm.Client(connection)
                multiplexer = await client.start()
                dlc = await multiplexer.open_dlc(
                    channel,
                    max_frame_size=RFCOMM_MAX_FRAME_SIZE,
                    initial_credits=RFCOMM_INITIAL_CREDITS,
                )
                service_opened(dlc)

            await asyncio.wait_for(done.wait(), timeout=args.duration)
        except Exception as error:  # noqa: BLE001 - the test needs the exact failure
            state["valid"] = False
            state["error"] = f"{type(error).__name__}: {error}"
            state["done"] = True
            done.set()

    task = asyncio.create_task(run())
    return state, task


def run_hfp(peer_device: Device, args, result: Result):
    """Runs a complete HFP session in the role selected by ``--role``.

    ``--role hfp-ag`` waits for our Hands-Free unit; ``--role hfp-hf`` pages
    our Audio Gateway after the Rust host is ready. The peer uses Bumble's HFP
    protocol implementation on top of its RFCOMM and SDP stacks, and
    establishes or accepts the SCO link through Bumble's virtual controller.
    """
    is_ag = args.role == "hfp-ag"
    wideband = args.wideband
    expected = hfp_audio_payload(args.packets * HFP_AUDIO_SAMPLES)
    state = {
        "slc": False,
        "ring": False,
        "answer": False,
        "volume": False,
        "audio": False,
        "audio_active": False,
        "audio_rx": 0,
        "audio_tx": 0,
        "audio_valid": True,
        "codec": "cvsd",
        "done": False,
        "valid": True,
        "error": "",
        "events": [],
    }
    done = asyncio.Event()
    acl_connection = {"connection": None}
    dlc_ref = {"dlc": None}
    sco_ref = {"link": None}

    def record(name: str) -> None:
        state["events"].append(name)

    def on_connection(connection) -> None:
        acl_connection["connection"] = connection

    peer_device.on(peer_device.EVENT_CONNECTION, on_connection)

    def on_sco_packet(packet: hci.HCI_SynchronousDataPacket) -> None:
        offset = state["audio_rx"]
        state["audio_rx"] = offset + len(packet.data)
        if offset + len(packet.data) <= len(expected):
            if packet.data != expected[offset : offset + len(packet.data)]:
                state["audio_valid"] = False
        result.set("hfp_audio_rx", state["audio_rx"])

    async def send_audio(sco_link) -> None:
        try:
            for offset in range(0, len(expected), HFP_AUDIO_SAMPLES):
                chunk = expected[offset : offset + HFP_AUDIO_SAMPLES]
                peer_device.host.send_sco_sdu(sco_link.handle, chunk)
                state["audio_tx"] += len(chunk)
                result.set("hfp_audio_tx", state["audio_tx"])
                await asyncio.sleep(0.0075)
        except Exception as error:  # noqa: BLE001 - the link may close mid-burst
            state["error"] = f"{type(error).__name__}: {error}"

    def on_sco_connection(sco_link) -> None:
        sco_ref["link"] = sco_link
        state["audio"] = True
        state["audio_active"] = True
        state["events"].append("audio")
        result.set("hfp_audio", True)
        sco_link.sink = on_sco_packet

        def on_disconnection(_reason) -> None:
            state["audio_active"] = False
            sco_ref["link"] = None

        sco_link.on(sco_link.EVENT_DISCONNECTION, on_disconnection)
        asyncio.create_task(send_audio(sco_link))

    peer_device.on(peer_device.EVENT_SCO_CONNECTION, on_sco_connection)

    async def establish_sco() -> None:
        connection = acl_connection["connection"]
        if connection is None:
            state["error"] = "no ACL connection for SCO setup"
            return
        if wideband:
            coding_format = hci.CodingFormat(codec_id=hci.CodecID.MSBC)
            bandwidth = 32000
            packet_type = (
                hci.HCI_Enhanced_Setup_Synchronous_Connection_Command.PacketType.EV3
                | hci.HCI_Enhanced_Setup_Synchronous_Connection_Command.PacketType.NO_2_EV3
                | hci.HCI_Enhanced_Setup_Synchronous_Connection_Command.PacketType.NO_3_EV3
                | hci.HCI_Enhanced_Setup_Synchronous_Connection_Command.PacketType.NO_2_EV5
                | hci.HCI_Enhanced_Setup_Synchronous_Connection_Command.PacketType.NO_3_EV5
            )
        else:
            coding_format = hci.CodingFormat(codec_id=hci.CodecID.CVSD)
            bandwidth = 8000
            packet_type = 0x0008
        try:
            await peer_device.send_command(
                hci.HCI_Enhanced_Setup_Synchronous_Connection_Command(
                    connection_handle=connection.handle,
                    transmit_bandwidth=bandwidth,
                    receive_bandwidth=bandwidth,
                    transmit_coding_format=coding_format,
                    receive_coding_format=coding_format,
                    transmit_codec_frame_size=HFP_AUDIO_SAMPLES,
                    receive_codec_frame_size=HFP_AUDIO_SAMPLES,
                    input_bandwidth=bandwidth,
                    output_bandwidth=bandwidth,
                    input_coding_format=hci.CodingFormat(
                        codec_id=hci.CodecID.LINEAR_PCM
                    ),
                    output_coding_format=hci.CodingFormat(
                        codec_id=hci.CodecID.LINEAR_PCM
                    ),
                    input_coded_data_size=8,
                    output_coded_data_size=8,
                    input_pcm_data_format=hci.PcmDataFormat.TWOS_COMPLEMENT,
                    output_pcm_data_format=hci.PcmDataFormat.TWOS_COMPLEMENT,
                    input_pcm_sample_payload_msb_position=0,
                    output_pcm_sample_payload_msb_position=0,
                    input_data_path=0,
                    output_data_path=0,
                    input_transport_unit_size=0,
                    output_transport_unit_size=0,
                    max_latency=0xFFFF,
                    packet_type=packet_type,
                    retransmission_effort=0xFF,
                )
            )
        except Exception as error:  # noqa: BLE001 - report the exact failure
            state["error"] = f"{type(error).__name__}: {error}"

    def on_sco_request(connection, link_type) -> None:
        del connection, link_type

        async def accept() -> None:
            try:
                await peer_device.send_command(
                    hci.HCI_Accept_Synchronous_Connection_Request_Command(
                        bd_addr=hci.Address(
                            args.rust_address, hci.Address.PUBLIC_DEVICE_ADDRESS
                        ),
                        transmit_bandwidth=8000,
                        receive_bandwidth=8000,
                        max_latency=0xFFFF,
                        voice_setting=0x0060,
                        retransmission_effort=0xFF,
                        packet_type=0x0004,
                    )
                )
            except Exception as error:  # noqa: BLE001
                state["error"] = f"{type(error).__name__}: {error}"

        asyncio.create_task(accept())

    if not is_ag:
        peer_device.on(peer_device.EVENT_SCO_REQUEST, on_sco_request)

    def mark_volume(_level: int) -> None:
        state["volume"] = True
        result.set("hfp_volume", True)
        record("volume")

    def watch_codec(protocol) -> None:
        def on_codec(codec) -> None:
            state["codec"] = "msbc" if codec == hfp.AudioCodec.MSBC else "cvsd"
            result.set("hfp_codec", state["codec"])
            record("codec")

        protocol.on(protocol.EVENT_CODEC_NEGOTIATION, on_codec)

    def make_ag_protocol(dlc):
        protocol = hfp.AgProtocol(dlc, hfp_ag_configuration(wideband))
        watch_codec(protocol)

        def on_slc() -> None:
            state["slc"] = True
            result.set("hfp_slc", True)
            record("slc")

            async def ring() -> None:
                # Wait until the Hands-Free unit enabled indicator reporting
                # with AT+CMER before sending the first +CIEV.
                while not protocol.indicator_report_enabled:
                    await asyncio.sleep(0.01)
                protocol.update_ag_indicator(hfp.AgIndicator.CALL_SETUP, 1)
                protocol.send_ring()
                state["ring"] = True
                result.set("hfp_ring", True)
                record("ring")

            asyncio.create_task(ring())

        def on_answer() -> None:
            state["answer"] = True
            result.set("hfp_answer", True)
            record("answer")
            protocol.update_ag_indicator(hfp.AgIndicator.CALL_SETUP, 0)
            protocol.update_ag_indicator(hfp.AgIndicator.CALL, 1)

            async def start_audio() -> None:
                if wideband:
                    try:
                        await protocol.negotiate_codec(hfp.AudioCodec.MSBC)
                    except Exception as error:  # noqa: BLE001
                        state["error"] = f"{type(error).__name__}: {error}"
                        return
                await establish_sco()

            asyncio.create_task(start_audio())

        def on_hang_up() -> None:
            record("hangup")
            protocol.update_ag_indicator(hfp.AgIndicator.CALL, 0)
            link = sco_ref["link"]
            if link is not None:
                asyncio.create_task(link.disconnect())

        protocol.on(protocol.EVENT_SLC_COMPLETE, on_slc)
        protocol.on(protocol.EVENT_ANSWER, on_answer)
        protocol.on(protocol.EVENT_HANG_UP, on_hang_up)
        protocol.on(protocol.EVENT_SPEAKER_VOLUME, mark_volume)
        protocol.on(protocol.EVENT_MICROPHONE_VOLUME, mark_volume)
        return protocol

    def make_hf_protocol(dlc):
        protocol = hfp.HfProtocol(dlc, hfp_hf_configuration(wideband))
        watch_codec(protocol)

        def on_ring() -> None:
            state["ring"] = True
            result.set("hfp_ring", True)
            record("ring")
            if not state["answer"]:
                state["answer"] = True
                result.set("hfp_answer", True)

                async def answer() -> None:
                    try:
                        await protocol.answer_incoming_call()
                    except Exception as error:  # noqa: BLE001
                        state["error"] = f"{type(error).__name__}: {error}"

                asyncio.create_task(answer())

        def on_indicator(indicator) -> None:
            if (
                indicator.indicator == hfp.AgIndicator.CALL
                and indicator.current_status == 1
            ):
                state["answer"] = True
                result.set("hfp_answer", True)
                record("active")

        protocol.on(protocol.EVENT_RING, on_ring)
        protocol.on(protocol.EVENT_AG_INDICATOR, on_indicator)
        protocol.on(protocol.EVENT_SPEAKER_VOLUME, mark_volume)
        protocol.on(protocol.EVENT_MICROPHONE_VOLUME, mark_volume)

        async def watch_slc() -> None:
            while not protocol._slc_initialized:  # noqa: SLF001 - pinned Bumble API
                await asyncio.sleep(0.01)
            state["slc"] = True
            result.set("hfp_slc", True)
            record("slc")

        asyncio.create_task(watch_slc())
        return protocol

    def service_opened(dlc) -> None:
        dlc_ref["dlc"] = dlc

        def on_close() -> None:
            record("close")

            async def finish_later() -> None:
                await asyncio.sleep(0.1)
                state["done"] = True
                done.set()

            asyncio.create_task(finish_later())

        dlc.on(dlc.EVENT_CLOSE, on_close)

        if is_ag:
            make_ag_protocol(dlc)
        else:
            protocol = make_hf_protocol(dlc)
            asyncio.create_task(protocol.run())

    async def run() -> None:
        try:
            if is_ag:
                server = rfcomm.Server(peer_device)
                dlc_future = asyncio.get_running_loop().create_future()

                def on_dlc(dlc) -> None:
                    if not dlc_future.done():
                        dlc_future.set_result(dlc)

                server.listen(
                    on_dlc,
                    channel=HFP_SERVER_CHANNEL,
                    max_frame_size=RFCOMM_MAX_FRAME_SIZE,
                    initial_credits=RFCOMM_INITIAL_CREDITS,
                )
                rust_address = hci.Address(
                    args.rust_address, hci.Address.PUBLIC_DEVICE_ADDRESS
                )
                asyncio.create_task(peer_device.accept(rust_address))
                dlc = await asyncio.wait_for(dlc_future, timeout=args.duration)
                service_opened(dlc)
            else:
                await wait_for_path(args.rust_ready, args.duration)
                connection = await peer_device.connect(
                    args.rust_address, transport=PhysicalTransport.BR_EDR
                )
                record_info = await hfp.find_ag_sdp_record(connection)
                if record_info is None:
                    raise RuntimeError(
                        "the Rust Audio Gateway advertises no HFP service"
                    )
                channel, _version, _features = record_info
                client = rfcomm.Client(connection)
                multiplexer = await client.start()
                dlc = await multiplexer.open_dlc(
                    channel,
                    max_frame_size=RFCOMM_MAX_FRAME_SIZE,
                    initial_credits=RFCOMM_INITIAL_CREDITS,
                )
                service_opened(dlc)

            await asyncio.wait_for(done.wait(), timeout=args.duration)
        except Exception as error:  # noqa: BLE001 - the test needs the exact failure
            state["valid"] = False
            state["error"] = f"{type(error).__name__}: {error}"
            state["done"] = True
            done.set()

    task = asyncio.create_task(run())
    return state, task


BIP_PSM = 0x1001
BIP_HANDLE = 0x00010006
BIP_COVER_ART_HANDLE = "1234567"
BIP_PROPERTIES = (
    b'<?xml version="1.0" encoding="UTF-8"?>\n'
    b'<image-properties version="1.0">\n'
    b'<handle>1234567</handle>\n'
    b'<name>cover.jpg</name>\n'
    b'<format>JPEG</format>\n'
    b'<size>400</size>\n'
    b'<width>300</width>\n'
    b'<height>300</height>\n'
    b'<bits-per-pixel>24</bits-per-pixel>\n'
    b'<encoding>JPEG</encoding>\n'
    b'</image-properties>'
)
BIP_IMAGE = bytes((index % 251) for index in range(400))
BIP_THUMBNAIL = b'\xff\xd8linked-thumbnail\xff\xd9'

OBEX_CONNECT = 0x00
OBEX_DISCONNECT = 0x01
OBEX_PUT = 0x02
OBEX_GET = 0x03
OBEX_SUCCESS = 0xA0
OBEX_NOT_IMPLEMENTED = 0xC5


def bip_sdp_record():
    """Builds a BIP Imaging Responder record for the cover-art PSM."""
    l2cap_protocol = sdp.DataElement.sequence(
        [
            sdp.DataElement.uuid(core.BT_L2CAP_PROTOCOL_ID),
            sdp.DataElement.unsigned_integer_16(BIP_PSM),
        ]
    )
    obex_protocol = sdp.DataElement.sequence(
        [
            sdp.DataElement.uuid(core.BT_OBEX_PROTOCOL_ID),
            sdp.DataElement.unsigned_integer_16(0x0100),
        ]
    )
    return [
        sdp.ServiceAttribute(
            sdp.SDP_SERVICE_RECORD_HANDLE_ATTRIBUTE_ID,
            sdp.DataElement.unsigned_integer_32(BIP_HANDLE),
        ),
        sdp.ServiceAttribute(
            sdp.SDP_BROWSE_GROUP_LIST_ATTRIBUTE_ID,
            sdp.DataElement.sequence(
                [sdp.DataElement.uuid(sdp.SDP_PUBLIC_BROWSE_ROOT)]
            ),
        ),
        sdp.ServiceAttribute(
            sdp.SDP_SERVICE_CLASS_ID_LIST_ATTRIBUTE_ID,
            sdp.DataElement.sequence(
                [
                    sdp.DataElement.uuid(core.BT_BASIC_IMAGING_PROFILE_SERVICE),
                    sdp.DataElement.uuid(core.BT_IMAGING_RESPONDER_SERVICE),
                ]
            ),
        ),
        sdp.ServiceAttribute(
            sdp.SDP_PROTOCOL_DESCRIPTOR_LIST_ATTRIBUTE_ID,
            sdp.DataElement.sequence([l2cap_protocol, obex_protocol]),
        ),
        sdp.ServiceAttribute(
            sdp.SDP_BLUETOOTH_PROFILE_DESCRIPTOR_LIST_ATTRIBUTE_ID,
            sdp.DataElement.sequence(
                [
                    sdp.DataElement.sequence(
                        [
                            sdp.DataElement.uuid(
                                core.BT_BASIC_IMAGING_PROFILE_SERVICE
                            ),
                            sdp.DataElement.unsigned_integer_16(0x0100),
                        ]
                    )
                ]
            ),
        ),
        sdp.ServiceAttribute(
            0x0200, sdp.DataElement.unsigned_integer_16(BIP_PSM)
        ),
        sdp.ServiceAttribute(
            0x0100, sdp.DataElement.text_string(b'Imaging Responder')
        ),
    ]


def _obex_response(code, headers=b'', params=b''):
    payload = params + headers
    return bytes([code, (len(payload) + 3) >> 8, (len(payload) + 3) & 0xFF]) + payload


def _obex_header(header_id, value):
    length = len(value) + 3
    return bytes([header_id, length >> 8, length & 0xFF]) + value


def _obex_u32(header_id, value):
    return bytes([header_id]) + value.to_bytes(4, 'big')


def _obex_type(value):
    return _obex_header(0x42, value + b'\x00')


def _obex_unicode(header_id, value):
    return _obex_header(header_id, value.encode('utf-16-be') + b'\x00\x00')


def _obex_body(value, end):
    return _obex_header(0x49 if end else 0x48, value)


def _obex_get_header(data, index):
    header_id = data[index]
    index += 1
    if header_id in (0x42, 0x48, 0x49, 0x30, 0x44, 0x45, 0x46, 0x47, 0x4A, 0x4C, 0x4D):
        length = (data[index] << 8) | data[index + 1]
        index += 2
        value = data[index : index + length - 3]
        index += length - 3
    elif header_id in (0xCB, 0xC3):
        value = data[index : index + 4]
        index += 4
    else:
        value = data[index : index + 1]
        index += 1
    return header_id, value, index


def _obex_type_value(value):
    return value.rstrip(b'\x00')


def _obex_unicode_value(value):
    return value.rstrip(b'\x00').decode('utf-16-be', 'ignore')


class BipServer:
    """A minimal OBEX BIP Image Pull server for the cover-art PSM."""

    def __init__(self, state):
        self.state = state
        self.channel = None
        self.connection_id = 1

    def on_connection(self, channel):
        self.channel = channel
        channel.sink = self.on_sdu

    def on_sdu(self, sdu):
        if len(sdu) < 3:
            return
        opcode = sdu[0] & 0x7F
        length = (sdu[1] << 8) | sdu[2]
        if length != len(sdu):
            return
        if opcode == OBEX_CONNECT:
            self.state["bip_connected"] = True
            headers = _obex_u32(0xCB, self.connection_id)
            params = bytes([0x10, 0x00, 0x02, 0x00])
            self.channel.write(_obex_response(OBEX_SUCCESS, headers, params))
        elif opcode == OBEX_GET:
            self.on_get(sdu[3:])
        elif opcode == OBEX_DISCONNECT:
            self.channel.write(_obex_response(OBEX_SUCCESS))
        else:
            self.channel.write(_obex_response(OBEX_NOT_IMPLEMENTED))

    def on_get(self, data):
        index = 0
        object_type = None
        image_handle = None
        while index < len(data):
            header_id, value, index = _obex_get_header(data, index)
            if header_id == 0x42:
                object_type = _obex_type_value(value)
            elif header_id == 0x30:
                image_handle = _obex_unicode_value(value)

        if image_handle is not None and image_handle != BIP_COVER_ART_HANDLE:
            self.channel.write(_obex_response(OBEX_NOT_IMPLEMENTED))
            return

        if object_type == b'x-bt/img-properties':
            self.state["bip_properties"] = True
            self.respond(b'x-bt/img-properties', BIP_PROPERTIES)
        elif object_type == b'x-bt/img-img':
            self.state["bip_image"] = True
            self.respond(b'x-bt/img-img', BIP_IMAGE)
        elif object_type == b'x-bt/img-thm':
            self.state["bip_thumbnail"] = True
            self.respond(b'x-bt/img-thm', BIP_THUMBNAIL)
        else:
            self.channel.write(_obex_response(OBEX_NOT_IMPLEMENTED))

    def respond(self, object_type, body):
        headers = (
            _obex_u32(0xCB, self.connection_id)
            + _obex_type(object_type)
            + _obex_u32(0xC3, len(body))
            + _obex_body(body, True)
        )
        self.channel.write(_obex_response(OBEX_SUCCESS, headers))


def run_avrcp(peer_device: Device, args, result: Result):
    """Runs a complete AVRCP control session in the role selected by ``--role``.

    ``--role avrcp-target`` answers a Rust Controller's SDP discovery, AVCTP
    connection, capability and metadata queries, passthrough operations, and
    absolute-volume changes. ``--role avrcp-controller`` drives a Rust Target
    through the same command set and registers a volume notification before
    changing the volume, so both notification directions are exercised.

    Bumble has no browsing-channel implementation, so this peer covers the
    control channel only.
    """
    is_target = args.role == "avrcp-target"
    state = {
        "connected": False,
        "capabilities": False,
        "play_status": False,
        "metadata": False,
        "volume": False,
        "passthrough": False,
        "notification": False,
        "notification_update": False,
        "bip_connected": False,
        "bip_properties": False,
        "bip_image": False,
        "bip_thumbnail": False,
        "done": False,
        "valid": True,
        "error": "",
        "events": [],
    }
    done = asyncio.Event()

    def record(name: str) -> None:
        state["events"].append(name)

    def publish() -> None:
        for field in (
            "connected",
            "capabilities",
            "play_status",
            "metadata",
            "volume",
            "passthrough",
            "notification",
            "notification_update",
            "bip_connected",
            "bip_properties",
            "bip_image",
            "bip_thumbnail",
        ):
            result.set(f"avrcp_{field}", state[field])

    if is_target:
        class PeerTargetDelegate(avrcp.Delegate):
            def __init__(self) -> None:
                super().__init__(
                    supported_events=[
                        avrcp.EventId.PLAYBACK_STATUS_CHANGED,
                        avrcp.EventId.TRACK_CHANGED,
                        avrcp.EventId.VOLUME_CHANGED,
                    ]
                )
                self.protocol = None
                self.playback_status = avrcp.PlayStatus.PLAYING
                self.volume = 0x30

            async def get_supported_events(self):
                state["capabilities"] = True
                record("capabilities")
                publish()
                return await super().get_supported_events()

            async def get_supported_company_ids(self):
                state["capabilities"] = True
                publish()
                return await super().get_supported_company_ids()

            async def get_playback_status(self):
                state["play_status"] = True
                record("play-status")
                publish()
                return self.playback_status

            async def on_key_event(self, key, pressed, data) -> None:
                state["passthrough"] = True
                record(f"passthrough:{key.name}:{pressed}")
                publish()

            async def set_absolute_volume(self, volume: int) -> None:
                self.volume = volume
                state["volume"] = True
                record(f"volume:{volume}")
                listeners = self.protocol.notification_listeners if self.protocol else {}
                if avrcp.EventId.VOLUME_CHANGED in listeners:
                    state["notification"] = True
                    state["notification_update"] = True
                    record("notification-update")
                    self.protocol.notify_volume_changed(volume)
                publish()

        delegate = PeerTargetDelegate()
        protocol = avrcp.Protocol(delegate)
        delegate.protocol = protocol
        protocol.listen(peer_device)
        bip_server = BipServer(state)
        peer_device.create_l2cap_server(
            l2cap.ClassicChannelSpec(psm=BIP_PSM), bip_server.on_connection
        )

        def on_start() -> None:
            state["connected"] = True
            record("connected")
            publish()

        def on_stop() -> None:
            record("disconnected")
            publish()
            state["done"] = True
            done.set()

        protocol.on(protocol.EVENT_START, on_start)
        protocol.on(protocol.EVENT_STOP, on_stop)

        async def run_target() -> None:
            try:
                await asyncio.wait_for(done.wait(), timeout=args.duration)
            except Exception as error:  # noqa: BLE001 - the test needs the exact failure
                state["valid"] = False
                state["error"] = f"{type(error).__name__}: {error}"
                state["done"] = True

        state["valid"] = True
        return state, asyncio.create_task(run_target())

    protocol = avrcp.Protocol()
    connection_holder = {"connection": None}

    def on_connection(connection) -> None:
        connection_holder["connection"] = connection

    peer_device.on(peer_device.EVENT_CONNECTION, on_connection)

    async def run_controller() -> None:
        try:
            deadline = time.monotonic() + args.duration
            while connection_holder["connection"] is None:
                if time.monotonic() >= deadline:
                    raise RuntimeError("the Rust target never connected")
                await asyncio.sleep(0.01)
            connection = connection_holder["connection"]

            await protocol.connect(connection)
            state["connected"] = True
            record("connected")
            publish()

            events = await protocol.get_supported_events()
            state["capabilities"] = bool(events)
            record("capabilities")
            publish()
            await protocol.get_supported_company_ids()

            play = await protocol.get_play_status()
            state["play_status"] = play.play_status == avrcp.PlayStatus.PLAYING
            record("play-status")
            publish()

            attributes = await protocol.get_element_attributes(
                0,
                [
                    avrcp.MediaAttributeId.TITLE,
                    avrcp.MediaAttributeId.ARTIST_NAME,
                ],
            )
            state["metadata"] = any(
                attribute.attribute_value == "Title" for attribute in attributes
            )
            record("metadata")
            publish()

            await protocol.send_key_event(
                avc.PassThroughFrame.OperationId.PLAY, True
            )
            await protocol.send_key_event(
                avc.PassThroughFrame.OperationId.PLAY, False
            )
            state["passthrough"] = True
            record("passthrough")
            publish()

            monitor = protocol.monitor_volume()
            await anext(monitor)
            state["notification"] = True
            record("notification")
            publish()

            await protocol.send_avrcp_command(
                avc.CommandFrame.CommandType.CONTROL,
                avrcp.SetAbsoluteVolumeCommand(0x20),
            )
            state["volume"] = True
            record("volume")
            publish()

            changed = await anext(monitor)
            state["notification_update"] = changed == 0x20
            record("notification-update")
            publish()

            if protocol.avctp_protocol is not None:
                await protocol.avctp_protocol.l2cap_channel.disconnect()
            record("disconnected")
        except Exception as error:  # noqa: BLE001 - the test needs the exact failure
            state["valid"] = False
            state["error"] = f"{type(error).__name__}: {error}"
        finally:
            state["done"] = True
            publish()
            done.set()

    task = asyncio.create_task(run_controller())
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
    # The Rust H4 reader expects the packet-status octet as an SCO payload
    # prefix. Bumble's own host uses the handle flags instead.
    rust_controller.sco_status_prefix = True

    peer_device = Device(
        address=args.peer_address,
        host=Host(peer_controller, AsyncPipeSink(peer_controller)),
    )
    peer_device.classic_enabled = True
    peer_device.sdp_service_records = sdp_records(args.role, args.wideband)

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
    hsp_state = None
    hsp_task = None
    hfp_state = None
    hfp_task = None
    avrcp_state = None
    avrcp_task = None
    if args.role in ("rfcomm-server", "rfcomm-client"):
        rfcomm_state, rfcomm_task = run_rfcomm(peer_device, args, result)
    elif args.role in ("avrcp-target", "avrcp-controller"):
        avrcp_state, avrcp_task = run_avrcp(peer_device, args, result)
    elif args.role in ("hsp-ag", "hsp-hs"):
        hsp_state, hsp_task = run_hsp(peer_device, args, result)
    elif args.role in ("hfp-ag", "hfp-hf"):
        hfp_state, hfp_task = run_hfp(peer_device, args, result)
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
        elif hsp_state is not None:
            assert hsp_task is not None
            deadline = time.monotonic() + args.duration
            while time.monotonic() < deadline:
                if hsp_state["done"]:
                    break
                if hsp_task.done() and not hsp_task.cancelled():
                    exception = hsp_task.exception()
                    if exception is not None:
                        raise exception
                if transport.source.terminated.done():
                    break
                await asyncio.sleep(0.01)

            result.set("hsp_slc", hsp_state["slc"])
            result.set("hsp_ring", hsp_state["ring"])
            result.set("hsp_button", hsp_state["button"])
            result.set("hsp_volume", hsp_state["volume"])
            result.set("hsp_audio", hsp_state["audio"])
            result.set("hsp_audio_rx", hsp_state["audio_rx"])
            result.set("hsp_audio_tx", hsp_state["audio_tx"])
            result.set(
                "hsp_audio_valid",
                hsp_state["audio_valid"] and hsp_state["audio"],
            )
            result.set(
                "hsp_valid",
                hsp_state["valid"]
                and hsp_state["slc"]
                and hsp_state["audio"]
                and hsp_state["done"],
            )
            result.set("events", ",".join(hsp_state["events"]))
            if hsp_state["error"]:
                result.set("error", hsp_state["error"])
            elif not hsp_state["done"]:
                result.set("error", "the HSP session did not complete")
        elif avrcp_state is not None:
            assert avrcp_task is not None
            deadline = time.monotonic() + args.duration
            while time.monotonic() < deadline:
                if avrcp_state["done"]:
                    break
                if avrcp_task.done() and not avrcp_task.cancelled():
                    exception = avrcp_task.exception()
                    if exception is not None:
                        raise exception
                if transport.source.terminated.done():
                    break
                await asyncio.sleep(0.01)

            for field in (
                "connected",
                "capabilities",
                "play_status",
                "metadata",
                "volume",
                "passthrough",
                "notification",
                "notification_update",
                "bip_connected",
                "bip_properties",
                "bip_image",
                "bip_thumbnail",
            ):
                result.set(f"avrcp_{field}", avrcp_state[field])
            if args.role == "avrcp-target":
                avrcp_valid = (
                    avrcp_state["connected"]
                    and avrcp_state["volume"]
                    and avrcp_state["passthrough"]
                    and avrcp_state["notification_update"]
                ) or (
                    avrcp_state["bip_connected"]
                    and avrcp_state["bip_properties"]
                    and avrcp_state["bip_image"]
                    and avrcp_state["bip_thumbnail"]
                )
            else:
                avrcp_valid = (
                    avrcp_state["connected"]
                    and avrcp_state["capabilities"]
                    and avrcp_state["play_status"]
                    and avrcp_state["metadata"]
                    and avrcp_state["volume"]
                    and avrcp_state["passthrough"]
                    and avrcp_state["notification"]
                    and avrcp_state["notification_update"]
                )
            result.set("avrcp_valid", avrcp_valid and avrcp_state["valid"])
            result.set("events", ",".join(avrcp_state["events"]))
            if avrcp_state["error"]:
                result.set("error", avrcp_state["error"])
            elif not avrcp_state["done"]:
                result.set("error", "the AVRCP session did not complete")
        elif hfp_state is not None:
            assert hfp_task is not None
            deadline = time.monotonic() + args.duration
            while time.monotonic() < deadline:
                if hfp_state["done"]:
                    break
                if hfp_task.done() and not hfp_task.cancelled():
                    exception = hfp_task.exception()
                    if exception is not None:
                        raise exception
                if transport.source.terminated.done():
                    break
                await asyncio.sleep(0.01)

            result.set("hfp_slc", hfp_state["slc"])
            result.set("hfp_ring", hfp_state["ring"])
            result.set("hfp_answer", hfp_state["answer"])
            result.set("hfp_volume", hfp_state["volume"])
            result.set("hfp_audio", hfp_state["audio"])
            result.set("hfp_audio_rx", hfp_state["audio_rx"])
            result.set("hfp_audio_tx", hfp_state["audio_tx"])
            result.set("hfp_codec", hfp_state["codec"])
            result.set(
                "hfp_audio_valid",
                hfp_state["audio_valid"] and hfp_state["audio"],
            )
            result.set(
                "hfp_valid",
                hfp_state["valid"]
                and hfp_state["slc"]
                and hfp_state["ring"]
                and hfp_state["answer"]
                and hfp_state["audio"]
                and hfp_state["done"],
            )
            result.set("events", ",".join(hfp_state["events"]))
            if hfp_state["error"]:
                result.set("error", hfp_state["error"])
            elif not hfp_state["done"]:
                result.set("error", "the HFP session did not complete")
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
        if hsp_task is not None and not hsp_task.done():
            hsp_task.cancel()
        if hfp_task is not None and not hfp_task.done():
            hfp_task.cancel()
        if avrcp_task is not None and not avrcp_task.done():
            avrcp_task.cancel()

    return 0


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    add_common_arguments(parser)
    parser.add_argument(
        "--role",
        choices=(
            "sink",
            "source",
            "rfcomm-server",
            "rfcomm-client",
            "hsp-ag",
            "hsp-hs",
            "hfp-ag",
            "hfp-hf",
            "avrcp-target",
            "avrcp-controller",
        ),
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
            "hsp-session",
            "hfp-session",
            "avrcp-session",
        ),
        default="stream",
    )
    return parser.parse_args(argv)


def main(argv) -> int:
    args = parse_args(argv)
    return run_supervisor(async_main, args, "BUMBLE_LOGLEVEL")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
