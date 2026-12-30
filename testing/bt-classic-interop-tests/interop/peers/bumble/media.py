"""Deterministic media fixtures and validation for the Bumble peer."""

from bumble.rtp import MediaPacket

from .constants import (
    NARROW_FRAME_SAMPLES,
    PAYLOAD_TYPE,
    SAMPLE_RATE,
    SBC_FRAMES,
)


def rfcomm_payload(length: int) -> bytes:
    """Returns the deterministic payload both RFCOMM sides exchange."""
    return bytes(index & 0xFF for index in range(length))


def hfp_audio_payload(length: int) -> bytes:
    """Returns the octets of the 16-bit PCM sequence both HFP sides exchange.

    Each sample is little endian, with a zero low octet.
    """
    return bytes(
        (index // 2 * 3) & 0xFF if index % 2 else 0 for index in range(length)
    )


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
