"""Fixed media and transport parameters shared by the Bumble peer drivers."""

# The peer's SBC frames come from the committed FFmpeg-generated
# `testing/bt-classic-test-vectors/vectors/sbc.jsonl` corpus (44.1 kHz, joint
# stereo, 16 blocks, 4 subbands, bitpool 41). Two frames are enough: the test
# only needs a valid, non-silent stream, and repeating a frame exercises decoder
# state.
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

# HFP interoperability parameters. The Rust harness uses the same server
# channel, packet count, and PCM byte sequence.
HFP_SERVER_CHANNEL = 3
HFP_SCO_PACKET_BYTES = 60

# Sink scenarios that complete once the expected number of RTP packets arrived.
STREAMING_SINK_SCENARIOS = frozenset(
    {"stream", "fragmented", "narrow-sink", "multi-endpoint"}
)
