"""AVDTP audio codec capabilities advertised by the Bumble peer."""

from bumble import a2dp, avdtp
from bumble.a2dp import A2DP_SBC_CODEC_TYPE, SbcMediaCodecInformation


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
# Category 0x0F is an RFD category, which AVDTP §4.17 says to ignore in an
# advertisement, so the Rust side skips it without rejecting the response.
FRAGMENTATION_FILLER = avdtp.ServiceCapabilities(0x0F, bytes(40))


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
