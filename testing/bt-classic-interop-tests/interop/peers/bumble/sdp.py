"""SDP service records and probes for the Bumble peer."""

import logging

from bumble import avrcp, core, hfp, sdp
from bumble.a2dp import (
    make_audio_sink_service_sdp_records,
    make_audio_source_service_sdp_records,
)

from peer_common import Result

from .constants import HFP_SERVER_CHANNEL
from .hfp import hfp_ag_configuration, hfp_hf_configuration

logger = logging.getLogger("bumble-peer")


def avrcp_sdp_records(role: str):
    """Builds the AVRCP Target or Controller service record."""
    handle = 0x00010005
    if role == "avrcp-target":
        features = (
            avrcp.TargetFeatures.CATEGORY_1
            | avrcp.TargetFeatures.PLAYER_APPLICATION_SETTINGS
        )
        return {
            handle: avrcp.TargetServiceSdpRecord(
                handle,
                avrcp_version=(1, 6),
                supported_features=features,
            ).to_service_attributes()
        }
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
    if role == "a2dp-hf":
        # The device is a headset-like peer: an A2DP sink and an HFP
        # Hands-Free unit behind one BR/EDR link.
        return {
            0x00010001: make_audio_sink_service_sdp_records(0x00010001),
            0x00010004: hfp.make_hf_sdp_records(
                0x00010004, HFP_SERVER_CHANNEL, hfp_hf_configuration(wideband)
            ),
        }
    if role == "a2dp-ag":
        # The same A2DP sink paired with an HFP Audio Gateway, so the Rust side
        # can switch from its media sink to a Hands-Free call.
        return {
            0x00010001: make_audio_sink_service_sdp_records(0x00010001),
            0x00010003: hfp.make_ag_sdp_records(
                0x00010003, HFP_SERVER_CHANNEL, hfp_ag_configuration(wideband)
            ),
        }
    if role == "a2dp-source-ag":
        # The full reverse: an A2DP source and an HFP Audio Gateway behind one
        # link. The Rust side is the sink and the Hands-Free unit, so it pages
        # the Audio Gateway through the source's SDP record.
        return {
            0x00010001: make_audio_source_service_sdp_records(0x00010001),
            0x00010003: hfp.make_ag_sdp_records(
                0x00010003, HFP_SERVER_CHANNEL, hfp_ag_configuration(wideband)
            ),
        }
    handle = 0x00010001
    if role == "sink":
        return {handle: make_audio_sink_service_sdp_records(handle)}
    return {handle: make_audio_source_service_sdp_records(handle)}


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


def _attribute(attributes, attribute_id):
    return sdp.ServiceAttribute.find_attribute_in_list(attributes, attribute_id)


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
        class_ids = _attribute(
            attributes, sdp.SDP_SERVICE_CLASS_ID_LIST_ATTRIBUTE_ID
        )
        if class_ids is None or not sdp.ServiceAttribute.is_uuid_in_value(
            core.BT_AUDIO_SOURCE_SERVICE, class_ids
        ):
            continue

        result.set(
            "sdp_version",
            _profile_version(
                _attribute(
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
                _attribute(
                    attributes, sdp.SDP_PROTOCOL_DESCRIPTOR_LIST_ATTRIBUTE_ID
                )
            ),
        )
        result.set(
            "sdp_features",
            _supported_features(
                _attribute(
                    attributes, sdp.SDP_SUPPORTED_FEATURES_ATTRIBUTE_ID
                )
            ),
        )
        return

    result.set("sdp_source_class", False)
