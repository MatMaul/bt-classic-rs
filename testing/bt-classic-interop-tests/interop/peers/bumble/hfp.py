"""HFP Audio Gateway and Hands-Free sessions for the Bumble peer."""

import asyncio
import time

from bumble import hci, hfp, rfcomm
from bumble.core import PhysicalTransport

from peer_common import Result, wait_for_path

from .constants import (
    HFP_SCO_PACKET_BYTES,
    HFP_SERVER_CHANNEL,
    RFCOMM_INITIAL_CREDITS,
    RFCOMM_MAX_FRAME_SIZE,
)
from .media import hfp_audio_payload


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


def hfp_valid(state: dict) -> bool:
    """Returns whether the peer observed a complete HFP call."""
    return bool(
        state["valid"]
        and state["slc"]
        and state["ring"]
        and state["answer"]
        and state["audio"]
        and state["done"]
    )


def hfp_error(state: dict) -> str | None:
    """Returns the HFP failure to report, if any."""
    if state["error"]:
        return state["error"]
    if not state["done"]:
        return "the HFP session did not complete"
    return None


def publish_hfp_result(result: Result, state: dict, events=None) -> None:
    """Writes the HFP fields shared by every role that runs an HFP session."""
    result.set("hfp_slc", state["slc"])
    result.set("hfp_ring", state["ring"])
    result.set("hfp_answer", state["answer"])
    result.set("hfp_volume", state["volume"])
    result.set("hfp_audio", state["audio"])
    result.set("hfp_audio_rx", state["audio_rx"])
    result.set("hfp_audio_tx", state["audio_tx"])
    result.set("hfp_codec", state["codec"])
    result.set("hfp_audio_valid", state["audio_valid"] and state["audio"])
    result.set("hfp_valid", hfp_valid(state))
    if events is not None:
        result.set("events", ",".join(events))


def _listen_for_hfp_dlc(peer_device, args):
    """Registers the HFP RFCOMM server and returns its DLC future."""
    server = rfcomm.Server(
        peer_device,
        l2cap_mtu=args.rfcomm_l2cap_mtu or rfcomm.RFCOMM_DEFAULT_L2CAP_MTU,
    )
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
    return server, dlc_future


def run_hfp(
    peer_device,
    args,
    result: Result,
    accept_incoming_slc: bool = False,
    audio_gateway: bool | None = None,
):
    """Runs a complete HFP session in the role selected by ``--role``.

    ``--role hfp-ag`` waits for our Hands-Free unit; ``--role hfp-hf`` pages
    our Audio Gateway after the Rust host is ready. The peer uses Bumble's HFP
    protocol implementation on top of its RFCOMM and SDP stacks, and
    establishes or accepts the SCO link through Bumble's virtual controller.

    ``accept_incoming_slc`` makes a Hands-Free peer listen for an
    Audio-Gateway-initiated SLC on the already established ACL link instead of
    paging the Rust host. The ``a2dp-hf`` role uses it after streaming A2DP on
    the same link; the Rust Audio Gateway then discovers the HF record and
    opens the RFCOMM DLC itself. ``audio_gateway`` overrides the role-derived
    direction for the combined `a2dp-ag` and `a2dp-source-ag` roles, where the
    peer is the AG.
    """
    is_ag = args.role == "hfp-ag" if audio_gateway is None else audio_gateway
    wideband = args.wideband
    expected = hfp_audio_payload(args.packets * HFP_SCO_PACKET_BYTES)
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
            for offset in range(0, len(expected), HFP_SCO_PACKET_BYTES):
                chunk = expected[offset : offset + HFP_SCO_PACKET_BYTES]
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
                    transmit_codec_frame_size=HFP_SCO_PACKET_BYTES,
                    receive_codec_frame_size=HFP_SCO_PACKET_BYTES,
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
                server, dlc_future = _listen_for_hfp_dlc(peer_device, args)
                rust_address = hci.Address(
                    args.rust_address, hci.Address.PUBLIC_DEVICE_ADDRESS
                )
                asyncio.create_task(peer_device.accept(rust_address))
                dlc = await asyncio.wait_for(dlc_future, timeout=args.duration)
                service_opened(dlc)
            elif accept_incoming_slc:
                await wait_for_path(args.rust_ready, args.duration)
                _server, dlc_future = _listen_for_hfp_dlc(peer_device, args)
                deadline = time.monotonic() + args.duration
                while (
                    acl_connection["connection"] is None
                    and time.monotonic() < deadline
                ):
                    await asyncio.sleep(0.01)
                if acl_connection["connection"] is None:
                    raise RuntimeError(
                        "the Rust host did not establish the ACL link"
                    )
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
                client = rfcomm.Client(
                    connection,
                    l2cap_mtu=args.rfcomm_l2cap_mtu
                    or rfcomm.RFCOMM_DEFAULT_L2CAP_MTU,
                )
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
