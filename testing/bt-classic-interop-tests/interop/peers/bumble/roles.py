"""Role dispatch and the per-role session starters for the Bumble peer."""

import asyncio

from peer_common import Result, wait_for_path

from . import a2dp, avrcp, hfp, rfcomm
from .constants import STREAMING_SINK_SCENARIOS
from .runner import Runner


def start_session(peer_device, args, result: Result) -> Runner:
    """Starts the session selected by ``--role`` and ``--scenario``."""
    role = args.role
    if role in ("rfcomm-server", "rfcomm-client"):
        return _start_rfcomm(peer_device, args, result)
    if role in ("avrcp-target", "avrcp-controller"):
        return _start_avrcp(peer_device, args, result)
    if role in ("hfp-ag", "hfp-hf"):
        return _start_hfp(peer_device, args, result)
    if role == "a2dp-hf":
        return _start_a2dp_hf(peer_device, args, result)
    if role == "a2dp-ag":
        return _start_a2dp_ag(peer_device, args, result)
    if role == "a2dp-source-ag":
        return _start_a2dp_source_ag(peer_device, args, result)
    if role == "sink":
        return _start_sink(peer_device, args, result)
    if args.scenario == "acceptor":
        return _start_accepting_source(peer_device, args, result)
    return _start_source(peer_device, args, result)


def _start_rfcomm(peer_device, args, result: Result) -> Runner:
    state, task = rfcomm.run_rfcomm(peer_device, args, result)
    return Runner(
        tasks=[task],
        done=lambda: bool(state["done"]),
        publish=lambda: rfcomm.publish_rfcomm_result(result, state),
        error=lambda: rfcomm.rfcomm_error(state),
    )


def _start_avrcp(peer_device, args, result: Result) -> Runner:
    state, task = avrcp.run_avrcp(peer_device, args, result)
    return Runner(
        tasks=[task],
        done=lambda: bool(state["done"]),
        publish=lambda: avrcp.publish_avrcp_result(result, state, args.role),
        error=lambda: avrcp.avrcp_error(state),
    )


def _start_hfp(peer_device, args, result: Result) -> Runner:
    state, task = hfp.run_hfp(peer_device, args, result)
    return Runner(
        tasks=[task],
        done=lambda: bool(state["done"]),
        publish=lambda: hfp.publish_hfp_result(result, state, state["events"]),
        error=lambda: hfp.hfp_error(state),
    )


def _start_a2dp_hf(peer_device, args, result: Result) -> Runner:
    """An A2DP sink and an HFP Hands-Free unit on one link."""
    sink_state, accept_task = a2dp.serve_sink(peer_device, args, result)
    hfp_state, hfp_task = hfp.run_hfp(
        peer_device, args, result, accept_incoming_slc=True, audio_gateway=False
    )

    def error() -> str | None:
        if not sink_state["valid"]:
            return sink_state["error"]
        if sink_state["packets"] < args.packets:
            return f"received {sink_state['packets']} of {args.packets} packets"
        return hfp.hfp_error(hfp_state)

    return Runner(
        tasks=[accept_task, hfp_task],
        done=lambda: bool(
            hfp_state["done"] and sink_state["packets"] >= args.packets
        ),
        publish=lambda: _publish_sink_and_hfp(result, sink_state, hfp_state),
        error=error,
    )


def _start_a2dp_ag(peer_device, args, result: Result) -> Runner:
    """An A2DP sink and an HFP Audio Gateway on one link."""
    sink_state, accept_task = a2dp.serve_sink(peer_device, args, result)
    hfp_state, hfp_task = hfp.run_hfp(
        peer_device, args, result, accept_incoming_slc=True, audio_gateway=True
    )

    def error() -> str | None:
        if not sink_state["valid"]:
            return sink_state["error"]
        if sink_state["packets"] < args.packets:
            return f"received {sink_state['packets']} of {args.packets} packets"
        return hfp.hfp_error(hfp_state)

    return Runner(
        tasks=[accept_task, hfp_task],
        done=lambda: bool(
            hfp_state["done"] and sink_state["packets"] >= args.packets
        ),
        publish=lambda: _publish_sink_and_hfp(result, sink_state, hfp_state),
        error=error,
    )


def _start_a2dp_source_ag(peer_device, args, result: Result) -> Runner:
    """An A2DP source and an HFP Audio Gateway on one link."""
    hfp_state, hfp_task = hfp.run_hfp(
        peer_device, args, result, accept_incoming_slc=True, audio_gateway=True
    )
    source_state, source_task = a2dp.run_source_ag(
        peer_device, args, result, hfp_state
    )

    def error() -> str | None:
        if not source_state["valid"]:
            return source_state["error"]
        if source_state["packets_sent"] < args.packets + 2:
            return (
                f"sent {source_state['packets_sent']} of "
                f"{args.packets + 2} packets"
            )
        return hfp.hfp_error(hfp_state)

    return Runner(
        tasks=[source_task, hfp_task],
        done=lambda: bool(source_state["done"] and hfp_state["done"]),
        publish=lambda: _publish_source_and_hfp(result, source_state, hfp_state),
        error=error,
    )


def _start_sink(peer_device, args, result: Result) -> Runner:
    sink_state, accept_task = a2dp.serve_sink(peer_device, args, result)

    def done() -> bool:
        if args.scenario in STREAMING_SINK_SCENARIOS:
            return sink_state["packets"] >= args.packets
        if args.scenario == "lifecycle":
            return "close" in sink_state["events"]
        return False

    return Runner(
        tasks=[accept_task],
        done=done,
        publish=lambda: a2dp.publish_sink_result(
            result, sink_state, sink_state["events"]
        ),
        error=lambda: a2dp.sink_error(sink_state, args),
        needs_rust_ready=True,
    )


def _start_accepting_source(peer_device, args, result: Result) -> Runner:
    source_state, accept_task = a2dp.serve_source(peer_device, args, result)

    def done() -> bool:
        pump = source_state["pump"]
        return pump is not None and pump.completed.is_set()

    return Runner(
        tasks=[accept_task],
        done=done,
        publish=lambda: a2dp.publish_source_result(
            result, source_state, source_state["events"]
        ),
        error=lambda: None,
        needs_rust_ready=True,
    )


def _start_source(peer_device, args, result: Result) -> Runner:
    state = {
        "streaming": False,
        "error": "",
        "packets_sent": 0,
        "events": [],
        "sdp_version": "",
        "done": False,
    }

    async def run() -> None:
        await wait_for_path(args.rust_ready, args.duration)
        await a2dp.run_source(peer_device, args, result, state)

    return Runner(
        tasks=[asyncio.create_task(run())],
        done=lambda: bool(state["done"]),
        publish=lambda: a2dp.publish_source_result(
            result, state, state["events"]
        ),
        error=lambda: state["error"] or None,
    )


def _publish_sink_and_hfp(result: Result, sink_state: dict, hfp_state: dict) -> None:
    a2dp.publish_sink_result(result, sink_state)
    hfp.publish_hfp_result(result, hfp_state)
    result.set(
        "events", ",".join(sink_state["events"] + hfp_state["events"])
    )


def _publish_source_and_hfp(
    result: Result, source_state: dict, hfp_state: dict
) -> None:
    a2dp.publish_source_result(result, source_state)
    hfp.publish_hfp_result(result, hfp_state)
    result.set(
        "events", ",".join(source_state["events"] + hfp_state["events"])
    )
