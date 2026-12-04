"""RFCOMM echo session for the Bumble peer."""

import asyncio

from bumble import hci, rfcomm
from bumble.core import PhysicalTransport

from peer_common import Result, wait_for_path

from .constants import (
    RFCOMM_CHUNK_BYTES,
    RFCOMM_INITIAL_CREDITS,
    RFCOMM_MAX_FRAME_SIZE,
    RFCOMM_SERVER_CHANNEL,
)
from .media import rfcomm_payload


def rfcomm_valid(state: dict) -> bool:
    """Returns whether the peer completed a byte-for-byte RFCOMM exchange."""
    return bool(state["valid"] and state["done"])


def rfcomm_error(state: dict) -> str | None:
    """Returns the RFCOMM failure to report, if any."""
    if state["error"]:
        return state["error"]
    if not state["done"]:
        return "the RFCOMM exchange did not complete"
    return None


def publish_rfcomm_result(result: Result, state: dict) -> None:
    """Writes the RFCOMM fields the Rust harness asserts on."""
    result.set("rfcomm_open", state["open"])
    result.set("rfcomm_bytes_received", state["received"])
    result.set("rfcomm_bytes_sent", state["sent"])
    result.set("rfcomm_valid", rfcomm_valid(state))
    result.set("events", ",".join(state["events"]))


def _watch_l2cap_close(multiplexer, closed: asyncio.Event) -> None:
    """Sets ``closed`` when the RFCOMM multiplexer's L2CAP channel closes."""
    multiplexer.l2cap_channel.on(
        multiplexer.l2cap_channel.EVENT_CLOSE, closed.set
    )


def run_rfcomm(peer_device, args, result: Result):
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
                server = rfcomm.Server(
                    peer_device,
                    l2cap_mtu=args.rfcomm_l2cap_mtu
                    or rfcomm.RFCOMM_DEFAULT_L2CAP_MTU,
                )
                dlc_future = asyncio.get_running_loop().create_future()
                l2cap_closed = asyncio.Event()

                def on_start(multiplexer) -> None:
                    _watch_l2cap_close(multiplexer, l2cap_closed)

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
                asyncio.create_task(peer_device.accept(rust_address))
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
            client = rfcomm.Client(
                connection,
                l2cap_mtu=args.rfcomm_l2cap_mtu
                or rfcomm.RFCOMM_DEFAULT_L2CAP_MTU,
            )
            multiplexer = await client.start()
            l2cap_closed = asyncio.Event()
            _watch_l2cap_close(multiplexer, l2cap_closed)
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
