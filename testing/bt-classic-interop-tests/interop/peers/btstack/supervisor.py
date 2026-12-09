"""Virtual HCI link and supervisor for the BTstack interoperability peer.

The peer host is a separate process built from BlueKitchen BTstack
(`btstack/btstack_peer.c`). BTstack's POSIX H4 transport is attached to one side of a
pseudo-terminal. This script bridges that PTY to a Bumble virtual BR/EDR
controller, and exposes a second virtual controller to the Rust test over a
Unix-domain H4 socket.

Bumble is used only as the controller/baseband emulator here. Every behavior
asserted on the peer side (SDP, AVDTP, RTP, SBC) comes from BTstack. Keeping the
two hosts on a Bumble `LocalLink` gives the Rust stack the same H4 transport a
hardware controller would provide, without hardware.

This is test infrastructure, not a product.
"""

import argparse
import asyncio
import os
import subprocess
import sys
import time
import traceback
from pathlib import Path

from peer_common import (
    INTEROP_ROOT,
    add_common_arguments,
    binary_from_env,
    create_controller_pair,
    die_with_parent,
    open_pty_bridge,
    open_rust_hci,
    read_result,
    run_supervisor,
    terminate_process,
    wait_for_path,
    write_marker,
    write_result,
)

# Roles whose BTstack process must not start until the Rust host is ready.
_DEFERRED_START_ROLES = frozenset(
    {
        "source",
        "a2dp-source-ag",
        "rfcomm-client",
        "spp-client",
        "hsp-hs",
        "hfp-hf",
        "hid-host",
        "hid-device",
        "pbap-client",
        "panu",
    }
)


def peer_binary() -> Path:
    return binary_from_env(
        "BT_INTEROP_BTSTACK_BINARY",
        INTEROP_ROOT / ".btstack-build" / "btstack_peer",
    )


async def async_main(args) -> int:
    result_fields: dict[str, str] = {
        "role": args.role,
        "scenario": args.scenario,
    }
    c_result_path = args.result + ".btstack"
    c_ready_path = args.result + ".btstack-ready"
    c_start_path = args.result + ".btstack-start"
    deferred_start = args.role in _DEFERRED_START_ROLES

    binary = peer_binary()
    if not binary.exists():
        result_fields["error"] = (
            f"BTstack peer is not built at {binary}; "
            "run testing/bt-classic-interop-tests/scripts/build-interop-btstack.sh"
        )
        write_result(args.result, result_fields)
        return 1

    _link, rust_controller, btstack_controller = create_controller_pair(
        args, "btstack-controller"
    )

    # The Rust side connects to this server once `--ready` appears.
    transport = await open_rust_hci(args, rust_controller)

    # BTstack's POSIX port opens a UART by path. A PTY gives it the exact H4
    # byte stream it expects while letting Python bridge to the controller.
    master_fd, slave_fd, bridge = open_pty_bridge(btstack_controller)
    slave_path = os.ttyname(slave_fd)

    command = [
        str(binary),
        "--uart",
        slave_path,
        "--role",
        args.role,
        "--scenario",
        args.scenario,
        "--rust-address",
        args.rust_address,
        "--result",
        c_result_path,
        "--ready",
        c_ready_path,
        "--packets",
        str(args.packets),
        "--duration",
        str(max(1, int(args.duration))),
    ]
    if deferred_start:
        command.extend(["--start", c_start_path])
    if args.encrypt:
        command.append("--encrypt")
    if args.wideband:
        command.append("--wideband")
    if getattr(args, "hfp_audio", False):
        command.append("--hfp-audio")
    if getattr(args, "ertm_mtu", None):
        command.extend(["--ertm-mtu", str(args.ertm_mtu)])
    if getattr(args, "ertm_fcs", None) is not None:
        command.extend(["--ertm-fcs", str(args.ertm_fcs)])
    if getattr(args, "pan_destination", None):
        command.extend(["--pan-destination", args.pan_destination])

    child = subprocess.Popen(
        command,
        preexec_fn=die_with_parent if sys.platform.startswith("linux") else None,
    )

    try:
        await wait_for_path(c_ready_path, min(20.0, args.duration), child)
        # Keep the slave open until BTstack has opened it itself, so the
        # master never sees an EIO gap while initialization is in flight.
        os.close(slave_fd)
        slave_fd = -1

        # The peer is fully configured. Let the Rust process connect.
        write_marker(args.ready)

        await wait_for_path(args.rust_ready, args.duration, child)
        if deferred_start:
            with open(c_start_path, "w", encoding="utf-8") as start:
                start.write("start\n")

        deadline = time.monotonic() + args.duration + 10.0
        while time.monotonic() < deadline:
            if child.poll() is not None:
                break
            if transport.source.terminated.done():
                child.terminate()
                break
            await asyncio.sleep(0.01)

        terminate_process(child)

        status = child.returncode
        fields = read_result(c_result_path)
        if not fields:
            result_fields["error"] = (
                f"BTstack peer exited with status {status} without a result"
            )
        else:
            result_fields.update(fields)
        result_fields["btstack_status"] = str(status)
        if status != 0 and "error" not in result_fields:
            result_fields["error"] = f"BTstack peer exited with status {status}"

        write_result(args.result, result_fields)
        if fields:
            print(f"BTstack peer result: {fields}", file=sys.stderr, flush=True)
        return 0 if status == 0 else 1

    except Exception as error:  # noqa: BLE001 - the test needs the exact failure
        traceback.print_exc()
        result_fields["error"] = f"{type(error).__name__}: {error}"
        result_fields["btstack_status"] = str(child.poll())
        write_result(args.result, result_fields)
        print(f"BTstack peer failure: {result_fields}", file=sys.stderr, flush=True)
        terminate_process(child)
        return 1

    finally:
        bridge.close()
        if slave_fd != -1:
            try:
                os.close(slave_fd)
            except OSError:
                pass
        await transport.close()
        for path in (c_ready_path, c_start_path):
            try:
                os.remove(path)
            except OSError:
                pass


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    add_common_arguments(parser)
    parser.add_argument(
        "--role",
        choices=(
            "sink",
            "source",
            "ertm",
            "rfcomm-server",
            "rfcomm-client",
            "spp-server",
            "spp-client",
            "hsp-ag",
            "hsp-hs",
            "hfp-ag",
            "hfp-hf",
            "a2dp-hf",
            "a2dp-ag",
            "a2dp-source-ag",
            "avrcp-target",
            "avrcp-controller",
            "hid-device",
            "hid-host",
            "pbap-client",
            "panu",
            "nap",
            "gn",
        ),
        required=True,
    )
    parser.add_argument(
        "--scenario",
        choices=(
            "stream",
            "lifecycle",
            "source-lifecycle",
            "acceptor",
            "signaling",
            "source-reconfigure",
            "source-abort",
            "multi-endpoint",
            "rfcomm-exchange",
            "spp-session",
            "hsp-session",
            "hfp-session",
            "avrcp-session",
            "avrcp-cover-art",
            "hid-session",
            "pbap-session",
            "pan-session",
        ),
        default="stream",
    )
    parser.add_argument(
        "--ertm-mtu",
        type=int,
        default=None,
        help="Local MTU advertised by the raw ERTM service",
    )
    parser.add_argument(
        "--ertm-fcs",
        type=int,
        choices=(0, 1),
        default=None,
        help="FCS option advertised by the raw ERTM service",
    )
    parser.add_argument(
        "--hfp-audio",
        action="store_true",
        help="Exchange HFP SCO audio payloads with the Rust host",
    )
    parser.add_argument(
        "--pan-destination",
        choices=("nap", "gn"),
        default=None,
        help="Destination role a PAN user requests in its BNEP setup frame",
    )
    return parser.parse_args(argv)


def main(argv) -> int:
    args = parse_args(argv)
    return run_supervisor(async_main, args, "BTSTACK_LOGLEVEL")
