#!/usr/bin/env python3
"""Virtual HCI link and supervisor for the Zephyr interoperability peer.

Zephyr's classic host runs on the `native_sim/native/64` board as an ordinary
Linux process. Its `BT_USERCHAN` driver connects to an HCI H4 Unix socket, so
this script serves one Bumble virtual controller to Zephyr and another to the
Rust test. Bumble joins the two controllers with a `LocalLink`, giving both
hosts a normal BR/EDR link without root, `/dev/vhci`, an emulator, or hardware.

The Zephyr application reports progress on stdout as `READY`, `EVENT`,
`RESULT`, and `ERROR` lines. This supervisor converts those lines into the
same `key=value` result file used by the Bumble and BTstack peers.

This is test infrastructure, not a product.
"""

import argparse
import asyncio
import os
import sys
import time
import traceback
from pathlib import Path

from bumble import hci
from bumble.link import LocalLink
from bumble.transport import open_transport

from peer_common import (
    CLASSIC_LMP_FEATURES,
    add_common_arguments,
    apply_common_controller_options,
    binary_from_env,
    classic_controller_class,
    die_with_parent,
    run_supervisor,
    write_marker,
    write_result,
)

# Roles whose Zephyr process must be running before the Rust side connects.
_IMMEDIATE_SCENARIOS = {"acceptor", "signaling", "multi-endpoint"}


def peer_binary(role: str) -> Path:
    """Returns the Zephyr image for a role.

    One image serves every role, but callers can supply role-specific images
    when experimenting with build-time configuration.
    """
    override = os.environ.get(
        "BT_INTEROP_ZEPHYR_SOURCE_BINARY" if role == "source" else "BT_INTEROP_ZEPHYR_SINK_BINARY"
    )
    if override:
        return Path(override)
    root = Path(__file__).resolve().parent
    return binary_from_env(
        "BT_INTEROP_ZEPHYR_BINARY", root / ".zephyr-build" / "zephyr" / "zephyr.exe"
    )


class PeerState:
    """Collects the line-oriented protocol emitted by the Zephyr app."""

    def __init__(self) -> None:
        self.ready = asyncio.Event()
        self.done = asyncio.Event()
        self.ready_info: dict[str, str] = {}
        self.fields: dict[str, str] = {}
        self.events: list[str] = []
        self.errors: list[str] = []

    @staticmethod
    def _fields(text: str) -> dict[str, str]:
        fields: dict[str, str] = {}
        for token in text.split():
            key, separator, value = token.partition("=")
            if separator:
                fields[key] = value
        return fields

    def handle(self, line: str) -> None:
        if line.startswith("READY"):
            self.ready_info = self._fields(line[len("READY") :])
            self.ready.set()
        elif line.startswith("EVENT "):
            name = line[len("EVENT ") :].split(maxsplit=1)[0]
            if name:
                self.events.append(name)
                if name in {"encrypted", "paired", "pairing_failed"}:
                    self.fields[name] = "true"
        elif line.startswith("RESULT "):
            for key, value in self._fields(line[len("RESULT ") :]).items():
                self.fields[key] = value
                if key == "done" and value == "true":
                    self.done.set()
        elif line.startswith("ERROR "):
            self.errors.append(line[len("ERROR ") :])


async def _wait_for_event_or_exit(
    event: asyncio.Event,
    exit_task: asyncio.Task,
    timeout: float,
    description: str,
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if event.is_set():
            return
        if exit_task.done():
            raise RuntimeError(f"Zephyr exited before {description}")
        await asyncio.sleep(0.01)
    raise TimeoutError(f"timed out waiting for {description}")


async def _read_output(
    process: asyncio.subprocess.Process,
    state: PeerState,
    log_path: str,
) -> None:
    assert process.stdout is not None
    with open(log_path, "w", encoding="utf-8") as log:
        while True:
            raw = await process.stdout.readline()
            if not raw:
                return
            line = raw.decode("utf-8", "replace").rstrip()
            log.write(line + "\n")
            log.flush()
            state.handle(line)
            # The Rust test captures the supervisor's output as its log tail.
            print(f"[zephyr] {line}", flush=True)


async def _terminate(process: asyncio.subprocess.Process) -> int | None:
    if process.returncode is None:
        process.terminate()
        try:
            await asyncio.wait_for(process.wait(), 5)
        except asyncio.TimeoutError:
            process.kill()
            await process.wait()
    return process.returncode


async def async_main(args) -> int:
    result_fields: dict[str, str] = {
        "role": args.role,
        "scenario": args.scenario,
    }

    binary = peer_binary(args.role)
    if not binary.exists():
        result_fields["error"] = (
            f"Zephyr peer is not built at {binary}; "
            "run testing/bt-classic-interop-tests/scripts/build-interop-zephyr.sh"
        )
        write_result(args.result, result_fields)
        return 1

    defer_launch = (
        args.role in (
            "source",
            "a2dp-source-ag",
            "rfcomm-client",
            "hfp-hf",
            "map-mce",
        )
        and args.scenario not in _IMMEDIATE_SCENARIOS
    )

    link = LocalLink()
    controller_class = classic_controller_class()
    rust_controller = controller_class(
        "rust-controller", link=link, public_address=args.rust_address
    )
    # The Rust H4 reader expects the controller-to-host packet-status octet as
    # an SCO payload prefix.
    rust_controller.sco_status_prefix = True
    zephyr_controller = controller_class(
        "zephyr-controller", link=link, public_address=args.peer_address
    )
    apply_common_controller_options((rust_controller, zephyr_controller), args)

    if not args.encrypt:
        # Zephyr's AVDTP server requires BT_SECURITY_L2 and rejects an
        # unencrypted link when the peer advertises SSP. Plain scenarios are
        # deliberately unpaired, so hide SSP from both hosts. Encrypted
        # scenarios keep it and run SSP before A2DP starts.
        features = CLASSIC_LMP_FEATURES & ~hci.LmpFeatureMask.SECURE_SIMPLE_PAIRING_CONTROLLER_SUPPORT
        rust_controller.lmp_features = features
        rust_controller.advertise_ssp = False
        zephyr_controller.lmp_features = features
        zephyr_controller.advertise_ssp = False

    rust_transport = await open_transport(f"unix-server:{args.socket}")
    rust_transport.source.set_packet_sink(rust_controller)
    rust_controller.set_packet_sink(rust_transport.sink)

    zephyr_socket = args.result + ".zephyr.sock"
    for path in (zephyr_socket, args.ready, args.result):
        try:
            os.remove(path)
        except OSError:
            pass
    zephyr_transport = await open_transport(f"unix-server:{zephyr_socket}")
    zephyr_transport.source.set_packet_sink(zephyr_controller)
    zephyr_controller.set_packet_sink(zephyr_transport.sink)

    state = PeerState()
    log_path = args.result + ".zephyr.log"
    process: asyncio.subprocess.Process | None = None
    exit_task: asyncio.Task | None = None
    output_task: asyncio.Task | None = None

    environment = os.environ.copy()
    environment.update(
        {
            "BT_ZEPHYR_ROLE": args.role,
            "BT_ZEPHYR_SCENARIO": args.scenario,
            "BT_ZEPHYR_RUST_ADDRESS": args.rust_address,
            "BT_ZEPHYR_PEER_ADDRESS": args.peer_address,
            "BT_ZEPHYR_PACKETS": str(args.packets),
            "BT_ZEPHYR_DURATION": str(args.duration),
            "BT_ZEPHYR_ENCRYPT": "1" if args.encrypt else "0",
            "ZEPHYR_LOGLEVEL": os.environ.get("ZEPHYR_LOGLEVEL", "WARNING"),
        }
    )

    async def launch() -> None:
        nonlocal process, exit_task, output_task
        command = [str(binary), f"--bt-dev={zephyr_socket}", "--rt"]
        process = await asyncio.create_subprocess_exec(
            *command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            env=environment,
            # The Rust test may kill this supervisor without unwinding, so tie
            # the Zephyr process to the supervisor's lifetime.
            preexec_fn=die_with_parent if sys.platform.startswith("linux") else None,
        )
        exit_task = asyncio.create_task(process.wait())
        output_task = asyncio.create_task(_read_output(process, state, log_path))
        await _wait_for_event_or_exit(
            state.ready, exit_task, min(20.0, args.duration), "Zephyr READY"
        )
        address = state.ready_info.get("address", "").upper()
        expected = args.peer_address.upper()
        if address and address != expected:
            state.errors.append(
                f"Zephyr reported address {address}, expected {expected}"
            )

    try:
        if not defer_launch:
            await launch()

        # The controller pair and the Rust-side HCI socket are ready even when
        # the Zephyr process itself is launched after `--rust-ready`.
        write_marker(args.ready)

        deadline = time.monotonic() + args.duration
        while time.monotonic() < deadline:
            if os.path.exists(args.rust_ready):
                break
            if exit_task is not None and exit_task.done():
                break
            await asyncio.sleep(0.01)

        if defer_launch:
            await launch()
        elif exit_task is not None and exit_task.done():
            raise RuntimeError("Zephyr exited before the Rust host was ready")

        scenario_deadline = time.monotonic() + args.duration + 10.0
        while time.monotonic() < scenario_deadline:
            if state.done.is_set():
                break
            if exit_task is not None and exit_task.done():
                break
            if rust_transport.source.terminated.done():
                break
            await asyncio.sleep(0.01)

        if state.done.is_set():
            # Give the app a moment to flush any remaining lines.
            await asyncio.sleep(0.1)

        status = await _terminate(process) if process is not None else None

        if output_task is not None:
            try:
                await asyncio.wait_for(output_task, 2)
            except asyncio.TimeoutError:
                output_task.cancel()

        fields = dict(state.fields)
        fields.setdefault("events", ",".join(state.events))
        fields.update(result_fields)
        if state.ready_info:
            fields.setdefault("address", state.ready_info.get("address", ""))
        if state.errors:
            fields["error"] = "; ".join(state.errors)
        fields["zephyr_status"] = str(status)

        # The app is expected to print RESULT done=true. Without it the
        # scenario did not complete even if the process happened to exit.
        if not state.done.is_set() and "error" not in fields:
            fields["error"] = (
                "Zephyr did not report RESULT done=true before the scenario deadline"
            )

        write_result(args.result, fields)
        print(f"Zephyr peer result: {fields}", file=sys.stderr, flush=True)
        return 0 if "error" not in fields else 1

    except Exception as error:  # noqa: BLE001 - the test needs the exact failure
        traceback.print_exc()
        status = await _terminate(process) if process is not None else None
        fields = dict(state.fields)
        fields.setdefault("events", ",".join(state.events))
        fields.update(result_fields)
        fields["error"] = f"{type(error).__name__}: {error}"
        fields["zephyr_status"] = str(status)
        write_result(args.result, fields)
        print(f"Zephyr peer failure: {fields}", file=sys.stderr, flush=True)
        return 1

    finally:
        # Covers SIGTERM/SystemExit paths that bypass the normal shutdown, so
        # Zephyr cannot outlive the supervisor.
        if process is not None and process.returncode is None:
            await _terminate(process)
        if output_task is not None and not output_task.done():
            output_task.cancel()
        await zephyr_transport.close()
        await rust_transport.close()
        for path in (args.ready, args.rust_ready, zephyr_socket):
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
            "rfcomm-server",
            "rfcomm-client",
            "hfp-ag",
            "hfp-hf",
            "a2dp-hf",
            "a2dp-ag",
            "a2dp-source-ag",
            "avrcp-target",
            "avrcp-controller",
            "map-mse",
            "map-mce",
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
            "direct-connect",
            "multi-endpoint",
            "rfcomm-exchange",
            "hfp-session",
            "avrcp-cover-art",
            "map-session",
        ),
        default="stream",
    )
    return parser.parse_args(argv)


def main(argv) -> int:
    args = parse_args(argv)
    return run_supervisor(async_main, args, "ZEPHYR_LOGLEVEL")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
