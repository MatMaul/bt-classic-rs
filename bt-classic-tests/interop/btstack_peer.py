#!/usr/bin/env python3
"""Virtual HCI link and supervisor for the BTstack interoperability peer.

The peer host is a separate process built from BlueKitchen BTstack
(`btstack_peer.c`). BTstack's POSIX H4 transport is attached to one side of a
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
import ctypes
import logging
import os
import pty
import signal
import subprocess
import sys
import time
import traceback
from pathlib import Path

from bumble import hci
from bumble.controller import Controller
from bumble.link import LocalLink
from bumble.transport import open_transport
from bumble.transport.common import PacketParser

logger = logging.getLogger("btstack-peer")


# -----------------------------------------------------------------------------
# Controller workarounds
# -----------------------------------------------------------------------------
def _classic_controller_class() -> type[Controller]:
    """Returns a controller that accepts BR/EDR baseband configuration commands.

    Bumble's generic controller only implements the LE-oriented command set, so
    BR/EDR-only commands that both hosts are entitled to send during
    initialization are rejected with ``UNKNOWN_HCI_COMMAND_ERROR``. A real
    controller supports them, so emulate the ones BTstack and bt-classic-core
    send here.
    """

    class ClassicController(Controller):
        page_timeout = 0x2000
        connection_accept_timeout = 0x1FA0
        secure_connections_host_support = 0

        def on_hci_write_page_timeout_command(
            self, command: hci.HCI_Write_Page_Timeout_Command
        ) -> hci.HCI_StatusReturnParameters:
            self.page_timeout = command.page_timeout
            return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

        def on_hci_write_connection_accept_timeout_command(
            self, command: hci.HCI_Write_Connection_Accept_Timeout_Command
        ) -> hci.HCI_StatusReturnParameters:
            self.connection_accept_timeout = command.connection_accept_timeout
            return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

        def on_hci_write_secure_connections_host_support_command(
            self, command: hci.HCI_Write_Secure_Connections_Host_Support_Command
        ) -> hci.HCI_StatusReturnParameters:
            self.secure_connections_host_support = (
                command.secure_connections_host_support
            )
            return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

        def on_hci_read_remote_version_information_command(
            self, command: hci.HCI_Read_Remote_Version_Information_Command
        ) -> None:
            connection = self.find_classic_connection_by_handle(
                command.connection_handle
            )
            if connection is None:
                self._send_hci_command_status(
                    hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR,
                    command.op_code,
                )
                return None

            self._send_hci_command_status(
                hci.HCI_COMMAND_STATUS_PENDING, command.op_code
            )
            self.send_hci_packet(
                hci.HCI_Read_Remote_Version_Information_Complete_Event(
                    status=hci.HCI_ErrorCode.SUCCESS,
                    connection_handle=connection.handle,
                    version=self.hci_version,
                    manufacturer_name=self.manufacturer_company_identifier,
                    subversion=self.lmp_subversion,
                )
            )
            return None

        def on_hci_set_connection_encryption_command(
            self, command: hci.HCI_Set_Connection_Encryption_Command
        ) -> None:
            """Emulates the link-encryption procedure the virtual link lacks.

            Bumble's controller only implements the LE encryption path. The
            hosts on both ends of this virtual BR/EDR link still need the
            standard HCI command to complete, and the peer host must observe
            the same link state a real controller would report.
            """
            connection = self.find_classic_connection_by_handle(
                command.connection_handle
            )
            if connection is None:
                self._send_hci_command_status(
                    hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR,
                    command.op_code,
                )
                return

            self._send_hci_command_status(
                hci.HCI_COMMAND_STATUS_PENDING, command.op_code
            )
            if command.encryption_enable not in (0, 1):
                self._send_encryption_change(
                    connection,
                    False,
                    hci.HCI_ErrorCode.INVALID_COMMAND_PARAMETERS_ERROR,
                )
                return
            if command.encryption_enable and not connection.ssp_state.authenticated:
                self._send_encryption_change(
                    connection,
                    False,
                    hci.HCI_ErrorCode.INSUFFICIENT_SECURITY_ERROR,
                )
                return
            self._send_encryption_change(connection, bool(command.encryption_enable))

        def _send_encryption_change(
            self, connection, enabled, status=hci.HCI_ErrorCode.SUCCESS
        ) -> None:
            success = status == hci.HCI_ErrorCode.SUCCESS
            encryption_enabled = (
                hci.HCI_Encryption_Change_Event.Enabled.AES_CCM
                if enabled and success
                else hci.HCI_Encryption_Change_Event.Enabled.OFF
            )
            encryption_key_size = 16 if enabled and success else 0

            self.send_hci_packet(
                hci.HCI_Encryption_Change_V2_Event(
                    status=status,
                    connection_handle=connection.handle,
                    encryption_enabled=encryption_enabled,
                    encryption_key_size=encryption_key_size,
                )
            )

            # Mirror the completed LMP procedure on the peer controller so the
            # independent host sees its link become encrypted as well.
            link = getattr(connection, "link", None)
            if link is None:
                return
            for controller in link.controllers:
                if controller is self:
                    continue
                peer_connection = controller.classic_connections.get(
                    connection.self_address
                )
                if peer_connection is None:
                    continue
                controller.send_hci_packet(
                    hci.HCI_Encryption_Change_V2_Event(
                        status=status,
                        connection_handle=peer_connection.handle,
                        encryption_enabled=encryption_enabled,
                        encryption_key_size=encryption_key_size,
                    )
                )

    return ClassicController


# -----------------------------------------------------------------------------
# H4 <-> PTY bridge
# -----------------------------------------------------------------------------
class _ControllerSink:
    """Receives HCI packets from a Bumble controller and writes them to a PTY."""

    def __init__(self, bridge: "PtyBridge") -> None:
        self.bridge = bridge

    def on_packet(self, packet: bytes) -> None:
        self.bridge.write(packet)


class PtyBridge:
    """Bridges raw H4 packets between a PTY master and a Bumble controller."""

    def __init__(self, master_fd: int, controller: Controller) -> None:
        self.master_fd = master_fd
        self.controller = controller
        self.loop = asyncio.get_running_loop()
        self.parser = PacketParser(self)
        self.write_buffer = bytearray()
        self.closed = False
        self.loop.add_reader(self.master_fd, self._readable)
        controller.set_packet_sink(_ControllerSink(self))

    def on_packet(self, packet: bytes) -> None:
        self.controller.on_packet(packet)

    def write(self, data: bytes) -> None:
        if self.closed:
            return
        self.write_buffer.extend(data)
        self._flush()

    def _flush(self) -> None:
        while self.write_buffer and not self.closed:
            try:
                written = os.write(self.master_fd, self.write_buffer)
            except BlockingIOError:
                self.loop.add_writer(self.master_fd, self._flush)
                return
            except OSError as error:
                logger.debug("PTY write failed: %s", error)
                self.close()
                return
            del self.write_buffer[:written]
        if not self.write_buffer:
            try:
                self.loop.remove_writer(self.master_fd)
            except (ValueError, OSError):
                pass

    def _readable(self) -> None:
        try:
            data = os.read(self.master_fd, 4096)
        except BlockingIOError:
            return
        except OSError as error:
            logger.debug("PTY read failed: %s", error)
            self.close()
            return
        if not data:
            self.close()
            return
        self.parser.feed_data(data)

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            self.loop.remove_reader(self.master_fd)
        except (ValueError, OSError):
            pass
        try:
            self.loop.remove_writer(self.master_fd)
        except (ValueError, OSError):
            pass
        try:
            os.close(self.master_fd)
        except OSError:
            pass


# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------
def write_result(path: str, fields: dict[str, str]) -> None:
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as output:
        for key, value in fields.items():
            output.write(f"{key}={value}\n")
    os.replace(temporary, path)


def read_result(path: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    try:
        with open(path, "r", encoding="utf-8") as input_file:
            for line in input_file:
                key, separator, value = line.partition("=")
                if separator:
                    fields[key.strip()] = value.strip()
    except OSError:
        pass
    return fields


async def wait_for_path(path: str, timeout: float, child: subprocess.Popen) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return
        if child.poll() is not None:
            raise RuntimeError(
                f"BTstack peer exited with status {child.returncode} before {path}"
            )
        await asyncio.sleep(0.01)
    raise TimeoutError(f"timed out waiting for {path}")


def peer_binary() -> Path:
    configured = os.environ.get("BT_INTEROP_BTSTACK_BINARY")
    if configured:
        return Path(configured)
    return Path(__file__).resolve().parents[2] / ".btstack-build" / "btstack_peer"


def _die_with_parent() -> None:
    """Asks Linux to kill the BTstack child if this supervisor dies."""
    if not sys.platform.startswith("linux"):
        return
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        # PR_SET_PDEATHSIG = 1
        libc.prctl(1, signal.SIGKILL)
    except Exception:  # noqa: BLE001 - a missing prctl must not break the peer
        pass


# -----------------------------------------------------------------------------
# Main
# -----------------------------------------------------------------------------
async def async_main(args) -> int:
    result_fields: dict[str, str] = {
        "role": args.role,
        "scenario": args.scenario,
    }
    c_result_path = args.result + ".btstack"
    c_ready_path = args.result + ".btstack-ready"
    c_start_path = args.result + ".btstack-start"

    binary = peer_binary()
    if not binary.exists():
        result_fields["error"] = (
            f"BTstack peer is not built at {binary}; "
            "run bt-classic-tests/scripts/build-interop-btstack.sh"
        )
        write_result(args.result, result_fields)
        return 1

    link = LocalLink()
    controller_class = _classic_controller_class()
    rust_controller = controller_class(
        "rust-controller", link=link, public_address=args.rust_address
    )
    btstack_controller = controller_class(
        "btstack-controller", link=link, public_address=args.peer_address
    )

    # The Rust side connects to this server once `--ready` appears.
    transport = await open_transport(f"unix-server:{args.socket}")
    transport.source.set_packet_sink(rust_controller)
    rust_controller.set_packet_sink(transport.sink)

    # BTstack's POSIX port opens a UART by path. A PTY gives it the exact H4
    # byte stream it expects while letting Python bridge to the controller.
    master_fd, slave_fd = pty.openpty()
    slave_path = os.ttyname(slave_fd)
    os.set_blocking(master_fd, False)
    bridge = PtyBridge(master_fd, btstack_controller)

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
    if args.role == "source":
        command.extend(["--start", c_start_path])
    if args.encrypt:
        command.append("--encrypt")

    child = subprocess.Popen(
        command,
        preexec_fn=_die_with_parent if sys.platform.startswith("linux") else None,
    )

    try:
        await wait_for_path(c_ready_path, min(20.0, args.duration), child)
        # Keep the slave open until BTstack has opened it itself, so the
        # master never sees an EIO gap while initialization is in flight.
        os.close(slave_fd)
        slave_fd = -1

        # The peer is fully configured. Let the Rust process connect.
        with open(args.ready, "w", encoding="utf-8") as marker:
            marker.write("ready\n")

        await wait_for_path(args.rust_ready, args.duration, child)
        if args.role == "source":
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

        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()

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
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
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
    parser.add_argument("--socket", required=True)
    parser.add_argument("--ready", required=True)
    parser.add_argument("--rust-ready", required=True)
    parser.add_argument("--result", required=True)
    parser.add_argument("--role", choices=("sink", "source", "ertm"), required=True)
    parser.add_argument(
        "--scenario",
        choices=(
            "stream",
            "lifecycle",
            "source-lifecycle",
            "acceptor",
            "signaling",
            "inject",
            "source-reconfigure",
            "source-abort",
            "multi-endpoint",
        ),
        default="stream",
    )
    parser.add_argument("--rust-address", required=True)
    parser.add_argument("--peer-address", required=True)
    parser.add_argument("--packets", type=int, default=50)
    parser.add_argument("--duration", type=float, default=20.0)
    parser.add_argument("--encrypt", action="store_true")
    return parser.parse_args(argv)


def main(argv) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=os.environ.get("BTSTACK_LOGLEVEL", "WARNING").upper(),
        format="%(levelname)s %(name)s: %(message)s",
    )

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    def terminate() -> None:
        raise SystemExit(1)

    try:
        loop.add_signal_handler(signal.SIGTERM, terminate)
    except (NotImplementedError, RuntimeError):
        pass

    try:
        return loop.run_until_complete(async_main(args))
    except SystemExit:
        return 1
    except Exception as error:  # noqa: BLE001 - the test needs the exact failure
        traceback.print_exc()
        try:
            write_result(args.result, {"error": f"{type(error).__name__}: {error}"})
        except Exception:  # noqa: BLE001
            pass
        return 1
    finally:
        loop.close()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
