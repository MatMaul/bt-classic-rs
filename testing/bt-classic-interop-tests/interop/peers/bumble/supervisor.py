"""Bumble peer supervisor: owns the device, transport, and result file.

The supervisor is deliberately small. ``roles`` picks and starts the session
for ``--role``; the profile modules under this package implement it.
"""

import argparse

from bumble.device import Device
from bumble.host import Host
from bumble.transport.common import AsyncPipeSink

from peer_common import (
    Result,
    add_common_arguments,
    create_controller_pair,
    open_rust_hci,
    run_supervisor,
    wait_for_path,
    wait_until,
    write_marker,
)

from .roles import start_session
from .sdp import sdp_records

# The name the controller returns for an LMP Name Request. The Rust tests assert
# this exact value, and the peer host writes it to its controller on power-on.
DEFAULT_LOCAL_NAME = "bt-classic Bumble name peer"


async def async_main(args) -> int:
    result = Result(args.result)
    result.set("role", args.role)
    result.set("scenario", args.scenario)

    _link, rust_controller, peer_controller = create_controller_pair(
        args, "peer-controller", v2_encryption_change=True
    )
    peer_device = Device(
        address=args.peer_address,
        name=args.local_name,
        host=Host(peer_controller, AsyncPipeSink(peer_controller)),
    )
    peer_device.classic_enabled = True
    peer_device.sdp_service_records = sdp_records(args.role, args.wideband)

    def on_connection(connection):
        result.set("encrypted", False)
        result.set("encryption_key_size", 0)

        def on_encryption_change():
            result.set("encrypted", bool(connection.encryption))
            result.set("encryption_key_size", connection.encryption_key_size)

        connection.on(
            connection.EVENT_CONNECTION_ENCRYPTION_CHANGE, on_encryption_change
        )

    peer_device.on(peer_device.EVENT_CONNECTION, on_connection)

    await peer_device.power_on()
    await peer_device.set_connectable(True)

    session = start_session(peer_device, args, result)

    # Create the HCI server last so the peer is fully configured before the
    # Rust process can connect and begin initialization.
    transport = await open_rust_hci(args, rust_controller)
    write_marker(args.ready)

    try:
        if session.needs_rust_ready:
            await wait_for_path(args.rust_ready, args.duration)
        await wait_until(
            session.done,
            args.duration,
            tasks=session.tasks,
            transport=transport,
        )
        session.publish()
        error = session.error()
        if error:
            result.set("error", error)
    finally:
        result.flush()
        await transport.close()
        session.cancel()

    return 0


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
        ),
        required=True,
    )
    parser.add_argument(
        "--scenario",
        choices=(
            "stream",
            "lifecycle",
            "fragmented",
            "narrow-sink",
            "multi-endpoint",
            "source-lifecycle",
            "acceptor",
            "rfcomm-exchange",
            "hfp-session",
            "avrcp-session",
        ),
        default="stream",
    )
    parser.add_argument(
        "--rfcomm-l2cap-mtu",
        type=int,
        default=None,
        help="L2CAP receive MTU advertised on the RFCOMM multiplexer channel",
    )
    parser.add_argument(
        "--local-name",
        default=DEFAULT_LOCAL_NAME,
        help="Local name the controller returns for a remote name request",
    )
    parser.add_argument(
        "--name-delay-ms",
        type=int,
        default=0,
        help="Delay the LMP name response, in milliseconds",
    )
    return parser.parse_args(argv)


def main(argv) -> int:
    args = parse_args(argv)
    return run_supervisor(async_main, args, "BUMBLE_LOGLEVEL")
