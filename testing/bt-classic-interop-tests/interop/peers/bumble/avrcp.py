"""AVRCP target and controller sessions for the Bumble peer."""

import asyncio
import time

from bumble import avc, avrcp

from peer_common import Result

AVRCP_FIELDS = (
    "connected",
    "capabilities",
    "play_status",
    "metadata",
    "volume",
    "passthrough",
    "notification",
    "notification_update",
)


def avrcp_valid(state: dict, role: str) -> bool:
    """Returns whether the peer observed every command its role exercises."""
    if role == "avrcp-target":
        observed = (
            state["connected"]
            and state["volume"]
            and state["passthrough"]
            and state["notification_update"]
        )
    else:
        observed = (
            state["connected"]
            and state["capabilities"]
            and state["play_status"]
            and state["metadata"]
            and state["volume"]
            and state["passthrough"]
            and state["notification"]
            and state["notification_update"]
        )
    return bool(observed and state["valid"])


def avrcp_error(state: dict) -> str | None:
    """Returns the AVRCP failure to report, if any."""
    if state["error"]:
        return state["error"]
    if not state["done"]:
        return "the AVRCP session did not complete"
    return None


def publish_avrcp_result(result: Result, state: dict, role: str) -> None:
    """Writes the AVRCP fields the Rust harness asserts on."""
    for field in AVRCP_FIELDS:
        result.set(f"avrcp_{field}", state[field])
    result.set("avrcp_valid", avrcp_valid(state, role))
    result.set("events", ",".join(state["events"]))


def run_avrcp(peer_device, args, result: Result):
    """Runs a complete AVRCP control session in the role selected by ``--role``.

    ``--role avrcp-target`` answers a Rust Controller's SDP discovery, AVCTP
    connection, capability and metadata queries, passthrough operations, and
    absolute-volume changes. ``--role avrcp-controller`` drives a Rust Target
    through the same command set and registers a volume notification before
    changing the volume, so both notification directions are exercised.

    Bumble has no browsing-channel implementation, so this peer covers the
    control channel only.
    """
    is_target = args.role == "avrcp-target"
    state = {
        "connected": False,
        "capabilities": False,
        "play_status": False,
        "metadata": False,
        "volume": False,
        "passthrough": False,
        "notification": False,
        "notification_update": False,
        "done": False,
        "valid": True,
        "error": "",
        "events": [],
    }
    done = asyncio.Event()

    def record(name: str) -> None:
        state["events"].append(name)

    def publish() -> None:
        for field in AVRCP_FIELDS:
            result.set(f"avrcp_{field}", state[field])

    if is_target:
        class PeerTargetDelegate(avrcp.Delegate):
            def __init__(self) -> None:
                super().__init__(
                    supported_events=[
                        avrcp.EventId.PLAYBACK_STATUS_CHANGED,
                        avrcp.EventId.TRACK_CHANGED,
                        avrcp.EventId.VOLUME_CHANGED,
                    ]
                )
                self.protocol = None
                self.playback_status = avrcp.PlayStatus.PLAYING
                self.volume = 0x30

            async def get_supported_events(self):
                state["capabilities"] = True
                record("capabilities")
                publish()
                return await super().get_supported_events()

            async def get_supported_company_ids(self):
                state["capabilities"] = True
                publish()
                return await super().get_supported_company_ids()

            async def get_playback_status(self):
                state["play_status"] = True
                record("play-status")
                publish()
                return self.playback_status

            async def on_key_event(self, key, pressed, data) -> None:
                state["passthrough"] = True
                record(f"passthrough:{key.name}:{pressed}")
                publish()

            async def set_absolute_volume(self, volume: int) -> None:
                self.volume = volume
                state["volume"] = True
                record(f"volume:{volume}")
                listeners = self.protocol.notification_listeners if self.protocol else {}
                if avrcp.EventId.VOLUME_CHANGED in listeners:
                    state["notification"] = True
                    state["notification_update"] = True
                    record("notification-update")
                    self.protocol.notify_volume_changed(volume)
                publish()

        delegate = PeerTargetDelegate()
        protocol = avrcp.Protocol(delegate)
        delegate.protocol = protocol
        protocol.listen(peer_device)

        def on_start() -> None:
            state["connected"] = True
            record("connected")
            publish()

        def on_stop() -> None:
            record("disconnected")
            publish()
            state["done"] = True
            done.set()

        protocol.on(protocol.EVENT_START, on_start)
        protocol.on(protocol.EVENT_STOP, on_stop)

        async def run_target() -> None:
            try:
                await asyncio.wait_for(done.wait(), timeout=args.duration)
            except Exception as error:  # noqa: BLE001 - the test needs the exact failure
                state["valid"] = False
                state["error"] = f"{type(error).__name__}: {error}"
                state["done"] = True
                done.set()

        return state, asyncio.create_task(run_target())

    protocol = avrcp.Protocol()
    connection_holder = {"connection": None}

    def on_connection(connection) -> None:
        connection_holder["connection"] = connection

    peer_device.on(peer_device.EVENT_CONNECTION, on_connection)

    async def run_controller() -> None:
        try:
            deadline = time.monotonic() + args.duration
            while connection_holder["connection"] is None:
                if time.monotonic() >= deadline:
                    raise RuntimeError("the Rust target never connected")
                await asyncio.sleep(0.01)
            connection = connection_holder["connection"]

            await protocol.connect(connection)
            state["connected"] = True
            record("connected")
            publish()

            events = await protocol.get_supported_events()
            state["capabilities"] = bool(events)
            record("capabilities")
            publish()
            await protocol.get_supported_company_ids()

            play = await protocol.get_play_status()
            state["play_status"] = play.play_status == avrcp.PlayStatus.PLAYING
            record("play-status")
            publish()

            attributes = await protocol.get_element_attributes(
                0,
                [
                    avrcp.MediaAttributeId.TITLE,
                    avrcp.MediaAttributeId.ARTIST_NAME,
                ],
            )
            state["metadata"] = any(
                attribute.attribute_value == "Title" for attribute in attributes
            )
            record("metadata")
            publish()

            await protocol.send_key_event(
                avc.PassThroughFrame.OperationId.PLAY, True
            )
            await protocol.send_key_event(
                avc.PassThroughFrame.OperationId.PLAY, False
            )
            state["passthrough"] = True
            record("passthrough")
            publish()

            monitor = protocol.monitor_volume()
            await anext(monitor)
            state["notification"] = True
            record("notification")
            publish()

            await protocol.send_avrcp_command(
                avc.CommandFrame.CommandType.CONTROL,
                avrcp.SetAbsoluteVolumeCommand(0x20),
            )
            state["volume"] = True
            record("volume")
            publish()

            changed = await anext(monitor)
            state["notification_update"] = changed == 0x20
            record("notification-update")
            publish()

            if protocol.avctp_protocol is not None:
                await protocol.avctp_protocol.l2cap_channel.disconnect()
            record("disconnected")
        except Exception as error:  # noqa: BLE001 - the test needs the exact failure
            state["valid"] = False
            state["error"] = f"{type(error).__name__}: {error}"
        finally:
            state["done"] = True
            publish()
            done.set()

    return state, asyncio.create_task(run_controller())
