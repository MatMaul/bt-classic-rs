"""Compatibility shims for the pinned Bumble release."""

from bumble import avdtp


def install_avdtp_start_packet_order_workaround() -> None:
    """Make the pinned Bumble AVDTP implementation use the spec Start layout.

    AVDTP 1.3 section 8.4 lays out a Start packet as
    ``[header][number of signal packets][signal identifier][data]``. The pinned
    Bumble version instead uses ``[header][signal identifier][number of
    packets][data]`` in both its assembler and its sender, which breaks
    fragmented signaling with conforming peers.

    Swap the two middle octets at the Bumble boundary in both directions so the
    peer interoperates without patching the installed package.
    """

    packet_type_start = avdtp.Protocol.PacketType.START_PACKET

    def is_start_packet(pdu: bytes) -> bool:
        return len(pdu) >= 3 and ((pdu[0] >> 2) & 0x03) == packet_type_start

    original_assembler_on_pdu = avdtp.MessageAssembler.on_pdu

    def on_pdu(self, pdu: bytes) -> None:
        if is_start_packet(pdu):
            pdu = bytes([pdu[0], pdu[2], pdu[1]]) + pdu[3:]
        original_assembler_on_pdu(self, pdu)

    original_protocol_init = avdtp.Protocol.__init__

    def protocol_init(self, *args, **kwargs) -> None:
        original_protocol_init(self, *args, **kwargs)
        channel = self.l2cap_channel
        if getattr(channel, "_bt_classic_start_order_workaround", False):
            return
        original_write = channel.write

        def write(pdu: bytes) -> None:
            if is_start_packet(pdu):
                pdu = bytes([pdu[0], pdu[2], pdu[1]]) + pdu[3:]
            original_write(pdu)

        channel.write = write
        channel._bt_classic_start_order_workaround = True

    avdtp.MessageAssembler.on_pdu = on_pdu
    avdtp.Protocol.__init__ = protocol_init
