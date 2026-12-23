"""Shared helpers for the live interoperability peer supervisors.

The Bumble controller used by the peers is a virtual BR/EDR controller. Bumble
only implements the LE-oriented HCI command set, so both BTstack and Zephyr
send commands during BR/EDR initialization that a real controller would
accept. This module emulates those commands once so every supervisor sees the
same controller behavior.

This is test infrastructure, not a product.
"""

import argparse
import asyncio
import ctypes
import logging
import os
import pty
import signal
import struct
import subprocess
import sys
import time
import traceback
from pathlib import Path

from bumble import hci, lmp
from bumble.controller import Controller
from bumble.link import LocalLink
from bumble.transport import open_transport
from bumble.transport.common import PacketParser

# Build outputs (`.btstack-build`, `.zephyr-build`) and the thin entry scripts
# live in this directory, which is also the import root for `peers/`.
INTEROP_ROOT = Path(__file__).resolve().parent

# A realistic BR/EDR feature set. Bumble's default mask advertises
# ``BR_EDR_NOT_SUPPORTED``, which makes a BR/EDR-only host such as Zephyr abort
# initialization with ``-EIO``. The bits below are the page-0 features a
# Bluetooth 2.1 + EDR controller reports; LE support is kept because Bumble is
# also an LE controller.
CLASSIC_LMP_FEATURES = (
    hci.LmpFeatureMask.LMP_3_SLOT_PACKETS
    | hci.LmpFeatureMask.LMP_5_SLOT_PACKETS
    | hci.LmpFeatureMask.ENCRYPTION
    | hci.LmpFeatureMask.SLOT_OFFSET
    | hci.LmpFeatureMask.TIMING_ACCURACY
    | hci.LmpFeatureMask.ROLE_SWITCH
    | hci.LmpFeatureMask.HOLD_MODE
    | hci.LmpFeatureMask.SNIFF_MODE
    | hci.LmpFeatureMask.POWER_CONTROL_REQUESTS
    | hci.LmpFeatureMask.CHANNEL_QUALITY_DRIVEN_DATA_RATE_CQDDR
    | hci.LmpFeatureMask.SCO_LINK
    | hci.LmpFeatureMask.HV2_PACKETS
    | hci.LmpFeatureMask.HV3_PACKETS
    | hci.LmpFeatureMask.U_LAW_LOG_SYNCHRONOUS_DATA
    | hci.LmpFeatureMask.A_LAW_LOG_SYNCHRONOUS_DATA
    | hci.LmpFeatureMask.CVSD_SYNCHRONOUS_DATA
    | hci.LmpFeatureMask.PAGING_PARAMETER_NEGOTIATION
    | hci.LmpFeatureMask.POWER_CONTROL
    | hci.LmpFeatureMask.TRANSPARENT_SYNCHRONOUS_DATA
    | hci.LmpFeatureMask.BROADCAST_ENCRYPTION
    | hci.LmpFeatureMask.ENHANCED_DATA_RATE_ACL_2_MBPS_MODE
    | hci.LmpFeatureMask.ENHANCED_DATA_RATE_ACL_3_MBPS_MODE
    | hci.LmpFeatureMask.ENHANCED_INQUIRY_SCAN
    | hci.LmpFeatureMask.INTERLACED_INQUIRY_SCAN
    | hci.LmpFeatureMask.INTERLACED_PAGE_SCAN
    | hci.LmpFeatureMask.RSSI_WITH_INQUIRY_RESULTS
    | hci.LmpFeatureMask.EXTENDED_SCO_LINK_EV3_PACKETS
    | hci.LmpFeatureMask.EV4_PACKETS
    | hci.LmpFeatureMask.EV5_PACKETS
    | hci.LmpFeatureMask.AFH_CAPABLE_PERIPHERAL
    | hci.LmpFeatureMask.AFH_CLASSIFICATION_PERIPHERAL
    | hci.LmpFeatureMask.LE_SUPPORTED_CONTROLLER
    | hci.LmpFeatureMask.AFH_CAPABLE_CENTRAL
    | hci.LmpFeatureMask.AFH_CLASSIFICATION_CENTRAL
    | hci.LmpFeatureMask.EXTENDED_INQUIRY_RESPONSE
    | hci.LmpFeatureMask.SECURE_SIMPLE_PAIRING_CONTROLLER_SUPPORT
    | hci.LmpFeatureMask.EXTENDED_FEATURES
)


def classic_controller_class(
    *, v2_encryption_change: bool = False, name_delay_ms: int = 0
) -> type[Controller]:
    """Returns a controller that accepts BR/EDR baseband configuration commands.

    The generic Bumble controller rejects commands that both hosts are
    entitled to send during initialization with ``UNKNOWN_HCI_COMMAND_ERROR``.
    A real controller supports them, so emulate the ones BTstack,
    ``bt-classic-core``, and Zephyr send here.

    ``v2_encryption_change`` selects the Encryption Change v2 event. Zephyr's
    BR/EDR host only understands the legacy event, while Bumble's key-size
    reporting relies on the v2 variant.

    ``name_delay_ms`` postpones the LMP Name Response to a remote name
    request. The default of zero keeps the immediate response every other
    scenario relies on; a nonzero value gives a test time to cancel the
    request before the response arrives.
    """

    class ClassicController(Controller):
        lmp_features = CLASSIC_LMP_FEATURES
        # A2DP media needs payloads larger than Bumble's LE defaults. The value
        # still leaves room for a full 672-byte media packet after L2CAP/ACL
        # headers.
        acl_data_packet_length = 1021
        total_num_acl_data_packets = 10
        le_acl_data_packet_length = 1021
        total_num_le_acl_data_packets = 10

        page_timeout = 0x2000
        connection_accept_timeout = 0x1FA0
        secure_connections_host_support = 0
        inquiry_mode = 0
        default_link_policy_settings = 0
        advertise_ssp = True
        # HSP Audio Gateway and Headset roles need the controller to advertise
        # synchronous buffers. Bumble reports zero by default, which makes a
        # sans-IO host believe it can never submit an SCO packet.
        synchronous_data_packet_length = 60
        total_num_synchronous_data_packets = 8
        # Delay before answering an LMP Name Request, in milliseconds.
        remote_name_delay_ms = name_delay_ms

        def __init__(self, *args, **kwargs) -> None:
            super().__init__(*args, **kwargs)
            # Remote name requests the host cancelled, keyed by peer address
            # bytes. A late LMP Name Response is still reported, but with
            # Unknown Connection Identifier (Vol 4 Part E §7.1.20).
            self.cancelled_remote_names: set[bytes] = set()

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

        def on_hci_write_simple_pairing_mode_command(
            self, command: hci.HCI_Write_Simple_Pairing_Mode_Command
        ) -> hci.HCI_StatusReturnParameters:
            """Accepts SSP mode without advertising host SSP when disabled.

            Bumble's default handler sets the page-1 host SSP feature bit. A
            BR/EDR host such as Zephyr then requires encryption for profiles
            whose L2CAP servers ask for ``BT_SECURITY_L2``. Plain harness
            scenarios are deliberately unpaired, so keep the bit clear there.
            """
            if self.advertise_ssp:
                if command.simple_pairing_mode:
                    self.lmp_features |= (
                        hci.LmpFeatureMask.SECURE_SIMPLE_PAIRING_HOST_SUPPORT
                    )
                else:
                    self.lmp_features &= ~(
                        hci.LmpFeatureMask.SECURE_SIMPLE_PAIRING_HOST_SUPPORT
                    )
            return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

        def on_hci_write_secure_connections_host_support_command(
            self, command: hci.HCI_Write_Secure_Connections_Host_Support_Command
        ) -> hci.HCI_StatusReturnParameters:
            self.secure_connections_host_support = (
                command.secure_connections_host_support
            )
            return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

        def on_hci_write_inquiry_mode_command(
            self, command: hci.HCI_Write_Inquiry_Mode_Command
        ) -> hci.HCI_StatusReturnParameters:
            self.inquiry_mode = command.inquiry_mode
            return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

        def on_hci_write_default_link_policy_settings_command(
            self, command: hci.HCI_Write_Default_Link_Policy_Settings_Command
        ) -> hci.HCI_StatusReturnParameters:
            self.default_link_policy_settings = command.default_link_policy_settings
            return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

        def on_hci_write_inquiry_scan_activity_command(
            self, command: hci.HCI_Write_Inquiry_Scan_Activity_Command
        ) -> hci.HCI_StatusReturnParameters:
            return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

        def on_hci_write_inquiry_scan_type_command(
            self, command: hci.HCI_Write_Inquiry_Scan_Type_Command
        ) -> hci.HCI_StatusReturnParameters:
            return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

        def on_hci_write_page_scan_activity_command(
            self, command: hci.HCI_Write_Page_Scan_Activity_Command
        ) -> hci.HCI_StatusReturnParameters:
            return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

        def on_hci_write_page_scan_type_command(
            self, command: hci.HCI_Write_Page_Scan_Type_Command
        ) -> hci.HCI_StatusReturnParameters:
            return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

        def on_hci_command(self, command: hci.HCI_Command):
            """Answers BR/EDR commands that Bumble has no packet class for.

            ``HCI_Command.from_bytes`` falls back to a generic packet for these
            opcodes, so the normal ``on_hci_<name>_command`` dispatch cannot
            reach them.
            """
            if command.op_code == hci.HCI_SETUP_SYNCHRONOUS_CONNECTION_COMMAND:
                return self._on_setup_synchronous_connection(command)
            if command.op_code == hci.HCI_HOST_NUMBER_OF_COMPLETED_PACKETS_COMMAND:
                # Asynchronous, no Command Complete is expected.
                return None
            if command.op_code == hci.HCI_READ_DEFAULT_LINK_POLICY_SETTINGS_COMMAND:
                parameters = hci.HCI_GenericStatusReturnParameters(
                    status=hci.HCI_ErrorCode.SUCCESS,
                    data=self.default_link_policy_settings.to_bytes(2, "little"),
                )
            elif command.op_code == hci.HCI_WRITE_CURRENT_IAC_LAP_COMMAND:
                parameters = hci.HCI_GenericStatusReturnParameters(
                    status=hci.HCI_ErrorCode.SUCCESS, data=b""
                )
            elif command.op_code == hci.HCI_REMOTE_NAME_REQUEST_CANCEL_COMMAND:
                # Bumble has no packet class for this opcode, so the base
                # dispatch cannot complete it. A real controller acknowledges
                # the cancel; without the reply the host keeps the command slot
                # occupied until its own timeout. Remember the cancelled peer
                # so a racing LMP Name Response is reported as cancelled.
                self.cancelled_remote_names.add(bytes(command.parameters[:6]))
                parameters = hci.HCI_StatusReturnParameters(
                    status=hci.HCI_ErrorCode.SUCCESS
                )
            else:
                return super().on_hci_command(command)

            self.send_hci_packet(
                hci.HCI_Command_Complete_Event(
                    num_hci_command_packets=1,
                    command_opcode=command.op_code,
                    return_parameters=parameters,
                )
            )
            return None

        def on_classic_remote_name_response(
            self,
            peer_address: hci.Address,
            name_offset: int,
            name_length: int,
            name_fregment: bytes,
        ) -> None:
            if peer_address.address_bytes in self.cancelled_remote_names:
                self.cancelled_remote_names.discard(peer_address.address_bytes)
                self.send_hci_packet(
                    hci.HCI_Remote_Name_Request_Complete_Event(
                        status=hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR,
                        bd_addr=peer_address,
                        remote_name=b"",
                    )
                )
                return
            super().on_classic_remote_name_response(
                peer_address, name_offset, name_length, name_fregment
            )

        def on_classic_remote_name_request(
            self, peer_address: hci.Address, name_offset: int
        ) -> None:
            """Answers an LMP Name Request with this controller's local name.

            Bumble's default answers immediately. The delayed path lets a test
            cancel the request before the response is delivered.
            """
            response = lmp.LmpNameRes(
                name_offset=name_offset,
                name_length=len(self.local_name),
                name_fregment=self.local_name.encode("utf-8"),
            )
            if self.remote_name_delay_ms:
                asyncio.get_running_loop().call_later(
                    self.remote_name_delay_ms / 1000,
                    self.send_lmp_packet,
                    peer_address,
                    response,
                )
            else:
                self.send_lmp_packet(peer_address, response)

        def on_hci_read_buffer_size_command(
            self, _command: hci.HCI_Read_Buffer_Size_Command
        ) -> hci.HCI_Read_Buffer_Size_ReturnParameters:
            return hci.HCI_Read_Buffer_Size_ReturnParameters(
                status=hci.HCI_ErrorCode.SUCCESS,
                hc_acl_data_packet_length=self.acl_data_packet_length,
                hc_synchronous_data_packet_length=self.synchronous_data_packet_length,
                hc_total_num_acl_data_packets=self.total_num_acl_data_packets,
                hc_total_num_synchronous_data_packets=self.total_num_synchronous_data_packets,
            )

        def _on_setup_synchronous_connection(self, command: hci.HCI_Command) -> None:
            """Emulates the legacy Setup Synchronous Connection command.

            Bumble only implements the enhanced eSCO variant. BTstack and
            Zephyr use the legacy SCO command, so map it onto an LMP SCO link
            request and report the resulting link normally. A transparent air
            coding format means the host runs a wideband codec such as mSBC,
            which needs an eSCO link, so map that case onto LMP eSCO instead.
            """
            if len(command.parameters) < 2:
                self._send_hci_command_status(
                    hci.HCI_ErrorCode.INVALID_COMMAND_PARAMETERS_ERROR,
                    command.op_code,
                )
                return None
            handle = struct.unpack_from('<H', command.parameters, 0)[0]
            connection = self.find_classic_connection_by_handle(handle)
            if connection is None:
                self._send_hci_command_status(
                    hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR,
                    command.op_code,
                )
                return None

            # bytes 12..14 are the voice setting. The air coding format
            # (bits 1:0) equal to 0b11 means transparent data; some peers
            # instead set the reserved input coding (bits 9:8), so accept
            # either. BTstack uses 0x0043, which sets the air coding bits.
            voice_setting = (
                struct.unpack_from('<H', command.parameters, 12)[0]
                if len(command.parameters) >= 14
                else 0
            )
            transparent = (
                ((voice_setting >> 8) & 0x03) == 0x03
                or (voice_setting & 0x03) == 0x03
            )

            self._send_hci_command_status(
                hci.HCI_COMMAND_STATUS_PENDING, command.op_code
            )
            if transparent:
                request = lmp.LmpEscoLinkReq(
                    esco_handle=0,
                    esco_lt_addr=0,
                    timing_control_flags=0,
                    d_esco=0,
                    t_esco=0,
                    w_esco=0,
                    esco_packet_type_c_to_p=0,
                    esco_packet_type_p_to_c=0,
                    packet_length_c_to_p=0,
                    packet_length_p_to_c=0,
                    air_mode=0,
                    negotiation_state=0,
                )
                link_type = hci.HCI_Connection_Complete_Event.LinkType.ESCO
            else:
                request = lmp.LmpScoLinkReq(
                    sco_handle=0,
                    timing_control_flags=0,
                    d_sco=0,
                    t_sco=0,
                    sco_packet=0,
                    air_mode=0,
                )
                link_type = hci.HCI_Connection_Complete_Event.LinkType.SCO

            future = self.send_lmp_packet(connection.peer_address, request)

            def on_response(response: asyncio.Future[int]) -> None:
                self.on_classic_sco_connection_complete(
                    connection.peer_address,
                    response.result(),
                    link_type,
                )

            future.add_done_callback(on_response)
            return None

        def on_hci_accept_synchronous_connection_request_command(
            self, command: hci.HCI_Accept_Synchronous_Connection_Request_Command
        ) -> None:
            """Accepts an incoming legacy SCO or enhanced eSCO link request."""
            connection = self.classic_connections.get(command.bd_addr)
            if connection is None:
                self._send_hci_command_status(
                    hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR,
                    command.op_code,
                )
                return None

            self._send_hci_command_status(
                hci.HCI_COMMAND_STATUS_PENDING, command.op_code
            )
            sco_link = self.sco_links.get(command.bd_addr)
            link_type = (
                sco_link.link_type
                if sco_link is not None
                else hci.HCI_Connection_Complete_Event.LinkType.SCO
            )
            if link_type == hci.HCI_Connection_Complete_Event.LinkType.ESCO:
                self.send_lmp_packet(
                    command.bd_addr,
                    lmp.LmpAcceptedExt(lmp.Opcode.LMP_ESCO_LINK_REQ),
                )
            else:
                self.send_lmp_packet(
                    command.bd_addr,
                    lmp.LmpAccepted(response_opcode=lmp.Opcode.LMP_SCO_LINK_REQ),
                )
            self.on_classic_sco_connection_complete(
                command.bd_addr, hci.HCI_ErrorCode.SUCCESS, link_type
            )
            return None

        def on_hci_packet(self, packet: hci.HCI_Packet) -> None:
            if isinstance(packet, hci.HCI_SynchronousDataPacket):
                self._route_synchronous_data(packet)
                return
            super().on_hci_packet(packet)

        def _route_synchronous_data(
            self, packet: hci.HCI_SynchronousDataPacket
        ) -> None:
            """Forwards an HCI SCO packet to the peer controller's host."""
            if self.link is None:
                return
            if self.find_classic_sco_link_by_handle(packet.connection_handle) is None:
                return
            for controller in self.link.controllers:
                if controller is self:
                    continue
                peer_link = controller.sco_links.get(self.public_address)
                if peer_link is None:
                    continue
                controller.send_hci_packet(
                    hci.HCI_SynchronousDataPacket(
                        connection_handle=peer_link.handle,
                        packet_status=packet.packet_status,
                        data_total_length=len(packet.data),
                        data=packet.data,
                    )
                )


        def on_hci_read_encryption_key_size_command(
            self, command: hci.HCI_Read_Encryption_Key_Size_Command
        ) -> hci.HCI_Read_Encryption_Key_Size_ReturnParameters:
            connection = self.find_classic_connection_by_handle(
                command.connection_handle
            )
            if connection is None:
                return hci.HCI_Read_Encryption_Key_Size_ReturnParameters(
                    status=hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR,
                    connection_handle=command.connection_handle,
                    key_size=0,
                )
            return hci.HCI_Read_Encryption_Key_Size_ReturnParameters(
                status=hci.HCI_ErrorCode.SUCCESS,
                connection_handle=command.connection_handle,
                key_size=16,
            )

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

            def event(handle):
                if v2_encryption_change:
                    # Bumble reports the key size from the v2 event.
                    return hci.HCI_Encryption_Change_V2_Event(
                        status=status,
                        connection_handle=handle,
                        encryption_enabled=encryption_enabled,
                        encryption_key_size=16 if enabled and success else 0,
                    )
                # Zephyr's BR/EDR host handles the legacy event but not v2,
                # while both the Rust stack and BTstack accept it.
                return hci.HCI_Encryption_Change_Event(
                    status=status,
                    connection_handle=handle,
                    encryption_enabled=encryption_enabled,
                )

            self.send_hci_packet(event(connection.handle))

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
                controller.send_hci_packet(event(peer_connection.handle))

    return ClassicController


# -----------------------------------------------------------------------------
# H4 <-> PTY bridge (used by the BTstack POSIX transport)
# -----------------------------------------------------------------------------
class ControllerSink:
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
        controller.set_packet_sink(ControllerSink(self))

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
                print(f"PTY write failed: {error}", file=sys.stderr)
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
            print(f"PTY read failed: {error}", file=sys.stderr)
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
# Result and process helpers
# -----------------------------------------------------------------------------
class Result:
    """Accumulates `key=value` result lines and writes them atomically."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.fields: dict[str, str] = {}

    def set(self, key: str, value) -> None:
        if isinstance(value, bool):
            value = "true" if value else "false"
        self.fields[key] = str(value)
        self.flush()

    def flush(self) -> None:
        write_result(self.path, self.fields)


def write_result(path: str, fields: dict[str, str]) -> None:
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as output:
        for key, value in fields.items():
            output.write(f"{key}={value}\n")
    os.replace(temporary, path)


def write_marker(path: str) -> None:
    with open(path, "w", encoding="utf-8") as marker:
        marker.write("ready\n")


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


async def wait_for_path(
    path: str, timeout: float, child: subprocess.Popen | None = None
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return
        if child is not None and child.poll() is not None:
            raise RuntimeError(
                f"peer exited with status {child.returncode} before {path}"
            )
        await asyncio.sleep(0.01)
    raise TimeoutError(f"timed out waiting for {path}")


def binary_from_env(variable: str, default: Path) -> Path:
    configured = os.environ.get(variable)
    return Path(configured) if configured else default


def die_with_parent() -> None:
    """Asks Linux to kill a child if this supervisor dies."""
    if not sys.platform.startswith("linux"):
        return
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        # PR_SET_PDEATHSIG = 1
        libc.prctl(1, signal.SIGKILL)
    except Exception:  # noqa: BLE001 - a missing prctl must not break the peer
        pass


def terminate_process(child: subprocess.Popen, timeout: float = 5.0) -> None:
    """Terminates a child, killing it if it ignores SIGTERM."""
    if child.poll() is not None:
        return
    child.terminate()
    try:
        child.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()


def raise_task_exception(tasks) -> None:
    """Re-raises the first exception reported by a finished task."""
    for task in tasks:
        if task.done() and not task.cancelled():
            exception = task.exception()
            if exception is not None:
                raise exception


async def wait_until(
    condition,
    timeout: float,
    *,
    tasks=(),
    transport=None,
) -> bool:
    """Polls ``condition`` until it holds, a task fails, or the link closes.

    Returns ``True`` when the condition was met and ``False`` on timeout or
    when the Rust host disconnected first.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        raise_task_exception(tasks)
        if condition():
            return True
        if transport is not None and transport.source.terminated.done():
            return False
        await asyncio.sleep(0.01)
    raise_task_exception(tasks)
    return False


def open_pty_bridge(controller: Controller) -> tuple[int, int, PtyBridge]:
    """Opens a PTY and bridges its master to a controller.

    Returns ``(master_fd, slave_fd, bridge)``. The caller closes ``slave_fd``
    once the child has opened its own copy.
    """
    master_fd, slave_fd = pty.openpty()
    os.set_blocking(master_fd, False)
    bridge = PtyBridge(master_fd, controller)
    return master_fd, slave_fd, bridge


# -----------------------------------------------------------------------------
# Supervisor boilerplate
# -----------------------------------------------------------------------------
def add_common_arguments(parser: argparse.ArgumentParser) -> None:
    """Adds the arguments every peer supervisor accepts."""
    parser.add_argument("--socket", required=True)
    parser.add_argument("--ready", required=True)
    parser.add_argument("--rust-ready", required=True)
    parser.add_argument("--result", required=True)
    parser.add_argument("--rust-address", required=True)
    parser.add_argument("--peer-address", required=True)
    parser.add_argument("--packets", type=int, default=50)
    parser.add_argument("--duration", type=float, default=20.0)
    parser.add_argument("--encrypt", action="store_true")
    parser.add_argument(
        "--wideband",
        action="store_true",
        help="Offer mSBC in addition to CVSD (HFP only)",
    )
    parser.add_argument(
        "--acl-mtu",
        type=int,
        default=None,
        help="Limit the ACL payload both controllers advertise (HCI layer)",
    )


def apply_common_controller_options(controllers, args) -> None:
    """Applies transport-level knobs shared by every supervisor."""
    if getattr(args, "acl_mtu", None):
        for controller in controllers:
            controller.acl_data_packet_length = args.acl_mtu


def create_controller_pair(
    args, peer_name: str, *, v2_encryption_change: bool = False
) -> tuple[LocalLink, Controller, Controller]:
    """Creates the two virtual controllers joined by a `LocalLink`.

    Returns ``(link, rust_controller, peer_controller)``.
    """
    link = LocalLink()
    controller_class = classic_controller_class(
        v2_encryption_change=v2_encryption_change,
        name_delay_ms=getattr(args, "name_delay_ms", 0),
    )
    rust_controller = controller_class(
        "rust-controller", link=link, public_address=args.rust_address
    )
    peer_controller = controller_class(
        peer_name, link=link, public_address=args.peer_address
    )
    apply_common_controller_options((rust_controller, peer_controller), args)
    return link, rust_controller, peer_controller


async def open_rust_hci(args, rust_controller: Controller):
    """Serves the Rust host's H4 socket and connects it to its controller."""
    transport = await open_transport(f"unix-server:{args.socket}")
    transport.source.set_packet_sink(rust_controller)
    rust_controller.set_packet_sink(transport.sink)
    return transport


def run_supervisor(entry, args, loglevel_env: str) -> int:
    """Runs a peer's async entry point with the shared signal/error handling.

    ``entry`` receives the parsed arguments and returns a process exit status.
    Any escaping exception is logged and reported through the result file so
    the Rust side always sees a diagnostic.
    """
    logging.basicConfig(
        level=os.environ.get(loglevel_env, "WARNING").upper(),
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
        return loop.run_until_complete(entry(args))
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
