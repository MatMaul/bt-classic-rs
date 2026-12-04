"""Pure-Python Bumble interoperability peer.

The package is split by concern: constants and media fixtures, SBC/AAC
capabilities, SDP records, and one module per profile or combined role.

The AVDTP compatibility shim must be installed before any protocol instance is
created, so the package installs it on import.
"""

from .workarounds import install_avdtp_start_packet_order_workaround

install_avdtp_start_packet_order_workaround()
