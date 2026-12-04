#!/usr/bin/env python3
"""Bumble peer for the bt-classic-rs A2DP interoperability tests.

This script runs one independent Bumble device and exposes its controller as a
raw H4 transport over a Unix socket. The Rust test process connects that socket
and drives `bt-classic-core` against the Bumble controller.

The peer can act as an A2DP sink (the Rust side is a source), an A2DP
source (the Rust side is a sink), an RFCOMM server or client, an HFP Audio
Gateway or Hands-Free unit, an AVRCP target or controller, or an A2DP sink
combined with an HFP Hands-Free unit (`a2dp-hf`) or Audio Gateway (`a2dp-ag`),
or an A2DP source combined with an Audio Gateway (`a2dp-source-ag`) for the
profile-switch tests. It validates RTP framing semantically
and records protocol events in a `key=value` result file.

The implementation lives in the `peers/bumble/` package; this file stays as the
process entry point the Rust harness and CI invoke.

This is test infrastructure, not a product. Bumble is pinned by
`testing/bt-classic-interop-tests/scripts/install-interop-bumble.sh` because its API is still evolving.
"""

import sys

from peers.bumble.supervisor import main

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
