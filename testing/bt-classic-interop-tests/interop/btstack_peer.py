#!/usr/bin/env python3
"""Virtual HCI link and supervisor for the BTstack interoperability peer.

The implementation lives in the `peers/btstack/` package; this file stays as
the process entry point the Rust harness and CI invoke.

This is test infrastructure, not a product.
"""

import sys

from peers.btstack.supervisor import main

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
