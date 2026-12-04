"""Peer-specific supervisors and profile drivers for the interop tests.

Each interop target owns one subpackage here. The thin ``*_peer.py`` scripts in
the parent directory stay as the process entry points the Rust harness and CI
invoke, and re-export the matching subpackage's ``main``.
"""
