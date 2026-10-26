# Out-of-tree Zephyr application used by the live interoperability tests.
#
# Build with testing/bt-classic-interop-tests/scripts/build-interop-zephyr.sh. The application
# is test infrastructure, not a product example.

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(zephyr_peer)

# The HSP peer uses the same internal SCO channel API as the in-tree HFP
# profiles. The header has no dependencies beyond the public Bluetooth headers.
zephyr_include_directories(${ZEPHYR_BASE}/subsys/bluetooth/host/classic)

target_sources(app PRIVATE src/main.c)
