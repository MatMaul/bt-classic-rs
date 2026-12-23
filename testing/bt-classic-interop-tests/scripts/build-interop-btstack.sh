#!/usr/bin/env sh

# Build the BlueKitchen BTstack peer used by the live interoperability tests.
#
# This clones a pinned BTstack commit into an ignored source directory and
# compiles a small classic-only A2DP source/sink peer. It does not run the
# tests. To run them against this build:
#
#   BT_INTEROP_PYTHON=testing/bt-classic-interop-tests/interop/.interop-venv/bin/python \
#   BT_INTEROP_BTSTACK_PEER=testing/bt-classic-interop-tests/interop/btstack_peer.py \
#       cargo test -p bt-classic-interop-tests --test interop_btstack -- --ignored
#
# The peer binary defaults to
# testing/bt-classic-interop-tests/interop/.btstack-build/btstack_peer. The Python
# bridge reuses the Bumble virtual controllers installed by
# install-interop-bumble.sh; BTstack itself is the peer host under test. Set
# BT_INTEROP_BTSTACK_BINARY when running the tests to use a different path.
#
# No root, hardware, or /dev/vhci is required.
#
# Environment:
#   BTSTACK_REPO    BTstack checkout to use
#                   (default: testing/bt-classic-interop-tests/interop/.btstack-src)
#   BTSTACK_COMMIT  Commit to check out when cloning (default: pinned below)
#   BTSTACK_BUILD   Build output directory
#                   (default: testing/bt-classic-interop-tests/interop/.btstack-build)
#   CC              C compiler (default: cc)
#   CFLAGS          Extra compiler flags

set -eu

BTSTACK_COMMIT_DEFAULT=80847419689c627717684551d3dde0e8c47299cf

TESTS_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
INTEROP="$TESTS_DIR/interop"
BTSTACK_SHIM="$INTEROP/btstack"

BTSTACK_REPO="${BTSTACK_REPO:-$INTEROP/.btstack-src}"
BTSTACK_COMMIT="${BTSTACK_COMMIT:-$BTSTACK_COMMIT_DEFAULT}"
BTSTACK_BUILD="${BTSTACK_BUILD:-$INTEROP/.btstack-build}"
CC="${CC:-cc}"

if [ ! -d "$BTSTACK_REPO/.git" ]; then
    mkdir -p "$(dirname -- "$BTSTACK_REPO")"
    git clone https://github.com/bluekitchen/btstack.git "$BTSTACK_REPO"
fi

CURRENT_COMMIT=$(git -C "$BTSTACK_REPO" rev-parse HEAD 2>/dev/null || true)
if [ "$CURRENT_COMMIT" != "$BTSTACK_COMMIT" ]; then
    git -C "$BTSTACK_REPO" fetch --depth 1 origin "$BTSTACK_COMMIT"
    git -C "$BTSTACK_REPO" checkout --detach "$BTSTACK_COMMIT"
fi

mkdir -p "$BTSTACK_BUILD/obj"

BASE_CFLAGS="-std=gnu11 -O2 -g -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare"
BASE_CFLAGS="$BASE_CFLAGS -I$BTSTACK_SHIM"
BASE_CFLAGS="$BASE_CFLAGS -I$BTSTACK_REPO/src"
BASE_CFLAGS="$BASE_CFLAGS -I$BTSTACK_REPO/platform/posix"
BASE_CFLAGS="$BASE_CFLAGS -I$BTSTACK_REPO/3rd-party/bluedroid/encoder/include"
BASE_CFLAGS="$BASE_CFLAGS -I$BTSTACK_REPO/3rd-party/bluedroid/decoder/include"
BASE_CFLAGS="$BASE_CFLAGS -I$BTSTACK_REPO/3rd-party/rijndael"
BASE_CFLAGS="$BASE_CFLAGS -I$BTSTACK_REPO/3rd-party/md5"
BASE_CFLAGS="$BASE_CFLAGS -I$BTSTACK_REPO/3rd-party/yxml"

OBJECTS=""

compile() {
    for source in "$@"; do
        object="$BTSTACK_BUILD/obj/$(printf '%s' "$source" | tr '/.' '__').o"
        if [ ! -f "$object" ] || [ "$source" -nt "$object" ] ||
           [ "$BTSTACK_SHIM/btstack_config.h" -nt "$object" ] ||
           [ "$BTSTACK_SHIM/peer.h" -nt "$object" ] ||
           [ "$BTSTACK_SHIM/peer_result.h" -nt "$object" ]; then
            $CC $BASE_CFLAGS ${CFLAGS:-} -c "$source" -o "$object"
        fi
        OBJECTS="$OBJECTS $object"
    done
}

# Core stack. LE, LC3, and the BLE crypto helper are not part of this build.
for source in "$BTSTACK_REPO"/src/*.c; do
    case "$source" in
        *btstack_lc3*) continue ;;
        *btstack_crypto.c) continue ;;
    esac
    compile "$source"
done
compile "$BTSTACK_REPO"/src/classic/*.c

# POSIX port pieces used by H4/UART, the run loop, logging, and optional TLV.
compile "$BTSTACK_REPO"/platform/posix/btstack_run_loop_posix.c
compile "$BTSTACK_REPO"/platform/posix/btstack_signal.c
compile "$BTSTACK_REPO"/platform/posix/btstack_uart_posix.c
compile "$BTSTACK_REPO"/platform/posix/btstack_tlv_posix.c
compile "$BTSTACK_REPO"/platform/posix/hci_dump_posix_fs.c

# SBC codec and the small helpers needed by the classic stack.
compile "$BTSTACK_REPO"/3rd-party/bluedroid/encoder/srce/*.c
compile "$BTSTACK_REPO"/3rd-party/bluedroid/decoder/srce/*.c
compile "$BTSTACK_REPO"/3rd-party/md5/md5.c
compile "$BTSTACK_REPO"/3rd-party/rijndael/rijndael.c
compile "$BTSTACK_REPO"/3rd-party/yxml/yxml.c

compile "$BTSTACK_SHIM/btstack_peer.c" \
    "$BTSTACK_SHIM/peer_result.c" \
    "$BTSTACK_SHIM/peer_hid.c" \
    "$BTSTACK_SHIM/peer_pbap.c" \
    "$BTSTACK_SHIM/peer_avrcp.c"

$CC -o "$BTSTACK_BUILD/btstack_peer" $OBJECTS -lm -lpthread

echo "BTstack peer built at $BTSTACK_BUILD/btstack_peer"
