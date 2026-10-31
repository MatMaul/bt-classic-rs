#!/usr/bin/env sh

# Build the Zephyr peer used by the live interoperability tests.
#
# This checks out a pinned Zephyr revision into an ignored workspace, installs
# Zephyr's Python requirements into a separate ignored venv, and builds the
# out-of-tree peer application for native_sim/native/64 with the host
# toolchain. It does not run the tests. To run them against this build:
#
#   BT_INTEROP_PYTHON="$PWD/testing/bt-classic-interop-tests/interop/.interop-venv/bin/python" \
#   BT_INTEROP_PEER=testing/bt-classic-interop-tests/interop/zephyr_peer.py \
#       cargo test -p bt-classic-interop-tests --test interop_zephyr -- --ignored
#
# No root, kernel module, /dev/vhci, emulator, or hardware is required. Zephyr
# reaches the harness over the rootless BT_USERCHAN Unix-socket transport.
#
# Environment:
#   ZEPHYR_REPO       Upstream Zephyr repository.
#   ZEPHYR_TAG        Release tag cloned by `west init` (default: pinned below).
#                     Set this whenever ZEPHYR_COMMIT is overridden.
#   ZEPHYR_COMMIT     Pinned revision, verified after init (default: pinned below).
#   ZEPHYR_PROJECTS   Manifest projects to check out (default: pinned below).
#                     Only these are cloned; the peer needs no vendor HAL and
#                     no other Zephyr module.
#   ZEPHYR_WORKSPACE  west workspace
#                     (default: testing/bt-classic-interop-tests/interop/.zephyr-src).
#   ZEPHYR_BUILD      Build directory
#                     (default: testing/bt-classic-interop-tests/interop/.zephyr-build).
#   ZEPHYR_VENV       Python venv for west and Zephyr scripts
#                     (default: testing/bt-classic-interop-tests/interop/.zephyr-venv).
#   ZEPHYR_TOOLCHAIN  CMake toolchain variant (default: host).
#   WEST              Existing west executable to use.
#   CCACHE_DISABLE    Set to 1 to avoid ccache's home-directory cache
#                     (default: 1 for reproducibility in sandboxes).
#   ZEPHYR_L2CAP_TX_MTU
#                     Override CONFIG_BT_L2CAP_TX_MTU.
#   ZEPHYR_ACL_RX_SIZE
#                     Override CONFIG_BT_BUF_ACL_RX_SIZE.
#   ZEPHYR_ACL_TX_SIZE
#                     Override CONFIG_BT_BUF_ACL_TX_SIZE.
#
# Zephyr's L2CAP and ACL sizes are compile-time Kconfig values. To exercise a
# peer with different values, point ZEPHYR_BUILD at a separate directory, set
# the variables above, rebuild, and run the suite with
# BT_INTEROP_ZEPHYR_BINARY=<build>/zephyr/zephyr.exe.

set -eu

ZEPHYR_REPO_DEFAULT=https://github.com/zephyrproject-rtos/zephyr
# v4.5.0. `west init --mr` only accepts a branch or tag name (it passes the
# value to `git clone --branch`), so the tag creates the workspace and the SHA
# is the pin it is verified against. Re-pin both deliberately and rerun the
# live suite when updating.
ZEPHYR_TAG_DEFAULT=v4.5.0
ZEPHYR_COMMIT_DEFAULT=41d10b59730406bbab4ca9f1fbbe9e96aafb4966
# The peer builds for native_sim with the host toolchain, so it needs no vendor
# HAL. A2DP selects the SBC codec module, and BT security selects the PSA crypto
# provider from mbedtls, which in turn uses the separate tf-psa-crypto project.
# Checking out the rest of the manifest costs several gigabytes and dominates a
# cold CI run, so update only these projects.
ZEPHYR_PROJECTS_DEFAULT="libsbc mbedtls tf-psa-crypto"

TESTS_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
INTEROP="$TESTS_DIR/interop"

ZEPHYR_REPO="${ZEPHYR_REPO:-$ZEPHYR_REPO_DEFAULT}"
ZEPHYR_TAG="${ZEPHYR_TAG:-$ZEPHYR_TAG_DEFAULT}"
ZEPHYR_COMMIT="${ZEPHYR_COMMIT:-$ZEPHYR_COMMIT_DEFAULT}"
ZEPHYR_PROJECTS="${ZEPHYR_PROJECTS:-$ZEPHYR_PROJECTS_DEFAULT}"
ZEPHYR_WORKSPACE="${ZEPHYR_WORKSPACE:-$INTEROP/.zephyr-src}"
ZEPHYR_BUILD="${ZEPHYR_BUILD:-$INTEROP/.zephyr-build}"
ZEPHYR_VENV="${ZEPHYR_VENV:-$INTEROP/.zephyr-venv}"
ZEPHYR_TOOLCHAIN="${ZEPHYR_TOOLCHAIN:-host}"

export CCACHE_DISABLE="${CCACHE_DISABLE:-1}"

fail() {
    echo "error: $*" >&2
    exit 1
}

preflight() {
    for tool in cmake ninja dtc git cc; do
        command -v "$tool" >/dev/null 2>&1 || fail "$tool is required"
    done
}

install_west() {
    if [ -x "$ZEPHYR_VENV/bin/west" ]; then
        WEST="$ZEPHYR_VENV/bin/west"
        return
    fi

    if command -v uv >/dev/null 2>&1; then
        UV_CACHE_DIR="${UV_CACHE_DIR:-/tmp/uv-cache}" \
            uv venv "$ZEPHYR_VENV"
        UV_CACHE_DIR="${UV_CACHE_DIR:-/tmp/uv-cache}" \
            uv pip install --python "$ZEPHYR_VENV/bin/python" west
    else
        python3 -m venv "$ZEPHYR_VENV"
        "$ZEPHYR_VENV/bin/python" -m pip install --upgrade pip
        "$ZEPHYR_VENV/bin/python" -m pip install west
    fi

    WEST="$ZEPHYR_VENV/bin/west"
}

install_requirements() {
    stamp="$ZEPHYR_VENV/.zephyr-requirements-${ZEPHYR_COMMIT}"

    if [ -f "$stamp" ]; then
        return
    fi

    requirements="$ZEPHYR_WORKSPACE/zephyr/scripts/requirements.txt"
    [ -f "$requirements" ] || fail "missing Zephyr requirements at $requirements"

    if command -v uv >/dev/null 2>&1; then
        UV_CACHE_DIR="${UV_CACHE_DIR:-/tmp/uv-cache}" \
            uv pip install --python "$ZEPHYR_VENV/bin/python" -r "$requirements"
    else
        "$ZEPHYR_VENV/bin/python" -m pip install -r "$requirements"
    fi

    touch "$stamp"
}

ensure_workspace() {
    # A west init that failed mid-clone (or a cache saved after one) can leave
    # an empty .west directory behind, which makes west refuse to initialize
    # again. Drop such a workspace so the next run can recover.
    if [ -d "$ZEPHYR_WORKSPACE/.west" ] &&
        [ ! -d "$ZEPHYR_WORKSPACE/zephyr/.git" ]; then
        echo "Removing incomplete Zephyr workspace at $ZEPHYR_WORKSPACE"
        rm -rf "$ZEPHYR_WORKSPACE/.west" "$ZEPHYR_WORKSPACE/zephyr"
    fi

    if [ ! -d "$ZEPHYR_WORKSPACE/.west" ]; then
        echo "Initializing Zephyr workspace at $ZEPHYR_WORKSPACE"
        "$WEST" init -o=--depth=1 -m "$ZEPHYR_REPO" --mr "$ZEPHYR_TAG" "$ZEPHYR_WORKSPACE"
        (
            cd "$ZEPHYR_WORKSPACE"
            # ZEPHYR_PROJECTS is a word-split project list by design.
            # shellcheck disable=SC2086
            "$WEST" update --narrow -o=--depth=1 $ZEPHYR_PROJECTS
        )
    fi

    current=$(git -C "$ZEPHYR_WORKSPACE/zephyr" rev-parse HEAD 2>/dev/null || true)
    if [ "$current" != "$ZEPHYR_COMMIT" ]; then
        fail "Zephyr workspace is at '${current:-unknown}', expected $ZEPHYR_COMMIT
(tag $ZEPHYR_TAG). Set ZEPHYR_TAG alongside ZEPHYR_COMMIT when overriding the
pin, or re-pin the existing workspace deliberately:
  git -C $ZEPHYR_WORKSPACE/zephyr fetch origin $ZEPHYR_COMMIT
  git -C $ZEPHYR_WORKSPACE/zephyr checkout --detach $ZEPHYR_COMMIT
  (cd $ZEPHYR_WORKSPACE && \$WEST update --narrow -o=--depth=1 $ZEPHYR_PROJECTS)"
    fi
}

build_peer() {
    extra_config=""
    if [ -n "${ZEPHYR_L2CAP_TX_MTU:-}" ]; then
        extra_config="$extra_config -DCONFIG_BT_L2CAP_TX_MTU=$ZEPHYR_L2CAP_TX_MTU"
    fi
    if [ -n "${ZEPHYR_ACL_RX_SIZE:-}" ]; then
        extra_config="$extra_config -DCONFIG_BT_BUF_ACL_RX_SIZE=$ZEPHYR_ACL_RX_SIZE"
    fi
    if [ -n "${ZEPHYR_ACL_TX_SIZE:-}" ]; then
        extra_config="$extra_config -DCONFIG_BT_BUF_ACL_TX_SIZE=$ZEPHYR_ACL_TX_SIZE"
    fi

    echo "Building Zephyr peer with:"
    echo "  west build -b native_sim/native/64 -d $ZEPHYR_BUILD $INTEROP/zephyr"
    echo "  Zephyr commit: $ZEPHYR_COMMIT"
    if [ -n "$extra_config" ]; then
        echo "  extra Kconfig:$extra_config"
    fi

    (
        cd "$ZEPHYR_WORKSPACE"
        # shellcheck disable=SC2086
        "$WEST" build \
            -b native_sim/native/64 \
            -d "$ZEPHYR_BUILD" \
            "$INTEROP/zephyr" \
            -- -DZEPHYR_TOOLCHAIN_VARIANT="$ZEPHYR_TOOLCHAIN" $extra_config
    ) || fail "Zephyr build failed; rerun the printed west command with ZEPHYR_BASE=$ZEPHYR_WORKSPACE/zephyr"

    binary="$ZEPHYR_BUILD/zephyr/zephyr.exe"
    [ -x "$binary" ] || fail "expected Zephyr binary at $binary"
    echo "Zephyr peer built at $binary"
}

preflight
install_west
ensure_workspace
install_requirements
build_peer
