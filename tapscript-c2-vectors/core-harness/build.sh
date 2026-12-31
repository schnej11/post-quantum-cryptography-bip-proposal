#!/bin/sh
# SPDX-License-Identifier: CC0-1.0
#
# Fetches bitcoin-hashstone/bitcoin at the commit bip-tapscript-c2 names as its
# reference implementation and builds c2harness in it, twice:
#   ../build/pinned/bin/c2harness    the commit as it is
#   ../build/patched/bin/c2harness   with shrincs-charges-250-1000.patch applied
# Needs git, cmake (3.22 or later), a C++20 compiler, and Boost and libevent headers
# (Debian/Ubuntu: libboost-dev libevent-dev). Only the consensus, crypto, util and
# univalue libraries are compiled. Takes about a minute on 3 cores.
set -eu
REPO=https://github.com/bitcoin-hashstone/bitcoin
COMMIT=643704dc72bd4e998b6d4c6db902175c574f548d
HERE=$(cd "$(dirname "$0")" && pwd)
BUILD=$HERE/../build
JOBS=${JOBS:-3}
mkdir -p "$BUILD"
for variant in pinned patched; do
    src=$BUILD/src-$variant
    if [ ! -d "$src/.git" ]; then
        git init -q "$src"
        git -C "$src" fetch -q --depth 1 "$REPO" "$COMMIT"
        git -C "$src" checkout -q FETCH_HEAD
        test "$(git -C "$src" rev-parse HEAD)" = "$COMMIT"
        if [ "$variant" = patched ]; then
            git -C "$src" apply "$HERE/shrincs-charges-250-1000.patch"
        fi
        cp "$HERE/c2harness.cpp" "$src/src/c2harness.cpp"
        cat >> "$src/src/CMakeLists.txt" <<'CMAKE'

# c2harness: differential-test driver (not part of the branch)
add_executable(c2harness c2harness.cpp)
target_link_libraries(c2harness core_interface bitcoin_consensus bitcoin_crypto bitcoin_util univalue)
CMAKE
    fi
    cmake -S "$src" -B "$BUILD/$variant" -G Ninja -DCMAKE_BUILD_TYPE=Release \
        -DBUILD_GUI=OFF -DENABLE_WALLET=OFF -DBUILD_TESTS=OFF -DBUILD_BENCH=OFF -DBUILD_FUZZ_BINARY=OFF \
        -DBUILD_DAEMON=OFF -DBUILD_CLI=OFF -DBUILD_TX=OFF -DBUILD_UTIL=OFF -DBUILD_BITCOIN_BIN=OFF \
        -DENABLE_IPC=OFF -DWITH_CCACHE=OFF -DENABLE_EXTERNAL_SIGNER=OFF -DINSTALL_MAN=OFF > "$BUILD/$variant-configure.log"
    cmake --build "$BUILD/$variant" --target c2harness -j "$JOBS" > "$BUILD/$variant-build.log"
    echo "built $BUILD/$variant/bin/c2harness"
done
