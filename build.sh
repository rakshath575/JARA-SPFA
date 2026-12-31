#!/bin/sh
set -eu
cd "$(dirname "$0")"
root=$PWD
rev=487127b4af96f5d0c0bf2c960fcd0c706ef13b11
mkdir -p build
dst=$(mktemp -d "${TMPDIR:-/tmp}/jsp-build.XXXXXX")
git -C "$dst" init -q
git -C "$dst" fetch --quiet --depth=1 "${BINIUS_SOURCE:-https://github.com/binius-zk/binius64.git}" "$rev"
git -C "$dst" checkout --quiet --detach "$rev"
git -C "$dst" apply "$root/backend.patch"
cp Cargo.lock "$dst/Cargo.lock"
cp jaraspfa.rs "$dst/crates/examples/src/bin/"
gcc -O2 -c spill.c -o "$dst/spill.o"
gcc -O2 -Wno-deprecated-declarations ${CPPFLAGS:-} standard.c -l:libcrypto.so.3 -o build/standard
cd "$dst"
export RUSTUP_TOOLCHAIN=1.99.1 RUSTFLAGS=-Ctarget-cpu=native CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_DEBUG=1
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/build/target}"
cargo rustc --locked --release -j4 -p binius-examples --bin jaraspfa -- -C link-arg="$dst/spill.o" -C link-arg=-lc
cp "$CARGO_TARGET_DIR/release/jaraspfa" "$root/build/engine"
