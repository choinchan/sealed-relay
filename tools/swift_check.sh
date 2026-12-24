#!/bin/bash
# Optional: builds and tests the Swift package in a throwaway swift:6.0 container on a Linux host you control
# (no Mac needed). Uses only its own /tmp folder, removes it afterwards. Network is on only because
# swift-crypto has to be fetched.   usage: bash tools/swift_check.sh <ssh-host>
set -uo pipefail
HOST=${1:?ssh host}
cd "$(dirname "$0")/.."
D=/tmp/sealed-relay-check-$$
tar -c swift vectors | ssh -o ConnectTimeout=15 "$HOST" "mkdir -p $D && tar -x -C $D && sudo docker run --rm --cpus 2 --memory 6g -v $D:/src:ro -w /src/swift swift:6.0 bash -c 'cp -r /src /work && cd /work/swift && swift test 2>&1'; r=\$?; sudo rm -rf $D; exit \$r"
