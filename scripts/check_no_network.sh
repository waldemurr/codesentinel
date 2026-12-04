#!/usr/bin/env bash
# B13 (delta §C): verify once per release that a fixture scan performs ZERO non-loopback connect().
# The scan runs inside the no-network container wrapped in strace; the trace is inspected for
# AF_INET/AF_INET6 connect() calls — with --network none there is no network at all, so any
# AF_INET/AF_INET6 connect at all is a failure. AF_UNIX is local IPC, not a network channel,
# and is counted but not fatal.
# Needs strace (in the image) and SYS_PTRACE for this verification run only; production scans
# run --cap-drop ALL without it.
# Usage: scripts/check_no_network.sh <fixture-dir>
# Env:   SENTINEL_IMAGE (default sentinel:scan), SENTINEL_SCANNER (default builtin)
set -euo pipefail

TARGET=$(readlink -f "${1:?usage: check_no_network.sh <fixture-dir>}")
IMAGE=${SENTINEL_IMAGE:-sentinel:scan}
IN_DIR=$(mktemp -d)
OUT_DIR=$(mktemp -d)
TRACE="$OUT_DIR/scan.connect.strace"
trap 'rm -rf "$IN_DIR" "$OUT_DIR"' EXIT
cp -r "$TARGET/." "$IN_DIR/target"

# The image ENTRYPOINT is `sentinel`; override with a strace wrapper for this verification only.
docker run --rm \
  --network none --read-only --cap-drop ALL --cap-add SYS_PTRACE \
  --security-opt no-new-privileges \
  --tmpfs "/work:size=1g,mode=0700,uid=$(id -u),gid=$(id -g)" --ulimit core=0 \
  --user "$(id -u):$(id -g)" \
  -v "$IN_DIR":/in:ro -v "$OUT_DIR":/out \
  -e SENTINEL_VAULT_DB=/work/vault.sqlite3 \
  -e TMPDIR=/work \
  --entrypoint /usr/bin/strace \
  "$IMAGE" \
  -f -e trace=connect -qq -o /out/scan.connect.strace \
  -- sentinel scan /in/target --out /out/report --scanner "${SENTINEL_SCANNER:-builtin}"

fail=0; unix=0
while IFS= read -r line; do
  case "$line" in
    *AF_UNIX*)  unix=$((unix + 1)) ;;
    *AF_INET*|*AF_INET6*)
      echo "NON-LOOPBACK CONNECT ATTEMPT: $line"; fail=1 ;;
  esac
done < "$TRACE"

echo "AF_UNIX connect calls (local IPC, allowed): $unix"
if [ "$fail" -ne 0 ]; then
  echo "B13 FAIL: network connect() attempted inside the scan container" >&2; exit 1
fi
echo "B13 PASS: zero AF_INET/AF_INET6 connect() in the scan trace ($TRACE copied below)"
cat "$TRACE"
