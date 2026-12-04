#!/usr/bin/env bash
# Run one scan inside the no-network container (delta §6B). One archive per invocation;
# the container is discarded afterwards (--rm = per-archive teardown, tmpfs wiped).
# Usage: scripts/scan_container.sh /path/to/archive-or-dir [extra sentinel args...]
# Env:   SENTINEL_IMAGE (default sentinel:scan), SENTINEL_WORK_SIZE (default 3g),
#        SENTINEL_SCANNER (default builtin; set to betterleaks/gitleaks once the pinned
#        binary is baked into the image)
set -euo pipefail

TARGET=${1:?usage: scan_container.sh <archive-or-dir> [extra sentinel args...]}; shift || true
TARGET=$(readlink -f "$TARGET")
IMAGE=${SENTINEL_IMAGE:-sentinel:scan}
WORK_SIZE=${SENTINEL_WORK_SIZE:-3g}
UG=$(id -u):$(id -g)

IN_DIR=$(mktemp -d /srv/sentinel/in.XXXXXX 2>/dev/null || mktemp -d)
trap 'rm -rf "$IN_DIR"' EXIT
if [ -d "$TARGET" ]; then
  cp -r "$TARGET/." "$IN_DIR/target"      # scan a copy: the original is never opened by the container
elif [ -f "$TARGET" ]; then
  cp "$TARGET" "$IN_DIR/target"
  echo "NOTE: archive intake (safe extractor, limits, IntakeReport) is Q-001 — archives are " \
       "copied but not yet safely extracted; the scan container still runs with no network." >&2
else
  echo "error: $TARGET is neither a directory nor a file" >&2; exit 2
fi

OUT_DIR=$(mktemp -d /srv/sentinel/out.XXXXXX 2>/dev/null || mktemp -d)

# Delta §6B extraction-container flags: no network, read-only rootfs, all caps dropped,
# no privilege escalation, tmpfs scratch only, core dumps disabled, per-archive teardown.
# The container runs as the invoking user so reports and tmpfs land owner-matched.
docker run --rm \
  --network none \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --tmpfs "/work:size=${WORK_SIZE},mode=0700,uid=$(id -u),gid=$(id -g)" \
  --ulimit core=0 \
  --user "$UG" \
  -v "$IN_DIR":/in:ro \
  -v "$OUT_DIR":/out \
  -e SENTINEL_VAULT_DB=/work/vault.sqlite3 \
  -e TMPDIR=/work \
  "$IMAGE" \
  scan /in/target --out /out/report --scanner "${SENTINEL_SCANNER:-builtin}" "$@"

echo "report -> $OUT_DIR/report/report.html"
