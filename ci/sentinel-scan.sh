#!/usr/bin/env bash
# Self-hosted scan entrypoint (delta day 10, Q-021): replaces the GitHub Action with
# cron + shell. One archive or checkout per invocation; the scan runs inside the
# no-network container (scripts/scan_container.sh) and is discarded afterwards.
#
# Usage:
#   ci/sentinel-scan.sh --input /srv/sentinel/incoming/customer-x.zip [--mode incremental] [extra sentinel args...]
#   ci/sentinel-scan.sh --input /srv/git/repo --mode history
#
# Exit codes:
#   0  clean (no blocking finding, archive accepted)
#   1  CRITICAL: at least one finding triaged to a blocking action (P0/P1 by default policy)
#   2  the archive was REJECTED by intake (hostile archive: quarantined, never scanned)
#   3  usage or environment error (docker missing, input missing)
#
# Cron: see ci/crontab.example (hourly incremental on the incoming share, weekly full).
set -euo pipefail

MODE=full
INPUT=""
OUT_ROOT=${SENTINEL_OUT_ROOT:-/srv/sentinel/out}
LOG_ROOT=${SENTINEL_LOG_ROOT:-/var/log/sentinel}
EXTRA=()

while [ $# -gt 0 ]; do
  case "$1" in
    --mode) MODE=$2; shift 2 ;;
    --input) INPUT=$2; shift 2 ;;
    *) EXTRA+=("$1"); shift ;;
  esac
done

[ -n "$INPUT" ] || { echo "usage: sentinel-scan.sh --input <archive-or-dir> [--mode full|incremental|history] [args...]" >&2; exit 3; }
[ -e "$INPUT" ] || { echo "error: input not found: $INPUT" >&2; exit 3; }
command -v docker >/dev/null || { echo "error: docker not available" >&2; exit 3; }

HERE=$(cd "$(dirname "$0")/.." && pwd)
NAME=$(basename "$INPUT")
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
WORK="$OUT_ROOT/$NAME"                        # per-input home: state file persists here
REPORT="$WORK/report-$STAMP"                  # per-run report (history of scans is kept)
mkdir -p "$WORK" "$REPORT" "$LOG_ROOT"
LOG="$LOG_ROOT/scan-$NAME-$STAMP.log"

echo "[$STAMP] sentinel-scan input=$INPUT mode=$MODE" | tee -a "$LOG"

# The scan runs in the hardened container (network none, read-only rootfs, cap-drop ALL,
# tmpfs scratch, core=0, --rm teardown); the vault lives on the wiped tmpfs only, and the
# incremental state file persists under /out so hourly runs diff against the last scan.
set +e
SENTINEL_OUT_DIR="$REPORT" \
  "$HERE/scripts/scan_container.sh" "$INPUT" --mode "$MODE" --state /out/.sentinel_state.json "${EXTRA[@]}" >>"$LOG" 2>&1
RC=$?
set -e

case $RC in
  0) echo "[$(date -u +%H%M%SZ)] clean scan -> $REPORT" | tee -a "$LOG" ;;
  1) echo "[$(date -u +%H%M%SZ)] CRITICAL FINDINGS -> $REPORT ($LOG)" | tee -a "$LOG" ;;
  2) echo "[$(date -u +%H%M%SZ)] ARCHIVE REJECTED by intake -> $LOG" | tee -a "$LOG" ;;
  *) echo "[$(date -u +%H%M%SZ)] SCAN ERROR rc=$RC -> $LOG" | tee -a "$LOG" ;;
esac
exit $RC
