#!/usr/bin/env bash
# Fails if a commit touched bench/baselines or bench/gates.yaml without a "Baseline-Signed-By:" trailer.
set -euo pipefail
range="${1:-origin/main..HEAD}"
for c in $(git rev-list "$range" -- bench/baselines bench/gates.yaml); do
  git log -1 --format=%B "$c" | grep -q '^Baseline-Signed-By: ' || { echo "unsigned baseline change in $c"; exit 1; }
done
echo "baseline commits signed"
