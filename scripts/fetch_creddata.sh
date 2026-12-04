#!/usr/bin/env bash
# Fetch CredData (Apache-2.0) and materialize its files. Heavy: clones ~300 repos. Use --subset to limit.
set -euo pipefail
mkdir -p bench/.work && cd bench/.work
[ -d CredData ] || git clone --depth 1 https://github.com/Samsung/CredData.git
cd CredData
pip install -q PyYAML
python download_data.py --data_dir data
echo "Now: python bench/creddata_eval.py --scanner betterleaks"
