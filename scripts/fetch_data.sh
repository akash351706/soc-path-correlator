#!/usr/bin/env bash
# Fetch the public data at the exact commits used in the paper. usage: fetch_data.sh DATA_DIR
set -euo pipefail
export GIT_LFS_SKIP_SMUDGE=1
mkdir -p "$1"
get() { git init -q "$1/$3"; git -C "$1/$3" fetch -q --depth 1 "https://github.com/$2" "$4"; git -C "$1/$3" checkout -q FETCH_HEAD; echo "$3 $4"; }
get "$1" OTRF/Security-Datasets Security-Datasets d9d40ef123d2c87d5d3df28c96bcab4f0faccc87
get "$1" SigmaHQ/sigma sigma 97a340da810a1dc0a0f937caf462c912a9923528
get "$1" sbousseaden/EVTX-ATTACK-SAMPLES evtx-samples 4ceed2f4706daf601c212a8f91c113dd85349a2c
get "$1" mdecrevoisier/EVTX-to-MITRE-Attack EVTX-to-MITRE-Attack 474856008f037ccd42753f02a631b42690195829
get "$1" splunk/attack_data splunk_attack_data 5950536c6392deaf5332da997ce41c48f4ac4e05  # large: fetch only the files in results/splunk_selection.tsv through Git LFS
