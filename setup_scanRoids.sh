#!/usr/bin/env bash
# Project: ScAnRoIdS Red Team Orchestrator
# Module: setup_scanRoids.sh
# Purpose: Set up the local Python environment and provision the optional DNS lookup tool.
set -euo pipefail
scanroids_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd -- "$scanroids_dir"
if ! command -v dig >/dev/null 2>&1; then
    if (( EUID == 0 )) && command -v apt-get >/dev/null 2>&1; then
        if ! apt-get install -y dnsutils || ! command -v dig >/dev/null 2>&1; then
            printf 'Optional SRV lookup unavailable. Install dnsutils and verify dig is on PATH.\n' >&2
        fi
    elif command -v apt-get >/dev/null 2>&1; then
        printf 'For optional SRV lookup, install dig with: sudo apt install dnsutils\n' >&2
    fi
fi
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m core.cloud_services
.venv/bin/python main.py --doctor
printf '\nSetup complete. See README.md and docs/TOOLS.md for system packages and usage.\n'
# INPUT: python3 and python3-venv. OUTPUT: Local .venv and executable dependency report.
