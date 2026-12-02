#!/usr/bin/env bash
# Runs one collection cycle; config.py loads .env when present.
# For a simple `crontab -e` entry, run every two hours:
#   0 */2 * * * cd /path/to/vuln_bot && ./run_local.sh >> run.log 2>&1
set -euo pipefail
cd "$(dirname "$0")"
python3 main.py
