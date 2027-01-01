#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
python3 qaher_static_analyzer.py --gui
