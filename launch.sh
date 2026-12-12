#!/bin/sh
# Start the whole system and open it in your browser.   ./launch.sh
cd "$(dirname "$0")/vharness" || exit 1
for py in ../.venv312/bin/python ../.venv/bin/python python3; do
  command -v "$py" >/dev/null 2>&1 && exec "$py" run_web.py
done
echo "No Python found" >&2; exit 1
