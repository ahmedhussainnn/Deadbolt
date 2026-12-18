#!/usr/bin/env bash

set -euo pipefail

cd "$(dirname "$0")"
umask 077

echo "Setting up Deadbolt..."

if [ ! -x .venv/bin/python ]; then
    python3 -m venv .venv
fi

source .venv/bin/activate

python -m pip install -r requirements.txt

python init_keys.py

python -m pytest -q

python seed_demo.py

echo "Starting Deadbolt at http://127.0.0.1:5001"

python app.py