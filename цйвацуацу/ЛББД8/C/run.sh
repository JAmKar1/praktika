#!/bin/sh
cd "$(dirname "$0")"
python3 -m pip install -q -r requirements.txt 2>/dev/null
python3 app.py
