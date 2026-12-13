#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
rustc --target wasm32-unknown-unknown --crate-type cdylib \
  -C opt-level=3 -C panic=abort lib.rs -o engine.wasm
base64 --wrap=0 engine.wasm > engine.b64
python3 tools/embed_wasm.py
