#!/bin/bash
# One-time setup for the Parakeet STT engine (macOS, Apple Silicon). Installs nothing persistent:
# no LaunchAgent, no daemon, no wrapper outside this repo. T2T spawns the server as its own child.
#   bash install.sh   -> isolated uv tool venv (parakeet-mlx 0.8.2, Python 3.12) + model weights
# Then launch T2T with:  open --env T2T_WHISPER_SERVER="$PWD/parakeet-whisper-server" -a <T2T app>
# Rollback: quit T2T and open it normally (no env) -> it spawns /opt/homebrew/bin/whisper-server again.
set -euo pipefail
UV="$(command -v uv || echo "$HOME/.local/bin/uv")"
"$UV" tool install --python 3.12 parakeet-mlx==0.8.2
"$HOME/.local/share/uv/tools/parakeet-mlx/bin/hf" download mlx-community/parakeet-tdt-0.6b-v3 >/dev/null
echo "ready: T2T_WHISPER_SERVER=$(cd "$(dirname "$0")" && pwd)/parakeet-whisper-server"
