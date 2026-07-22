#!/usr/bin/env bash
# Thin wrapper — prefer: pinauth plasma install
set -euo pipefail
exec pinauth plasma install "$@"
