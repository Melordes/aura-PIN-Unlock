#!/usr/bin/env bash
# Install pinauth system-wide (requires root via sudo).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "==> Building…"
make -C "$ROOT" clean all

echo "==> Installing to /usr (sudo)…"
sudo make -C "$ROOT" PREFIX=/usr install

# Prefer system binaries over old ~/.local wrappers
if [[ -x /usr/bin/pinauth ]]; then
  hash -r 2>/dev/null || true
fi

echo ""
echo "Installed. Quick check:"
/usr/bin/pinauth --version || true
echo ""
echo "Open the app:  pinauth-gui"
echo "Or search for: Aura PIN Unlock"
echo ""
echo "PIN unlock is NOT on yet — open the app and press “Turn PIN unlock ON”."
