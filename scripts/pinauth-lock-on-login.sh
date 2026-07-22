#!/usr/bin/env bash
# pinauth boot-keypad helper: after autologin, show the PIN lock screen (keypad).
# Installed by: pinauth boot-keypad enable
# Skip: PINAUTH_NO_AUTOLOCK=1
set -euo pipefail

if [[ "${PINAUTH_NO_AUTOLOCK:-0}" == "1" ]]; then
  exit 0
fi

# Only once per boot (not on every plasmashell restart)
marker="/run/user/$(id -u)/pinauth-autolocked"
if [[ -f "$marker" ]]; then
  exit 0
fi

# Wait until session/bus are up
for _ in $(seq 1 50); do
  if qdbus6 org.freedesktop.ScreenSaver /ScreenSaver 2>/dev/null | grep -q Lock; then
    break
  fi
  sleep 0.1
done

# Brief delay so kwin/plasmashell are ready
sleep 0.4

if qdbus6 org.freedesktop.ScreenSaver /ScreenSaver org.freedesktop.ScreenSaver.Lock 2>/dev/null; then
  touch "$marker"
  exit 0
fi

# Fallbacks
if command -v loginctl >/dev/null 2>&1; then
  loginctl lock-session 2>/dev/null && touch "$marker" && exit 0
fi

exit 0
