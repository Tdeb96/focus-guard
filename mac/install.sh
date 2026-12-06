#!/bin/bash
# Mac setup for the browser-history upload. Run on the Mac:
#   curl -s http://100.107.143.11:8787/mac/install.sh | bash -s -- <UPLOAD_KEY>
set -euo pipefail
KEY="${1:?usage: install.sh <UPLOAD_KEY>}"
SERVER="http://100.107.143.11:8787"
DIR="$HOME/.focus-guard"
PLIST="$HOME/Library/LaunchAgents/nl.focusguard.upload.plist"

mkdir -p "$DIR" "$HOME/Library/LaunchAgents"
curl -fsS "$SERVER/mac/upload_history.py" -o "$DIR/upload_history.py"
curl -fsS "$SERVER/mac/nl.focusguard.upload.plist" \
  | sed -e "s|__HOME__|$HOME|g" -e "s|__UPLOAD_KEY__|$KEY|g" > "$PLIST"
chmod 600 "$PLIST"

echo "First upload (up to a year of history)…"
FOCUS_UPLOAD_KEY="$KEY" /usr/bin/python3 "$DIR/upload_history.py" || true

launchctl bootout "gui/$(id -u)" "$PLIST" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST"
echo "Installed: uploads every 15 minutes."
echo "If Safari said 'no access': System Settings → Privacy & Security → Full Disk Access → +,"
echo "press Cmd+Shift+G, enter /usr/bin/python3, add it, then run this script again."
