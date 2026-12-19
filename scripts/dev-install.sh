#!/bin/sh
# Build and start the local development bundle without changing the installed app.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
APP="$BUILD_DIR/bundle/Agent Switch.app"

"$ROOT/scripts/bundle-app.sh" --dev
osascript -e 'tell application id "dev.agent-switch.menubar" to quit' >/dev/null 2>&1 || true
attempt=0
while pgrep -f '/Contents/MacOS/agent-switch-menubar' >/dev/null 2>&1; do
    if [ "$attempt" -ge 10 ]; then
        echo "error: agent-switch-menubar did not exit within 10 seconds" >&2
        exit 1
    fi
    sleep 1
    attempt=$((attempt + 1))
done
open "$APP"
echo "started: $("$APP/Contents/MacOS/agent-switch-menubar" --version)"
echo "dev CLI: $APP/Contents/MacOS/agent-switch"
