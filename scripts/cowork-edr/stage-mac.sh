#!/bin/sh
set -eu

# Stage a signed dual-arch Cowork EDR package root-owned on macOS for QA.
# Usage: sudo ./stage-mac.sh <archive.tar.gz> <archive.tar.gz.sig> [host-ref-args]

[ "$(id -u)" = 0 ] || { echo "Run with sudo so staged files are root-owned" >&2; exit 1; }
[ "$#" -ge 2 ] && [ "$#" -le 3 ] || { echo "Usage: sudo $0 <archive.tar.gz> <archive.tar.gz.sig> [args]" >&2; exit 1; }

ARCHIVE="$1"
SIG="$2"
ARGS="${3:-}"
DEST="/Library/Application Support/KontextCoworkEDR"

[ -f "$ARCHIVE" ] || { echo "Missing archive: $ARCHIVE" >&2; exit 1; }
[ -f "$SIG" ] || { echo "Missing signature: $SIG" >&2; exit 1; }

install -d -m 0755 -o root -g wheel "$DEST"
install -m 0644 -o root -g wheel "$ARCHIVE" "$DEST/kontext-cowork-edr.tar.gz"
install -m 0644 -o root -g wheel "$SIG" "$DEST/kontext-cowork-edr.tar.gz.sig"

if [ -n "$ARGS" ]; then
    printf '%s' "$ARGS" > "$DEST/kontext-cowork-edr.tar.gz.args"
    chmod 0644 "$DEST/kontext-cowork-edr.tar.gz.args"
    chown root:wheel "$DEST/kontext-cowork-edr.tar.gz.args"
    rm -f "$DEST/kontext-cowork-edr.args"
else
    rm -f "$DEST/kontext-cowork-edr.tar.gz.args" "$DEST/kontext-cowork-edr.args"
fi

echo "Staged Cowork EDR package in $DEST"
ls -la "$DEST"
