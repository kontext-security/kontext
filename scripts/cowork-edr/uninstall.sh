#!/bin/sh
set -eu

UNIT_PATH=/etc/systemd/system/kontext-cowork.service
LIB=/usr/local/lib/kontext-cowork
ETC=/etc/kontext-cowork
STATE=/var/lib/kontext-cowork
RUN=/run/kontext-cowork
LEGACY_HOOK=/etc/claude-code/managed-settings.d/95-kontext-cowork.json

EXTRA_STATE=""
if [ -f "$ETC/service.env" ]; then
    EXTRA_STATE=$(sed -n 's/^KONTEXT_COWORK_STATE_DIR=//p' "$ETC/service.env" | head -n 1 || true)
fi

if [ -d /run/systemd/system ]; then
    systemctl disable --now kontext-cowork.service 2>/dev/null || true
    rm -f "$UNIT_PATH"
    systemctl daemon-reload 2>/dev/null || true
elif [ -f "$ETC/sensor.pid" ]; then
    pid=$(cat "$ETC/sensor.pid" 2>/dev/null || true)
    case "$pid" in
        ''|*[!0-9]*) ;;
        *) kill -TERM "$pid" 2>/dev/null || true ;;
    esac
fi

case "$EXTRA_STATE" in
    /*'/kontext-cowork')
        case "$EXTRA_STATE" in
            *'..'*) ;;
            *) rm -rf "$EXTRA_STATE" ;;
        esac
        ;;
esac

rm -rf "$LIB" "$ETC" "$STATE" "$RUN" /var/log/kontext-cowork
rm -f "$LEGACY_HOOK"
echo "Kontext Cowork EDR sensor removed"
exit 0
