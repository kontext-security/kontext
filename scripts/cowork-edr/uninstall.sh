#!/bin/sh
set -eu

UNIT_PATH=/etc/systemd/system/kontext-cowork.service
LIB=/usr/local/lib/kontext-cowork
ETC=/etc/kontext-cowork
STATE=/var/lib/kontext-cowork
RUN=/run/kontext-cowork
LEGACY_HOOK=/etc/claude-code/managed-settings.d/95-kontext-cowork.json

[ "$(id -u)" = 0 ] && [ "$(uname -s)" = Linux ] || exit 1
if [ "$#" -gt 0 ] && { [ "$#" -ne 1 ] || [ "$1" != "--stop-only" ]; }; then
    exit 2
fi

sensor_running() {
    case "$(readlink "/proc/$1/exe" || true)" in
        "$LIB/kontext-cowork-sensor"|"$LIB/kontext-cowork-sensor (deleted)") return 0 ;;
    esac
    return 1
}

if [ -d /run/systemd/system ] && [ -f "$UNIT_PATH" ]; then
    systemctl stop kontext-cowork.service
    case "$(systemctl is-enabled kontext-cowork.service 2>/dev/null || true)" in
        enabled|enabled-runtime|linked|linked-runtime) systemctl disable kontext-cowork.service ;;
    esac
fi
if [ -f "$ETC/sensor.pid" ]; then
    pid=$(cat "$ETC/sensor.pid")
    case "$pid" in
        ''|0|1|*[!0-9]*) ;;
        *)
            if sensor_running "$pid"; then
                kill -TERM "$pid" || ! sensor_running "$pid" || exit 4
                attempts=0
                while sensor_running "$pid"; do
                    if [ "$attempts" -ge 20 ]; then
                        echo "Kontext Cowork sensor did not stop" >&2
                        exit 4
                    fi
                    sleep 1
                    attempts=$((attempts + 1))
                done
            fi
            ;;
    esac
    rm -f "$ETC/sensor.pid"
fi
if [ "${1:-}" = "--stop-only" ]; then
    exit 0
fi
if [ -f "$UNIT_PATH" ]; then
    rm -f "$UNIT_PATH"
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload
    fi
fi

rm -rf "$LIB" "$ETC" "$STATE" "$RUN" /var/log/kontext-cowork
rm -f "$LEGACY_HOOK"
echo "Kontext Cowork EDR sensor removed"
exit 0
