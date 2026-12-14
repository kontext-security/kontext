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

retire_previous_state() {
    record="$ETC/service.env"
    [ ! -L "$record" ] || return 1
    [ -e "$record" ] || return 0
    [ -f "$record" ] || return 1
    IFS= read -r line < "$record" || return 1
    case "$line" in
        "KONTEXT_COWORK_STATE_DIR=$STATE") return 0 ;;
        KONTEXT_COWORK_STATE_DIR=/*/kontext-cowork) previous=${line#*=} ;;
        *) return 1 ;;
    esac
    operation='
        set -eu
        cd -P "$1"
        [ "$(pwd -P)" = "$1" ] || exit 1
        if [ "$3" = remove ]; then
            rm -f installation-id credentials.json
            exit 0
        fi
        for name in installation-id credentials.json; do
            [ ! -L "$name" ] || exit 1
            [ -e "$name" ] || continue
            [ -f "$name" ] && [ ! -e "$2/$name" ] && [ ! -L "$2/$name" ] || exit 1
        done
        for name in installation-id credentials.json; do
            [ -f "$name" ] || continue
            mv -n "$name" "$2/$name"
            [ ! -e "$name" ] || exit 1
        done
    '
    if command -v runuser >/dev/null 2>&1; then
        timeout 10s runuser -u kontext-cowork -- /bin/sh -c "$operation" sh "$previous" "$STATE" "$1"
    else
        timeout 10s su -s /bin/sh kontext-cowork -c "$operation" sh "$previous" "$STATE" "$1"
    fi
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
if ! retire_previous_state "${1:-remove}" 2>/dev/null; then
    echo "Could not safely retire previous Cowork sensor state" >&2
    exit 3
fi
rm -f "$ETC/service.env" "$ETC/service.env.new"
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
