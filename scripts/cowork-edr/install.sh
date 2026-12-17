#!/bin/sh
set -eu

# Kontext Cowork EDR VM installer (Anthropic Partner Guide v1.10 compliant).
# - Zero /tmp or /var/tmp usage (safe under Anthropic private-/tmp isolation).
# - Dual-arch selection via COWORK_VM_ARCH (fallback uname -m), fail closed.
# - Copies COWORK_EDR_INTEGRATION_CONFIG_FILE strictly as data (never sourced).
# - Never blocks offline VM boots waiting for cloud connectivity.
# - Never exits in Anthropic's reserved 200-243 exit-code range.

LIB=/usr/local/lib/kontext-cowork
ETC=/etc/kontext-cowork
STATE=/var/lib/kontext-cowork
RUN=/run/kontext-cowork
SENSOR_USER=kontext-cowork
UNIT_PATH=/etc/systemd/system/kontext-cowork.service
LEGACY_HOOK=/etc/claude-code/managed-settings.d/95-kontext-cowork.json
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

die() {
    echo "kontext-cowork install error: $1" >&2
    exit "${2:-1}"
}

[ "$(id -u)" = 0 ] || die "installer must run as root" 1
[ "$(uname -s)" = Linux ] || die "this package only runs inside the Cowork Linux VM" 1

raw_arch="${COWORK_VM_ARCH:-$(uname -m)}"
case "$raw_arch" in
    arm64|aarch64)
        ARCH=arm64
        ;;
    amd64|x86_64)
        ARCH=amd64
        ;;
    *)
        die "unsupported VM architecture: $raw_arch" 2
        ;;
esac

BIN_SRC="$HERE/bin/kontext-cowork-sensor-$ARCH"
for file in "$BIN_SRC" "$HERE/kontext-cowork.service" "$HERE/uninstall.sh"; do
    [ -f "$file" ] || die "missing package file: $file" 2
done

# Validate and stage enrolment JSON before replacing the running service.
CFG_SRC="${COWORK_EDR_INTEGRATION_CONFIG_FILE:-}"
if [ -n "$CFG_SRC" ]; then
    [ -f "$CFG_SRC" ] && [ ! -L "$CFG_SRC" ] || die "COWORK_EDR_INTEGRATION_CONFIG_FILE must be a regular non-symlink file" 3
    cfg_size=$(wc -c < "$CFG_SRC" | tr -d '[:space:]')
    if [ "$cfg_size" -le 2 ] || [ "$cfg_size" -gt 32768 ]; then
        die "COWORK_EDR_INTEGRATION_CONFIG_FILE size out of bounds ($cfg_size bytes)" 3
    fi
    if [ "$cfg_size" -le 256 ] &&
        [ "$(LC_ALL=C tr -dc '\000' < "$CFG_SRC" | wc -c)" -eq 0 ] &&
        LC_ALL=C tr '\r\n\t' '   ' < "$CFG_SRC" | LC_ALL=C grep -Eq '^ *\{ *"action" *: *"uninstall" *\} *$'; then
        exec /bin/sh "$HERE/uninstall.sh"
    fi
elif [ ! -f "$ETC/enroll.json" ]; then
    die "missing COWORK_EDR_INTEGRATION_CONFIG_FILE and no prior $ETC/enroll.json present" 3
fi

if ! id "$SENSOR_USER" >/dev/null 2>&1; then
    useradd --system --user-group --home-dir "$STATE" --no-create-home --shell /usr/sbin/nologin "$SENSOR_USER"
fi

install -d -m 0755 -o root -g root "$LIB"
install -d -m 0700 -o root -g root "$ETC"
install -d -m 0700 -o "$SENSOR_USER" -g "$SENSOR_USER" "$STATE"
install -d -m 0755 -o "$SENSOR_USER" -g "$SENSOR_USER" "$RUN"

# Copy config strictly as raw bytes into root-only storage before the ephemeral
# unpack directory and COWORK_EDR_INTEGRATION_CONFIG_FILE are cleaned up.
if [ -n "$CFG_SRC" ]; then
    install -m 0600 -o root -g root "$CFG_SRC" "$ETC/enroll.json.new"
    mv -f "$ETC/enroll.json.new" "$ETC/enroll.json"
fi

if [ -n "${COWORK_EDR_INTEGRATION_ARGS:-}" ]; then
    printf '%s\n' "$COWORK_EDR_INTEGRATION_ARGS" > "$ETC/host-ref.new"
    chmod 0644 "$ETC/host-ref.new"
    chown root:root "$ETC/host-ref.new"
    mv -f "$ETC/host-ref.new" "$ETC/host-ref"
else
    rm -f "$ETC/host-ref"
fi

# Clean up any legacy hook drop-in from earlier internal prototypes.
rm -f "$LEGACY_HOOK"

# Stop prior service before replacing the binary in place.
/bin/sh "$HERE/uninstall.sh" --stop-only

install -m 0755 -o root -g root "$BIN_SRC" "$LIB/kontext-cowork-sensor.new"
mv -f "$LIB/kontext-cowork-sensor.new" "$LIB/kontext-cowork-sensor"
install -m 0755 -o root -g root "$HERE/uninstall.sh" "$LIB/uninstall.sh"

read_sensor_status() {
    [ -f "$RUN/status.txt" ] && [ ! -L "$RUN/status.txt" ] || return 1
    if command -v runuser >/dev/null 2>&1; then
        timeout 2s runuser -u "$SENSOR_USER" -- head -c 2048 "$RUN/status.txt"
    else
        timeout 2s su -s /bin/sh "$SENSOR_USER" -c 'head -c 2048 /run/kontext-cowork/status.txt'
    fi
}

report_startup_failure() {
    status=$(read_sensor_status 2>/dev/null) || return 0
    phase=$(printf '%s\n' "$status" | head -n 1)
    case "$phase" in
        state=starting|state=config_error|state=bpf_error|state=privdrop_error|state=shipper_error)
            printf 'Kontext Cowork sensor %s\n' "$phase" >&2 ;;
    esac
}

wait_for_ready() {
    case "$1" in
        ''|0|*[!0-9]*) return 1 ;;
    esac
    attempts=0
    while [ "$attempts" -lt 10 ] && kill -0 "$1" 2>/dev/null; do
        if snapshot=$(read_sensor_status 2>/dev/null) &&
            printf '%s\n' "$snapshot" | grep -Fxq "pid=$1" &&
            printf '%s\n' "$snapshot" | grep -Eq '^state=(ready|enrolled|streaming|degraded)$' &&
            printf '%s\n' "$snapshot" | grep -Fxq 'local_ready=true'; then
            kill -0 "$1" 2>/dev/null && return 0
        fi
        sleep 1
        attempts=$((attempts + 1))
    done
    return 1
}

if [ -d /run/systemd/system ]; then
    install -m 0644 -o root -g root "$HERE/kontext-cowork.service" "$UNIT_PATH"
    systemctl daemon-reload
    rm -f "$RUN/status.txt"
    if ! systemctl start kontext-cowork.service ||
        ! sensor_pid=$(systemctl show --property MainPID --value kontext-cowork.service) ||
        ! wait_for_ready "$sensor_pid" ||
        ! systemctl is-active --quiet kontext-cowork.service ||
        [ "$(systemctl show --property MainPID --value kontext-cowork.service)" != "$sensor_pid" ]; then
        report_startup_failure
        systemctl show -p ActiveState -p Result -p ExecMainStatus kontext-cowork.service >&2 || true
        systemctl stop kontext-cowork.service || true
        die "kontext-cowork.service did not reach local readiness" 4
    fi
else
    # Fallback for non-systemd Linux environments.
    # Keep logs inside a root-owned directory so the unprivileged sensor user cannot
    # plant a symlink before a reinstall and redirect root's append descriptor.
    LOG_DIR=/var/log/kontext-cowork
    install -d -m 0755 -o root -g root "$LOG_DIR"
    LOG_FILE="$LOG_DIR/sensor.log"
    if [ -L "$LOG_FILE" ]; then
        rm -f "$LOG_FILE"
    fi
    if [ ! -e "$LOG_FILE" ]; then
        install -m 0640 -o "$SENSOR_USER" -g "$SENSOR_USER" /dev/null "$LOG_FILE"
    fi
    rm -f "$RUN/status.txt"
    nohup "$LIB/kontext-cowork-sensor" \
        --enroll-config "$ETC/enroll.json" \
        --host-ref-file "$ETC/host-ref" \
        --state-dir "$STATE" \
        --user "$SENSOR_USER" \
        >> "$LOG_FILE" 2>&1 < /dev/null &
    sensor_pid=$!
    printf '%s\n' "$sensor_pid" > "$ETC/sensor.pid"
    chmod 0644 "$ETC/sensor.pid"
    if ! wait_for_ready "$sensor_pid"; then
        report_startup_failure
        /bin/sh "$HERE/uninstall.sh" --stop-only
        die "kontext-cowork-sensor did not reach local readiness" 4
    fi
fi

echo "Kontext Cowork EDR sensor installed ($ARCH)"
exit 0
