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

# Honor Anthropic's optional host-attached persistent state directory if present.
EXT_STATE="${COWORK_EDR_INTEGRATION_STATE_DIR:-}"
if [ -n "$EXT_STATE" ]; then
    EXT_STATE=$(printf '%s' "$EXT_STATE" | sed 's:/*$::')
    case "$EXT_STATE" in
        ''|'/'|'/tmp'|'/tmp/'*|'/var/tmp'|'/var/tmp/'*|*'..'*|*[[:space:]]*)
            die "invalid COWORK_EDR_INTEGRATION_STATE_DIR" 3
            ;;
        /*) ;;
        *)
            die "COWORK_EDR_INTEGRATION_STATE_DIR must be an absolute path" 3
            ;;
    esac
    [ -d "$EXT_STATE" ] && [ ! -L "$EXT_STATE" ] || die "COWORK_EDR_INTEGRATION_STATE_DIR must be an existing non-symlink directory" 3
    STATE="$EXT_STATE/kontext-cowork"
fi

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

# Record resolved persistent state dir for the systemd unit (strictly non-secret).
printf 'KONTEXT_COWORK_STATE_DIR=%s\n' "$STATE" > "$ETC/service.env.new"
chmod 0644 "$ETC/service.env.new"
chown root:root "$ETC/service.env.new"
mv -f "$ETC/service.env.new" "$ETC/service.env"

# Clean up any legacy hook drop-in from earlier internal prototypes.
rm -f "$LEGACY_HOOK"

# Stop prior service before replacing the binary in place.
if [ -d /run/systemd/system ]; then
    systemctl stop kontext-cowork.service 2>/dev/null || true
fi

install -m 0755 -o root -g root "$BIN_SRC" "$LIB/kontext-cowork-sensor.new"
mv -f "$LIB/kontext-cowork-sensor.new" "$LIB/kontext-cowork-sensor"
install -m 0755 -o root -g root "$HERE/uninstall.sh" "$LIB/uninstall.sh"

if [ -d /run/systemd/system ]; then
    install -m 0644 -o root -g root "$HERE/kontext-cowork.service" "$UNIT_PATH"
    systemctl daemon-reload
    systemctl enable kontext-cowork.service >/dev/null 2>&1 || true
    restart_ok=1
    systemctl restart kontext-cowork.service || restart_ok=0
    # Quick local check that the binary launched and wrote status.txt (never waits on cloud).
    n=0
    while [ "$restart_ok" = 1 ] && [ "$n" -lt 4 ] && [ ! -f "$RUN/status.txt" ]; do
        sleep 1
        n=$((n + 1))
    done
    if [ "$restart_ok" != 1 ] || ! systemctl is-active --quiet kontext-cowork.service; then
        # Emit non-secret diagnostics to stderr so Claude captures the last 4 KB
        # in cowork-edr-integration.txt per Anthropic Partner Guide §4.9(e).
        # Read status.txt as the unprivileged sensor user so a symlink cannot read
        # root-only files like /etc/kontext-cowork/enroll.json.
        if [ -f "$RUN/status.txt" ] && [ ! -L "$RUN/status.txt" ]; then
            echo "--- sensor status.txt ---" >&2
            if command -v runuser >/dev/null 2>&1; then
                runuser -u "$SENSOR_USER" -- head -c 2048 "$RUN/status.txt" >&2 || true
            else
                su -s /bin/sh "$SENSOR_USER" -c 'head -c 2048 /run/kontext-cowork/status.txt' >&2 || true
            fi
        fi
        echo "--- systemctl status kontext-cowork.service ---" >&2
        systemctl status kontext-cowork.service --no-pager --lines=20 >&2 || true
        die "kontext-cowork.service failed to stay active" 4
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
    if [ -f "$ETC/sensor.pid" ]; then
        old_pid=$(cat "$ETC/sensor.pid" 2>/dev/null || true)
        case "$old_pid" in
            ''|*[!0-9]*) ;;
            *) kill -TERM "$old_pid" 2>/dev/null || true ;;
        esac
    fi
    nohup "$LIB/kontext-cowork-sensor" \
        --enroll-config "$ETC/enroll.json" \
        --host-ref-file "$ETC/host-ref" \
        --state-dir "$STATE" \
        --user "$SENSOR_USER" \
        >> "$LOG_FILE" 2>&1 < /dev/null &
    sensor_pid=$!
    printf '%s\n' "$sensor_pid" > "$ETC/sensor.pid"
    chmod 0644 "$ETC/sensor.pid"
    sleep 1
    if ! kill -0 "$sensor_pid" 2>/dev/null; then
        echo "--- sensor.log (last 20 lines) ---" >&2
        tail -n 20 "$LOG_FILE" >&2 || true
        die "kontext-cowork-sensor exited immediately after launch" 4
    fi
fi

echo "Kontext Cowork EDR sensor installed ($ARCH)"
exit 0
