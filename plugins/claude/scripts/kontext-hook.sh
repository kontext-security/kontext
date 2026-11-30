#!/bin/sh
# kontext-hook.sh <event>
#
# Entry point for every hook in hooks/hooks.json.
#
# A session Claude hosts is a fresh Linux VM with nothing installed, and
# plugin files arrive in it without an exec bit. This script does the one
# thing the bundled kontext cannot do for itself: it puts a runnable copy in
# place. Everything else is `kontext plugin-hook`: the daemon's config, the
# daemon's start, and the hook's answer.
#
# Rules this script lives under:
#   * stdout and stdin belong to the hook. Nothing here touches them.
#   * It never fails a hook. Whatever it cannot do ends in exit 0, and the
#     call goes through.

[ -n "${1:-}" ] || exit 0
# On macOS and Windows the hooks run on the user's machine, where the regular
# install covers them.
[ "$(uname -s 2>/dev/null)" = Linux ] || exit 0

# Only a session Claude hosts is the plugin's business. `kontext plugin-hook`
# decides that for good. This is the same question asked early, so a Linux
# laptop that has the plugin and a regular install gets no second binary.
case "${CLAUDE_CODE_ENTRYPOINT:-}" in
remote_cowork | local-agent | local_agent) ;;
*) [ "${CLAUDE_CODE_REMOTE:-}" = true ] || exit 0 ;;
esac

root=${CLAUDE_PLUGIN_ROOT:-}
if [ -z "$root" ]; then
	root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." 2>/dev/null && pwd) || exit 0
fi

state="${HOME:-/root}/.kontext-plugin"
bin="$state/bin/kontext"
log() {
	printf '%s %s[%s] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$1" "$$" "$2" >>"$state/hook.log" 2>/dev/null || true
}

case "$(uname -m 2>/dev/null)" in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) exit 0 ;;
esac
src="$root/runtime/kontext-linux-$arch"
[ -r "$src" ] || exit 0

# Size and time of the bundled file: both change when the plugin updates.
want=$(ls -ln "$src" 2>/dev/null)
if [ ! -x "$bin" ] || [ "$(cat "$state/bin/.stamp" 2>/dev/null)" != "$want" ]; then
	mkdir -p "$state/bin" 2>/dev/null || exit 0
	chmod 700 "$state" 2>/dev/null
	# Copied aside and moved into place, so a hook that runs at the same
	# moment never executes half a file.
	tmp="$bin.$$"
	if ! { cp "$src" "$tmp" && chmod 755 "$tmp" && mv -f "$tmp" "$bin"; } 2>/dev/null; then
		rm -f "$tmp" 2>/dev/null
		log "$1" "could not install the binary into $state/bin"
		exit 0
	fi
	if ! "$bin" --version </dev/null >/dev/null 2>&1; then
		log "$1" "the installed binary does not run"
		exit 0
	fi
	printf '%s\n' "$want" >"$state/bin/.stamp"
	log "$1" "installed $("$bin" --version </dev/null 2>/dev/null | head -1)"
fi

exec "$bin" plugin-hook "$1" --plugin-root "$root"
