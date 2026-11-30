#!/bin/sh
# Runs inside a throwaway Linux container (see smoke.sh). It plays Claude: it
# calls the hook script the way hooks.json does, with a payload on stdin, and
# checks what is left behind.
#
# The API address points at a closed local port, so this covers the install,
# the config, the daemon's start and restart, and the hook round trip. A
# stand-in proxy covers the refused API host. It does not cover enrolment,
# policy or upload: those need a real workspace.

set -u
HOOK="sh /plugin/scripts/kontext-hook.sh"
STATE="$HOME/.kontext-plugin"
SOCK=/tmp/kontext-managed-observe-$(id -u)/kontext.sock
fails=0

export CLAUDE_PLUGIN_ROOT=/plugin
export CLAUDE_CODE_ENTRYPOINT=remote_cowork
export CLAUDE_CODE_USER_EMAIL=test.user@example.com
export KONTEXT_INSTALL_TOKEN=smoke-test-not-a-real-token
export KONTEXT_CLOUD_URL=http://127.0.0.1:9
export KONTEXT_PLUGIN_DEBUG=1

ok() { printf '  ok    %s\n' "$1"; }
bad() {
	printf '  FAIL  %s\n' "$1"
	fails=$((fails + 1))
}
check() { # check <description> <command...>
	d=$1
	shift
	if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi
}
now_ms() { date +%s%3N; }

payload() { # payload <event> [extra json fields]
	printf '{"session_id":"smoke-1","transcript_path":"/tmp/smoke.jsonl","cwd":"/root","hook_event_name":"%s"%s}' "$1" "${2:-}"
}
PRE=',"tool_name":"Bash","tool_input":{"command":"echo hi"},"tool_use_id":"toolu_smoke_1"'
POST=',"tool_name":"Bash","tool_input":{"command":"echo hi"},"tool_response":{"stdout":"hi","stderr":""},"tool_use_id":"toolu_smoke_1"'

run_hook() { # run_hook <alias> <event> [extra]; sets RC, OUT, MS
	t0=$(now_ms)
	OUT=$(payload "$2" "${3:-}" | timeout 40 $HOOK "$1" 2>/tmp/hook.stderr)
	RC=$?
	MS=$(($(now_ms) - t0))
	printf '  ..    %-22s exit %s, %s ms, stdout %s bytes\n' "$1" "$RC" "$MS" "$(printf '%s' "$OUT" | wc -c | tr -d ' ')"
}
denied() { case "$OUT" in *'"permissionDecision":"deny"'*) return 0 ;; esac; return 1; }
daemons() {
	n=0
	for d in /proc/[0-9]*; do
		tr '\0' ' ' <"$d/cmdline" 2>/dev/null | grep -q '[k]ontext managed-observe-daemon' && n=$((n + 1))
	done
	echo "$n"
}
kill_daemon() {
	for d in /proc/[0-9]*; do
		tr '\0' ' ' <"$d/cmdline" 2>/dev/null | grep -q '[k]ontext managed-observe-daemon' && kill -9 "${d#/proc/}" 2>/dev/null
	done
	sleep 0.3
}
# A start within the last few seconds counts as still coming up, and a hook
# then starts no second daemon. A section that kills the daemon and wants the
# next hook to start one clears that mark, as time would.
forget_start() { rm -f "$STATE/daemon-start.stamp"; }

echo "== 1. outside a session Claude hosts the script does nothing"
(
	unset CLAUDE_CODE_ENTRYPOINT
	payload PreToolUse "$PRE" | timeout 40 $HOOK pre-tool-use >/tmp/out 2>&1
	echo $? >/tmp/rc
)
[ "$(cat /tmp/rc)" -eq 0 ] && [ ! -s /tmp/out ] && ok "exits 0 with no answer" || bad "exit $(cat /tmp/rc), output: $(cat /tmp/out)"
[ ! -e "$STATE" ] && ok "leaves nothing behind" || bad "created $STATE"

echo "== 2. first hook of a fresh session"
run_hook session-start SessionStart ',"source":"startup"'
[ "$RC" -eq 0 ] && ok "session-start exits 0" || bad "session-start exit $RC: $(cat /tmp/hook.stderr)"
check "binary installed and executable" test -x "$STATE/bin/kontext"
check "managed.json written" test -s "$STATE/managed.json"
check "config carries the user's email" grep -q '"user_email": "test.user@example.com"' "$STATE/managed.json"
check "config holds a reference to the token, not the token" sh -c "grep -q 'env:KONTEXT_INSTALL_TOKEN' '$STATE/managed.json' && ! grep -q smoke-test-not-a-real-token '$STATE/managed.json'"
[ "$(daemons)" -eq 1 ] && ok "one daemon running" || bad "daemons running: $(daemons)"
check "daemon socket exists" test -S "$SOCK"
check "log says the daemon was started" grep -q 'started the daemon on cowork-cloud' "$STATE/hook.log"
check "log times the hook" grep -Eq 'session-start\[[0-9]+\] took [0-9.]+ ms to get ready and [0-9.]+ ms in the hook, exit 0' "$STATE/hook.log"

echo "== 3. a tool call"
run_hook pre-tool-use PreToolUse "$PRE"
[ "$RC" -eq 0 ] && ! denied && ok "pre-tool-use lets the call through (no policy reachable)" || bad "pre-tool-use exit $RC: $OUT $(cat /tmp/hook.stderr)"
run_hook pre-tool-use PreToolUse "$PRE"
[ "$MS" -lt 1500 ] && ok "second pre-tool-use under 1.5 s ($MS ms)" || bad "second pre-tool-use took $MS ms"
run_hook post-tool-use PostToolUse "$POST"
[ "$RC" -eq 0 ] && ok "post-tool-use exits 0" || bad "post-tool-use exit $RC"
run_hook stop Stop
[ "$RC" -eq 0 ] && ok "stop exits 0" || bad "stop exit $RC"
[ "$(daemons)" -eq 1 ] && ok "still one daemon" || bad "daemons after a turn: $(daemons)"

echo "== 4. the VM pauses: daemon gone, socket file left behind"
kill_daemon
forget_start
[ "$(daemons)" -eq 0 ] && ok "daemon killed" || bad "daemon still running"
[ -S "$SOCK" ] && echo "  ..    stale socket file is there, as after a pause" || echo "  ..    socket file went away with the daemon"
run_hook pre-tool-use PreToolUse "$PRE"
[ "$RC" -eq 0 ] && ok "next hook exits 0" || bad "hook after pause exit $RC"
[ "$(daemons)" -eq 1 ] && ok "daemon restarted by that hook" || bad "daemons after restart: $(daemons)"

echo "== 5. six hooks at once with no daemon"
kill_daemon
forget_start
i=0
while [ "$i" -lt 6 ]; do
	(payload PreToolUse "$PRE" | timeout 40 $HOOK pre-tool-use >/dev/null 2>&1) &
	i=$((i + 1))
done
wait
sleep 0.5
[ "$(daemons)" -eq 1 ] && ok "exactly one daemon after the race" || bad "daemons after the race: $(daemons)"
[ "$(grep -c 'started the daemon' "$STATE/hook.log")" -eq 3 ] && ok "six hooks made one start (three in all so far)" || bad "starts logged: $(grep -c 'started the daemon' "$STATE/hook.log"), want 3"

echo "== 6. no token"
kill_daemon
forget_start
(
	unset KONTEXT_INSTALL_TOKEN
	payload PreToolUse "$PRE" | timeout 40 $HOOK pre-tool-use >/tmp/out 2>&1
	echo $? >/tmp/rc
)
[ "$(cat /tmp/rc)" -eq 0 ] && ok "hook exits 0 without a token" || bad "exit $(cat /tmp/rc) without a token"
[ "$(daemons)" -eq 0 ] && ok "no daemon started without a token" || bad "a daemon started without a token"
check "log says the token is missing" grep -q 'no install token' "$STATE/hook.log"

echo "== 7. a real Cowork cloud task: no email, an account id"
kill_daemon
rm -rf "$STATE"
(
	unset CLAUDE_CODE_USER_EMAIL
	export CLAUDE_CODE_ACCOUNT_UUID=0F8FAD5B-D9CB-469F-A165-70867728950E
	payload SessionStart ',"source":"startup"' | timeout 40 $HOOK session-start >/dev/null 2>&1
)
check "no email is written" sh -c "! grep -q user_email '$STATE/managed.json'"
check "the label carries the account id" grep -q '"label": "cowork-cloud 0f8fad5b-d9cb-469f-a165-70867728950e"' "$STATE/managed.json"
check "log says no user was found here" grep -q 'user from none, account id 0f8fad5b' "$STATE/hook.log"

echo "== 8. the session's network policy refuses the API host"
case "$(uname -m)" in
x86_64 | amd64) PROXY=/refusingproxy-amd64 ;;
*) PROXY=/refusingproxy-arm64 ;;
esac
cp "$PROXY" /tmp/refusingproxy && chmod 755 /tmp/refusingproxy
echo deny >/tmp/proxy.mode
/tmp/refusingproxy 127.0.0.1:3128 /tmp/proxy.mode &
PROXY_PID=$!
sleep 0.5
kill_daemon
rm -rf "$STATE"
export KONTEXT_CLOUD_URL=https://kontext-api.test
export https_proxy=http://127.0.0.1:3128 HTTPS_PROXY=http://127.0.0.1:3128

run_hook session-start SessionStart ',"source":"startup"'
[ "$RC" -eq 0 ] && ! denied && ok "session-start is not blocked" || bad "session-start: exit $RC, stdout $OUT"
check "the log names the refused host" grep -q 'network policy refuses kontext-api.test' "$STATE/hook.log"

run_hook pre-tool-use PreToolUse "$PRE"
denied && ok "the tool call is denied" || bad "the tool call was not denied: $OUT"
[ "$RC" -eq 0 ] && ok "the denial is a hook answer, exit 0" || bad "denial exit $RC"
case "$OUT" in *kontext-api.test*'Allowed websites'*) ok "a Cowork task is told the host and where Cowork keeps the list" ;; *) bad "no Cowork instruction: $OUT" ;; esac
sleep 1
grep -q 'Forbidden' "$STATE/daemon.log" && ok "the daemon was refused by the same proxy" ||
	bad "the daemon's log shows no refusal: $(tail -2 "$STATE/daemon.log" | cut -c1-200)"

run_hook post-tool-use PostToolUse "$POST"
[ "$RC" -eq 0 ] && ! denied && ok "other hooks still run" || bad "post-tool-use: exit $RC, stdout $OUT"

OUT=$(export CLAUDE_CODE_ENTRYPOINT=cli CLAUDE_CODE_REMOTE=true; payload PreToolUse "$PRE" | timeout 40 $HOOK pre-tool-use 2>/dev/null)
case "$OUT" in *'"permissionDecision":"deny"'*'Allowed domains'*) ok "a Claude Code cloud session is told to edit its environment" ;; *) bad "no Claude Code cloud instruction: $OUT" ;; esac

echo allow >/tmp/proxy.mode
run_hook pre-tool-use PreToolUse "$PRE"
! denied && ok "the next call passes once the host is allowed" || bad "still denied after the host was allowed"
check "the log says the host is reachable again" grep -q 'kontext-api.test is reachable again' "$STATE/hook.log"

echo deny >/tmp/proxy.mode
rm -f "$STATE/net.verdict"
OUT=$(export KONTEXT_BLOCK_WHEN_REFUSED=0; payload PreToolUse "$PRE" | timeout 40 $HOOK pre-tool-use 2>/dev/null)
denied && bad "KONTEXT_BLOCK_WHEN_REFUSED=0 still denied" || ok "KONTEXT_BLOCK_WHEN_REFUSED=0 never blocks"

echo broken >/tmp/proxy.mode
rm -f "$STATE/net.verdict"
run_hook pre-tool-use PreToolUse "$PRE"
! denied && ok "a proxy error that is not a refusal does not block" || bad "blocked on a 502 from the proxy"

kill "$PROXY_PID" 2>/dev/null
sleep 0.3
rm -f "$STATE/net.verdict"
run_hook pre-tool-use PreToolUse "$PRE"
! denied && ok "an unreachable proxy does not block" || bad "blocked with the proxy down"
kill_daemon

echo
echo "== managed.json"
cat "$STATE/managed.json"
echo "== hook.log (last 14 lines)"
tail -14 "$STATE/hook.log"
echo "== daemon.log (last 8 lines)"
tail -8 "$STATE/daemon.log" | cut -c1-220
echo
if [ "$fails" -eq 0 ]; then echo "SMOKE: all checks passed"; else echo "SMOKE: $fails check(s) failed"; fi
exit "$fails"
