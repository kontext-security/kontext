#!/bin/sh
# Smoke test: runs the plugin's hook script in a throwaway Linux container,
# as root with nothing installed, the way a session Claude hosts is.
#
#   sh test/smoke.sh [image]        default image: debian:bookworm-slim
#
# Needs runtime/kontext-linux-<arch>, which `sh build.sh --no-config` builds.
# The plugin folder is mounted read-only and without config.env, so no real
# token is involved. See smoke-in-container.sh for what it covers.

set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
image=${1:-debian:bookworm-slim}
ls "$root"/runtime/kontext-linux-* >/dev/null 2>&1 || {
	echo "smoke.sh: no binaries in runtime/: run sh build.sh --no-config first" >&2
	exit 1
}

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/plugin"
cp -R "$root/.claude-plugin" "$root/hooks" "$root/scripts" "$root/runtime" "$stage/plugin/"
# Claude delivers plugin files without an exec bit.
chmod -R a-x+X "$stage/plugin"

# A stand-in for the session's egress proxy, for the checks on a refused API
# host. Built for both machines a container can be; the test picks its own.
repo=$(CDPATH='' cd -- "$root/../.." && pwd)
for arch in amd64 arm64; do
	(cd "$repo" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$stage/refusingproxy-$arch" ./plugins/claude/test/refusingproxy)
done

docker run --rm \
	-v "$stage/plugin:/plugin:ro" \
	-v "$stage/refusingproxy-amd64:/refusingproxy-amd64:ro" \
	-v "$stage/refusingproxy-arm64:/refusingproxy-arm64:ro" \
	-v "$root/test/smoke-in-container.sh:/smoke.sh:ro" \
	"$image" sh /smoke.sh
