#!/bin/sh
# Builds the plugin zip that goes into Claude.
#
#   sh build.sh --no-config [out.zip]   the package without a key, the same
#                                       for every workspace
#   sh build.sh [out.zip]               a workspace's zip, with config.env
#                                       and so with that workspace's key
#
# It builds kontext for Linux on amd64 and arm64 from this checkout, without
# the step-safety model (build tag nostepsafetymodel, about 213 MB less), and
# packs the two binaries with the manifest, the hooks and the script.
#
#   VERSION=1.25.0 sh build.sh --no-config
#       the release's version, written into the package's manifest and the
#       binaries. Without it the version is the latest tag plus a -dev stamp,
#       so a local build sorts after that release and before the next.
#
# A zip with config.env holds a workspace key. It is written readable by you
# only. Keep it as you keep the key.

set -eu

die() {
	echo "build.sh: $*" >&2
	exit 1
}

root=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH='' cd -- "$root/../.." && pwd)
noconfig=0
out=''
for a in "$@"; do
	case "$a" in
	--no-config) noconfig=1 ;;
	*.zip) out=$a ;;
	*) die "unknown argument $a" ;;
	esac
done

command -v go >/dev/null 2>&1 || die "no Go toolchain"
command -v zip >/dev/null 2>&1 || die "zip is not installed"
[ -d "$repo/cmd/kontext" ] || die "$repo is not a kontext checkout"

ref=$(git -C "$repo" rev-parse --short HEAD 2>/dev/null) || ref=unknown
version=${VERSION:-}
if [ -z "$version" ]; then
	tag=$(git -C "$repo" describe --tags --abbrev=0 2>/dev/null | sed 's/^v//') || tag=''
	version="${tag:-0.0.0}-dev.$(date -u +%Y%m%d%H%M)"
fi
case "$version" in
*[!0-9A-Za-z.+-]* | '') die "version '$version' has characters a version cannot have" ;;
esac

if [ "$noconfig" -eq 0 ]; then
	[ -f "$root/config.env" ] || die "no config.env: copy config.env.example and set KONTEXT_INSTALL_TOKEN, or pass --no-config"
	grep -q '^KONTEXT_INSTALL_TOKEN=..*' "$root/config.env" || die "KONTEXT_INSTALL_TOKEN is empty in config.env"
fi

if [ -z "$out" ]; then
	name="kontext-claude-plugin-$version"
	[ "$noconfig" -eq 1 ] || name="$name-with-key"
	out="$root/dist/$name.zip"
fi
case "$out" in /*) ;; *) out="$(pwd)/$out" ;; esac

mkdir -p "$root/runtime"
for arch in amd64 arm64; do
	echo "building kontext-linux-$arch $version from $ref"
	(cd "$repo" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath \
		-tags nostepsafetymodel \
		-ldflags "-s -w -X main.version=$version+slim.$ref" \
		-o "$root/runtime/kontext-linux-$arch" ./cmd/kontext)
done

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/plugin"
cp -R "$root/.claude-plugin" "$root/hooks" "$root/scripts" "$root/runtime" "$stage/plugin/"
parts=".claude-plugin hooks scripts runtime"

# The manifest in the repo carries no version of its own.
manifest="$stage/plugin/.claude-plugin/plugin.json"
grep -q '"version": "0.0.0"' "$manifest" || die "plugin.json no longer has the 0.0.0 placeholder this script replaces"
sed "s/\"version\": \"0.0.0\"/\"version\": \"$version\"/" "$manifest" >"$manifest.new" && mv "$manifest.new" "$manifest"

if [ "$noconfig" -eq 0 ]; then
	cp "$root/config.env" "$stage/plugin/config.env"
	parts="$parts config.env"
fi

mkdir -p "$(dirname -- "$out")"
rm -f "$out"
# Claude refuses a plugin with a top-level bin/ folder, hence runtime/.
# shellcheck disable=SC2086
(umask 077 && cd "$stage/plugin" && zip -qr -X "$out" $parts)

bytes=$(wc -c <"$out" | tr -d ' ')
[ "$bytes" -lt 200000000 ] || die "the zip is $bytes bytes; Claude's limit is 200 MB"
echo "wrote $out ($((bytes / 1048576)) MB)"
if [ "$noconfig" -eq 0 ]; then
	echo "it holds your workspace key: do not share or commit it"
fi
