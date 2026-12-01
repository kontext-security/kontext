#!/bin/sh
# Checks a plugin package that is about to be published: the zip that
# `build.sh --no-config` writes, the same file for every workspace.
#
#   sh test/check-package.sh <package.zip> [version]
#
# It refuses a package that holds a settings file, because config.env is
# where a workspace's key lives and a published package must not have one. It
# also refuses a top-level bin/ folder, which Claude does not accept, a
# missing file, and a manifest whose version is the repo's placeholder or,
# with a version given, any other than that one.

set -eu

die() {
	echo "check-package.sh: $*" >&2
	exit 1
}

[ $# -ge 1 ] && [ $# -le 2 ] || die "usage: check-package.sh <package.zip> [version]"
zip=$1
want_version=${2:-}
[ -f "$zip" ] || die "no file $zip"
command -v unzip >/dev/null 2>&1 || die "unzip is not installed"

contents=$(unzip -Z1 "$zip") || die "$zip is not a zip unzip can read"
echo "$contents" | sort

has() {
	echo "$contents" | grep -qx -- "$1"
}

if echo "$contents" | grep -qE '(^|/)config\.env$'; then
	die "the package holds a config.env, and so a workspace key"
fi
if echo "$contents" | grep -q '^bin/'; then
	die "the package has a top-level bin/ folder, which Claude refuses"
fi
for want in \
	.claude-plugin/plugin.json \
	hooks/hooks.json \
	scripts/kontext-hook.sh \
	runtime/kontext-linux-amd64 \
	runtime/kontext-linux-arm64; do
	has "$want" || die "the package has no $want at its top level"
done

version=$(unzip -p "$zip" .claude-plugin/plugin.json | sed -n 's/^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)
[ -n "$version" ] || die "the manifest names no version"
[ "$version" != "0.0.0" ] || die "the manifest still has the 0.0.0 placeholder"
if [ -n "$want_version" ] && [ "$version" != "$want_version" ]; then
	die "the manifest says version $version, not $want_version"
fi

echo "check-package.sh: $(basename "$zip") is a package of version $version without a key"
