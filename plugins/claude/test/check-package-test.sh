#!/bin/sh
# Tests check-package.sh against small zips made here: one good package and
# one for each thing the check has to refuse. No build and no network.
#
#   sh test/check-package-test.sh

set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
check="$here/check-package.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failed=0

# package <name> <version>: a folder with everything a package holds.
package() {
	dir="$work/$1"
	mkdir -p "$dir/.claude-plugin" "$dir/hooks" "$dir/scripts" "$dir/runtime"
	printf '{\n  "name": "kontext",\n  "version": "%s"\n}\n' "$2" >"$dir/.claude-plugin/plugin.json"
	echo '{}' >"$dir/hooks/hooks.json"
	echo '#!/bin/sh' >"$dir/scripts/kontext-hook.sh"
	echo amd64 >"$dir/runtime/kontext-linux-amd64"
	echo arm64 >"$dir/runtime/kontext-linux-arm64"
}

pack() {
	(cd "$work/$1" && zip -qr -X "$work/$1.zip" .)
}

# expect <ok|refused> <what the case is> <zip> [version]
expect() {
	want=$1
	what=$2
	shift 2
	if sh "$check" "$@" >"$work/out.txt" 2>&1; then got=ok; else got=refused; fi
	if [ "$got" = "$want" ]; then
		echo "ok       $what"
	else
		echo "FAILED   $what: $got, want $want"
		sed 's/^/           /' "$work/out.txt"
		failed=1
	fi
}

package good 1.26.0
pack good
expect ok "a complete package" "$work/good.zip"
expect ok "a complete package of the version asked for" "$work/good.zip" 1.26.0
expect refused "a package of another version than the release" "$work/good.zip" 1.27.0
expect refused "a file that is not there" "$work/none.zip"

package with-key 1.26.0
echo 'KONTEXT_INSTALL_TOKEN=made-up' >"$work/with-key/config.env"
pack with-key
expect refused "a package that holds a settings file, and so a key" "$work/with-key.zip"

package nested-key 1.26.0
echo 'KONTEXT_INSTALL_TOKEN=made-up' >"$work/nested-key/scripts/config.env"
pack nested-key
expect refused "a settings file in a subfolder" "$work/nested-key.zip"

package with-bin 1.26.0
mkdir "$work/with-bin/bin"
echo x >"$work/with-bin/bin/kontext"
pack with-bin
expect refused "a top-level bin folder, which Claude refuses" "$work/with-bin.zip"

package placeholder 0.0.0
pack placeholder
expect refused "a manifest still at the 0.0.0 placeholder" "$work/placeholder.zip"

for missing in .claude-plugin/plugin.json hooks/hooks.json scripts/kontext-hook.sh runtime/kontext-linux-amd64 runtime/kontext-linux-arm64; do
	name="without-$(basename "$missing")"
	package "$name" 1.26.0
	rm "$work/$name/$missing"
	pack "$name"
	expect refused "a package without $missing" "$work/$name.zip"
done

package wrapped 1.26.0
mkdir "$work/wrapped-outer"
mv "$work/wrapped" "$work/wrapped-outer/kontext"
(cd "$work/wrapped-outer" && zip -qr -X "$work/wrapped.zip" .)
expect refused "a package with its files inside a folder" "$work/wrapped.zip"

[ "$failed" -eq 0 ] || exit 1
echo "check-package-test: all cases passed"
