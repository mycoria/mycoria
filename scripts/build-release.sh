#!/bin/sh
# Builds mycoria for every supported platform into cmd/mycoria/dist, with
# SHA256SUMS, the checksums of the binaries, which `sha256sum -c SHA256SUMS`
# checks there. Each build goes through cmd/mycoria/build, which sets the
# version, build source and build time that `mycoria version` reports. CI and
# `just release` share this script, so the two cannot drift. A release
# publishes the files that SHA256SUMS lists, see scripts/publish-release.sh.
set -eu

cd "$(dirname "$0")/../cmd/mycoria"

# build GOOS GOARCH [GOARM] builds dist/mycoria_<GOOS>_<GOARCH>, with v<GOARM>
# appended for 32-bit ARM and .exe for Windows, and adds it to $binaries.
binaries=""
build() {
	name="mycoria_$1_$2${3:+v$3}"
	if [ "$1" = windows ]; then
		name="$name.exe"
	fi
	GOOS="$1" GOARCH="$2" GOARM="${3:-}" ./build -o "dist/$name"
	binaries="$binaries $name"
}

build linux amd64
build linux arm64
build linux arm 7
build darwin amd64
build darwin arm64
build windows amd64
build windows arm64

cd dist
if command -v sha256sum >/dev/null; then
	sum="sha256sum"
else
	sum="shasum -a 256" # Older macOS has no sha256sum.
fi
# shellcheck disable=SC2086 # One argument per binary, whose names hold no spaces.
$sum $binaries >SHA256SUMS
