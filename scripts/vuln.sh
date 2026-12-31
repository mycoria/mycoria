#!/bin/sh
# Reports the known vulnerabilities that the code can reach, with govulncheck
# pinned in tools/govulncheck/go.mod, for Linux, Windows and macOS: govulncheck
# follows only the code of the platform it analyses, and Mycoria supports all
# three. CI and `just vuln` share this script, so the two cannot drift.
set -eu

cd "$(dirname "$0")/.."

bin="$(mktemp -d)"
trap 'rm -rf "$bin"' EXIT

# Build the tool for this machine once: `GOOS=windows go tool govulncheck`
# would build it for Windows.
go build -modfile=tools/govulncheck/go.mod -o "$bin/govulncheck" golang.org/x/vuln/cmd/govulncheck
for goos in linux windows darwin; do
	echo "Checking the code for $goos"
	GOOS="$goos" "$bin/govulncheck" ./...
done
