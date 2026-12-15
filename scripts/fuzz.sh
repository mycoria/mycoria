#!/bin/sh
# Runs every fuzz target briefly, as a smoke test. CI and `just fuzz` share
# this loop, so the two cannot drift. FUZZTIME sets the per-target fuzzing
# time (default 10s). Fails when no fuzz targets are found.
set -eu

cd "$(dirname "$0")/.."

# Go fuzzes one target of one package at a time. Find the packages with fuzz
# targets first, so that only they are compiled to list their targets. Take
# the packages from go list, which leaves out what `go test ./...` leaves out:
# testdata, directories starting with a dot or an underscore, and nested
# modules, such as the worktrees of other sessions.
packages=$(go list -f '{{.ImportPath}} {{.Dir}}' ./... | while read -r pkg dir; do
	if grep -qs '^func Fuzz' "$dir"/*_test.go; then
		echo "$pkg"
	fi
done)
if [ -z "$packages" ]; then
	echo "no fuzz targets found" >&2
	exit 1
fi

for pkg in $packages; do
	# The list output ends with a summary line, which the grep drops.
	targets=$(go test -list '^Fuzz' "$pkg" | grep '^Fuzz')
	# Minimizing a new interesting input may take up to 60s by default, which
	# would spend a short run's whole time minimizing instead of fuzzing.
	for target in $targets; do
		go test -run='^$' -fuzz="^${target}\$" -fuzztime="${FUZZTIME:-10s}" -fuzzminimizetime=1s "$pkg"
	done
done
