#!/bin/sh
# Checks the Go modules of this repository, the root module and each tool module:
# go.mod and go.sum must be tidy, and the module cache must match go.sum, which
# catches a tampered cache. CI and `just modules` share this script, so the two
# cannot drift; CI also verifies the module cache it restores before building
# with it, though not the build cache restored along with it.
# A new tool module goes into the list below.
set -eu

cd "$(dirname "$0")/.."

for dir in . tools tools/govulncheck; do
	echo "Checking the module in $dir"
	go -C "$dir" mod tidy -diff
	go -C "$dir" mod verify
done
