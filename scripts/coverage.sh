#!/bin/sh
# Runs the tests with the race detector and fails if the total statement
# coverage drops below the floor: COVERAGE_MIN percent, default below. CI and
# `just cover` share this script, so the two cannot drift. Raise the floor
# when coverage rises; never lower it to make a change pass. The total counts
# the packages without tests as uncovered, and is the one `go tool cover -func`
# reports, which leaves out statements in package-level initializers. Go
# releases can count statements differently, so measure with the release CI
# runs, the latest patch release of the minor version in go.mod, before
# changing the floor.
set -eu

cd "$(dirname "$0")/.."

min="${COVERAGE_MIN:-26}"
go test -race -coverprofile=coverage.out ./...

total=$(go tool cover -func=coverage.out | awk '/^total:/ { sub("%", "", $NF); print $NF }')
if [ -z "$total" ]; then
	echo "Could not read the total coverage from coverage.out." >&2
	exit 1
fi
if awk -v total="$total" -v min="$min" 'BEGIN { exit !(total < min) }'; then
	echo "Coverage ${total}% is below the floor of ${min}%." >&2
	exit 1
fi
echo "Coverage ${total}% (floor ${min}%)."
