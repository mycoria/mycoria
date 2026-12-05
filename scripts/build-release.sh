#!/bin/sh
# Builds mycoria for every supported platform into cmd/mycoria/dist. Each
# build goes through cmd/mycoria/build, which sets the version, build source
# and build time that `mycoria version` reports. CI and `just release` share
# this script, so the two cannot drift; a new platform also goes into the
# release files in .github/workflows/go.yml.
set -eu

cd "$(dirname "$0")/../cmd/mycoria"

GOOS=linux GOARCH=amd64 ./build -o dist/mycoria_linux_amd64
GOOS=linux GOARCH=arm64 ./build -o dist/mycoria_linux_arm64
GOOS=linux GOARCH=arm GOARM=7 ./build -o dist/mycoria_linux_armv7
GOOS=windows GOARCH=amd64 ./build -o dist/mycoria_windows_amd64.exe
GOOS=windows GOARCH=arm64 ./build -o dist/mycoria_windows_arm64.exe
