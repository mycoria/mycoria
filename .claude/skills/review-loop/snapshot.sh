#!/bin/sh
# Prints the git tree of the working tree as it is now, tracked and untracked
# files without the ignored ones. It does not touch the index, the stash or the
# files. `git diff <tree> <tree>` then shows every change between two
# snapshots, new files included, which a plain `git diff` leaves out.
set -eu

cd "$(git rev-parse --show-toplevel)"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# Build the tree in a throwaway index. Start from a copy of the real one, so
# that files added past .gitignore stay in. `cp -p` keeps its mtime: with a new
# one, git would trust its cached file stats for files changed in the same
# second as the index, and keep their old content.
index="$(git rev-parse --git-path index)"
if [ -f "$index" ]; then
	cp -p "$index" "$tmp/index"
fi
GIT_INDEX_FILE="$tmp/index" git add -A
GIT_INDEX_FILE="$tmp/index" git write-tree
