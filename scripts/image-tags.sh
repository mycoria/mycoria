#!/bin/sh
# Prints the tags, one per line, of the container image $IMAGE of the release
# of the tag $TAG in the repository $GITHUB_REPOSITORY, from the repository's
# published releases, which gh lists with $GH_TOKEN. The Container image job in
# .github/workflows/go.yml runs it, once it has checked that the release is
# published.
#
# The image always gets its version, such as 0.6.1. Among the published
# releases that are not prereleases and whose tag is a plain version, such as
# v0.6.1, the highest of a minor version also gets the minor version, such as
# 0.6, and the highest of all gets latest. A release published after a higher
# one, such as a patch of an older minor version, or a re-run for an older
# release, so moves neither back. GitHub's own latest release does not count:
# publishing a release makes it the latest by default.
set -eu

: "${TAG:?}" "${IMAGE:?}" "${GITHUB_REPOSITORY:?}"

version=${TAG#v}
echo "$IMAGE:$version"

# A separate assignment, so that a failed listing fails the script.
published=$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases?per_page=100" \
	--jq '.[] | select((.draft or .prerelease) | not) | .tag_name')
versions=$(printf '%s\n' "$published" |
	grep -E '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' | sort -V)

minor=${version%.*}
highest_of_minor=$(printf '%s\n' "$versions" | awk -v prefix="v$minor." 'index($0, prefix) == 1' | tail -n 1)
if [ "$highest_of_minor" = "$TAG" ]; then
	echo "$IMAGE:$minor"
fi
if [ "$(printf '%s\n' "$versions" | tail -n 1)" = "$TAG" ]; then
	echo "$IMAGE:latest"
fi
