#!/bin/sh
# Publishes the release files in cmd/mycoria/dist, the binaries that
# SHA256SUMS lists and SHA256SUMS itself, to the GitHub release of the tag
# $TAG in the repository $GITHUB_REPOSITORY, with gh, which $GH_TOKEN
# authorizes. The Release job in .github/workflows/go.yml runs it, after
# scripts/build-release.sh.
#
# If the tag has no release, it creates a draft with the files and the notes
# that GitHub generates, for the maintainer to edit and publish; a tag with a
# SemVer pre-release, such as v1.2.3-rc.1, makes it a prerelease.
#
# If the tag has a release, which the maintainer may have written and even
# published before this runs, it only adds the files that the release lacks,
# and leaves its title, notes and draft and prerelease state alone. A file that
# the release holds with the same SHA-256 is skipped, so that a re-run passes.
# One that it holds with another SHA-256 fails the run before anything is
# uploaded: replacing a file of a published release would change what people
# may have downloaded and checked already. On a repository with immutable
# releases, GitHub refuses files for a published release.
#
# Should a second release of the tag come about, such as a draft that someone
# creates while this runs, it fails and names them: delete all but one, and
# run it again.
set -eu

: "${TAG:?}" "${GITHUB_REPOSITORY:?}"
export TAG # gh's --jq reads it as env.TAG.

cd "$(dirname "$0")/../cmd/mycoria/dist"
files="$(awk '{ print $2 }' SHA256SUMS) SHA256SUMS"

# Only the list of releases shows drafts; looking a release up by its tag
# does not.
ids=$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases?per_page=100" \
	--jq '.[] | select(.tag_name == env.TAG) | .id')

case "$ids" in
"")
	prerelease=""
	case "$TAG" in
	*-*) prerelease="--prerelease" ;;
	esac
	echo "Creating a draft release of $TAG"
	# shellcheck disable=SC2086 # $prerelease is empty or one flag; $files one name per file.
	gh release create "$TAG" --repo "$GITHUB_REPOSITORY" --draft --verify-tag \
		--title "$TAG" --generate-notes $prerelease $files
	exit 0
	;;
*[!0-9]*)
	echo "$TAG has several releases, with these IDs: delete all but one, then run this again" >&2
	echo "$ids" >&2
	exit 1
	;;
esac

echo "Adding the files that release $ids of $TAG lacks, without changing the release"
assets=$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases/$ids/assets?per_page=100" \
	--jq '.[] | "\(.name) \(.digest)"')
missing=""
for file in $files; do
	digest="sha256:$(sha256sum "$file" | cut -d ' ' -f 1)"
	published=$(printf '%s\n' "$assets" | awk -v name="$file" '$1 == name { print $2 }')
	if [ -z "$published" ]; then
		missing="$missing $file"
	elif [ "$published" = "$digest" ]; then
		echo "$file: in the release already"
	else
		echo "$file: the release holds another file of this name, $published, not $digest: delete it from the release to replace it" >&2
		exit 1
	fi
done
if [ -n "$missing" ]; then
	# shellcheck disable=SC2086 # One name per file.
	gh release upload "$TAG" --repo "$GITHUB_REPOSITORY" $missing
fi
