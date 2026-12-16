#!/bin/sh
# Tests scripts/publish-release.sh and scripts/image-tags.sh, which run only in
# the release jobs of CI, with the one token that may write. A stub of gh logs
# every call and answers the API calls from JSON in the form that GitHub's API
# gives, through jq with the filter that the script passes to --jq, as gh
# does. So a change that breaks either script fails here, not on a release.
# Needs jq and sha256sum. `just check` and CI run it.
set -eu

for tool in jq sha256sum; do
	command -v "$tool" >/dev/null || {
		echo "test-release-scripts: needs $tool" >&2
		exit 1
	}
done

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir "$work/bin" "$work/scripts"
cat >"$work/bin/gh" <<'EOF'
#!/bin/sh
# Stub of gh: logs the call; answers `gh api` with $STUB_RELEASES for the list
# of releases and $STUB_ASSETS for the list of a release's assets, or fails
# if $STUB_FAIL is set.
echo "gh $*" >>"$STUB_LOG"
[ -z "${STUB_FAIL:-}" ] || exit 1
[ "$1" = api ] || exit 0
shift
filter=. endpoint=""
while [ $# -gt 0 ]; do
	case $1 in
	--jq) filter=$2 && shift ;;
	--*) ;;
	*) endpoint=$1 ;;
	esac
	shift
done
case $endpoint in
*/releases/*/assets\?*) json=$STUB_ASSETS ;;
*/releases\?*) json=$STUB_RELEASES ;;
*)
	echo "stub gh: no answer for $endpoint" >&2
	exit 1
	;;
esac
printf '%s' "$json" | jq -r "$filter"
EOF
chmod +x "$work/bin/gh"
PATH="$work/bin:$PATH"
STUB_LOG="$work/log"
export PATH STUB_LOG

cp "$root/scripts/publish-release.sh" "$root/scripts/image-tags.sh" "$work/scripts/"
mkdir -p "$work/cmd/mycoria/dist"
cd "$work/cmd/mycoria/dist"
echo one >mycoria_linux_amd64
echo two >mycoria_windows_amd64.exe
sha256sum mycoria_linux_amd64 mycoria_windows_amd64.exe >SHA256SUMS
digest() {
	echo "sha256:$(sha256sum "$1" | cut -d ' ' -f 1)"
}
amd64=$(digest mycoria_linux_amd64)
exe=$(digest mycoria_windows_amd64.exe)
sums=$(digest SHA256SUMS)
cd "$work"

failures=0
fail() {
	echo "FAIL: $*" >&2
	failures=$((failures + 1))
}

# check NAME WANT_STATUS WANT_OUTPUT WANT_GH_CALLS SCRIPT [VAR=VALUE...]
# runs scripts/SCRIPT with the variables and checks its exit status (0 or
# non-zero), its output and the calls to gh other than the API reads. The
# API reads are not part of WANT_GH_CALLS, so that a call with other options
# that reads the same still passes.
check() {
	name=$1 want_status=$2 want_output=$3 want_calls=$4 script=$5
	shift 5
	: >"$STUB_LOG"
	status=0
	output=$(env TAG=v1.2.3 GITHUB_REPOSITORY=o/r IMAGE=img STUB_RELEASES='[]' STUB_ASSETS='[]' \
		"$@" sh "scripts/$script" 2>/dev/null) || status=$?
	calls=$(grep -v '^gh api ' "$STUB_LOG" || true)
	if [ "$want_status" = 0 ] && [ "$status" != 0 ]; then
		fail "$name: exit status $status, want 0"
	elif [ "$want_status" != 0 ] && [ "$status" = 0 ]; then
		fail "$name: exit status 0, want a failure"
	fi
	if [ "$want_output" != - ] && [ "$output" != "$want_output" ]; then
		fail "$name: output:
$output
want:
$want_output"
	fi
	if [ "$calls" != "$want_calls" ]; then
		fail "$name: gh calls:
$calls
want:
$want_calls"
	fi
}

# publish-release.sh

files="mycoria_linux_amd64 mycoria_windows_amd64.exe SHA256SUMS"
release='[{"id": 7, "tag_name": "v1.2.3"}]'
assets() {
	printf '['
	sep=""
	for pair in "$@"; do
		printf '%s{"name": "%s", "digest": %s}' "$sep" "${pair%% *}" "${pair#* }"
		sep=", "
	done
	printf ']'
}

check "publish: new release" 0 - \
	"gh release create v1.2.3 --repo o/r --draft --verify-tag --title v1.2.3 --generate-notes $files" \
	publish-release.sh
check "publish: new prerelease" 0 - \
	"gh release create v1.2.3-beta.1 --repo o/r --draft --verify-tag --title v1.2.3-beta.1 --generate-notes --prerelease $files" \
	publish-release.sh TAG=v1.2.3-beta.1
check "publish: only other tags have releases" 0 - \
	"gh release create v1.2.3 --repo o/r --draft --verify-tag --title v1.2.3 --generate-notes $files" \
	publish-release.sh STUB_RELEASES='[{"id": 6, "tag_name": "v1.2.2"}, {"id": 8, "tag_name": "v1.2.3-rc.1"}]'
check "publish: two releases of the tag" 1 - "" \
	publish-release.sh STUB_RELEASES='[{"id": 7, "tag_name": "v1.2.3"}, {"id": 9, "tag_name": "v1.2.3"}]'
check "publish: release without files" 0 - \
	"gh release upload v1.2.3 --repo o/r $files" \
	publish-release.sh STUB_RELEASES="$release"
check "publish: release with some files" 0 - \
	"gh release upload v1.2.3 --repo o/r mycoria_windows_amd64.exe SHA256SUMS" \
	publish-release.sh STUB_RELEASES="$release" \
	STUB_ASSETS="$(assets "mycoria_linux_amd64 \"$amd64\"" "notes.txt \"sha256:00\"")"
check "publish: release with every file" 0 - "" \
	publish-release.sh STUB_RELEASES="$release" \
	STUB_ASSETS="$(assets "mycoria_linux_amd64 \"$amd64\"" "mycoria_windows_amd64.exe \"$exe\"" "SHA256SUMS \"$sums\"")"
check "publish: release with another file of the name" 1 - "" \
	publish-release.sh STUB_RELEASES="$release" \
	STUB_ASSETS="$(assets "mycoria_linux_amd64 \"$amd64\"" "mycoria_windows_amd64.exe \"$amd64\"")"
check "publish: release with a file without digest" 1 - "" \
	publish-release.sh STUB_RELEASES="$release" STUB_ASSETS="$(assets "mycoria_linux_amd64 null")"
check "publish: gh fails" 1 - "" publish-release.sh STUB_FAIL=1
check "publish: no tag" 1 - "" publish-release.sh TAG=

# image-tags.sh

releases='[
	{"tag_name": "v0.5.0", "draft": false, "prerelease": false},
	{"tag_name": "v0.6.9", "draft": false, "prerelease": false},
	{"tag_name": "v0.6.10", "draft": false, "prerelease": false},
	{"tag_name": "v0.7.0", "draft": false, "prerelease": false},
	{"tag_name": "v0.7.1", "draft": true, "prerelease": false},
	{"tag_name": "v0.8.0-rc.1", "draft": false, "prerelease": true},
	{"tag_name": "v0.8.0", "draft": false, "prerelease": true},
	{"tag_name": "v0.9.0-beta", "draft": false, "prerelease": false},
	{"tag_name": "v10.7.2", "draft": true, "prerelease": false}
]'
tags() {
	check "image tags: $1" 0 "$2" "" image-tags.sh TAG="$1" STUB_RELEASES="$releases"
}
tags v0.7.0 "img:0.7.0
img:0.7
img:latest"
tags v0.6.10 "img:0.6.10
img:0.6"
tags v0.6.9 "img:0.6.9"
tags v0.5.0 "img:0.5.0
img:0.5"
tags v0.7.1 "img:0.7.1"
tags v0.8.0-rc.1 "img:0.8.0-rc.1"
tags v0.8.0 "img:0.8.0"
tags v0.9.0-beta "img:0.9.0-beta"
check "image tags: v1.6.0 after v11.6.1" 0 "img:1.6.0
img:1.6" "" image-tags.sh TAG=v1.6.0 STUB_RELEASES='[
	{"tag_name": "v1.6.0", "draft": false, "prerelease": false},
	{"tag_name": "v11.6.1", "draft": false, "prerelease": false}
]'
check "image tags: gh fails" 1 - "" image-tags.sh TAG=v0.7.0 STUB_FAIL=1
check "image tags: no image" 1 - "" image-tags.sh IMAGE=

if [ "$failures" -gt 0 ]; then
	echo "test-release-scripts: $failures failed" >&2
	exit 1
fi
echo "test-release-scripts: passed"
