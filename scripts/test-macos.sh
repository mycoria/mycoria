#!/bin/sh
# Tests the router on a real interface of macOS, which the Go tests cannot, as
# that needs root: the router creates the interface with its address and
# routes, its dashboard and resolver answer through it, macOS asks the
# resolver for .myco names, and the router stops cleanly. The router connects
# to nobody.
#
# Without an argument, it builds the router and tests it: it runs itself again
# as root through sudo, which may ask for the password, with the binary as the
# argument. Only that part runs as root, so that root owns nothing in the
# user's Go cache. CI and `just test-macos` run it.
set -eu

fail() {
	echo "test-macos: $*" >&2
	exit 1
}

[ "$(uname -s)" = Darwin ] || fail "needs macOS"

if [ $# -eq 0 ]; then
	cd "$(dirname "$0")/.."
	bin=$(mktemp -d)
	trap 'rm -rf "$bin"' EXIT
	trap 'exit 1' HUP INT TERM # Once the part that runs as root has ended.
	CGO_ENABLED=0 go build -o "$bin/mycoria" ./cmd/mycoria # Without cgo, as releases are.
	sudo sh scripts/test-macos.sh "$bin/mycoria"
	exit
fi

mycoria=$1
api=fd00::b909 # Where the dashboard and the resolver listen.

# tunnel prints the interface of the route to the prefix $1, or nothing if there
# is no route to exactly this prefix.
tunnel() {
	netstat -rn -f inet6 | awk -v prefix="$1" '$1 == prefix { print $4 }'
}

[ -z "$(tunnel fd00::/8)" ] || fail "fd00::/8 goes to $(tunnel fd00::/8) already: stop the router that runs on this Mac first"

# In a virtual machine, the router and the DNS server of the host can answer, so
# that the checks below pass without the router that they test. dig asks the DNS
# server itself, so that macOS does not cache that the name does not exist.
if curl -s -m 2 -o /dev/null "http://[$api]/"; then
	fail "$api answers already: stop the router that answers, such as one on the host of this virtual machine"
fi
if [ "$(dig router.myco AAAA +short +time=2 +tries=1)" = "$api" ]; then
	fail "the DNS server finds router.myco already: stop the router that it asks, such as one on the host of this virtual machine"
fi

resolver_file=/etc/resolver/myco
if [ -e "$resolver_file" ] || [ -L "$resolver_file" ]; then
	fail "$resolver_file exists already: remove it if you do not need it"
fi
had_dir=""
[ ! -d /etc/resolver ] || had_dir=1

work=$(mktemp -d)
router="" # The process ID of the router while it runs.

# stop_router stops the router, or kills it if it takes more than 20 seconds.
# It returns the router's exit status. SIGTERM also ends a router that is still
# starting: until it handles signals, it ignores SIGINT, as sh starts a
# background command like that.
stop_router() {
	kill -TERM "$router" 2>/dev/null || true
	for _ in $(seq 40); do
		kill -0 "$router" 2>/dev/null || break
		sleep 0.5
	done
	kill -KILL "$router" 2>/dev/null || true
	wait "$router"
}

# cleanup leaves nothing behind, whatever failed, and shows the log if
# something did. Neither another signal nor a failure, such as to write to a
# terminal that was closed, ends it early.
cleanup() {
	status=$?
	trap '' HUP INT TERM
	set +e
	if [ -n "$router" ]; then
		stop_router
	fi
	if [ "$status" -ne 0 ] && [ -e "$work/log" ]; then
		cat "$work/log" >&2
	fi
	rm -rf "$work" "$resolver_file" # A router that was killed leaves the file.
	[ -n "$had_dir" ] || rmdir /etc/resolver 2>/dev/null # The router keeps it.
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

"$mycoria" config generate DE --dir "$work" >/dev/null
cat >"$work/config.yaml" <<'EOF'
router:
    listen: ["tcp://127.0.0.1:47369"]
    auto_connect: false
EOF
"$mycoria" run --dir "$work" --log debug >"$work/log" 2>&1 &
router=$!

# Wait until the router answers. The checks below fail if it never does.
for _ in $(seq 30); do
	if curl -s -m 2 -o /dev/null "http://[$api]/"; then
		break
	fi
	kill -0 "$router" 2>/dev/null || fail "the router stopped by itself"
	sleep 0.5
done

interface=$(tunnel fd00::/8)
[ -n "$interface" ] || fail "no route for fd00::/8"
# The dashboard also answers through the route above, unless the local network has
# a more specific one. With the length, netstat prints only a route that was
# added, not an entry that macOS made for the address itself.
[ "$(tunnel "$api/128")" = "$interface" ] || fail "no route for $api/128 through $interface"
address=$(ifconfig "$interface" | awk '$1 == "inet6" && $3 == "prefixlen" && $4 == 8 { print $2 }')
[ -n "$address" ] || fail "$interface has no address with the prefix length 8"

# Any HTTP status will do: what the dashboard answers is for its own tests.
from=$(curl -s -m 10 -o /dev/null -w '%{local_ip}' "http://[$api]/") || fail "the dashboard does not answer"
[ "$from" = "$address" ] || fail "macOS asks the dashboard from $from, not from the router's address $address"

answer=$(dig "@$api" router.myco AAAA +short +time=5 +tries=1) || true
[ "$answer" = "$api" ] || fail "the resolver says \"$answer\" for router.myco, not $api"

# By name, as programs ask: without public IPv6, this needs the flags in the
# router's resolver file, which dig does not read. macOS takes a moment to
# notice the file.
for _ in $(seq 20); do
	found=$(curl -s -m 2 -o /dev/null -w '%{remote_ip}' http://router.myco/) || true
	[ "$found" != "$api" ] || break
	sleep 0.5
done
[ "$found" = "$api" ] || fail "macOS finds \"$found\" for router.myco, not $api: if a profile sets up encrypted DNS on this Mac, exclude the domain myco in it"

# On a Mac without public IPv6, the router also adds a route for Chromium, and
# only warns if it cannot.
if grep 'chromium workaround' "$work/log" | grep -q failed; then
	fail "the router could not add its route for Chromium"
fi

stop_router || fail "the router did not stop cleanly: exit status $?"
router=""
[ ! -e "$resolver_file" ] || fail "the router left $resolver_file"

echo "test-macos: passed"
