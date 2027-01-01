# Working on Mycoria

How to change this repository, for human contributors and AI coding agents alike. Claude
Code reads this file through `CLAUDE.md`; GitHub Copilot and most other agents read it
directly. Reviews follow [`REVIEW.md`](REVIEW.md), and for cryptography also
[`REVIEW_CRYPTO.md`](REVIEW_CRYPTO.md); vulnerabilities are reported as
[`SECURITY.md`](SECURITY.md) describes.

## What Mycoria is

`github.com/mycoria/mycoria` is an overlay network daemon. Each node — a router — has an
address that is derived from its public key, connects to peers over TCP, and routes frames
between them with switch labels and a routing table. It gives the local system a TUN
interface, a `.myco` resolver and a dashboard. Traffic between two routers is authenticated
and encrypted end to end; the cryptography comes from [crop](https://github.com/mycoria/crop).

**Any node can send a router input.** Frames, pings and announcements reach a router from
nodes it has never met, before anything is authenticated; peers send handshake messages; the
dashboard and the API are reachable from local programs, from every website that the local
browser opens and, if the config names some, from other routers. A bug here becomes a stalled
router, a hijacked address or traffic that someone else can read, on every node that runs the
release. Nodes of different releases share one network, so what they send each other cannot
change in place.

## Layout

| Package | What it holds |
|---|---|
| root (`instance.go`) | `Instance`: builds the modules, then starts and stops them through `mgr.Group` |
| `cmd/mycoria` | the CLI (`run`, `config generate`, `dashboard`, `version`) and `build`, which sets the version |
| `config` | the settings (`Store`, as a config file holds them) and their parsed form, `Config`; no file access, so that a library user sets up a `Config` without files |
| `config/storage` | reading and writing config files (YAML or JSON) and identity files (`identity.go`), the key of the dashboard's login (`dashboard.go`), the key file mode checks (`secret.go`), the state directory; only `cmd/mycoria` and the root package import it |
| `m` | the shared model: addresses and their verification (`address.go`), address ranges and geo markers, the routing table (`table.go`), switch labels, peering URLs |
| `frame` | frames: the `FrameV2` layout, sealing and signing (`frame_v2_crypto.go`), message types, the pooled `Builder` |
| `peering` | links to peers: listeners, the handshake (`init.go`), link encryption (`link_frame.go`) |
| `switchr` | switches frames between links by switch label |
| `router` | frame dispatch, routing, pings (`ping*.go`: hello with the session key exchange, announcements, pong, errors), TUN traffic, connection policy |
| `state` | per-router sessions: signing, encryption and its key exchange (`session_encryption.go`), replay checks |
| `storage` | persisted state: `JSONFileStorage`, with what the router learns in `state.json` and what the user saves in `saved.json`, and `MemStorage` |
| `tun` | the TUN device, through wireguard-go |
| `api/netstack` | the gVisor IPv6 stack that serves the API and the resolver on `fd00::b909`, and another one that serves the dashboard on the router's address to the routers in `system.dashboard_for` |
| `api/httpapi`, `dashboard` | the local HTTP API with what guards it (`visit.go`, and `login.go` if the config asks for a login), and the dashboard, with its embedded templates |
| `api/dns` | the `.myco` resolver, router advertisements, and the file in `/etc/resolver` that points macOS to the resolver |
| `mgr` | managers, workers, tasks, events and alerts; a worker restarts after an error or a panic |

Platform-specific code is split by file name suffix (`_linux`, `_windows`, `_darwin`); Mycoria
supports Linux, Windows and macOS. `tools/` and `tools/govulncheck/` are separate Go modules
that pin the development tools; `scripts/` holds the shell scripts that CI runs, which the
`Justfile` runs too, all but `publish-release.sh` and `image-tags.sh`: only the release jobs
run those, and `test-release-scripts.sh` tests them.

## Commands

| Command | What it does |
|---|---|
| `just check` | Everything CI runs but the container image check and the tests on Windows and macOS: lint (including the format check), vet, tests with race detector and coverage floor, fuzz smoke test, vulnerability scan, module checks, release script tests, release build |
| `just fmt` | Format the code as lint checks it |
| `just test` | Quick test run |
| `just lint` | golangci-lint, in the version pinned in `tools/go.mod`, on the code changed since `new-from-rev` |
| `just lint-all` | Every lint finding, also in older code |
| `just vet` | go vet on the whole tree, for Linux, Windows and macOS |
| `just cover` | Tests with the race detector; fails below the coverage floor in `scripts/coverage.sh` |
| `just fuzz` | Every fuzz target for 10s (`FUZZTIME=1m just fuzz` for longer) |
| `just bench` | How much traffic whole routers carry and drop, five times; the comment of `BenchmarkThroughput` says how to read the results |
| `just vuln` | govulncheck, in the version pinned in `tools/govulncheck/go.mod`, for Linux, Windows and macOS |
| `just modules` | Every `go.mod`/`go.sum` is tidy and the module cache matches `go.sum` |
| `just release` | The binaries for every supported platform, into `cmd/mycoria/dist` |
| `just test-release-scripts` | The scripts of the release jobs, against a stub of `gh`; needs `jq` and `sha256sum` |
| `just test-macos` | The router on a real interface, on macOS only; needs root, through `sudo` |

Without `just`, run the commands from the `Justfile` directly. The `Justfile` sets
`GOWORK=off`: CI checks this module on its own, and a `go.work` in a parent directory would
otherwise make `go` build against other modules, or fail when it leaves this one out. Set
`GOWORK=off` yourself when you run `go` by hand in such a setup.

The tree has lint findings from before lint was a blocking check, so `.golangci.yml` reports
only the findings in code changed since its `new-from-rev`, in CI as locally. Every change
must lint clean; fix older findings in changes of their own, one concern at a time.

## Rules for every change

### Scope and simplicity

- **Do what was asked, in the fewest files that do it.** Something else worth doing that you
  notice on the way — a neighbouring bug, a cleanup, an old lint finding — is raised, not
  started. Keeping comments and docs true to your change is always in scope.
- **One concern per change.** Never mix a refactor with a behaviour change: a reviewer must be
  able to see exactly what changed in the security-relevant behaviour.
- **The simplest design that works.** Readable beats clever; explicit beats generic. No
  abstraction before its third use, no option nobody asked for, no optimisation without a
  measurement. A rare edge case gets a documented limit rather than machinery — unless it is
  a security hole, which is never an edge case.
- **Follow the patterns already here** (see _Go_). A second way of doing the same thing doubles
  what every reviewer must check.
- **Agents do not commit or push** unless asked to; the maintainer reviews and commits.

### Security

These rules are binding. A change that breaks one is wrong even if its tests pass.

- **Cryptography goes through crop.** Keys, signatures, key exchanges, key derivation, MACs,
  challenges and hashes come from `github.com/mycoria/crop`. Never implement a primitive, and
  don't call a primitive that crop offers directly from `crypto/*` or `golang.org/x/crypto`
  in new code. The direct uses that predate this rule move to crop when their code changes.
  In non-test code, `TestCryptoImports` refuses `math/rand` and every cryptography package
  that it knows but those of `allowedCryptoImports` in `crypto_test.go`. Every call into crop or
  another cryptography package gets a comment with the callee's contract and why the use is
  correct, and a row in the inventory of [`REVIEW_CRYPTO.md`](REVIEW_CRYPTO.md), which
  `TestCryptoInventory` checks.
- **Fail closed on untrusted input.** Anything that comes from another node, a peer, a local
  program, a website or a file — frames, pings, announcements and their attachments, peering
  messages, DNS queries, HTTP requests, the config file, stored state — is validated before
  use, and invalid input returns an error or is dropped. No input may cause a panic: a panic
  stops a worker until `mgr` restarts it after a backoff, so a node that can trigger one
  stalls the router. Check lengths before slicing, and that a length fits the type it is
  converted to.
- **Check names before use.** An algorithm, hash or key type name from another node or from
  storage is checked with `IsValid` before anything uses it: crop's `Hash.New` returns nil
  and `Hash.Digest` panics for an unknown name. Check a key's size before use, and that a
  private key matches its public key: `crop.MakeEd25519KeyPair` checks neither.
- **Authenticate before acting.** Verify the signature or MAC of a frame, ping or message before
  it may change any state — the routing table, a session, a peer, stored router information —
  and verify an address's key before trusting the address. Parts that the frame signature does
  not cover, such as the appendix, stay untrusted until their own signature is checked.
- **Bound what a node can make a router do.** Bound sizes and counts before allocating memory or
  doing expensive work, such as verifying a signature, a key exchange or a key derivation, and
  bound the table entries, sessions, pending pings and goroutines that a node can create. A
  node must not get a router to spend much more than it spends itself.
- **Separate domains.** Derive keys only through crop, with a context that is unique to their
  use, and bind into session keys both public keys and the algorithm. Hash structured data
  through `crop.ValueHasher` or with length prefixes; never concatenate variable-length fields
  into a hash, signature or key derivation input. Signatures over different kinds of messages
  use different contexts.
- **Never reuse what must be single-use:** nonces never repeat under one key; key exchanges and
  sequence numbers are accepted once, and replayed frames and pings are rejected. Check a MAC
  or signature before it may change any state, such as a replay window.
- **No downgrade.** The algorithms and suites that two nodes use are authenticated — covered by
  a signature or bound into the derived keys — so that an attacker in between cannot make them
  fall back to weaker ones.
- **Compare secret data in constant time** with `crypto/subtle` — never `==` or `bytes.Equal`.
- **Randomness comes from `crypto/rand` only** (`math/rand` is fine in tests).
- **Handle key material carefully.** Private keys and session keys never leave the router: not
  in errors, logs, `String` methods, the dashboard or the API. Clear transient secrets with
  `clear`. Write files that hold a private key with mode `0600`.
- **Guard the local surfaces.** The dashboard and the API reject what a website can forge: every
  request that changes state checks the origin and a request token, and redirects stay on the
  dashboard.

### Compatibility

Other nodes run older releases, and routers keep their config and state across updates.

- **Wire formats are frozen once released**: the frame layout (`frame/frame_v2.go`), message
  type numbers, link frames, peering messages, the ping header and bodies, announcements with
  their attachments and signature contexts, the session key exchange and its key derivation,
  and the derivation of addresses from keys. A change gets a new version — a frame or link
  version, a message type, a key exchange type — and the old format keeps working until the
  maintainer ends the transition.
- **Config files and stored state keep loading**: new fields are optional, and a renamed field
  still reads its old name. Settings have names in snake_case, such as `dashboard_login`;
  `oldNames` in `config/old_names.go` holds the old names of those that had another one.
- **Known-answer tests pin the formats**, such as `TestOldAddresses` (`m/address_test.go`). A
  test that fails on its expected bytes means the format changed — fix the code, never the
  expected bytes.
- **Approval-only** — propose the change and wait for the maintainer; never edit these on your
  own:
  - the expected bytes of existing known-answer tests (adding tests for a new format is fine);
  - a new version of a wire format, and ending the transition from an old one;
  - the crop suites and algorithms that Mycoria uses and allows;
  - the `go` line in `go.mod`, and `new-from-rev` in `.golangci.yml`;
  - loosening a check in `crypto_test.go`: a new entry in `allowedCryptoImports`, or one less
    in another of its lists;
  - committed Claude Code configuration other than skills: `.mcp.json`, every file under
    `.claude/` outside `.claude/skills/`, such as `settings.json` or a subagent in
    `.claude/agents/`, and `hooks` in a skill. Their permissions, hooks and servers apply to
    every Claude Code session in the repository.

### Go

- Follow [Effective Go](https://go.dev/doc/effective_go) and the patterns in this repository:
  a module has a `mgr.Manager` and `Start` and `Stop` methods, and `Instance` starts it in a
  `mgr.Group`; long-running work runs as a worker of its manager, with the worker's context
  and logger; one-off work, such as an HTTP or DNS request, runs through `Manager.Do`.
- **Changing the protocol:** for a change to what nodes send each other or what routers store:
  - version it, as _Compatibility_ says, and keep the old format working; mark the old code as
    `TODO(<scope>): drop <format> — waits on <condition>`;
  - validate every new field as _Security_ says, and add a fuzz target for every new parser;
  - pin the new format with a known-answer test;
  - test that a router with the old format and one with the new work together, or fail as the
    transition intends;
  - update the layout comments, such as the ones in `frame/frame_v2.go` and `router/ping.go`.
- **Errors:** conditions that callers check are sentinel errors; add detail by wrapping,
  `fmt.Errorf("%w: …", ErrX)`. Never drop an error silently. When a call cannot fail
  (`crypto/rand.Read`, writing to a hash), say so in a comment where its error is ignored.
- **Concurrency:** guard shared state with a mutex, document for new types which methods are
  safe to call concurrently, end every goroutine with its context, and run the tests with the
  race detector (`just cover`).
- **Dependencies:** the standard library first; see _Dependencies_ before adding one.

### Comments and docs

- **Every new exported type, function and method has a doc comment** that starts with its
  name and states its contract: what it validates, what it copies or shares, which errors it
  returns, and whether it is safe for concurrent use.
- **Explain why, especially the attack a check prevents** — e.g. "Check the length before
  slicing, so that a short frame cannot panic the handler." A check without its reason gets
  deleted by the next person who simplifies the code.
- **Write comments for the code as it is, never for the change that made it.** No "now",
  "previously", "no longer", "this PR" or "as before": the history belongs in the commit
  message. Ask: does this still make sense to someone who reads only this file in a year?
- **Keep comments true.** When you change behaviour, update every comment and doc comment that
  described it, including those of callers.
- **Mark pending work as `TODO(<scope>): <what> — <what it waits on>`** in new code. Name the
  condition under which it can go; "later" is not one. Never delete a `TODO` without doing its
  work.

### Tests

- **Every behaviour change comes with a test that fails without it.** Every security check
  gets a test that feeds it the attack: the short frame, the forged signature, the unknown
  hash name, the replay.
- Use table-driven subtests, and call `t.Parallel()` in every test and subtest that does not
  change process-wide state. A table whose cases are steps in order on one shared object,
  such as a replay window, a session pair or a builder whose pool the test checks, stays a
  plain loop: running such steps as parallel subtests would make them race or test nothing.
  Its test's doc comment says so, e.g. "The steps run in order on one session." Tests need
  no root, no network and no TUN device: peering tests connect through pipes
  (`NewConnectedPipeStacks`).
- Tests use only the standard library's `testing` package, not an assertion library.
- A test's doc comment states the invariant it guards and the failure it prevents, in the
  present tense — not the story of the bug that led to it.
- New code that parses input from other nodes gets a fuzz target; a crash saves its input
  under the package's `testdata/fuzz/`: fix the bug and commit that file, so that it stays a
  regression test. In CI, the input is in the run's `fuzz-crashers` artifact, whose root is the
  repository's: `gh run download <run-id> -n fuzz-crashers -D .` puts it in place.
- CI fails when total coverage drops below the floor in `scripts/coverage.sh`. Raise the floor
  when coverage rises; never lower it to make a change pass.

### Dependencies

Each dependency is code that runs on every node, with the router's privileges.

- **Prefer the standard library.** A new dependency needs a reason in the pull request: what it
  does, why the standard library or an existing dependency cannot, and that it is maintained
  and its license fits.
- **Wait 7 days before taking a new release**, so that a compromised one can be caught first.
  Check the release date on the project's release page, or for a module without one, such as
  `golang.org/x/crypto`, the time the Go module index first listed the version. Do so for a
  Dependabot pull request too: for Go modules, Dependabot's cooldown counts from the `Time` that
  `https://proxy.golang.org/<module>/@v/<version>.info` shows, which is the commit time. It
  can be older than the release, and a compromised release can backdate it. Security fixes
  may skip the wait.
- **gVisor** comes from its `go` branch, which has no version tags and gets a new commit for
  almost every change. Update it by hand to a commit of that branch that is at least 7 days
  old, `go get gvisor.dev/gvisor@<commit>`, and check the commit's date. Dependabot ignores
  it.
- **crop** holds the cryptography that nodes use with each other: an update that changes an
  algorithm name, an encoding or what its allow list allows breaks interoperability with
  older nodes. Read its changelog first.
- **Development tools go into their own module under `tools/`**, never into the root `go.mod`:
  a `tool` line there would put the tool's dependencies into Mycoria's module graph. Give
  each tool its own module, so that its dependencies stay the versions it was released with,
  and add it to the lists of modules in `scripts/check-modules.sh` and, in
  `.github/workflows/go.yml`, to `cache-dependency-path` and the module cache check.
  Dependabot does not update Go `tool` requirements, so upgrade the tools by hand, as the
  comment in each tool's `go.mod` describes.
- Pin GitHub Actions to a full commit SHA with the version in a comment, give each workflow
  job only the permissions it needs — only the jobs that publish a release may write — and
  check out with `persist-credentials: false`. Don't use `pull_request_target`, and never
  interpolate `${{ github.event.* }}` or other user-controlled values into a `run:` script;
  pass them through `env:`.

## Before you finish

- [ ] `just check` passes.
- [ ] Every behaviour change has a test that fails without it; every new parser of input from
      other nodes has a fuzz target; every new wire format has a known-answer test.
- [ ] No approval-only change made without approval; older nodes, config files and stored
      state still work.
- [ ] Doc comments state the new contract; every comment you touched is timeless and true.
- [ ] You reviewed your own change against [`REVIEW.md`](REVIEW.md) and fixed what it found.
