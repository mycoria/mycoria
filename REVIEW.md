# Reviewing changes to Mycoria

How to review a pull request to this repository, for maintainers and for AI reviewers such as
Copilot code review and Claude. The rules a change must follow are in
[`AGENTS.md`](AGENTS.md); this file says what to check and how to report it.

CI already runs gofmt and the other formatters, golangci-lint on the code changed since
`new-from-rev` in `.golangci.yml`, go vet, the tests with the race detector, a coverage
floor, govulncheck, the module checks and the build for every supported platform. Don't repeat what
they report. Spend the review on what tools cannot see.

## What to check, in order

### 1. Security

Ask of every changed line: _what can another node, a peer, a local program or a website make
this code do?_ Any node can send a router frames, pings and announcements; a peer also sends
peering messages; the dashboard and the local API are reachable from the local machine, and
from every website its browser opens.

- **Cryptography goes through crop.** Keys, signatures, key exchanges, key derivation, MACs
  and challenges use [crop](https://github.com/mycoria/crop), with the suite the code names.
  Nothing is implemented by hand, and new code calls no primitive directly that crop offers.
- **Untrusted input is validated before use**, and every invalid input returns an error or is
  dropped. Look for panics reachable from input: slicing with a length a node controls, nil
  maps and interfaces, a `crop.Hash` or algorithm name from a node used without `IsValid`
  (`Hash.New` returns nil for an unknown name), and integer conversions that truncate a length.
  A panic in a worker stalls a router until `mgr` restarts it, so it is a denial of service.
- **Authenticate before acting.** Nothing changes the routing table, a session or any other
  state before the signature or MAC of the input that causes it is checked, and an address is
  only trusted once its key is verified.
- **Bounded resources.** Sizes, counts and table entries that a node controls are bounded
  before memory is allocated or expensive work is done, such as verifying a signature or
  deriving a key. A node cannot fill a table, start unbounded goroutines or keep a worker
  busy at a cost to itself much lower than to the router.
- **Single-use stays single-use**: nonces are fresh, key exchanges and sequence numbers are
  accepted once, and replayed frames and pings are rejected.
- **No downgrade.** The algorithms and suites that two nodes use are authenticated, so that an
  attacker in between cannot make them fall back to weaker ones.
- **Secret data is compared in constant time** with `crypto/subtle`.
- **Key material and private data** — private keys, session keys, the addresses a node talks
  to — stay out of errors, logs, the dashboard and the API unless that is their purpose.
- **Local surfaces**: the dashboard and the API reject requests that a website can forge
  (cross-site requests, DNS rebinding, open redirects).

### 2. Correctness

Error paths and their cleanup, integer overflow and truncation in length, sequence and switch
label arithmetic, off-by-one errors at buffer and window edges, and concurrency: shared state
behind a mutex, no lock held while calling code that takes it again, goroutines that end with
their context, and channels that cannot block a worker forever.

### 3. Compatibility

- Nodes of the previous release still interoperate: no frame, peering message, ping,
  announcement, address or key derivation changes without a version or a transition that the
  description explains.
- Existing config files, stored state and router identities still load.
- Nothing on the approval-only list in `AGENTS.md` changed without the maintainer's approval.

### 4. Tests

Would a test fail without the change? Is every new security check tested with the attack it
stops? Does every new parser of input from other nodes have a fuzz target? Is every wire format
that the change adds or changes pinned with known-answer bytes? Are the tests deterministic in
what they assert?

### 5. Simplicity and docs

Is this the simplest change that does the job, with one concern only? Do the doc comments
state the new contract, and does every comment read true without knowing the change?

### Supply chain

For changes to `go.mod`, `go.sum`, `tools/`, `.github/`, `.golangci.yml`, `scripts/`, the
`Justfile`, the `Dockerfile`, `.claude/` or `.mcp.json`:

- **A new dependency** is justified, maintained, licensed compatibly, and its own dependency
  graph is small.
- **Version bumps** are at least 7 days old unless they fix a vulnerability; majors and minors
  of 0.x modules come with a read of their changelog. `go.sum` changes only as `go.mod` does.
- **Workflows** pin actions to full commit SHAs, grant each job only the permissions it needs,
  check out with `persist-credentials: false`, don't use `pull_request_target`, and never
  interpolate `${{ github.event.* }}` or other user-controlled values into a `run:` script.
  Only the release job may write, and only for a version tag.
- **Checks** are not weakened without a stated reason, e.g. by turning off or excluding a
  linter, moving `new-from-rev` forward, or dropping a CI step or flag; the coverage floor is
  never lowered to make a change pass. CI stays green when a check is weakened, so only the
  review can catch it.
- **Claude Code settings** in `.claude/` and `.mcp.json`:
  - A skill that reads text written by outsiders, such as PR comments or release notes,
    pre-approves (`allowed-tools`) only `Read`, `Grep`, `Glob`, `AskUserQuestion` and exact
    commands whose arguments that text cannot change: no `Edit`, `Write` or `Skill`, and no
    prefix rule (`:*`). Text from curated sources, such as the Go vulnerability database that
    `govulncheck` quotes or an RFC from its publisher, does not count as outsiders' text.
  - A prefix rule such as `Bash(go test:*)` also approves `go test -exec <program>`: a skill
    that needs one says which flags to use, and only the user can start it.
  - Any other Claude Code configuration, such as `.claude/settings.json`, a subagent in
    `.claude/agents/`, `.mcp.json` or `hooks` in a skill, needs the maintainer's approval
    (`AGENTS.md`, _Compatibility_): it applies to every session.

## Reporting findings

One finding per comment, on the line it concerns, graded as
`<severity> > <likelihood> > <impact>: <what happens>`:

- **Severity**: 🔴 must fix · 🟠 should fix · 💎 optional, but a real gain in quality.
- **Likelihood** of the situation that triggers it: `mainstream` (normal use) · `uncommon` ·
  `rare` · `exotic` (contrived). A node that can choose its input makes an attack
  `mainstream`.
- **Impact** if it stays: `high impact` (security loss, a remote crash or a silently wrong
  result) · `medium impact` (a visible failure) · `low impact` (cosmetic).

Then give the concrete scenario — the inputs or calls, and what goes wrong — and a fix when it
is clear. For example, on a hypothetical `parsePingHeader`:

> 🔴 > mainstream > high impact: any node can stall the router. `parsePingHeader` slices
> `data[:hdrLen]` with the header length from the frame before checking `len(data)`, so a
> frame with a short body panics the frame handler. Check the length first and drop the frame.

- **Verify before you report.** Read the surrounding code and the callers; if you cannot name a
  scenario, it is not a finding.
- **Stay on the change.** Report a problem in code the change did not touch once, marked as
  pre-existing, and don't block on it.
- **No noise.** No style preferences, nothing the linters catch, no restating what the code
  does. A review with no findings is a good review when the change is right.

## For authors

A pull request does one thing. Its description says what changes and why, its security impact,
its compatibility impact (with nodes of the previous release, config files and stored state),
and how it was tested. Commit subjects follow the history: an imperative sentence in sentence
case without a prefix or a final period, such as `Improve error handling`; the body explains
why.
