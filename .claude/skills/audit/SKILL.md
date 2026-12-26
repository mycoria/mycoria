---
name: audit
description: Audit the security of Mycoria as a whole, or of one component, rather than a diff. It checks each component against the security rules in AGENTS.md, attacks it as another node, a peer, a local program or a website would, and proves the tests catch broken security checks by running them against mutants in an overlay. Reports only.
argument-hint: "[component or file, e.g. peering or router/ping.go]"
disable-model-invocation: true
allowed-tools: AskUserQuestion, Agent, Read, Grep, Glob, Bash(just vuln), Bash(just cover), Bash(just vet), Bash(GOWORK=off go test -race ./...), Bash(GOWORK=off go test -overlay:*), Bash(sh .claude/skills/review-loop/snapshot.sh), Bash(git rev-parse HEAD)
---

# Security audit

Audit Mycoria's security: the whole daemon, or the component or file in `$ARGUMENTS`. A review
(`/check`, `/review-loop`) judges a change; an audit judges the code as it stands, and whether
its tests would notice if a security check broke.

**Report only.** Never edit the repository. Mutants and notes go into the session's
scratchpad. A vulnerability found here is reported privately, as `SECURITY.md` describes, and
never in a public issue, pull request or commit message.

## Step 0 — Scope

- Name the scope: every component in the _Layout_ table of `AGENTS.md`, or the one asked for.
  For the whole daemon, start with the components that read input from other nodes.
- Take a snapshot: `sh .claude/skills/review-loop/snapshot.sh` prints a git tree of the working
  tree, local changes included. Note it and `git rev-parse HEAD`; the report names both.
- Other sessions may edit the checkout during the audit. Take another snapshot at the end; if
  it differs, name the files that changed (`git diff --stat <start> <end>`) under Limits.

## Step 1 — Automated baseline

Run each command on its own, and report each failure. The vulnerability scan comes in Step 5.

- `just vet`, and `just cover`, which runs the tests with the race detector and checks the
  coverage floor.
- Fuzz every fuzz target in scope for 2 minutes:
  `GOWORK=off go test -run='^$' -fuzz='^<target>$' -fuzztime=2m ./<package>`, one target per
  run, in the background (`run_in_background`), as this takes longer than a Bash call may run
  in the foreground. `grep -rn '^func Fuzz' --include='*_test.go' .` lists the targets.
  - A crash saves its input under `testdata/fuzz/` of its package. That file is a finding:
    name it and keep it.
  - Don't fix the bug in the audit.
  - A parser of input from other nodes without a fuzz target is a finding of its own.

## Step 2 — Inventory the security checks

For each component in scope, list with `file:line`:

- every place where input from another node, a peer, a local program or a website enters, and
  its format;
- every security check on that input: length and size bounds, validation of names, keys and
  addresses, signature and MAC checks, replay and sequence checks, constant-time comparisons,
  limits on table entries, goroutines and work per node, and the origin and request token
  checks of the dashboard and the API;
- what each check guards: what may happen only after it passed;
- the contract that each doc comment states.

This list drives Steps 3 and 4.

## Step 3 — Attack each component

Start one read-only `general-purpose` agent per component, one after another, with this brief:

> Audit `<component>` of Mycoria, a Go overlay network daemon at `<repository path>` to which
> any node on the network can send input. Find a way to break it. Read-only: never edit files.
>
> Use as checklists the _Security_ rules in `AGENTS.md`, section 1 of `REVIEW.md`, and, if
> section 1 of `REVIEW_CRYPTO.md` lists the component or a part of it, section 2 of that
> guide. Attack it as another node that can send any frame, ping or announcement, as a peer
> in the middle of the handshake, as a local program and as a website that the local browser
> opens. Check that each doc comment's contract holds in the code, on every path, and that
> every call into `github.com/mycoria/crop` meets the contract that crop's doc comment
> states. Check the wire formats against the layouts documented in the code, such as
> `frame/frame_v2.go`, `peering/link_frame.go` and `router/ping.go`.
>
> Report only what you can back with a concrete attack: the inputs or calls an attacker
> controls, and what they gain. Report at most 10 findings, graded as `REVIEW.md` says, each on
> one line as `grade | file:line | defect | attack | fix`. Nothing else.

Verify every finding yourself by reading the code it cites. Drop a false positive only with
evidence.

## Step 4 — Do the tests catch broken checks?

`AGENTS.md` requires a test that feeds each security check the attack it stops. Prove it for
every check from Step 2.

Run every test of this step with the race detector: a mutant that drops a lock shows up only
as a data race. Use only the flags shown here, as `go test` runs whatever program `-exec` or
`-toolexec` names.

First, `GOWORK=off go test -race ./...` must pass without any mutant. Otherwise every mutant
would seem to fail a test. If it fails, don't fix it:

- If tests fail, add their names to every mutant run as `-skip '^(TestA|TestB)$'`, anchored,
  as `-skip` also matches part of a name. List them under Limits. A crasher that Step 1 saved
  under `testdata/fuzz/` fails the test of its fuzz target.
- Rerun the baseline with that `-skip`, and add names until it passes. A test that panics
  stops the test binary, so the tests after it only report their failures once it is
  skipped.
- If it does not build or vet, no mutant result can be read: skip the mutants, and report the
  failure under Limits.

Then, for each check:

1. Write a mutant into the scratchpad: a copy of the file with that one check broken, which
   still compiles. Disable the check rather than delete it (`if false && <condition> {`), make a
   constant-time compare always succeed (`subtle.ConstantTimeCompare(a, a)`), and keep every
   variable and import in use (`_ = x`).
2. Write an overlay file next to it: `{"Replace": {"<absolute path of the file>": "<absolute
   path of the mutant>"}}`.
3. Run `GOWORK=off go test -overlay <overlay file> -race ./...`. The overlay changes the build
   only, never the working tree, so this is safe while other sessions edit the checkout. The
   tests also run each fuzz target on its seed corpus.
4. The mutant is killed only if a named test fails (`--- FAIL`). A build failure or a vet error
   proves nothing: fix the mutant and run it again. A mutant that passes everything is a
   security check without a test: a finding.

Mutate one check per run, so that each result names exactly one check.

## Step 5 — Vulnerability scan

Run `just vuln` only now, after the last mutant run. Its advisories come from the curated Go
vulnerability database, but running it last keeps every advisory out of the context while the
mutant runs of Step 4 execute code you write without a prompt.

A finding in the standard library is about the local Go when the Go release in the `go` line
has the fix, because that release is what CI runs.

## Step 6 — Report

- **Scope:** the commit, the snapshot tree, and the components audited.
- **Baseline:** the result of each command in Steps 1 and 5.
- **Findings:** graded as `REVIEW.md` says, most severe first. Each one gives its attack
  scenario and a fix.
- **Mutation table:** one row per check: `file:line`, what the mutant broke, and whether a test
  caught it (killed) or not (survived, with the test that is missing).
- **Limits:** what the audit did not cover, such as timing measurements, the TUN device or
  the behaviour of a whole network of nodes.

Then ask with `AskUserQuestion` which findings to turn into changes. Each change is one concern:
for each, tell the user to run `/build <finding>`, which only the user can start.

A real vulnerability goes the `SECURITY.md` way first: open a draft security advisory on
GitHub, and push its fix only to the advisory's temporary private fork. `/build` writes commit
messages and a PR description that explain the attack, so they must not reach the public
repository before the advisory is published.
