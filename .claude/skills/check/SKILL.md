---
name: check
description: Review Mycoria's changes before they are pushed — run everything CI runs, then grade the change as REVIEW.md describes. Reports only; fixes only after you confirm.
argument-hint: "[path or scope hint]"
allowed-tools: AskUserQuestion, Agent, Read, Grep, Glob, Bash(gofmt -l .), Bash(just lint), Bash(just vet), Bash(just cover), Bash(just vuln), Bash(just modules), Bash(just release), Bash(git status --short --untracked-files=all), Bash(git remote -v)
---

# Check before pushing

Review the change on this branch, its commits and the working tree, and say what to fix
before it reaches GitHub. This uses local state only: no `gh`, no `git fetch`.

Scope hint: `$ARGUMENTS`, e.g. a file to focus on.

## Step 1 — Find the change

- **Base:** the merge base with the upstream `master`.
  - `git remote -v` names the remote for `github.com/mycoria/mycoria` (`origin` in a fresh clone).
  - Then run `git merge-base <remote>/master HEAD`.
- **The change:**
  - `git log --oneline <base>..HEAD` lists the commits.
  - `git diff <base>` shows the commits and the uncommitted edits to tracked files.
  - `git status --short --untracked-files=all` lists the untracked files, also those inside
    untracked directories; read those whole.
- If nothing changed, say so and stop.

## Step 2 — Run the checks

Run what CI runs, one command at a time: `gofmt -l .`, `just lint`, `just vet`, `just cover`,
`just vuln`, `just modules` and `just release`.

- Don't run `just check`: it stops at the first failing step, while CI runs the remaining
  steps after a failure.
- Show only the failing output. Each file that `gofmt -l .` lists, and each failure, is a 🔴
  finding. Ignore what `gofmt -l .` lists under `.claude/`: the worktrees of other sessions,
  which git ignores and CI never sees.
- Except a `just vuln` finding in the standard library. It is about the local Go when the Go
  release in the `go` line has the fix, because that release is what CI runs. Report it as a
  note about the local Go.

## Step 3 — Review

Read `REVIEW.md` and review the change by its _What to check_, in its order. If the change
touches anything that section 1 of `REVIEW_CRYPTO.md` lists, also read that guide and walk its
checklist. Read the surrounding code and the callers wherever the diff alone does not show
whether the change is right. A finding needs a concrete scenario; drop what you cannot back
with one.

**If this session wrote the change,** your reading is anchored on the reasoning that produced
it. Then also start one `general-purpose` agent with this brief, filled in:

> Review a change to Mycoria, a Go overlay network daemon to which any node on the network can
> send input, in the repository at `<path>`: `git diff <base>` plus the untracked files `<list>`. Judge it as
> `REVIEW.md` describes, by the rules in `AGENTS.md`, and, if it touches anything that section 1
> of `REVIEW_CRYPTO.md` lists, by that guide's checklist. Assume it is wrong somewhere and find
> where.
> Read-only: never edit, write or delete files. Verify each finding in the code, and report only
> what has a concrete failure scenario. Report at most 10 findings, graded as `REVIEW.md` says,
> each on one line as `grade | file:line | defect | scenario | fix`. Nothing else.

Verify each of its findings yourself before reporting it, and re-grade where it overrates.

## Step 4 — Report

- Report every finding graded as `REVIEW.md` (_Reporting findings_) says, with `file:line` and
  a fix:
  - first the findings that normal use runs into;
  - then the edge cases, by impact.
- Report a problem in code the change did not touch once, marked as pre-existing.
- Name every change to an approval-only item (`AGENTS.md`, _Compatibility_)
  as needing the maintainer's approval.
- If the change is clean, say so plainly.
- End with a one-line verdict that names the blocking findings.

## Step 5 — Fix on request

Ask with `AskUserQuestion` which 🔴 and 🟠 findings to fix, and edit only after the answer.
Follow `AGENTS.md` and keep comments true. Then run the checks of Step 2 again and report the
result. Never commit or push.
