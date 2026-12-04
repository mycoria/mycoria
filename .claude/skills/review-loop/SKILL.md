---
name: review-loop
description: Review Mycoria's local changes adversarially and fix the findings that have one obvious fix, round after round, until only decisions are left — then ask about those. Edits files, so start it only when the user asks for /review-loop or another skill invokes it; for a plain review, use /check.
argument-hint: "[since:<tree>] [scope hint]"
allowed-tools: AskUserQuestion, Agent, Read, Edit, Write, Grep, Glob, Bash(sh .claude/skills/review-loop/snapshot.sh), Bash(gofmt -l .), Bash(GOWORK=off go vet ./...), Bash(GOWORK=off go test ./...), Bash(just lint), Bash(just vet), Bash(just cover), Bash(just vuln), Bash(just modules), Bash(just release), Bash(git status --short), Bash(git remote -v)
---

# Review loop

Review the change adversarially, fix every finding that has one obvious correct fix, review
those fixes, and repeat until only findings that need the maintainer's decision are left.
Then explain them and ask.

This skill edits files. Run it only when the user asked for `/review-loop` or another skill,
such as `/build`, invoked it. If you loaded it because a request sounded like a review, stop
and use `/check` instead, which only reports.

Arguments: `$ARGUMENTS`. `since:<tree>` limits the first round to the edits since that
snapshot; anything else is a scope hint.

## Snapshots

`sh .claude/skills/review-loop/snapshot.sh`, run from the repository root, prints a git tree
of the working tree: tracked and untracked files, without the ignored ones. It touches neither
the index, the stash nor the files. `git diff <tree> <tree>` shows every change between two
snapshots, new files included, which a plain `git diff` leaves out.

"Take a snapshot" means: run it and note the SHA. Each Bash call starts a new shell, so write
every SHA literally into later commands and agent briefs.

## Step 0 — Scope

- **Base:** the merge base with the upstream `master`.
  - `git remote -v` names the remote for `github.com/mycoria/mycoria` (`origin` in a fresh clone).
  - Then run `git merge-base <remote>/master HEAD`.
- **Now:** take a snapshot (`<now>`) and run `git diff --stat <base> <now>`.
  - If nothing changed, say so and stop.
  - Review a large change area by area: more than about 1500 changed lines, or unrelated
    areas.

## Step 1 — Rounds

Keep a **ledger** with one row per finding:

- an id (`F1`, …);
- its grade and `file:line`;
- a one-line gist;
- its origin: the change, or pre-existing;
- its status: fixed, open, or dropped. A dropped finding names the code that disproves it.

Round 1 reviews the whole change, or with `since:`, the edits since that tree. If it returns
the maximum of 10 findings, there may be more: review the whole scope once more, with the
ledger as known findings, before going on. Every later round reviews only the previous
round's fixes. Stop when a round brings no obvious fix, or after 5 rounds. Then say whether
fixable findings were still coming.

1. **Review.** Start one `general-purpose` agent with this brief, filled in:

   > You are an adversarial reviewer of a change to Mycoria, a Go overlay network daemon to
   > which any node on the network can send input. Assume the change is wrong somewhere and prove where.
   > Don't praise; a clean result is a valid result. Read-only: never edit, write or delete
   > files.
   >
   > Repository: `<path>`. Scope: `git diff <base> <now>` (two trees; the diff includes new
   > files)`<, limited to <areas>>`.
   > `<In later rounds: Review only git diff <snap> <now>. These fixes were meant: <list>. Check
   > that each is correct and complete, breaks nothing, and leaves no stale comment.>`
   > Known already, don't report again: `<ledger gists>`.
   >
   > Judge the change by `REVIEW.md` (what to check, how to grade) and `AGENTS.md` (the rules).
   > Read only the context you need. Verify each finding in the code, and drop what you cannot
   > back with a concrete failure scenario. Prefer simple fixes; for an edge case, "document
   > it as a known limit" is a fix.
   >
   > Report at most 10 findings, most severe first, each on one line as:
   > `grade | file:line | defect | scenario | fix | confidence (high/medium) | origin (change/pre-existing)`.
   > Nothing else.

2. **Verify** each new finding yourself, by reading the code it cites.
   - Drop a false positive only with evidence.
   - Re-grade where the reviewer overrates likelihood or impact.

3. **Classify.** A finding is _obvious_, and is fixed now, only if all of these hold:
   - It has one clearly correct fix that any reviewer would accept.
   - The fix stays inside the scope of the change.
   - It changes no security behaviour, API or wire format beyond what the change intends,
     and no approval-only item in `AGENTS.md`.
   - It does not undo something that a comment or `TODO` records as deliberate.
   - It does not rework a fix made earlier in this run. A finding against such a fix is
     open, so that the loop cannot flip-flop.

   Everything else is open. Pre-existing findings are never fixed in the loop. A missing test
   is obvious when the code and its comments make the expected behaviour unambiguous; if the
   test shows the code is wrong, that is a new finding.

4. **Fix.**
   - Take a snapshot (`<snap>`) before the round's first edit, so that the next reviewer sees
     your edits, not your account of them.
   - Apply the obvious fixes as `AGENTS.md` says, and keep comments true.
   - Then run `gofmt -l .`, `GOWORK=off go vet ./...` and `GOWORK=off go test ./...`. A
     failure is a new finding; files that `gofmt -l .` lists under `.claude/` are not (see
     Step 2).
   - Take a new snapshot (`<now>`). The next round reviews `git diff <snap> <now>`.

## Step 2 — Final gate

Run what CI runs, one command at a time: `gofmt -l .`, `just lint`, `just vet`, `just cover`,
`just vuln`, `just modules` and `just release`.

- `just check` would stop at the first failing step, and leave the rest unchecked.
- A failure with an obvious fix goes back into the loop; any other failure becomes an open
  finding.
- A `just vuln` finding in the standard library is about the local Go when the latest patch
  release of the minor version in the `go` line has the fix
  (`https://go.dev/dl/?mode=json&include=all`), because that release is what CI runs. Report
  it as a note.
- Ignore what `gofmt -l .` lists under `.claude/`: the worktrees of other sessions, which git
  ignores and CI never sees.

## Step 3 — Report and ask

- Start with one line: the rounds, the number of findings fixed, dropped, open and
  pre-existing, and the result of the final gate.
- ✅ List each fixed and each dropped finding, one line each with `file:line`. A dropped one
  gets its reason.
- ❓ List each open finding, graded as `REVIEW.md` says, with its id and `file:line`:
  - one plain sentence on what is wrong and why it matters;
  - then a paragraph with the scenario, why it needs a decision, the options, and the one
    you recommend.
- Ask with `AskUserQuestion`:
  - one question per open finding, with the recommended option first and "Leave as is" where
    that is legitimate;
  - all pre-existing findings in one question: fix now, raise separately, or leave.
- If nothing is open, say so and ask nothing.

## Step 4 — Apply the answers

- Take a snapshot (`<snap>`), then apply what was chosen, then take another one (`<now>`).
- Review `git diff <snap> <now>` in one more round, and run the checks of step 1.4.
- Run the final gate of Step 2 again, as these edits came after it.
- Report briefly, with the new result of the final gate. If a new decision comes up, ask
  again.

## Rules

- Never commit or push, and never post to GitHub.
- Never edit an approval-only item in `AGENTS.md`; propose the change instead.
- Run one agent at a time, and only when it is likely to find something. Reading a cited
  range, confirming a finding or running a check is cheaper done yourself.
- Never invent findings to look thorough.
