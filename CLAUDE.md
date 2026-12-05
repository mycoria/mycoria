# CLAUDE.md

The instructions for this repository live in [`AGENTS.md`](AGENTS.md), so that every coding
agent reads the same rules; the import below loads them into Claude Code. Any other tool that
reads this file: read `AGENTS.md`.

@AGENTS.md

## Claude Code

- Before reviewing a change, your own included, read [`REVIEW.md`](REVIEW.md) and grade
  findings as it describes.
- The skills in `.claude/skills/`. `/audit`, `/build`, `/handle-comments` and `/update-deps`
  start only when the user types them; when a request is to build or implement something, suggest
  that the user type `/build <request>`, and for a security audit, `/audit <scope>`.
  - `/build` takes a change from request to staged commits;
  - `/check` reviews a change before it is pushed;
  - `/review-loop` reviews a change and fixes it in rounds;
  - `/handle-comments` works through the feedback on a pull request;
  - `/audit` audits the security of a component as it stands;
  - `/update-deps` checks and updates the dependencies.
- Put repository-wide rules into `AGENTS.md`, not here; this file only holds what applies to
  Claude Code alone.
