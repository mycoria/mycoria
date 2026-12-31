# Contributing to Mycoria

Thanks for helping. Mycoria routes and encrypts the traffic of everyone on the network, and
any node can send it data, so changes are held to a high bar — these files say what it is:

- [`AGENTS.md`](AGENTS.md) — how to change the code: layout, commands, and the security,
  compatibility, style and test rules. It is written for AI coding agents and for people
  alike; the rules are the same.
- [`REVIEW.md`](REVIEW.md) — what a review checks, and what a pull request description needs.
- [`SECURITY.md`](SECURITY.md) — how to report a vulnerability. Never in a public issue.

## Workflow

1. For anything beyond a small fix, open an issue first, so that we can agree on the approach
   before you write the code.
2. Install the Go version in `go.mod` and, optionally, [`just`](https://github.com/casey/just).
3. Make one change per pull request, with tests (see _Tests_ in `AGENTS.md`).
4. Run `just check` — the checks of CI, but the tests on Windows and macOS and the check of the
   container image — and fix what it reports.
5. Open the pull request with the description that `REVIEW.md` asks for.

AI-assisted contributions are welcome. Whoever opens the pull request is responsible for every
line of it and must be able to explain why it is correct.
