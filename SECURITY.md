# Security policy

Mycoria is a network daemon that authenticates and encrypts the traffic between its nodes: a
bug in it can let another node crash a router, impersonate an address or read traffic. Thank
you for reporting one responsibly.

## Reporting a vulnerability

**Do not open a public issue or pull request for a vulnerability.** Report it privately
through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**.

Please include what is affected (component, version or commit), how to reproduce it — ideally
a failing test — and what an attacker gains. We will confirm the report, keep you informed
while we work on a fix, and credit you in the advisory unless you prefer otherwise.

## What counts as a vulnerability

A way for another node, a peer, a local program or a website to break what Mycoria promises:

- a node that is not the owner of an address gets traffic for it, or sends as it;
- someone other than the two ends reads or changes the traffic of a session;
- a remote node crashes, stalls or exhausts a router, or keeps it from routing;
- the dashboard or the local API does something for a website, a remote node that the config does not let
  in or, if the config turns the login on, anyone who is not logged in.

A bug in a cryptographic primitive itself belongs to [CROP](https://github.com/mycoria/crop),
which Mycoria uses for its cryptography; please report it there. If you are unsure, report it
here.

## Supported versions

Only the latest release gets security fixes. Update to it from the
[releases page](https://github.com/mycoria/mycoria/releases).

## How fixes are published

A fix is released as a new version together with a GitHub security advisory.
