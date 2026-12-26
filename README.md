# Mycoria

Mycoria is an open and secure overlay network that connects all participants. It values freedom of connectivity and aims to imitate the curious and adventurous spirit of the early Internet:

- __Everyone is equal__: Easily connect to anyone
- __Everyone is welcome__: Open network without bureaucracy
- No spooking: Everthing is authenticated
- No surveillance: Everything is encrypted (+ Private Addresses!)
- No barriers: Connect via the Internet or extend Mycoria with your own mesh

### Design Goals

- Keep it small and simple
- Compatible with existing infrastructure (eg. DNS)
- __Secure by default__
- Private by default (WIP)

### Features

- __Automatic end-to-end encryption__
- Modern cryptography
- Smart and scalable routing
- Dashboard ([Screenshots](https://mycoria.org/#dashboard-impressions))
- Resolve .myco DNS (OS configuration required)
- Simple Service Discovery
- Auto-Optimization/Healing of Network (for Internet overlay) (WIP)
- Rotating private addresses (WIP)

Read more on [mycoria.org](https://mycoria.org).

## Supported Platforms

- Linux (amd64, arm64)
- Windows (amd64, arm64)

See [Quick Start](https://mycoria.org/quick-start/).

## Install

See [Install Guide](https://mycoria.org/install/).

Keep the router's clock synchronized, as a time service such as NTP does: routers date the
frames that they sign, and refuse signed frames dated more than 15 minutes from their own clock.
They also refuse those dated before their own start, so that a router whose clock is a few
minutes behind cannot reach one that restarted until that one has run for as many minutes.
A router warns when most routers that it hears from are a minute or more off from its clock,
and when it refuses a router's frames for their time.

Keep the config and state directories private to the user who runs the router, as `chmod 700`
makes them and as `mycoria config generate` creates them. The router refuses a file with its
private key, an identity file or a config with `router.address`, that other users may access
or, outside a container, that belongs to another user than the router's or root, but it checks
neither the directories nor the rest of the host's setup: another user who may read the state
directory can lock it and keep the router from starting, and one who may write in it can
replace its files. On Windows, the router checks no access: the files that it writes take the
directory's ACL, which must keep other users out.

### Verifying a Download

Each release lists the SHA-256 of its binaries in `SHA256SUMS`, and has a build provenance
attestation for each binary, which names the commit and the workflow run that built it, signed
through [Sigstore](https://www.sigstore.dev/) by that run. With a binary and `SHA256SUMS`
downloaded from the release, check them with:

    sha256sum --ignore-missing -c SHA256SUMS
    gh attestation verify mycoria_linux_amd64 --repo mycoria/mycoria

Releases up to v0.6.0 have neither.

The binaries of later releases are reproducible: CI builds each release twice and checks that the
builds match. To build a release yourself, check out its tag, and run with the Go release that
its `go.mod` names, which `GOTOOLCHAIN=go<version>` selects:

    MYCORIA_VERSION=<tag> MYCORIA_BUILD_SOURCE=https://github.com/mycoria/mycoria just release

It writes the same `SHA256SUMS` as the release's into `cmd/mycoria/dist`. Go records the highest
version tag of the commit in the binaries: if a release candidate became the release, delete the
release's tag in your clone to build the release candidate.

## Container Image

Releases after v0.6.0 are also a container image, `ghcr.io/mycoria/mycoria`, for Linux on
amd64, arm64 and arm/v7. Each image is tagged with its version, such as `0.6.1`. The highest
release of a minor version is also tagged with the minor version, such as `0.6`, and the highest
release of all with `latest`; prereleases get neither. The image holds the release's binary on
[distroless](https://github.com/GoogleContainerTools/distroless) static, runs it as the
unprivileged user 65532, and keeps the config, the identity and the state in the volume
`/var/lib/mycoria`, which its entrypoint passes as `mycoria --dir`.

A router that gives the host its TUN interface, the `.myco` resolver and the dashboard needs
root, the capability `CAP_NET_ADMIN` and the device `/dev/net/tun`, in the host's network.
Generate its config and identity into a volume, with your country code, then start it.
`config generate` runs in the host's network, so that it finds the public addresses of the host,
through which other routers reach this one (`router.iana`). Where Docker runs in a virtual
machine, as Docker Desktop does, it finds none: add them to `router.iana` in the config.

    docker run --rm --network host -v mycoria:/var/lib/mycoria ghcr.io/mycoria/mycoria config generate DE
    docker run -d --name mycoria --restart unless-stopped --network host \
      --user 0:0 --cap-add NET_ADMIN --device /dev/net/tun \
      -v mycoria:/var/lib/mycoria ghcr.io/mycoria/mycoria

Docker gives no capabilities to a container that runs as a user other than root, so the router
cannot keep user 65532 with a TUN device. Root writes files into the volume that user 65532 may
not write: keep running the router as root with that volume.

A router that only forwards for others runs as user 65532, without capabilities, with
`system.disableTun: true` in its config. The image has no shell to edit the config with: keep
it in a directory of the host, which belongs to user 65532 and is private to it, generate the
config there, turn the TUN interface off, and start the router with its peering port published:

    sudo install -d -o 65532 -g 65532 -m 700 /srv/mycoria
    docker run --rm --network host -v /srv/mycoria:/var/lib/mycoria ghcr.io/mycoria/mycoria config generate DE
    printf 'system:\n    disableTun: true\n' | sudo tee -a /srv/mycoria/config.yaml >/dev/null
    docker run -d --name mycoria --restart unless-stopped -p 47369:47369 \
      -v /srv/mycoria:/var/lib/mycoria ghcr.io/mycoria/mycoria

A directory of the host also works for a router with a TUN interface: let it belong to root,
and add `--user 0:0` to `config generate` too.

Each image has a build provenance attestation, signed as those of the binaries are, and a
keyless [cosign](https://github.com/sigstore/cosign) signature by the workflow that built it:

    gh attestation verify oci://ghcr.io/mycoria/mycoria:0.6.1 --repo mycoria/mycoria
    cosign verify ghcr.io/mycoria/mycoria:0.6.1 \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com \
      --certificate-identity-regexp '^https://github\.com/mycoria/mycoria/\.github/workflows/go\.yml@refs/tags/v'

## Building

0. Install the Go version in `go.mod`

1. Run `./build` in `cmd/mycoria`

[`just`](https://github.com/casey/just) runs the other tasks: `just release` builds for every
supported platform, and `just check` runs everything CI runs.

## Contributing

- Contributing: [`CONTRIBUTING.md`](CONTRIBUTING.md); the rules for changes, for people and
  coding agents, are in [`AGENTS.md`](AGENTS.md), and the review checklist in
  [`REVIEW.md`](REVIEW.md).
- Security: report vulnerabilities privately, as [`SECURITY.md`](SECURITY.md) describes.
