<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/mycoria-wordmark-dark.svg">
    <img alt="Mycoria" src="assets/mycoria-wordmark-light.svg" width="448">
  </picture>
</h1>

<p align="center">
  <strong>A resilient network without a center.</strong><br>
  Your address is your key. Your apps stay the same.
</p>

<p align="center">
  <a href="https://github.com/mycoria/mycoria/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/mycoria/mycoria?color=006e66"></a>
  <a href="https://github.com/mycoria/mycoria/actions/workflows/go.yml"><img alt="Go Workflow" src="https://github.com/mycoria/mycoria/actions/workflows/go.yml/badge.svg?branch=master"></a>
</p>

**Mycoria** is an overlay network that gives each of your devices a permanent IPv6 address. It works
wherever the device is, at home, on the road or in someone else's network, and with the programs that you
already use. Traffic between devices is encrypted end to end. On each device, Mycoria runs as a *router*,
which also forwards traffic for others.

```sh
ping fd1f:2cf7:903:b50b:e4cb:5c4c:270e:360c  # your server at home, from anywhere
ssh home.myco                                # the same server, by name
```

The [quick start](#quick-start) shows how to get there. Read more on [mycoria.org](https://mycoria.org).

<br>
<br>
<br>
<br>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/roots-top-dark.svg">
    <img alt="Trees and mushrooms that grow from one root" src="assets/roots-top-light.svg" width="448">
  </picture>
</p>

<br>

<p align="center">
  In a forest, fungi and roots thrive together. Mycoria is named after this symbiosis,
  <a href="https://en.wikipedia.org/wiki/Mycorrhiza">mycorrhiza</a>, and grows alongside the networks and
  apps that you already use.<br>
  In the curious spirit of the early Internet, make it your safe place to explore, share and meet others,<br>
  on your own terms: connections are encrypted end to end, and you open your door only as far as you like.
</p>

<p align="center">
  Everyone needs a safe network: individuals, families, teams and organizations.<br>
  Mycoria is made for all of them.
</p>

<br>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/roots-bottom-dark.svg">
    <img alt="Roots that lead to one place" src="assets/roots-bottom-light.svg" width="448">
  </picture>
</p>

<br>
<br>
<br>

## Why Mycoria

- **Your address is your key.** A router creates a key pair and derives its address from the public key.
  Nobody assigns the address, there is no account, and routers can verify each other by it.
- **Your apps stay the same.** To your device, Mycoria is a normal IPv6 network. SSH, browsers, web servers
  and any other program that supports IPv6 work with it unchanged, on Linux, macOS and Windows.
- **Encrypted end to end.** Traffic is encrypted between the routers at its two ends, by default with
  [post-quantum cryptography](#cryptography).
- **Closed by default.** Anyone can join the network, but that gives them no access to your devices. Incoming
  connections are blocked until you allow them: for friends, for single routers or for everyone.
- **Service discovery.** When you open a service to everyone, you can also advertise it. Other routers then
  list it on their dashboard, without a central directory.
- **Resilient.** Routers reach each other directly or through others, and use another route, if they know
  one, when a connection fails. See [Resilience](#resilience).

**What Mycoria does not hide:** your address is permanent and shows your country. Routers on the path see
the addresses of both ends, and others can learn which routers yours is connected to. Private addresses
that change are planned, but not available yet.

**Status:** Mycoria is young and its network is small. It runs on Linux, macOS and Windows, but not
on phones. Two devices are all you need to get started.

## Resilience

Routers connect to each other and forward traffic for others. When a connection or a router fails, the
others adapt without a central service:

- **Several connections.** A router aims for at least two connections, and dials a lost one again at once.
- **Other routes.** When a connection stays lost, routers tell each other and use another route if they
  know one.
- **Bootstrap only when needed.** A router contacts the bootstrap router, by default
  `bootstrap.mycoria.org`, only when it has no other connection. It remembers the routers that it knows and
  tries those first.
- **Any IP network.** Routers also connect without the Internet, on a local network or your own mesh. For
  now, you enter their addresses in `router.connect`, such as `tcp://192.168.1.5:47369`. Finding routers on
  the local network automatically is in development.

Routers behind NAT, as in most homes, reach each other through a router that both can connect to. Each
router that others can connect to adds routes for everyone.

## Quick start

Set up two devices, and they can reach each other.

**1. Start a router on each device.** On Linux and macOS, it needs root for its network interface. Replace
`DE` with your country code, or in the US with your state, such as `US-DC`. On Linux:

```sh
curl -fL -o mycoria https://github.com/mycoria/mycoria/releases/latest/download/mycoria_linux_amd64
chmod +x mycoria
sudo ./mycoria config generate DE
sudo ./mycoria run
```

On a Mac with an Apple chip:

```sh
curl -fL -o mycoria https://github.com/mycoria/mycoria/releases/latest/download/mycoria_darwin_arm64
chmod +x mycoria
sudo ./mycoria config generate DE
sudo ./mycoria run
```

Use `curl` there, not a browser: the file is not signed by Apple, so macOS blocks it if a browser
downloaded it.

On Windows, download
[`mycoria_windows_amd64.exe`](https://github.com/mycoria/mycoria/releases/latest/download/mycoria_windows_amd64.exe),
put `wintun.dll` from [wintun.net](https://www.wintun.net/) next to it, and run as administrator:

```powershell
.\mycoria_windows_amd64.exe config generate DE
.\mycoria_windows_amd64.exe run
```

For other processors, see [Install](#install). To check the file first, see
[Verifying a download](#verifying-a-download).

**2. Ping one device from the other.** `config generate` printed the address of each device. The dashboard
shows it too, with your connections: open `http://router.myco` in a browser on the device, or
`http://[fd00::b909]` if the name does not work, see [Dashboard](#dashboard). On macOS, use `ping6` instead
of `ping`.

```sh
ping <address of the other device>
```

**3. Open a service and use names.** Apart from pings, incoming connections are blocked until you allow
them. To reach the device `home` by SSH, add SSH to the services and your laptop to the friends in the
config on `home`. `config generate` printed where that file is. Its end should then look like this:

```yaml
services:
    - name: ping # already there
      url: 'icmp6:'
      public: true
    - name: ssh
      url: 'tcp://:22'
      friends: true
friends:
    - name: laptop
      ip: <address of the laptop>
```

On the laptop, add `home` to `friends` in the same way: a friend's name is also its `.myco` name. Restart
both routers and run `ssh home.myco`. On Linux, `.myco` names
[need some setup](https://mycoria.org/install/#dns-on-linux); the address always works.

- **Country:** it is part of your address, which keeps routing scalable. A wrong country makes your own
  routes worse. If you leave it out, `config generate` looks it up at reallyfreegeoip.org.
- **Config and key:** they are stored in `~/.mycoria`. With `sudo`, that is root's home directory on Linux,
  and your own on macOS, where the files then belong to root. To use another directory, pass `--dir` to
  both commands. Keep the key private: it controls your address.
- **First connection:** it goes to `bootstrap.mycoria.org`. The router then finds others automatically.

## Features

| Feature | What it does |
|---|---|
| Network interface | Lets any program that supports IPv6 reach other devices at their Mycoria address. |
| `.myco` domains | Resolves names to Mycoria addresses. Linux [needs some setup](https://mycoria.org/install/#dns-on-linux), macOS [none](#install). |
| Services | Offers your services to everyone, to friends or to single routers. All other incoming connections are blocked. Several services can use the same port, such as websites on one web server, if their `public`, `friends` and `for` are the same. |
| Service discovery | Lists the services that others advertise, on the dashboard. To advertise one of yours, set `public` and `advertise` on it. |
| Dashboard | Shows your connections and manages `.myco` names, see the [screenshots](https://mycoria.org/#dashboard-impressions). |
| Isolation | Limits outgoing connections to friends, with `router.isolate`. The router then also relays only for friends. |
| Relaying for friends | Forwards only traffic that a friend sends or receives, with `router.relay: friends`. Friends should connect to the router directly, as only then are they sure to reach everyone through it. To relay for everyone from an isolated router, set it to `all`. |
| Relay only | Forwards traffic for others without a network interface, with `system.disable_tun`. |
| No relaying | Keeps others from sending their traffic through your router, with `router.stub`. |
| Separate networks | Runs a network of your own, with `router.universe`, a long, random `router.universe_secret` and your routers in `router.connect`. |

The [configuration guide](https://mycoria.org/configure/) explains the main settings. Their names are in
snake_case, such as `universe_secret`. The names that v0.6.2 has, such as `universeSecret`, still work.
That release and older ones ignore the new names without an error.

The [benchmarks](docs/benchmarks.md) show how much traffic routers carry.

## Install

| System | Processors | File |
|---|---|---|
| Linux | amd64, arm64, arm/v7 | [`mycoria_linux_amd64`](https://github.com/mycoria/mycoria/releases/latest/download/mycoria_linux_amd64), [`_arm64`](https://github.com/mycoria/mycoria/releases/latest/download/mycoria_linux_arm64), [`_armv7`](https://github.com/mycoria/mycoria/releases/latest/download/mycoria_linux_armv7) |
| macOS 13 or later | arm64 (Apple chips), amd64 (Intel) | [`mycoria_darwin_arm64`](https://github.com/mycoria/mycoria/releases/latest/download/mycoria_darwin_arm64), [`_amd64`](https://github.com/mycoria/mycoria/releases/latest/download/mycoria_darwin_amd64) |
| Windows | amd64, arm64 | [`mycoria_windows_amd64.exe`](https://github.com/mycoria/mycoria/releases/latest/download/mycoria_windows_amd64.exe), [`_arm64.exe`](https://github.com/mycoria/mycoria/releases/latest/download/mycoria_windows_arm64.exe) |
| Linux, as a container | amd64, arm64, arm/v7 | [`ghcr.io/mycoria/mycoria`](#container-image) |

Download the macOS files with `curl`, as in the [quick start](#quick-start): macOS blocks them if a browser
downloaded them.

To run Mycoria as a service, with systemd on Linux or launchd on macOS, see
[`packaging/`](packaging/README.md). To keep the address from the quick start, stop that router and move
its files instead of generating new ones:

```sh
sudo sh -c 'mv ~/.mycoria/* /opt/mycoria/'
```

Every router needs two things:

- **A synchronized clock**, for example with NTP. Routers refuse signed messages that are dated more
  than 15 minutes from their own clock.
- **Private directories.** Only the user who runs the router may have access to its config and state
  directories. `mycoria config generate` creates them that way; `chmod 700` fixes others.

<details>
<summary>More about clocks</summary>

- A router also refuses messages dated before its own start. If your clock is a few minutes behind,
  you can't reach a restarted router until it has run for as many minutes.
- A router warns you when most routers that it hears from are a minute or more off from its clock,
  and when it refuses a router's messages for their time.

</details>

<details>
<summary>More about private directories</summary>

- The router refuses a file with its private key that other users may access. That is an identity
  file, or a config with `router.address`. Outside a container, the file must also belong to the
  router's user or to root.
- The router does not check the directories, nor the rest of the host's setup. Another user who may
  read the state directory can lock it and keep the router from starting. One who may write to it
  can replace its files.
- On Windows, the router checks no access. Its files take the access rights (ACL) of their
  directory, which must keep other users out.

</details>

<details>
<summary>More about <code>.myco</code> names on macOS</summary>

- The router writes the file `/etc/resolver/myco` when it starts, and removes it when it stops. To set the
  names up yourself, or to turn them off, put your own file there: the router keeps a file that it did not
  write.
- After a crash, the file stays until the router starts again. Until then, each lookup of a `.myco` name
  takes 30 seconds to fail, and it leaves your Mac on the normal network. If you don't start the router
  again, delete the file.
- If a configuration profile sets up encrypted DNS on your Mac, such as the one of NextDNS, macOS asks that
  service for `.myco` names too, and finds none. Exclude the domain `myco` in the profile.
- While the file exists, Chrome no longer encrypts its DNS lookups by itself, for all names.
- Two routers on one Mac share the file: the first one that stops ends the names for both.

</details>

### Verifying a download

Since v0.6.1, each release comes with `SHA256SUMS`, the checksums of its binaries, and with a signed
statement of which commit and which workflow run built each of them. Download `SHA256SUMS` next to the
binary, keep the binary's original name, and check both:

```sh
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify mycoria_linux_amd64 --repo mycoria/mycoria
```

On macOS, use `shasum -a 256` instead of `sha256sum`: the one of macOS reports no error if it finds no file
to check.

The statement is a build provenance attestation, which the workflow run signs through
[Sigstore](https://www.sigstore.dev/).

<details>
<summary>Build a release yourself and compare it</summary>

The builds are reproducible: CI builds each release twice and checks that both match. To do the same,
check out the release's tag and use the Go version that its `go.mod` names, which
`GOTOOLCHAIN=go<version>` selects:

```sh
MYCORIA_VERSION=<tag> MYCORIA_BUILD_SOURCE=https://github.com/mycoria/mycoria just release
```

This writes the binaries and the same `SHA256SUMS` as the release's into `cmd/mycoria/dist`.

Go records the highest version tag of the commit in the binaries. If a release candidate became the
release, delete the release's tag in your clone to build the release candidate.

</details>

## Dashboard

Open `http://router.myco` in a browser on the device that runs the router. `http://[fd00::b909]` is the
same dashboard, and also works where `.myco` names do not, as on Linux
[without some setup](https://mycoria.org/install/#dns-on-linux).

It needs no login: it answers only on this device and under its own names, and refuses what other websites
ask of it. Other users and programs on the device can use it too.

`http://open.myco` opens a `.myco` domain of another router: enter the domain and the router's address. The
link `http://open.myco/<domain>/<router address>/` does the same, also on websites. Your router asks before it
adds the domain to yours. The same page is at `http://router.myco/open` and `http://[fd00::b909]/open`, in
case `open.myco` does not work. Releases up to v0.6.2 know the link only as
`http://open.myco/open/<domain>/<router address>/`, which works with every release.

The `.myco` names and the routers that you save in the dashboard are kept in `saved.json` in the state
directory, which is `~/.mycoria` or the one of `--dir`. Include it in your backups. To keep the state on
another disk, move or link the whole directory, not single files in it.

`mycoria dashboard table` prints a page as text: `overview`, `discover`, `table`, `mappings`,
`routers` or `info`.

### With a login

To open the dashboard from elsewhere, such as through an SSH tunnel, or to keep other users and programs on
the device out, turn on the login in the config, and restart the router:

```yaml
system:
    dashboard_login: true
```

The dashboard then answers under every name and address, to who logged in. To log a browser in, run this as
the user who runs the router or as root, with the same `--dir` or similar options:

```sh
sudo ./mycoria dashboard
```

If another user runs the router, run it as that user, and name the directory:
`sudo -u user ./mycoria dashboard --dir /home/user/.mycoria`.

It prints a link and a code, which works once, within 5 minutes. The browser then stays logged in for 30
days, under the name or address with which you opened the dashboard. Enter a code only under a name or
address of your own router.

- **From another computer:** open an SSH tunnel, and log in through it at `http://localhost:8080`:

  ```sh
  ssh -N -L '8080:[fd00::b909]:80' server
  ```

  A script can build the link: `--code` prints only the code, and `--url` only the link. In another
  terminal, and if `sudo` asks for no password on the server, this prints the link for the tunnel to a
  router in `/opt/mycoria`:

  ```sh
  echo "http://localhost:8080/login?code=$(ssh server sudo /opt/mycoria/mycoria dashboard --code --dir /opt/mycoria)"
  ```

  Browsers send the login to every port of `localhost`, so other services there can use it too.
- **In a container:** `docker exec mycoria mycoria --dir /var/lib/mycoria dashboard`
- **Log everyone out:** delete `dashboard-key` in the state directory, and restart the router.

### At another address

`system.api_listen`, such as `127.0.0.1:8080`, serves the dashboard there, and no longer at
`http://router.myco`. As others may reach that address, the dashboard then needs the login.
`dashboard_login: false` turns it off:

```yaml
system:
    api_listen: 127.0.0.1:8080
    dashboard_login: false
```

**Everyone who can reach the address can then use the dashboard.** Websites are still kept out. It answers
under IP addresses, `localhost`, and the router's own names; other names need the login.

### From your other routers

You can open the dashboard of a server from another device that runs Mycoria, such as your laptop. Name the
laptop in the server's config, and restart the server's router:

```yaml
friends:
    - name: laptop
      ip: fd13:1234::1 # The laptop's Mycoria address.
system:
    dashboard_for: [laptop]
```

On the laptop, open `http://[<the server's Mycoria address>]:909`; `mycoria dashboard` on the server prints
the link. It also works for a router without a network interface, such as a relay.

- **Who gets in:** every user and program on the laptop. They can do the same as on the server itself. To ask
  for a login too, set `dashboard_login: true`.
- **Who does not:** other routers, the server's local network, and websites.
- **To find it again:** the page **My Routers** in the laptop's own dashboard lists the dashboards that the
  laptop opened since its router started. Save one to keep it there, with a name of your choice.
- **Ping:** the laptop may also ping the server, whatever the server's `services` say. A router without a
  network interface answers no pings.
- **To use a name,** such as `http://home.myco:909`: add the server as the friend `home` on the laptop, and let
  the server know its name with `resolve`:

  ```yaml
  resolve:
      home.myco: fd13:5678::1 # The server's own Mycoria address.
  ```

- A service of the server cannot use TCP port 909 then.

## Container image

`ghcr.io/mycoria/mycoria` runs on Linux. Which setup you need depends on what the router is for:

| | For the host itself | Relay only |
|---|---|---|
| Gives the host | network interface, `.myco` names, dashboard | nothing |
| Runs as | root | user 65532 |
| Needs | `CAP_NET_ADMIN`, `/dev/net/tun`, the host's network | an open port, 47369 |

**For the host itself**, generate the config into a volume, with your country code, then start the
router:

```sh
docker run --rm --network host -v mycoria:/var/lib/mycoria ghcr.io/mycoria/mycoria config generate DE
docker run -d --name mycoria --restart unless-stopped --network host \
  --user 0:0 --cap-add NET_ADMIN --device /dev/net/tun \
  -v mycoria:/var/lib/mycoria ghcr.io/mycoria/mycoria
```

`config generate` uses the host's network to find the host's public addresses, through which others
reach your router. Where Docker runs in a virtual machine, like Docker Desktop, it finds none: add them
to `router.iana` in the config.

<details>
<summary>Relay only</summary>

This router forwards traffic for others. It needs neither root nor capabilities. The image has no shell
to edit the config with, so keep the config in a directory of the host. Generate it, turn the network
interface off, which is `disableTun` in releases up to v0.6.2, and start the router:

```sh
sudo install -d -o 65532 -g 65532 -m 700 /srv/mycoria
docker run --rm --network host -v /srv/mycoria:/var/lib/mycoria ghcr.io/mycoria/mycoria config generate DE
printf 'system:\n    disable_tun: true\n' | sudo tee -a /srv/mycoria/config.yaml >/dev/null
docker run -d --name mycoria --restart unless-stopped -p 47369:47369 \
  -v /srv/mycoria:/var/lib/mycoria ghcr.io/mycoria/mycoria
```

You can open its dashboard [from your other routers](#from-your-other-routers).

</details>

<details>
<summary>Tags, users and directories</summary>

- **Tags:** each image has its version as a tag, such as `0.6.1`. The highest release of a minor
  version also has the minor version, such as `0.6`, and the highest of all has `latest`. Prereleases
  get neither. There are images since v0.6.1.
- **Content:** the image holds the release's binary on
  [distroless](https://github.com/GoogleContainerTools/distroless) static. It keeps the config, the
  identity and the state in the volume `/var/lib/mycoria`, which its entrypoint passes as
  `mycoria --dir`.
- **Why root:** Docker gives no capabilities to a container that runs as another user, and the network
  interface needs `CAP_NET_ADMIN`.
- **Keep the same user:** root writes files into the volume that user 65532 may not write. Once a router ran
  as root with a volume, keep running it as root.
- **A directory of the host** also works for a router with a network interface: let it belong to root,
  and add `--user 0:0` to `config generate` too.

</details>

<details>
<summary>Verify the image</summary>

Each image has a build provenance attestation, like the binaries, and a keyless
[cosign](https://github.com/sigstore/cosign) signature by the workflow that built it:

```sh
gh attestation verify oci://ghcr.io/mycoria/mycoria:latest --repo mycoria/mycoria
cosign verify ghcr.io/mycoria/mycoria:latest \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/mycoria/mycoria/\.github/workflows/go\.yml@refs/tags/v'
```

</details>

## Cryptography

Mycoria uses established algorithms, mostly as implemented in Go's standard library. It calls them through
[CROP](https://github.com/mycoria/crop), a thin layer that bundles them into suites, checks keys and
handles nonces.

| Suite | Key exchange | Signatures | Encryption |
|---|---|---|---|
| `SolidV1` | ML-KEM-1024 + P-384 | ML-DSA-87 + ECDSA P-521 | AES-256-GCM |
| `LiteV1` | ML-KEM-768 + X25519 | ML-DSA-65 + Ed25519 | ChaCha20-Poly1305 |
| `ClassicV1` | X25519 | Ed25519 | ChaCha20-Poly1305 |

`SolidV1` is the default. On light devices and processors without AES instructions, use `LiteV1` for
traffic: set `router.encryption_suites` to `[LiteV1]`. Both combine post-quantum with classical algorithms,
so that one still protects if the other breaks. `ClassicV1` is for identities from before v0.6.0.

To create an identity of another suite, which has a new address, use `mycoria config generate --suite`.

## Building

Install the Go version in [`go.mod`](go.mod), then run `./build` in `cmd/mycoria`.

[`just`](https://github.com/casey/just) runs the other tasks: `just release` builds for every supported
platform, and `just check` runs what CI runs, but the tests on Windows and macOS and the check of the
container image.

## Contributing

- **Changes:** see [`CONTRIBUTING.md`](CONTRIBUTING.md). The rules, for people and coding agents, are in
  [`AGENTS.md`](AGENTS.md), and the review checklists are in [`REVIEW.md`](REVIEW.md) and
  [`REVIEW_CRYPTO.md`](REVIEW_CRYPTO.md).
- **Vulnerabilities:** report them privately, as [`SECURITY.md`](SECURITY.md) describes. Only the latest
  release gets security fixes.
- **License:** BSD 3-Clause, see [`LICENSE`](LICENSE).
