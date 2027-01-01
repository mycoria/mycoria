# Benchmarks

How much traffic Mycoria routers carry, and how much of it they lose. All routers run on one computer,
so the results show the speed of the software, not of a real network.

| | |
|---|---|
| Version | v0.6.2 plus 19 commits, so not the release v0.6.2 itself |
| Commit | [`407e337`](https://github.com/mycoria/mycoria/commit/407e3372311b7b5f6f7beedc16174f73d3bdc897); the benchmark was added right after it, without a change to the routers |
| Date | 2026-12-31 |
| Computer | Linux (arm64) with 10 CPUs, in a virtual machine on a Mac with an Apple chip |
| Go | 1.27.5 |
| Encryption | `SolidV1`, the default: AES-256-GCM, end to end and again on each connection |

Each value is the median of five runs, with the lowest and the highest in brackets if they differ.

- **Direct** is from one router to another. **Through a relay** has a third router between them.
- **9000 bytes** is the largest packet that Mycoria's network interface takes by default. **1400 bytes**
  is about the size of packets on the Internet.
- **CPUs** is how many all routers and the sender share.

## Top speed

The sender sends as fast as the routers take packets, with 1 MiB on the way at a time.

| CPUs | Route | 9000 bytes: Gbit/s | Lost, % | 1400 bytes: Gbit/s | Lost, % |
|---|---|---|---|---|---|
| 1 | direct | 9.4 (8.1–9.6) | 0.00 | 3.4 (2.8–3.5) | 0.34 (0.26–0.48) |
| 1 | through a relay | 5.3 (5.2–5.4) | 0.00 | 1.7 (1.5–1.8) | 0.27 (0.23–0.36) |
| 2 | direct | 14.5 (13.8–14.8) | 0.05 (0.05–0.07) | 4.2 (4.0–4.4) | 0.15 (0.05–0.24) |
| 2 | through a relay | 9.0 (8.6–9.2) | 0.21 (0.16–0.22) | 2.6 (2.1–2.7) | 1.02 (0.77–1.36) |
| 10 | direct | 17.2 (17.0–17.6) | 0.04 (0.02–0.10) | 4.0 (3.4–4.2) | 0.02 (0.01–0.03) |
| 10 | through a relay | 13.3 (13.2–13.8) | 0.03 (0.02–0.10) | 2.9 (2.7–3.0) | 0.06 (0.04–0.22) |

## At a fixed rate

At **100 Mbit/s**, no run lost a packet, on any number of CPUs. The median delay was between 0.3 and
1.1 ms.

At **1000 Mbit/s**:

| CPUs | Route | 9000 bytes: lost, % | Delay, ms | 1400 bytes: lost, % | Delay, ms |
|---|---|---|---|---|---|
| 1 | direct | 0.00 | 1.1 (0.7–1.1) | 0.00 (0.00–0.49) | 1.0 (0.9–1.8) |
| 1 | through a relay | 0.00 | 1.2 (0.9–1.8) | 0.00 (0.00–0.16) | 1.8 (1.8–2.3) |
| 2 | direct | 0.00 | 0.5 (0.3–0.6) | 0.22 (0.21–0.33) | 0.7 (0.6–0.7) |
| 2 | through a relay | 0.00 (0.00–0.01) | 0.7 (0.4–0.9) | 0.24 (0.14–0.57) | 0.8 (0.8–0.9) |
| 10 | direct | 0.00 | 0.4 (0.3–0.4) | 0.00 (0.00–0.01) | 0.5 |
| 10 | through a relay | 0.00 | 0.5 (0.4–0.5) | 0.04 (0.01–0.08) | 0.5 (0.5–0.6) |

The delay is the mean time from the first router to the last one.

## What the results leave out

- **The network interface:** the benchmark hands packets to the router directly, without the TUN device
  and the code that reads and writes it, which take CPU time too.
- **A real network:** the routers connect over the loopback interface, which has no delay and loses
  nothing.
- **Other traffic:** there is one stream of UDP packets, in one direction.
- **Other computers:** slower CPUs carry less. In return, each router has a computer of its own in a real
  network, while here they share one.

## Measure it yourself

On a computer that does nothing else:

```sh
just bench
```

The comment of `BenchmarkThroughput` in [`throughput_test.go`](../throughput_test.go) says how to limit the
CPUs and how to read the results. To update this page, measure all of it again at one commit, and change
the version and the commit above.
