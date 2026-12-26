# Announcement hops that name their next hop

Status: **option A implemented.** The maintainer approved option A as the new version of the
announcement and attachment formats. Options B and C are not built. _Security_ says when the
transition from v0.6.0 ends.

## Problem

With the formats of v0.6.0, a router that forwards an announcement can strip the hop
attachments before its own and claim to neighbour the origin (`router/ping_announce.go`,
`decodeAnnouncePing`). The routing table prefers the shorter route, so the forwarder attracts
the traffic for the origin, and can drop it or delay it. Each attachment is signed by its
hop, but nothing in it names the router that comes after it, so the signed parts still
verify once the parts between them are gone.

## Goal

A router that forwards an announcement cannot make its route to the origin look shorter
than it is by dropping attachments, as seen by a new router, one of a release after v0.6.0,
wherever the origin and every router on the path before the dropped part are new too.

- The origin's announcement names the peer that it sends it to, under the frame signature.
- Each hop attachment names the peer that the hop forwards it to, under the hop's signature.
- A receiver refuses an announcement whose chain breaks: the origin's peer is not the
  innermost hop (or the receiver, without hops); a hop's next is not the next hop out; the
  outermost hop's next is not the receiver.
- Routers of v0.6.0 keep taking and forwarding announcements of new routers, and new routers
  keep taking those of v0.6.0 routers.

## Prerequisite: one announcement per link and cycle

The origin's message names one peer, so each per-link announcement must reach only the peer
that it names, and the copies that travel different paths must stay copies of one
announcement, with one sequence time, or the routers downstream keep only the latest-dated
copy. The announcement cycle does both: it signs every per-link announcement with one time
and sends each only to its link.

## Options

| | What changes | Bytes | v0.6.0 routers | Transition ends |
|---|---|---|---|---|
| A (recommended) | optional `To` in the message and each attachment, under their existing signatures | 19 per part | ignore `To`, forward unchanged | by refusing parts without `To` |
| B | a new hop context ("mycoria announce hop v3") or ping type with `To`, sent beside the v0.6.0 format | a second announcement per link and cycle | take the old one, drop the new one | by no longer sending the old one, without a flag day |
| C (with A) | during the transition, a route whose every part carries `To` ranks above one with a part without `To` | none | unchanged | with A |

A is the smallest change and keeps one announcement per link. B doubles the announcements
and the signatures that forwarders verify for the whole transition, to make its end a
sender's choice. C narrows the transition's limit below at the cost of a ranking rule that
the routing table does not have today: a forwarder behind an old router can still strip,
but its route then loses against any fully chained one. Recommendation: A, with C if the
maintainer wants the transition's limit narrowed before it ends.

## Design

### The next hop in the message and the attachments

```go
type AnnouncePingMsg struct {
	Info        *m.RouterInfo `cbor:"i,omitempty" json:"i,omitempty"`
	ReturnLabel m.SwitchLabel `cbor:"b,omitempty" json:"b,omitempty"`
	Stub        bool          `cbor:"s,omitempty" json:"s,omitempty"`
	Expires     time.Time     `cbor:"e,omitempty" json:"e,omitempty"`
	// To is the peer that the origin sent the announcement to.
	To netip.Addr `cbor:"t,omitzero" json:"t,omitzero"`
}

type AnnouncePingAttachment struct {
	Router         m.PublicAddress `cbor:"r"           json:"r"`
	Delay          uint16          `cbor:"d,omitempty" json:"d,omitempty"`
	ForwardLabel   m.SwitchLabel   `cbor:"f,omitempty" json:"f,omitempty"`
	ReturnLabel    m.SwitchLabel   `cbor:"b,omitempty" json:"b,omitempty"`
	NextAttachment []byte          `cbor:"n,omitempty" json:"n,omitempty"`
	// To is the peer that the router forwarded the announcement to.
	To netip.Addr `cbor:"t,omitzero" json:"t,omitzero"`
}
```

- The origin's per-link announcement sets `msg.To` to the link's peer.
- The forward loop sets `attach.To` to the peer of the link that it sends on; it already
  marshals and signs one attachment per link. It sends through the handler's `send` hook,
  as the origin's cycle does, so that a test sees each forwarded frame.
- `decodeAnnouncePing` checks the chain with `checkAnnounceChain`, after its check that the
  peer added the outermost attachment, and **before** `Handle` takes the copy and
  `verifyAnnounceHops` verifies any signature, as cheap checks come first. The check walks the attachments outermost first: the first's `To` must be self, each
  next one's `To` the `Router.IP` of the one before; after the loop, `msg.To` must be the
  innermost attachment's router, or self without attachments. A set `To` that is not the
  next router fails with a sentinel error, `errAnnounceChainBroken`; a part without `To`
  comes from a router of v0.6.0 and is not checked, marked `TODO(router): refuse parts
  without To`; see _Security_ for when the transition ends. The check keeps one address
  from the previous attachment and allocates nothing.
- `netip.Addr` encodes as a 16-byte CBOR byte string through its `MarshalBinary`, after
  the key: `61 74 50 fd00…01` for `fd00::1`. The tag is `omitzero`, so that the zero `Addr`
  is left out and a part without `To` encodes as in v0.6.0. Whatever a set `To` decodes
  to, an IPv4, IPv4-mapped or zoned address included, it must equal the next router's
  address, so no rule of its own is needed. An empty, `null` or `undefined` `t` decodes as
  no `To`: when the transition ends, "without `To`" covers them too.

The doc comments of `AnnouncePingMsg`, `AnnouncePingAttachment`, `checkAnnounceChain` and
`decodeAnnouncePing` describe the field.

## Security

- **The attack it stops:** forwarder H on the path O → X → … → H strips the attachments
  before its own and adds its own, claiming O → H. With a new O, `msg.To` is X, which O's
  frame signature covers, so the chain breaks and the announcement is refused. If H keeps
  X's attachment and drops the later ones, X's `To`, which X signed, names the router after
  X, not H: refused.
- **During the transition:** a hop of v0.6.0 names no next hop, so H can still drop the
  hops after an old router, or every hop when the origin is old, and a receiver of v0.6.0
  checks nothing. One old router on a path is enough: O(new) → X(v0.6.0) → Y → Z → H →
  R(new), where H strips Y and Z, gives R a route O → X → H that it prefers over a fully
  chained longer one. This is a known limit, marked with the TODO above; option C narrows
  it. The transition ends with the first release after no router of v0.6.0 showed up in
  announcements, by its version (`RouterInfo.Version`), for one release cycle: parts
  without `To` are refused from then on, which cuts off the routers of v0.6.0 that are left.
- **`To` cannot be stripped:** it lies inside the bytes that the origin's frame signature or
  the hop's attachment signature covers.
- **H's own attachment:** H can leave out its own `To`. That only skips the check of its
  link to the receiver, which the check that the peer added the outermost attachment binds
  already.
- **Not stopped:** a hop can still claim a false `Delay`, such as 0, to attract traffic;
  nothing on the wire can prove delays.
- **Cost:** the chain check runs before any signature is verified, compares at most
  `maxAnnounceHops + 1` addresses and allocates nothing.
- **Input:** a set `To` must equal the next router's address; nothing else is accepted.

## Compatibility

- **v0.6.0 receiving new announcements:** `cbor.Unmarshal` with the default decode options
  ignores unknown map keys, so old routers decode the message and the attachments and skip
  `t`. They verify the attachment signatures over the raw bytes, which include `t`, so the
  signatures still verify, and they forward the inner bytes unchanged in `NextAttachment`.
- **New routers receiving old announcements:** parts without `To` pass the chain check.
- **Size:** 19 bytes per message and per attachment: the key `t` takes 2 bytes, the 16-byte
  byte string 17. With 17 parts at most, 323 bytes, against `frame.MaxFrameSize` of
  262 116.
- **Config and stored state:** unchanged.

## Tests

- `TestAnnounceChain`, table-driven and parallel, through `parseAnnouncePing` with real
  signatures: valid chains with 0, 1 and 3 hops; parts without `To` (v0.6.0), and old and
  new parts mixed, accepted; the origin's `To` not self without hops; all hops stripped; a
  middle hop stripped; the outermost `To` not self; a `To` that is an IPv4, IPv4-mapped or
  zoned address refused; a broken chain with a bad signature fails with
  `errAnnounceChainBroken`, not a verify error, so the chain check runs first.
- `TestAnnounceToDecoding` pins what decodes as no `To` (empty, `null`, `undefined`, an
  empty first one of two duplicate keys), that the key matches in capitals, and that a
  value of another size or type fails the message.
- `TestForwardNamesEachLink`: a router with three links handles an announcement through one
  and forwards it on the two others; each peer takes its own copy and refuses the other's
  with `errAnnounceChainBroken`. `testAnnouncement` and `testForwarded` set `To`, so that the
  other hop tests run the checked path too.
- `TestAnnounceOnceToEachLink` checks that each message of a cycle names its link's peer.
- Known-answer test `TestAnnounceFormats`: the CBOR bytes of an `AnnouncePingMsg` and an
  `AnnouncePingAttachment` with `To`, and without it, equal to v0.6.0's.
- Interop, `TestAnnounceDecodesAsV060`: a new message decodes with the v0.6.0 struct, and a
  new attachment splits into the same signed bytes and signature, which verifies.
- Fuzz: `FuzzAnnounceAttachment` has seeds with `To`, and checks that the chain check
  refuses the parsed chain exactly when an attachment names a router other than the next.

## Decisions for the maintainer

1. **Option A, an optional CBOR field as the new version** of the announcement and
   attachment formats: its presence marks the new format, the signatures cover it, and old
   decoders ignore it. No new ping type and no new signing context. Option B instead
   doubles the announcements during the transition. _Decided: option A, built._
2. **Option C**, the ranking of fully chained routes, during the transition or not.
3. **Ending the transition:** when parts without `To` are refused. _Decided: in the first
   release after no router of v0.6.0 showed up in announcements for one release cycle._

## Out of scope

- False `Delay` claims, and route scoring beyond the hop count.
- Hop pings other than announcements: announcements are the only hop pings.
