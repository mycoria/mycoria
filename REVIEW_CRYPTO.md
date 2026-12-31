# Reviewing cryptography in Mycoria

How Mycoria uses cryptography, and how to review a change that touches it. The rules every
change follows are in [`AGENTS.md`](AGENTS.md), and how to review and grade findings is in
[`REVIEW.md`](REVIEW.md); this guide adds what a reviewer of cryptographic code needs on top:

- a checklist for every line that calls into cryptography or relies on it (section 2);
- the background that these lines rely on (section 3);
- the inventory of every call into a cryptography package (section 4);
- the gaps that remain, and ideas for checking more by machine (section 5).

[crop](https://github.com/mycoria/crop) holds the primitives. Its
[`REVIEW_CRYPTO.md`](https://github.com/mycoria/crop/blob/master/REVIEW_CRYPTO.md) is the
same guide for crop's own calls into the standard library and other modules.

## 1. Purpose and when to read it

Read this guide before you change or review:

- any file in the [inventory](#4-inventory-of-external-calls), and any new call into crop or
  into the standard library's `crypto` and `hash` packages;
- the handshake (`peering/init.go`), link frames (`peering/link_frame.go`), frames and their
  signing and sealing (`frame/`), sessions (`state/session_encryption.go`,
  `state/session_signing.go`, `state/replay.go`), addresses and suites (`m/address.go`,
  `m/suite.go`), pings and announcements (`router/ping*.go`), identity files
  (`config/storage/`), the dashboard's login and visits (`api/httpapi/login.go`,
  `api/httpapi/visit.go`, `config/storage/dashboard.go`) and its request tokens (`dashboard/request_token.go`);
- an update of crop or of the `go` line, whose contracts can change, or a change to the
  suites that routers support or allow.

Read it before a security audit (`/audit`) of one of these too. It is written for maintainers
and for AI reviewers alike. Every statement about code names the file or function, so that
you can check it rather than trust it.

## 2. How to review cryptographic code: a checklist

Run through this list for every changed line that the first section names. Grade what you
find as `REVIEW.md` describes; a finding needs a concrete scenario.

1. **Read the contract at the version Mycoria builds with.** Use the crop version and the
   `go` line in `go.mod`, not your memory:
   `GOWORK=off go doc github.com/mycoria/crop.<Name>`, and crop's source in
   `$(GOWORK=off go list -m -f '{{.Dir}}' github.com/mycoria/crop)` where the documentation
   is silent. Section 4 names the releases that its rows were last checked against.
2. **Trace every argument to its source**: a peer, storage, a request or the router itself
   (section 4 uses these labels). No value that an attacker chooses may reach a size, a
   slice or a name that makes the callee panic, or a key that Mycoria did not verify.
3. **Through crop.** New code calls no primitive that crop offers from `crypto/*`,
   `golang.org/x/crypto` or another module. The only standard library packages that non-test
   code uses for cryptography are `crypto/rand` and `crypto/subtle`, and `hash` for the
   `hash.Hash` that `crop.Hash.New` returns; `TestCryptoImports` refuses any other that it
   knows, and `math/rand`, in the files of every platform.
4. **Names from outside are checked before use.** A hash name from a node or from storage
   passes `crop.Hash.IsValid` before `New`, `Digest` or a `ValueHasher` uses it: `New`
   returns nil for an unknown name, on which a `ValueHasher` panics, and `Digest` panics. A
   key pair type passes `m.SuiteOfKeyPairType`, which compares exactly, as crop matches type
   names without regard to case. A suite name passes `m.GetSuite`.
5. **Keys are verified before they are trusted.** A router's key comes from
   `m.PublicAddress.VerifiedKey` (the address derives from the key, and crop loads it), or
   from the session of a router, whose address was verified before it was added. Keys load
   through `crop.LoadKeyPair` (`m.loadPublicKey`, `m.loadPrivateKey`), never through
   `crop.MakeEd25519KeyPair`, which checks its input only when it is used, and never that the
   public key it is given belongs to the private key.
6. **Signatures.** Every use of the identity key signs with a context of its own (see
   [Domain separation](#domain-separation)). Nothing changes state before the signature of
   what causes it is verified, the record of a signed time included. Whether the frame holds
   a ping, or the message that the handshake waits for, is checked before that record, as
   whoever gets a signed frame can pass it on (see
   [Replay and clock windows](#replay-and-clock-windows)). A frame's appendix is not covered
   by the frame's signature: it is untrusted until its own signature is checked.
7. **Key exchanges must be authenticated.** crop's key exchanges authenticate no one, and a
   KEM does not detect a changed reply, so their messages must travel in signed frames,
   which name both routers. The handshake refuses any other; for hellos,
   `HelloPingHandler.Handle` refuses a sealed frame, and `parsePingMsg` one to all routers.
   A server picks by its own preference, and a client completes only a suite that it
   offered. Each `crop.KeyExchange` makes keys once; every path that leaves one unused burns
   it. A change to who switches to new keys, and when, must not cost two routers the keys
   that they have in common, whichever message is lost or held back.
8. **Session ciphers.** Each cipher has a key context of its own, per suite, purpose and
   class, and the parties are the two routers' addresses. A key maker belongs to one key
   exchange and is burned once the ciphers are made (`InitCleanup`). An error that matches
   `crop.ErrNewKeyNeeded` drops the keys or closes the link. Frames are sealed and opened in
   the in-place layouts that crop documents. `FrameV2.seal` and `SealLinkFrame` check that
   they sealed in place, so that a frame never goes out unencrypted. A message that failed to
   open is not used again, as crop may have cleared it: `EncryptionSession.open` keeps a copy
   where it tries a second cipher.
9. **Single use and replay.** The nonces of ciphers are crop's: Mycoria makes none. The
   nonce of a request token and the challenge of a handshake belong to no cipher: they make
   each token and each handshake a new one. Every signed frame goes through
   `Session.CheckSignedTime`, which records its time, before it takes effect. For a router
   that is not in the table yet, `State.CheckNewRouterTime` comes on top, before the router
   is added: it records no signed time. Only a peering request is checked without a record
   (`Session.PeekSignedTime`), as the response that follows proves that the router is there.
   Sealed frames go through the cipher's window, and the copies of an announcement through
   `Session.TakeHopCopy`.
10. **Randomness** comes from `crypto/rand`, or from crop, which takes it from there.
    `rand.Read` never returns an error: it crashes the program instead, so error branches
    after it are defensive.
11. **Constant time** for every comparison that involves a secret:
    `subtle.ConstantTimeCompare`. It returns 0 at once for slices of different lengths, so
    compare values of a public length. Comparing public data with it is harmless.
12. **Key material** stays out of logs, errors, the dashboard and the API.
    - crop's objects hide their keys from `fmt`, but an encoder, such as slog's JSON handler,
      writes the key of a `crop.StoredKey`. Nothing hides the private key in an
      `m.AddressStorage`, nor that and the universe secret in what holds them, such as
      `config.Store` and `config.Config`.
    - `TestSecretsStayOutOfLogs` catches the common slip: a value of these types passed whole
      to `fmt`, `log`, `slog` or a variadic helper. It is a heuristic over static types, not
      proof, so check by hand what it cannot see: for example a value behind an interface
      type or in a multi-value call, a key as bytes or a string taken out of its holder, and
      other secrets, such as the dashboard's token secret.
    - Clear transient copies: `KeyPair.Export` and `StoredKey.Key` each return one, for
      `StoredKey.Burn` and `clear`.
    - Files with a private key are written with mode 0600 and refused when others may read
      them (see [Identity files](#identity-files-and-key-storage)).
13. **Cost.** Every check that is cheap and refuses comes before the expensive ones: the
    accepted identity types and a handshake in progress before a signature, `maxOffers`
    before the offers go into a map, and the number of hops, the chain and the path of an
    announcement before the signatures of its hops. A post-quantum signature costs up to a
    millisecond to verify.
14. **Frozen formats.** The labels in [Domain separation](#domain-separation), the address
    derivation, the frame and link frame layouts and the suite names are wire formats, or
    keep stored identities loading: changing one is approval-only (`AGENTS.md`,
    _Compatibility_), and its known-answer test must keep passing.
15. **Tests.** Every check has a test that feeds it the attack: the replay, the ack of
    another handshake, the key of small order, the changed bit.
16. **Comment and inventory.** A new or moved external call gets a comment at its call site,
    with the callee's contract and why the use is correct, and a row in the
    [inventory](#4-inventory-of-external-calls); `TestCryptoInventory` fails without the row.
    Both are written for the code as it is.

## 3. What to know

### Threat model

Any node can send a router frames, pings and announcements, before anything is
authenticated; a peer also sends handshake messages. Peers, the routers that relay frames,
and observers on the LAN or the path are all untrusted:

- **Peers and relays** can drop, delay, reorder, replay and forge what they forward, can
  pass the messages of one connection off as those of another, and choose every byte of what
  they send themselves. A relay sees every frame that it switches, but not the contents of a
  sealed one.
- **Observers** of a link see its setup messages, which go unencrypted, then the size and
  timing of its link frames and what these carry in the clear: the header, with the receive
  rate and the ack, the sequence number and, for AES-256-GCM, the nonce. The relays of a frame
  see its header too.
- **Local programs and websites** reach the dashboard and the API, and so do the programs on
  the devices of the routers in `system.dashboard_for`: a website's requests must not read or
  change anything, nor may those of programs if the config turns the login on; and nothing
  changes state without the origin check and a request token.

A router keeps its private key and session keys to itself. An attacker who can read the
process's memory is out of scope: clearing keys only reduces how long they stay there.

### Identities and suites

A router's identity is a crop key pair, and its address derives from the key
(`m/address.go`): the first 16 bytes of a digest over a version byte, the lengths of the key
pair type's name and of the public key, the name and the key, then, if non-zero, the easing,
a counter that `config generate` raises to reach a prefix. The hash is BLAKE3 for every
address that Mycoria generates; an address names its hash, and verification takes every one
that `crop.Hash.IsValid` knows. An address verifies when the digest matches its IP, it lies
in `fd00::/8`, and crop loads the key (`PublicAddress.VerifiedKey`). Taking over an address
takes a second key with the same 128-bit digest.

A suite (`m/suite.go`) names the algorithms that go together, and its name is what routers
send each other:

| Suite | Identity | Key exchange | Key maker | Session cipher |
|---|---|---|---|---|
| ClassicV1 | Ed25519 | X25519 | BLAKE3 | ChaCha20-Poly1305 |
| LiteV1 | ML-DSA-65 + Ed25519 | ML-KEM-768 + X25519 | HKDF-SHA512 | ChaCha20-Poly1305 |
| SolidV1 | ML-DSA-87 + ECDSA P-521 | ML-KEM-1024 + P-384 | HKDF-SHA512 | AES-256-GCM |

crop allows only its post-quantum suites by default; `m`'s `init` functions allow ClassicV1
too, for the whole process. What a router accepts is the config's to decide:
`router.identity_suites` (`Config.AcceptsIdentity`) for other routers' identities,
`router.encryption_suites` (`Config.EncryptionSuites`, by preference) for key exchanges, and
`router.suite` for its own identity.

### Domain separation

These labels keep the uses of a key or a hash apart. All but those of the private key check
and of the dashboard, which stay on the router's device and in the browsers that use its
dashboard, are wire formats:

| Label | Used as | For |
|---|---|---|
| `mycoria frame v2` (`frame/frame_v2_crypto.go`) | signature context, with low-s required | signed frames: everything before the signature length, with the TTL and flow control flags zeroed |
| `mycoria announce hop v2` (`router/ping_announce.go`) | first field of a BLAKE3 `ValueHasher`, whose digest, over the origin, its signed time and its frame signature, is the signature context | hop attachments of one announcement |
| `mycoria private key check` (`m/address.go`) | signature context | a fixed text, to check that a loaded private key fits its public key |
| `mycoria peering handshake v1` (`peering/init.go`) | first field of a BLAKE3 `ValueHasher` | the hash of a handshake, which both acks sign |
| `mycoria <suite> session - <purpose> - <class>` (`state/session_encryption.go`) | key context of a session cipher, with the two routers' addresses as the parties | the keys of each suite, purpose, class, pair of routers and direction |
| `mycoria <suite> session - <purpose> - keys id` (`state/session_encryption.go`) | key context, without a party | the secret of the ID of a session's keys |
| `mycoria session keys id v1` (`state/session_encryption.go`) | key context under that secret, with a BLAKE3 `ValueHasher` digest of the client's offers as the party | the ID of the keys for these offers |
| `mycoria dashboard login code` (`api/httpapi/login.go`) | key context of the dashboard key's key maker, with the code's end and nonce as the party | the proof in a login code |
| `mycoria dashboard login cookie` (`api/httpapi/login.go`) | the same, with the cookie's end and nonce as the party | the proof in a login cookie |
| `mycoria dashboard login cookie name` (`api/httpapi/login.go`) | the same, without a party | the name of the login cookie |

The purposes are `frames` for the frames between two routers and `link frames` for a link,
and the classes `priority` and `regular`. crop adds labels of its own to what it derives. The
frames sign their raw bytes, not a digest: the context alone separates them from the other
uses of the identity key.

### The peering handshake

`peering/init.go` runs the handshake of a new link, over link frames that are not encrypted
yet (`peering/link_frame.go`, `maxSetupLength`), in signed `RouterPing` frames. The router
that dialled is the client:

1. **Request:** each router sends its version, universe, address and a fresh 32-byte
   challenge, dated and signed. The receiver checks that the source is the address in the
   request and that the config accepts its identity type (`Config.AcceptsIdentity`),
   verifies the address, refuses a router with a handshake in progress, and verifies the
   signature with the address's key. It adds a router that it does not know only then, once
   the signed time is checked too. It checks the time against the router's latest one
   without recording it (`Session.PeekSignedTime`): anyone can relay a request that the
   router sent elsewhere.
2. **Response:** each router echoes the other's challenge and, with a universe and a universe
   secret, adds the universe auth (see [The universe secret](#the-universe-secret)). The
   client also offers a key exchange of each of its encryption suites (`state.KeyShare`), and
   names the keys that it has with the server by their ID (`EncryptionSession.KeysID`). The
   receiver verifies the signature, the challenge, which proves that the response was made
   for its request, the universe auth, and that only a client offers. Only then does it
   record the signed time and reserve the router for this handshake (`startHandshake`).
3. **Ack:** the server answers the response with its ack: it completes the key exchange of
   the first of its own suites that the client offered (`InitKeyServerDeferred`), and sends
   its exchange key. The client completes the exchange with it (`InitKeyClientComplete`), and
   only then sends its own ack, upon which the server switches to the new keys
   (`InitKeyServerInstall`).

Both acks sign the hash of the handshake (`handshakeHash`): the two routers, both
challenges, all offers, and the suite and key that the server chose. A router refuses an ack
with another hash, so that a relay cannot mix the messages of two handshakes, and cannot
change which suite the server chose from which offers. The server also refuses a response or
a server's ack of the client that is passed off as the client's ack.

Completing the key exchange sets up the ciphers of the purpose `frames`. `finalize` then
derives the link's ciphers from the same exchange (`DeriveSessionFromKX`), records the
router's keys as set up, and burns the key maker.

### Hellos

A router that has traffic for another one, but no keys with it, sends it a hello
(`router/ping_hello.go`): the same key exchange in two signed pings, a request with the
client's offers and a response with the server's exchange key. `HelloPingHandler.Handle`
refuses a hello in a sealed frame, which shows only that its sender has the keys that the
hello would replace. The server switches to the new keys at once and burns those it had
(`InitKeyServer`). That is only safe because a router sends a hello when it has no keys: if
the response is lost, the server's keys open nothing, and the client's next hello replaces
them.

Two key exchanges with one router at a time could leave the two with different keys. In
these cases one wins:

- **A handshake over a hello.** From the response of a handshake on (`HandshakeInProgress`), a
  router ignores the other one's hellos and "no encryption keys" errors, and drops the
  response to its own hello.
- **Of two hellos that cross, that of the router with the higher address.** The higher router
  ignores the other's hello while its own is pending. The lower one serves the higher one's,
  and cancels its own, unless the response to it is already being handled.

A known limit: other overlaps can still leave the two routers with different keys until
those that do not open are replaced: of a hello and a handshake, which can also make the
handshake fail until the next dial (see `handlePingHelloResponse`), and of two hellos, when
one arrives after it timed out or the last response is lost.

### Frames and sealed frames

`frame/frame_v2.go` documents the layout. A frame is either signed or sealed, by its message
type (`frame/message_types.go`):

- **Signed frames** (pings) carry a sequence time and a signature of the sender's identity
  over everything before the signature length, with the TTL and flow control flags zeroed,
  as switch hops change them. The signature does not cover its own length, as SolidV1
  signatures vary in length; crop rejects a signature that does not end where it should.
  Verification requires low-s ECDSA, so a frame has no second signature that a relay could
  make. The appendix after the signature is not covered.
- **Sealed frames** (traffic, and pings between routers with keys) carry crop's sealed
  message: a 32-bit sequence number, the ciphertext, the tag and, for AES-256-GCM, the nonce,
  with everything before it as additional data, TTL and flow control flags zeroed. The
  header's ack and receive rate are covered too, so a relay cannot forge an ack.

Link frames (`peering/link_frame.go`) wrap each frame hop by hop in the link's cipher, with
the 12-byte link header as additional data. Traffic between two routers is thus sealed end
to end, and again on each link.

### Session encryption and re-keying

`state.EncryptionSession` (`state/session_encryption.go`) holds a router's encryption with one
other router: the key exchanges that it offered as client, the key maker of a completed one
until `InitCleanup`, and a priority and a regular `crop.SessionCipher`. crop's ciphers number
each message, derive the nonce from the number, open each number once and up to 64 out of
order, and move to a new key every 2²⁰ (AES-256-GCM) or 2²⁴ (ChaCha20-Poly1305) messages.

**Two sets of keys.** After its ack, the server of a handshake cannot know whether the client
got it, and both may still have older keys that work. So it keeps the new keys as unconfirmed
next to the old ones: it seals with the old ones, and opens frames with either. Only the
handshake does so (`InitKeyServerDeferred`), not a hello. It switches to the new ones, and
burns the old ones, when:

- the client's ack arrives (`InitKeyServerInstall`), or a frame from the client opens under
  them (`confirm`), as the client completed the exchange;
- the client dials again and names them in its response (`hasID`).

It drops unconfirmed keys when the next key exchange replaces them, or when a frame still
opens under the old ones more than a minute after the exchange (`dropUnconfirmed`).

**The ID of the keys** tells the server which keys the client has, and no one else anything:
`keyState.id` derives it from a secret of the key exchange and from the client's offers, which
are new for each handshake, and `KeysID` returns a random one for a session without keys, so
that a relay cannot tell whether two routers have keys. `hasID` compares it in constant time.

**New keys.** The keys are dropped, and the next frame sets up new ones with a hello, when:

- a seal fails with an error that matches `crop.ErrNewKeyNeeded` (`FrameV2.Seal`); a link
  closes instead (`LinkBase.writer`);
- the router's acks lag more than 2¹⁹ behind what was sealed, half the shortest key period
  (`OpenAcked`, `ackLagLimit`): a receiver that misses a whole key period never opens again;
- 10 frames over 10 seconds fail to open under keys that never opened one
  (`keysFailFrames`, `ErrKeysDoNotOpen`);
- regular frames are sealed for 120 seconds without a frame opening back (`Silent`);
- the router answers with a signed "no encryption keys" error (`router/ping_error.go`);
- the keys are not used for an hour (`dropIdleKeys`), or the router leaves the table (`evict`).

crop's `Open` does not count the messages it rejects. A forgery costs its sender one frame,
and the router the opening of one, or two with unconfirmed keys.

### Replay and clock windows

`state/replay.go` checks the sequence time of every signed frame, once its signature
verified: it must be within 15 minutes of the router's clock (`maxTimeSkew`), after the
router's start (`floor`, as the table keeps no times across restarts), and later than the
latest time accepted from the sender. An accepted time holds the sender in the table until a
replay would be refused anyway (`holdForReplay`), except from a newcomer to a full table
(`makeRoom`). A router that is not in the table yet gets the first two checks before it is
added (`CheckNewRouterTime`). Sealed frames get crop's window of 64 instead, per cipher.

A recorded time makes the router refuse the sender's frames that are dated before it and
still on their way, and any node that connects to a router can get messages of the peering
handshake from it, which are signed frames of the same type as pings. So `parsePingMsg`
refuses, before `Unseal` records the time, a signed frame that holds no ping, and one that
`checkPingFrame` refuses: hop pings are announcements only, other pings to all routers
disconnect pings only, and neither of the two goes to one router. The handshake never
records the time of a request, which is for all routers, but only compares it
(`PeekSignedTime`).

### Announcements

An announcement is a signed frame that every router on the way forwards, so its copies reach a
router from several peers and along several paths (`router/ping_announce.go`). Each router that
forwards it adds an attachment to the frame's appendix, outside the frame's signature, and
signs it with a context that binds it to this one announcement; it covers the attachments of
the hops before.

- **The next router** is named by the origin in the message and by each hop in its
  attachment (`To`), under their signatures. `checkAnnounceChain` refuses an announcement
  whose parts do not name the next one, so that a router cannot drop the hops before it to
  look closer to the origin.
- **Before any signature of a hop is verified**, `decodeAnnouncePing` checks that there are
  at most 16 hops, none of them twice, that the outermost is the peer that delivered the
  copy, and the chain; and `Session.TakeHopCopy` takes each path once, at most 4 from each
  peer (`announceCopiesPerPeer`), and at most 30 beyond the first of each peer, from all of
  them together (`announceFurtherCopies`).
- **Forwarding** is limited to about one announcement per 10 seconds from each origin
  (`Session.ForwardHop`).

Only announcements may come as hop pings, whose copies pass the replay check
(`checkPingFrame`).

### Identity files and key storage

The router's private key lives in an identity file, `identity-<suite in lower case>.json` in
the config directory, or in `router.address` in the config (`config/storage/identity.go`). It
is stored as hex in crop's encoding of the key pair type (`m.AddressStorage`). Loading an
identity file refuses:

- outside Windows, a file that its group or others may access (`keyFileModeMask`), unless it
  lies on a tmpfs and is a secret that a Kubernetes pod mounts read-only, or one under
  `/run/secrets` in a Docker or Podman container: group and others may then read it but not
  write it (`providedSecret`);
- on Unix outside a container, a file that belongs to another user than the router's or root;
- anything but a regular file of at most 64 KiB, and unknown fields.

`LoadConfig` checks the mode and the owner of a config that holds `router.address` alike.
`m.AddressFromStorage` then checks the hash name, verifies the address and that the private
key fits it. `WriteIdentity` writes with mode 0600, and over an existing file only if asked
to replace it. The dashboard shows the config with the private key and the universe secret
redacted (`dashboard/views.go`).

### The dashboard's login

With `system.dashboard_login: true`, or with `system.api_listen` unless `system.dashboard_login` is
`false`, who may read the state directory may use the dashboard and the API
(`api/httpapi/login.go`), and nobody else.
The router keeps 32 random bytes in `dashboard-key` there, with mode 0600
(`config/storage/dashboard.go`). It replaces a key file that is open to others by the rules of
an identity file, without those for provided secrets, and one that holds no key.

- **Codes and cookies** are the same kind of token: an end time, a 16-byte nonce and a 32-byte
  proof, which `Login.proof` derives from the key with crop's key maker. The context of the
  derivation says whether it is a code or a cookie, so that neither passes as the other; the end
  and the nonce, of a fixed size, are the party.
- **The check** (`Login.checkToken`) bounds the size, compares the proof in constant time and
  only then reads the end. `Login.markUsed` takes each code once; it holds used codes until they
  end, and only valid ones, so that nobody without the key can fill it. It forgets them at a
  restart: a code then works again until it ends, 5 minutes after it was made.
- **Every handler** needs the login unless it was registered with `API.HandlePublicFunc`, as
  the assets are.
- **A cookie** lasts 30 days and cannot be revoked alone: deleting the key file and restarting
  the router ends every login.

Without the login, everyone who can reach the address may use both. `API.hostAllowed` refuses
the host names that a website could point at the router, and a visit (`api/httpapi/visit.go`)
keeps out what websites make a browser request: its cookie holds 32 random bytes, the same for
every browser until the router restarts, which `API.visiting` compares in constant time. It is no
secret from programs that reach the address, which can get one as a browser does: it shows that a
browser loaded a page of the dashboard before, not who asks.

### The universe secret

`router.universe` separates networks, and `router.universe_secret` keeps others out of one.
In its response, a router with a universe and a secret sends `makeUniverseAuth`, a BLAKE3
digest over the universe, the other router's challenge, the secret and both addresses. A
router with a secret requires it, recomputes it and compares in constant time. Anyone who
names the universe in a request gets such a digest, and can test guesses of the secret with
it offline: the secret must be long and random, such as 32 random bytes in hex. The auth
shows membership only; the identities and the key exchange do not depend on it.

### What crop guarantees, and what Mycoria must do

crop's package documentation ([`doc.go`](https://pkg.go.dev/github.com/mycoria/crop), section
_Using crop safely_) states its contract. In short, crop validates what it receives and fails
closed; it loads only allowed algorithms; it rejects public keys of small order and malformed
encodings; its key exchanges are single-use; its session ciphers never reuse a counter nonce
(random AES-GCM nonces, in Go's FIPS 140 mode, collide with a chance that its key periods
bound to about 2⁻⁵⁷), refuse a second cipher on the same keys (`ErrCannotReuse`),
authenticate before they record a sequence number, and change keys before a key period ends;
and whatever was burned fails with `ErrBurned`. Mycoria must:

- authenticate every key exchange, and the suite it uses (signed frames, `KeyShare` offers,
  `handshakeHash`);
- check a key pair's type (`m.SuiteOfKeyPairType`, `Config.AcceptsIdentity`) and every
  hash name (`Hash.IsValid`) that it takes from a node or from storage;
- derive keys only through a key maker, with a context and parties unique to their use;
- give each key maker that it makes a slice of its own, which it leaves to the key maker
  (`makeKeys`);
- hash structured data with a `ValueHasher` or with length prefixes;
- burn key makers once the ciphers are made, and key exchanges that end unused;
- start over with a new key exchange when a cipher needs a new key.

## 4. Inventory of external calls

Each row names a place in Mycoria's non-test code, by its file and the name of the function,
the method as `Type.Method`, or the package variable, then every function, method and
package variable of a cryptography package that it uses: of crop, the standard library's
`crypto` and `hash` packages, `golang.org/x/crypto`, and the other cryptography modules that
`isCryptoPackage` in `crypto_test.go` names. `TestCryptoInventory` type-checks the code for
Linux, Windows and macOS and compares what it finds with these rows, so the list cannot drift:

- **How it names them:** a method by the type that it is called on, such as
  `hash.Hash.Write`, and a package by its import path, but crop as `crop`.
- **What it misses:**
  - a further use of a callee that the function's row names already;
  - a call through an interface that is not of a cryptography package, Mycoria's own included,
    or, for a method that a type has from another package, such as `Write`, which `hash.Hash`
    has from `io.Writer`, through a type parameter or a type of Mycoria's own that embeds the
    hash: call it on the value of the cryptography package's own type, such as the
    `hash.Hash`, so that the test sees it;
  - constants, types and their fields, such as those of `crop.SignatureOptions`: review them
    with the call that takes the value;
  - a cryptography module that `isCryptoPackage` does not name.

To add a call, comment it at the call site, then add it to its row: the test prints the rows
that are missing, with their first two columns, which stay as they are.
`GOWORK=off go test -count=1 -run '^TestCryptoInventory$' .` runs it alone; without
`-count=1`, Go may show an older result, as it does not see what the test's `go list` reads.

**Input** says where the data that the call works on comes from. A row names the least
trusted sources, not every one:

- **peer**: another node or peer;
- **storage**: the config, an identity file, the state file or the dashboard's key file;
- **request**: an HTTP request to the dashboard, from a local program, any website or a
  program on the device of a router in `system.dashboard_for`;
- **local**: the router itself, such as its own keys, constants and what it generated.

**Checked** names what the call site relies on and how it holds.

The rows were last checked against these releases. `/update-deps` raises crop's once every row
holds for the new release, and a change of the `go` line calls for the same check:

- crop v0.6.0;
- Go 1.27.5.

| Call site | Callee | Purpose | Input | Checked |
|---|---|---|---|---|
| `api/httpapi/http.go` `New` | `crop.NewSecret` | 32-byte key of the login, without a state directory | local | constant size; stays in the process |
| `api/httpapi/login.go` `Login.checkToken` | `crypto/subtle.ConstantTimeCompare` | compare the proof of a code or a cookie | request | constant time; both of 32 bytes, as the size of the token is checked first |
| `api/httpapi/login.go` `Login.newToken` | `crypto/rand.Read` | 16-byte nonce of a code or a cookie | local | never fails; tells codes apart, so that each works once |
| `api/httpapi/login.go` `Login.proof` | `crop.KeyMaker.DeriveKey` | proof that who made a code or a cookie has the key | request, local | own context for each use; party of fixed size; never burned |
| `api/httpapi/login.go` `NewLogin` | `crop.KeyMaker.DeriveKey`, `crop.SolidV1`, `crop.Suite.NewKeyMaker` | key maker of the login, and the name of its cookie | storage, local | own copy of the key; crop: at least 32 bytes, not zeros; own context |
| `api/httpapi/visit.go` `API.visiting` | `crypto/subtle.ConstantTimeCompare` | compare the cookie of a visit | request | constant time; the length of the cookie is public, and the router's is never empty |
| `api/httpapi/visit.go` `newVisitToken` | `crop.NewSecret` | 32-byte cookie of a visit | local | constant size; new at each start |
| `cmd/mycoria/generate.go` `generate` | `crop.Suite.KeyPairType` | identity key pair type to generate | local | suite from `m.GetSuite` |
| `config/storage/dashboard.go` `DashboardKey` | `crop.NewSecret` | key of the dashboard's login | local | constant size; written with mode 0600 |
| `dashboard/dashboard.go` `New` | `crypto/rand.Read` | 32-byte secret of the request tokens | local | never fails; stays in the process |
| `dashboard/dashboard.go` `filesETag` | `crop.Hash.New`, `crop.NewValueHasher`, `crop.ValueHasher.Add`, `crop.ValueHasher.AddString`, `crop.ValueHasher.Sum` | ETag of the dashboard's assets | local | constant hash name; protects nothing, tells the files of releases apart |
| `dashboard/request_token.go` `Dashboard.CheckRequestToken` | `crypto/subtle.ConstantTimeCompare` | compare a request's token | request | constant time; the length of a token is public |
| `dashboard/request_token.go` `Dashboard.CreateRequestToken` | `crypto/rand.Read` | 8-byte nonce of a request token | local | never fails; makes tokens differ, the secret keeps them from being forged |
| `dashboard/request_token.go` `Dashboard.calculateToken` | `crop.Hash.New`, `hash.Hash.Reset`, `hash.Hash.Sum`, `hash.Hash.Write` | keyed BLAKE2b-256 token over the secret, the nonce and the actions | request, local | constant hash name; the secret goes first; state reset after use |
| `frame/frame_v2_crypto.go` `FrameV2.Seal` | `crop.ErrNewKeyNeeded` | drop keys whose cipher seals no more | local | `errors.Is`; the other errors concern one frame |
| `frame/frame_v2_crypto.go` `FrameV2.Sign` | `crop.KeyPair.Sign` | sign a frame with the identity | peer, local | signed message type, not signed yet; signature of 1 to 65535 bytes, frame size |
| `frame/frame_v2_crypto.go` `FrameV2.Verify` | `crop.KeyPair.Verify` | verify a signed frame | peer | signature bounds when parsed; key of a verified address or of the session; low-s |
| `frame/frame_v2_crypto.go` `frameKeyPair` | `crop.WithSignatureOptions` | context of frame signatures, low-s | peer, local | key pair without options |
| `m/address.go` `Address.SignWithContext` | `crop.KeyPair.Sign`, `crop.WithSignatureOptions` | sign hop attachments and the private key check | peer, local | key pair without options; context of at most 255 bytes |
| `m/address.go` `Address.Store` | `crop.KeyPair.Export`, `crop.StoredKey.Burn`, `crop.StoredKey.Key` | private key for the identity file, or for `router.address` in a config | local | is private; both copies cleared |
| `m/address.go` `Address.verifyPrivateKey` | `crop.KeyPair.Type` | the private key is of the address's type | storage, local | exact; then the public keys match and a signature verifies |
| `m/address.go` `AddressFromKeyPair` | `crop.Hash.IsValid`, `crop.KeyPair.Export`, `crop.KeyPair.Type`, `crop.StoredKey.Burn`, `crop.StoredKey.Key` | own copy of a key pair as an address | local | is private; both copies cleared; address and private key verified |
| `m/address.go` `AddressFromStorage` | `crop.Hash.IsValid` | hash name of a stored identity | storage | then address and private key verified |
| `m/address.go` `PublicAddressFromKeyPair` | `crop.Hash.IsValid`, `crop.KeyPair.Type` | public address of a key pair | local | then address verified |
| `m/address.go` `VerifyWithContext` | `crop.KeyPair.Verify`, `crop.WithSignatureOptions` | verify hop attachments and the private key check | peer, storage | key of a verified address or of the session, without options; context binds the use |
| `m/address.go` `init` | `crop.AddAllowedAlgorithms` | allow Ed25519, for ClassicV1 addresses | local | panics on an error, which only an unknown name gives |
| `m/address.go` `loadPrivateKey` | `crop.LoadKeyPair`, `crop.NewStoredKey`, `crop.StoredKey.Burn` | load the router's private key | storage, local | type exact; crop: size, not zeros, consistent; copy cleared; then `verifyPrivateKey` |
| `m/address.go` `loadPublicKey` | `crop.LoadKeyPair`, `crop.NewStoredKey` | load a router's public key | peer, storage | type exact; crop: size, canonical encoding, none of the keys that it knows anyone can forge signatures for |
| `m/address.go` `makeAddressDigest` | `crop.Hash.New`, `hash.Hash.Sum`, `hash.Hash.Write` | address digest of a key | peer, storage | nil for an unknown hash name refused; type of at most 255 and key of at most 65535 bytes |
| `m/address.go` `publicKeyData` | `crop.KeyPair.Export`, `crop.KeyPair.ToPublic`, `crop.StoredKey.Key` | public key bytes | storage, local | key pair not nil; without the private key |
| `m/address.go` `tryToGenerateAddress` | `crop.Hash.New`, `crop.NewKeyPair`, `hash.Hash.Reset`, `hash.Hash.Sum`, `hash.Hash.Write` | generate a key and search its address | local | allowed type; constant hash name; reset for each easing |
| `m/address.go` `verifyAddressKey` | `crop.Hash.IsValid`, `crypto/subtle.ConstantTimeCompare` | the IP derives from the key | peer, storage | IP set, hash known, type exact, digest of at least 16 bytes; then the key loads |
| `m/port.go` `GetRandomPrivatePort` | `crypto/rand.Int`, `crypto/rand.Reader` | random private port | local | constant maximum above 0 |
| `m/suite.go` `SuiteOfKeyPairType` | `crop.Suite.KeyPairType` | suite of a key pair type | peer, storage | exact |
| `m/suite.go` `init` | `crop.AddAllowedSuites` | allow the three suites | local | panics on an error, which only an unknown suite gives |
| `m/suite.go` `suites` | `crop.ClassicV1`, `crop.LiteV1`, `crop.SolidV1` | supported suites by name | local | package variables of crop, which nothing assigns to; `TestSuites` pins the algorithms that routers use |
| `m/switch_label.go` `GetRandomSwitchLabel` | `crypto/rand.Read` | random switch label | local | never fails; callers check that the label is free |
| `peering/init.go` `Peering.createPeeringRequest` | `crypto/rand.Read` | 32-byte challenge of a handshake | local | never fails; new for each connection |
| `peering/init.go` `handshakeHash` | `crop.Hash.New`, `crop.NewValueHasher`, `crop.ValueHasher.Add`, `crop.ValueHasher.AddString`, `crop.ValueHasher.AddUint`, `crop.ValueHasher.Sum` | hash of a handshake, which both acks sign | peer, local | constant hash name; label first, then every field with its length; summed once |
| `peering/init.go` `makeUniverseAuth` | `crop.Hash.Digest` | universe auth | peer, storage | constant hash name; secret as strong as a key, see [The universe secret](#the-universe-secret) |
| `peering/init.go` `peeringRequestState.handlePeeringAck` | `crypto/subtle.ConstantTimeCompare` | the ack is of this handshake | peer | after the frame's signature; an ack without the hash passes, see [Gaps](#gaps) |
| `peering/init.go` `peeringRequestState.handlePeeringResponse` | `crypto/subtle.ConstantTimeCompare` | echo of the challenge, universe auth | peer | after the frame's signature, before anything changes state |
| `peering/link.go` `LinkBase.writer` | `crop.ErrNewKeyNeeded` | close a link whose cipher seals no more | local | `errors.Is`; the other errors concern one frame |
| `router/ping.go` `newPingID` | `crypto/rand.Reader` | random ping ID | local | never fails; not secret; zero is replaced |
| `router/ping_announce.go` `announceSigningContext` | `crop.Hash.New`, `crop.NewValueHasher`, `crop.ValueHasher.Add`, `crop.ValueHasher.AddString`, `crop.ValueHasher.AddUint`, `crop.ValueHasher.Sum` | bind hop attachments to their announcement | peer | constant hash name; label first, then every field with its length; the frame's signature verified before |
| `state/replay.go` `Session.TakeHopCopy` | `crop.Hash.Digest` | digest of the path of an announcement's copy | peer | constant hash name; addresses of 16 bytes each; stays in this router |
| `state/session_encryption.go` `EncryptionSession.InitKeyClientComplete` | `crop.KeyExchange.MakeKeys`, `crop.Suite.KeyMakerType` | complete the key exchange with the server's reply | peer | reply in a signed frame (`handlePeeringAck`, `HelloPingHandler.Handle`); a suite that the client offered; all its offers burned after |
| `state/session_encryption.go` `EncryptionSession.InitKeyClientStart` | `crop.KeyExchange.Burn` | drop the exchanges started before one that fails | local | — |
| `state/session_encryption.go` `EncryptionSession.KeysID` | `crypto/rand.Read` | random keys ID of a session without keys | local | never fails, so an ID without keys is always random |
| `state/session_encryption.go` `EncryptionSession.dropClientKeyExchange` | `crop.KeyExchange.Burn` | drop the client's key exchanges | local | a later `MakeKeys` fails |
| `state/session_encryption.go` `EncryptionSession.initKeyServer` | `crop.KeyExchange.Burn`, `crop.KeyExchange.ExchangeMsg`, `crop.KeyExchange.MakeKeys`, `crop.KeyMaker.Burn`, `crop.NewKeyExchangeResponder`, `crop.Suite.KeyExchangeType`, `crop.Suite.KeyMakerType` | answer the client's key exchange | peer | offers in a signed frame (`handlePeeringResponse`, `HelloPingHandler.Handle`); at most 16 offers, none twice; own preference; known suite; crop checks the key; the exchange burned on every path |
| `state/session_encryption.go` `EncryptionSession.makeKeys` | `crop.KeyMaker.Burn`, `crop.KeyMaker.DeriveKey`, `crop.NewKeyMaker`, `crop.SessionCipher.Burn`, `crop.Suite.CipherType`, `crop.Suite.KeyMakerType` | make the two ciphers of a purpose and the secret of their ID | local | known suite; a context of its own; 32 bytes, which both key makers take; burned or cleared on an error |
| `state/session_encryption.go` `EncryptionSession.newSessionClass` | `crop.NewSessionCipher` | cipher of a suite, purpose and class | local | key maker of an authenticated exchange; parties differ; a key context of its own, of fixed names |
| `state/session_encryption.go` `EncryptionSession.open` | `crop.SessionCipher.Open` | open a sealed frame or link frame | peer | crop authenticates first, window of 64; a copy for the unconfirmed keys, as a failed Open may clear the message; failures counted |
| `state/session_encryption.go` `EncryptionSession.setKeyMaker` | `crop.KeyMaker.Burn` | drop the key maker once the ciphers are made, or another replaces it | local | the ciphers keep their keys |
| `state/session_encryption.go` `NewEncryptionSessionWithKeys` | `crop.KeyMaker.Burn` | burn a fixed key maker, for known-answer tests | local | only tests call it |
| `state/session_encryption.go` `keyState.hasID` | `crypto/subtle.ConstantTimeCompare` | the client names these keys | peer | constant time, as the ID stays hidden; refuses an ID that cannot be made |
| `state/session_encryption.go` `keyState.id` | `crop.Hash.New`, `crop.KeyMaker.DeriveKey`, `crop.NewValueHasher`, `crop.ValueHasher.Add`, `crop.ValueHasher.AddString`, `crop.ValueHasher.AddUint`, `crop.ValueHasher.Sum` | ID of the keys for a client's offers | peer, local | constant hash name; the count and every field with its length; 16 bytes under a context of its own |
| `state/session_encryption.go` `sessionClass.Overhead` | `crop.SessionCipher.Overhead` | room that sealing takes | local | — |
| `state/session_encryption.go` `sessionClass.Seal` | `crop.SessionCipher.Seal` | seal a frame or link frame | peer, local | callers check that it sealed in place; `ErrNewKeyNeeded` drops the keys or closes the link |
| `state/session_encryption.go` `sessionKeys.burn` | `crop.KeyMaker.Burn`, `crop.SessionCipher.Burn` | drop ciphers and the secret of their ID | local | burning twice is fine |
| `state/session_encryption.go` `startKeyExchange` | `crop.KeyExchange.Burn`, `crop.KeyExchange.ExchangeMsg`, `crop.NewKeyExchange`, `crop.Suite.KeyExchangeType` | start a key exchange as the client | local | known suite, offered once; burned on an error |
| `state/table.go` `IdentityNotAccepted` | `crop.KeyPairType.IsValid` | name only known types in errors | peer | an unknown name is left out |

## 5. Gaps and ideas

### Gaps

Known limits of the cryptography as it stands, for reviewers to keep in mind; each is graded
as `REVIEW.md` says. Report a new weakness as [`SECURITY.md`](SECURITY.md) describes, not
here.

- **💎 > uncommon > high impact: a weak universe secret can be guessed.** A router sends a
  digest that depends on the secret to anyone who names its universe (see
  [The universe secret](#the-universe-secret)). Use a long, random secret.
- **💎 > uncommon > medium impact: announcements of v0.6.0 routers do not name the next
  router.** The parts without `To` pass `checkAnnounceChain` unchecked, so a router behind
  one of v0.6.0 can still drop hops to look closer to the origin than it is. It ends with the
  `TODO(router)` on `checkAnnounceChain`.
- **💎 > uncommon > medium impact: handshakes with v0.6.0 routers are not bound together.**
  They send neither the hash of the handshake nor the ID of their keys, so a relay between
  two routers, one of which runs v0.6.0, can leave them with different keys until those that
  do not open are replaced (see
  [Session encryption and re-keying](#session-encryption-and-re-keying)). It ends with the
  `TODO(peering)` in `handlePeeringAck` and `handlePeeringResponse`.
- **💎 > uncommon > medium impact: the contracts are checked against one release of crop and
  Go.** An update can change what a call relies on without a failing test. `/update-deps`
  re-reads the rows for crop; for a new `go` line, the maintainer does.

### Ideas for checking more by machine

Effort: low is hours, medium is days, high is weeks.

| Idea | What it catches | Effort | Value | Note |
|---|---|---|---|---|
| `TestCryptoInventory` fails when the crop version in `go.mod` is not the one that section 4 was checked against | an update of crop whose contracts no one re-read | low | medium | makes every update of crop touch this guide, also Dependabot's |
| Extend the inventory test: every call needs a comment above it that names the callee | a call without its contract note | medium: a comment above a block of calls is hard to tell from an unrelated one | medium | |
| Property tests: for every suite, a frame and a link frame that are sealed and opened round-trip, and any flipped bit, changed header field or replayed frame fails | a mistake in the in-place layouts or the additional data | medium | high | |
| A fuzz target that runs a whole handshake through `peeringRequestState.handle`, with one message changed, dropped, repeated or taken from another handshake | an order of messages that leaves two routers without common keys, or a panic past the decoders | medium: needs a fake instance and signed messages | high | `FuzzPeeringMessages` covers the decoders and the address check, `FuzzKeyExchange` the key exchange |
| Mutation testing, e.g. with gremlins, on `frame/`, `state/`, `m/address.go` and `peering/init.go`, as a manual or weekly job | checks that no test fails without | medium | high | `/audit` Step 4 does it by hand |
| ruleguard rules through gocritic in golangci-lint: `bytes.Equal` on names like key, secret, token or auth, and `crop.Hash(…)` from a variable without `IsValid` | the common slips in review | medium | medium | some noise |
| A test that crop's allow list after `init` holds the algorithms of `m`'s suites and nothing else | a stray `AddAllowedAlgorithms` | medium: crop has no getter, so it probes each algorithm's constructor | low | |
