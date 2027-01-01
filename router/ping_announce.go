package router

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/mycoria/crop"

	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/peering"
	"github.com/mycoria/mycoria/state"
)

const (
	announcePingType = "announce"
	announceInterval = 5 * time.Minute

	// announceDelay is how long after its start a router announces itself
	// first, so that its first links are up by then.
	announceDelay = 5 * time.Second

	// announceSpacing is the least time between two announcements of this
	// router, those of one cycle aside. It is longer than
	// announceForwardInterval, so that other routers forward each of them.
	announceSpacing = announceForwardInterval + 5*time.Second

	// announceOffset is how long after a second that this router has run for
	// it announces itself. The workers that report lost links and that keep
	// the peers alive start together with the one that announces, and also
	// send once a second: without the offset, their signed frames would be
	// dated within a few milliseconds of an announcement, and a router that
	// gets the later-dated one first refuses the other. A refused announcement
	// is missing until the next cycle, and the routes of a refused report stay
	// until they expire.
	announceOffset = 500 * time.Millisecond

	// maxAnnounceHops is the most routers that forward an announcement, each
	// adding a hop attachment: it bounds the signatures that a router checks
	// per announcement, and keeps an announcement of routers with
	// post-quantum identities within frame.MaxFrameSize.
	maxAnnounceHops = 16

	// announceHopContext labels the signing context of hop attachments, so
	// that their signatures never verify as signatures of other messages.
	announceHopContext = "mycoria announce hop v2"

	// announceForwardInterval is how much later than the announcement of a router
	// that this router forwarded last another must be dated for this router to
	// forward it; see state.Session.ForwardHop. Routers announce themselves at
	// least announceSpacing apart, and announceDelay after they start, so it
	// holds back only the first announcement of a router that restarted within a
	// few seconds of its last one: the routers beyond its peers then learn of it
	// only from its next announcement, up to announceInterval later. The copies
	// of an announcement cycle that this router takes, see announceCopiesPerPeer,
	// and that add a route are all forwarded, as a router dates the cycle's
	// announcements the same; see AnnouncePingHandler.Send. A router of v0.6.0
	// dates each of them on its own, so that only the copies of its first-dated
	// one are forwarded, and a peer of it that forwards a later-dated one can
	// make the routers beyond refuse the other copies as delayed, and route to
	// the router through that peer. TODO(router): drop the note on routers of
	// v0.6.0 — waits on them being gone from the network.
	announceForwardInterval = 10 * time.Second

	// announceCopiesPerPeer is how many copies of an announcement, each of
	// another path, this router takes from each peer; see
	// state.Session.TakeHopCopy. A peer forwards each copy that reaches it on
	// another path and adds a route, and this router keeps the best routes of
	// them. Each copy costs this router the verification of up to
	// maxAnnounceHops attachments, and one that adds a route a signature for
	// each link that it is forwarded on, so that a peer can make it forward
	// an announcement up to this many times.
	announceCopiesPerPeer = 4

	// announceFurtherCopies is how many copies of an announcement this router
	// takes from all peers together after the first copy of each: enough for
	// ten peers to have announceCopiesPerPeer each.
	announceFurtherCopies = 30
)

var errAnnouncementIsLooping = errors.New("announcement is looping")

// errAnnounceChainBroken is returned for an announcement with a part that
// names a router it was sent to other than the next one on its path: a
// forwarder removed the hops before it.
var errAnnounceChainBroken = errors.New("announcement chain broken")

// AnnouncePingHandler handles announce pings.
type AnnouncePingHandler struct {
	r *Router

	// send sends an announcement frame to a peer, and links returns the
	// links to forward announcements on; a test can replace them. On an
	// error, send leaves the frame to the caller.
	send  func(f frame.Frame, peer netip.Addr) error
	links func() []peering.Link
}

var _ PingHandler = &AnnouncePingHandler{}

// NewAnnouncePingHandler returns a new announce ping handler.
func NewAnnouncePingHandler(r *Router) *AnnouncePingHandler {
	return &AnnouncePingHandler{
		r: r,
		send: func(f frame.Frame, peer netip.Addr) error {
			return r.instance.Switch().ForwardByPeer(f, peer)
		},
		links: func() []peering.Link {
			return r.instance.Peering().GetLinks()
		},
	}
}

// Type returns the ping type.
func (h *AnnouncePingHandler) Type() string {
	return announcePingType
}

// Clean cleans any internal state of the ping handler.
func (h *AnnouncePingHandler) Clean(w *mgr.WorkerCtx) error {
	return nil
}

// AnnouncePingMsg is an announce ping message.
type AnnouncePingMsg struct {
	Info        *m.RouterInfo `cbor:"i,omitempty" json:"i,omitempty"`
	ReturnLabel m.SwitchLabel `cbor:"b,omitempty" json:"b,omitempty"`
	// Stub signifies that the router is a dead end: it only has 1 peer or
	// only lite peers, is set to be a stub, or relays only for friends, and To
	// is none. Other routers then do not send it frames for routers that they
	// have no route to, only those for which it announced one.
	Stub    bool      `cbor:"s,omitempty" json:"s,omitempty"`
	Expires time.Time `cbor:"e,omitempty" json:"e,omitempty"`
	// To is the peer that the origin sent the announcement to, under the
	// frame's signature; see checkAnnounceChain. Routers of v0.6.0 leave it
	// out, and ignore it.
	To netip.Addr `cbor:"t,omitzero" json:"t,omitzero"`
}

// AnnouncePingAttachment is an announce ping attachment. A router that
// forwards an announcement sets as its appendix the attachment's CBOR,
// followed by the router's signature of it, with the signing context of the
// announcement: the signature takes the rest of the appendix, as its length
// depends on the router's identity key pair type. NextAttachment holds the
// appendix that the router received. To is the peer that the router
// forwarded the announcement to, under the router's signature; see
// checkAnnounceChain. Routers of v0.6.0 leave it out, and ignore it.
type AnnouncePingAttachment struct {
	Router       m.PublicAddress `cbor:"r"           json:"r"`
	Delay        uint16          `cbor:"d,omitempty" json:"d,omitempty"`
	ForwardLabel m.SwitchLabel   `cbor:"f,omitempty" json:"f,omitempty"`
	ReturnLabel  m.SwitchLabel   `cbor:"b,omitempty" json:"b,omitempty"`

	NextAttachment []byte `cbor:"n,omitempty" json:"n,omitempty"`

	To netip.Addr `cbor:"t,omitzero" json:"t,omitzero"`
}

// Send announces this router on each of the links, to the link's peer only,
// with the link's return label and naming the peer as the router it is sent
// to: one announcement cycle, at now, on all links of the router or on those
// that came up since the last one. The announcements of a cycle are dated the
// same, so that the routers beyond the peers take the copies that reach them through different peers as copies of
// one announcement, which they forward, and no copy is dated later than
// another to make them refuse the others as delayed. A link whose
// announcement fails is logged, and the others still get theirs. stub is
// whether its links make this router a dead end; the settings can make it one
// for single peers too, see config.Config.AnnouncesAsStubTo. Known limits: a signed frame of this
// router dated after the cycle's announcements, which are set back by the
// replay checks' precision, makes a router that it reaches before the cycle's
// announcement refuse the announcement, every copy of it, as delayed until the
// next cycle; any frame signed from about a millisecond before now on is dated
// so, and after a burst, which dates frames ahead of the clock, frames signed
// earlier too. The frames that this router signs once a second are kept off
// it, see announceOffset. The announcement goes to the link that peering lists
// for the peer when it is sent, so that a peer that linked again in between
// gets the return label of its old link until the next cycle; and a link whose
// queue is full drops it without an error.
func (h *AnnouncePingHandler) Send(w *mgr.WorkerCtx, links []peering.Link, stub bool, now time.Time) {
	msg := AnnouncePingMsg{
		Info:    h.r.instance.Config().GetRouterInfo(),
		Expires: now.Add(announceInterval*2 + 10*time.Second),
	}
	msg.Info.Version = h.r.instance.Version()

	for _, link := range links {
		msg.ReturnLabel = link.SwitchLabel()
		msg.Stub = stub || h.r.instance.Config().AnnouncesAsStubTo(link.Peer())
		msg.To = link.Peer()
		err := h.announce(&msg, link.Peer(), now)
		if err != nil {
			w.Warn("failed to announce to peer", "router", link.Peer(), "err", err)
		}
	}
}

// announce sends the announcement msg, to all routers, signed and dated now,
// to the peer.
func (h *AnnouncePingHandler) announce(msg *AnnouncePingMsg, peer netip.Addr, now time.Time) error {
	data, err := cbor.Marshal(msg)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	f, err := h.r.pingFrame(sendPingOpts{
		dst:      m.RouterAddress,
		msgType:  frame.RouterHopPingDeprecated,
		pingType: announcePingType,
		pingData: data,
	}, now)
	if err != nil {
		return err
	}
	err = h.send(f, peer)
	if err != nil {
		f.ReturnToPool()
		return err
	}
	return nil
}

// Handle handles incoming ping frames. What it keeps of the announcement, and
// the frames that it forwards, are copies.
func (h *AnnouncePingHandler) Handle(w *mgr.WorkerCtx, f frame.Frame, _ *PingHeader, data []byte) error { //nolint:maintidx // Function has sections.
	// Get recv link.
	recvLink := f.RecvLink()
	if recvLink == nil {
		return errors.New("announce ping requires recv link for handling")
	}

	// Decode the announcement, including appendix data.
	msg, attachments, err := h.decodeAnnouncePing(f, data, recvLink.Peer())
	if err != nil {
		// If the announcement is looping, ignore it.
		if errors.Is(err, errAnnouncementIsLooping) {
			return nil
		}

		return fmt.Errorf("parse announce ping: %w", err)
	}

	// Take the copy of each path once, and at most announceCopiesPerPeer of them
	// from a peer and announceFurtherCopies after the first ones, before
	// verifying its attachments, whose signatures cost up to a millisecond each
	// to verify for routers with post-quantum identities: parsePingMsg accepts
	// copies of the origin's latest announcement, which every peer that forwards
	// it delivers, one for each path that reaches the peer, so that a peer could
	// otherwise replay one until a newer one comes, or make up copies, and make
	// this router verify, sign and forward each one. A copy whose attachments
	// then fail to verify still counts; see TakeHopCopy for what that costs the
	// other peers.
	path := make([]netip.Addr, len(attachments))
	for i, a := range attachments {
		path[i] = a.attached.Router.IP
	}
	session := h.r.instance.State().GetSession(f.SrcIP())
	if session == nil || !session.TakeHopCopy(f.SequenceTime(), recvLink.Peer(), path, announceCopiesPerPeer, announceFurtherCopies) {
		return errors.New("announcement path taken before, over the limits, or superseded")
	}

	// Verify the attachments.
	hops, err := h.verifyAnnounceHops(f, attachments)
	if err != nil {
		return fmt.Errorf("parse announce ping: %w", err)
	}

	// Add router info to state.
	err = h.r.instance.State().AddPublicRouterInfo(f.SrcIP(), msg.Info)
	if err != nil {
		w.Error(
			"failed to save public router info",
			"router", f.SrcIP(),
			"err", err,
		)
	}

	// Add route to routing table.
	switchPath := m.SwitchPath{
		Hops: make([]m.SwitchHop, 0, len(hops)+2),
	}
	// Add own entry as first.
	switchPath.Hops = append(switchPath.Hops, m.SwitchHop{
		Router:       h.r.instance.Identity().IP,
		Delay:        recvLink.Latency(),
		ForwardLabel: recvLink.SwitchLabel(),
		ReturnLabel:  0,
	})
	// Add stacked hops in reverse order.
	for _, hop := range hops {
		switchPath.Hops = append(switchPath.Hops, m.SwitchHop{
			Router:       hop.Router,
			Delay:        hop.Delay,
			ForwardLabel: hop.ForwardLabel,
			ReturnLabel:  hop.ReturnLabel,
		})
	}
	// Add announcing router as last.
	switchPath.Hops = append(switchPath.Hops, m.SwitchHop{
		Router:       f.SrcIP(),
		Delay:        0,
		ForwardLabel: 0,
		ReturnLabel:  msg.ReturnLabel,
	})
	switchPath.CalculateTotals()
	// Create table entry.
	rte := m.RoutingTableEntry{
		DstIP:   f.SrcIP(),
		NextHop: recvLink.Peer(),
		Path:    switchPath,
		Stub:    msg.Stub,
		Source:  m.RouteSourcePeer,
	}
	if len(hops) > 0 {
		rte.Source = m.RouteSourceGossip
		rte.Expires = msg.Expires
	}
	// Add to table.
	added, err := h.r.table.AddRoute(rte)
	switch {
	case err != nil:
		w.Warn(
			"failed to add entry to routing table",
			"dst", f.SrcIP(),
			"err", err,
		)
	case added:
		w.Info(
			"updated routing entry",
			"router", f.SrcIP(),
			"nexthop", recvLink.Peer(),
			"hops", switchPath.TotalHops,
		)
	default:
		// Not added to routing table.
		// Do not forward.
		return nil
	}

	// Never forward if router is a stub.
	if h.r.instance.Config().Router.Stub {
		return nil
	}

	// Never forward an announcement that the next router would refuse, as
	// this router's attachment takes it over maxAnnounceHops.
	if len(hops) >= maxAnnounceHops {
		return nil
	}

	// Forward a router's announcements at most once per
	// announceForwardInterval, and the copies of the one forwarded last, so
	// that a router that dates a new one every millisecond cannot make every
	// router verify, sign and forward each of them.
	if !session.ForwardHop(f.SequenceTime(), announceForwardInterval) {
		return nil
	}

	// Forward to all peers, except where it came from: an announcement goes to
	// all routers, see checkPingFrame.
	apx := f.AppendixData()
	signingContext := h.signingContext(f)
forwardToPeers:
	for _, sendLink := range h.links() {
		// Check if the announcement should be forwarded to this link.
		switch {
		case sendLink == nil:
			// Check if link is valid.
			continue forwardToPeers

		case sendLink.Lite() &&
			!h.r.instance.Config().Router.Lite:
			// Do not send announcement to lite mode routers.
			// Except, when this router is in lite mode too.
			continue forwardToPeers

		case sendLink.Peer() == f.SrcIP():
			// Do not send to announcing router.
			continue forwardToPeers

		case sendLink.Peer() == recvLink.Peer():
			// Do not send back to link where it came from.
			continue forwardToPeers

		case !h.r.instance.Config().RelaysBetween(f.SrcIP(), sendLink.Peer()):
			// Do not offer a route that this router refuses to relay on.
			continue forwardToPeers

		default:
			// Do not send to peers which are already in the hops.
			for _, hop := range hops {
				if sendLink.Peer() == hop.Router {
					continue forwardToPeers
				}
			}
		}

		// Marshal the attachment, which names the peer that it goes to, so
		// that the peer can tell that no hop was removed.
		attach := AnnouncePingAttachment{
			Router:         h.r.instance.Identity().PublicAddress,
			Delay:          recvLink.Latency(),
			ForwardLabel:   recvLink.SwitchLabel(),
			ReturnLabel:    sendLink.SwitchLabel(),
			NextAttachment: apx,
			To:             sendLink.Peer(),
		}
		attachData, err := cbor.Marshal(attach)
		if err != nil {
			return fmt.Errorf("forward: marshal attachment: %w", err)
		}

		// Sign attachment.
		sig, err := h.r.instance.Identity().SignWithContext(attachData, signingContext)
		if err != nil {
			return fmt.Errorf("forward: sign with context: %w", err)
		}
		attachData = append(attachData, sig...)

		// Copy the frame with the attachment as its appendix and forward the
		// copy to the peer. A copy that fails skips this peer only.
		fwd, err := f.CloneWithAppendix(attachData)
		if err != nil {
			w.Warn(
				"failed to forward announce ping",
				"src", f.SrcIP(),
				"router", sendLink.Peer(),
				"err", err,
			)
			continue forwardToPeers
		}
		err = h.send(fwd, sendLink.Peer())
		if err != nil {
			fwd.ReturnToPool()
			w.Warn(
				"failed to route forwarded announce ping",
				"src", f.SrcIP(),
				"err", err,
			)
		}
	}

	return nil
}

// signingContext returns the signing context of the hop attachments of the
// announcement f; see announceSigningContext.
func (h *AnnouncePingHandler) signingContext(f frame.Frame) []byte {
	return announceSigningContext(f.SrcIP(), f.SequenceTime(), f.Signature())
}

// announceSigningContext returns the signing context of the hop attachments
// of the announcement of the router src, signed at signedAt with the frame
// signature frameSig, so that an attachment verifies for that announcement
// only and cannot be moved to another one. It is a digest of these, under
// announceHopContext, as signing contexts take at most 255 bytes, which the
// frame signatures of post-quantum identities exceed.
func announceSigningContext(src netip.Addr, signedAt time.Time, frameSig []byte) []byte {
	// crop.NewValueHasher(h) writes every field with its position, type and
	// length, so that no field can shift into the next; its methods panic
	// for a nil hash, which crop.Hash.New returns for an unknown name only,
	// not for the constant BLAKE3. Sum, called once, appends the digest to
	// nil: a new slice.
	vh := crop.NewValueHasher(crop.BLAKE3.New())
	vh.AddString(announceHopContext)
	vh.Add(src.AsSlice())
	vh.AddUint(uint64(signedAt.UnixMilli())) //nolint:gosec // Frames are dated after 1970.
	vh.Add(frameSig)
	return vh.Sum(nil)
}

// signedAttachment is a decoded hop attachment, with the bytes that its
// signature signs and the signature.
type signedAttachment struct {
	attached    *AnnouncePingAttachment
	signed, sig []byte
}

// checkAnnounceChain checks that each part of an announcement to self that
// names the router it was sent to names the next router on the path to self:
// the outermost of the attachments self, each other attachment the router of
// the attachment outside it, and the message, whose To is msgTo, the router
// of the innermost attachment, or self without attachments. It returns
// errAnnounceChainBroken if not, so that a forwarder cannot remove the hops
// before it, whose signatures cover the routers they name, to pass the
// announcement off as a shorter route. It compares addresses only, so that
// it costs nothing before the signatures are verified. A part without To,
// which routers of v0.6.0 send, is not checked, as a known limit: a forwarder
// can still remove the hops that forwarded the announcement after such a
// part was added.
//
// TODO(router): refuse parts without To — waits on no router of v0.6.0 showing
// up in announcements, by RouterInfo.Version, for one release cycle.
func checkAnnounceChain(self, msgTo netip.Addr, attachments []signedAttachment) error {
	next := self
	for i, a := range attachments {
		if a.attached.To.IsValid() && a.attached.To != next {
			return fmt.Errorf("%w: attachment at layer %d names %s, not %s", errAnnounceChainBroken, i+1, a.attached.To, next)
		}
		next = a.attached.Router.IP
	}
	if msgTo.IsValid() && msgTo != next {
		return fmt.Errorf("%w: message names %s, not %s", errAnnounceChainBroken, msgTo, next)
	}
	return nil
}

// decodeAnnouncePing returns the message and the attachments of the
// announcement f, with the ping data pingData, which the peer delivered: the
// attachments in their order, the peer's first. It returns
// errAnnouncementIsLooping for an announcement that this router forwarded
// before. It checks the number of attachments, that this router, the origin
// and no router twice are among them, that the peer added the outermost one,
// or sent the announcement if it has none, and the chain of the routers that
// the parts name, see
// checkAnnounceChain, but verifies no signature, which verifyAnnounceHops
// does: the signature of a router with a post-quantum identity costs up to a
// millisecond to verify, so that an announcement that fails those checks, or
// a copy that this router does not take, costs no verification.
func (h *AnnouncePingHandler) decodeAnnouncePing(f frame.Frame, pingData []byte, peer netip.Addr) (*AnnouncePingMsg, []signedAttachment, error) {
	// Parse announce msg.
	msg := &AnnouncePingMsg{}
	err := cbor.Unmarshal(pingData, msg)
	if err != nil {
		return nil, nil, fmt.Errorf("unmarshal message data: %w", err)
	}

	// Decode the attachments.
	var attachments []signedAttachment
	apx := f.AppendixData()
	for i := 1; len(apx) > 0; i++ {
		if i > maxAnnounceHops {
			return nil, nil, fmt.Errorf("announcement with more than %d hops", maxAnnounceHops)
		}

		// Parse attachment.
		attached, signed, sig, err := parseAnnounceAttachment(apx)
		if err != nil {
			return nil, nil, fmt.Errorf("announce attachment at layer %d: %w", i, err)
		}

		// Check if this us.
		if attached.Router.IP == h.r.instance.Identity().IP {
			return nil, nil, errAnnouncementIsLooping
		}

		// Refuse a path through the origin or through a router twice, which
		// no router forwards, so that a peer cannot make up paths by
		// repeating its own hop.
		repeated := slices.ContainsFunc(attachments, func(a signedAttachment) bool {
			return a.attached.Router.IP == attached.Router.IP
		})
		if repeated || attached.Router.IP == f.SrcIP() {
			return nil, nil, fmt.Errorf("announce attachment at layer %d: path through %s twice", i, attached.Router.IP)
		}

		attachments = append(attachments, signedAttachment{attached, signed, sig})

		// Set apx to next attachment.
		apx = attached.NextAttachment
	}

	// Check that the peer added the outermost attachment, or sent the
	// announcement if it has none.
	switch {
	case len(attachments) == 0 && f.SrcIP() != peer:
		return nil, nil, errors.New("announce ping has no appendix, but source does not match peer")
	case len(attachments) > 0 && attachments[0].attached.Router.IP != peer:
		return nil, nil, errors.New("last announce ping attachment does not match peer")
	}
	err = checkAnnounceChain(h.r.instance.Identity().IP, msg.To, attachments)
	if err != nil {
		return nil, nil, err
	}

	return msg, attachments, nil
}

// verifyAnnounceHops verifies the signatures of the attachments of the
// announcement f, as decodeAnnouncePing returns them, adds their routers if
// new, and returns their hops in the order of the attachments.
func (h *AnnouncePingHandler) verifyAnnounceHops(f frame.Frame, attachments []signedAttachment) ([]m.SwitchHop, error) {
	hops := make([]m.SwitchHop, 0, len(attachments))
	signingContext := h.signingContext(f)
	for i, a := range attachments {
		err := h.checkAnnouncePingAttachment(a.attached, a.signed, a.sig, signingContext)
		if err != nil {
			return nil, fmt.Errorf("attachment of %s at layer %d: %w", a.attached.Router.IP, i+1, err)
		}
		hops = append(hops, m.SwitchHop{
			Router:       a.attached.Router.IP,
			Delay:        a.attached.Delay,
			ForwardLabel: a.attached.ForwardLabel,
			ReturnLabel:  a.attached.ReturnLabel,
		})
	}

	return hops, nil
}

// parseAnnounceAttachment splits the appendix apx into the hop attachment, the
// bytes that its signature covers and the signature: the attachment's CBOR
// ends where its first data item ends, and the signature takes the rest.
// The signature is not checked.
func parseAnnounceAttachment(apx []byte) (attached *AnnouncePingAttachment, signed, sig []byte, err error) {
	attached = &AnnouncePingAttachment{}
	sig, err = cbor.UnmarshalFirst(apx, attached)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("unmarshal: %w", err)
	}
	if len(sig) == 0 {
		return nil, nil, nil, errors.New("no signature")
	}
	return attached, apx[:len(apx)-len(sig)], sig, nil
}

// checkAnnouncePingAttachment checks the signature of the attachment a: with
// the key of the router in the table, or, for a new router, with the key of
// the attached address, after it verified the address and that the router
// accepts its identity's key pair type. It adds a new router only after its
// signature verified, so that an attachment that does not come from the
// router, which any node can make up from the router's public address,
// changes no state. The signing context binds the attachment to its
// announcement, whose signed time parsePingMsg checked before, so that an
// old attachment cannot be replayed in another announcement.
func (h *AnnouncePingHandler) checkAnnouncePingAttachment(a *AnnouncePingAttachment, signed, sig, context []byte) error {
	session := h.r.instance.State().GetSession(a.Router.IP)
	if session != nil {
		key, err := session.Signing().RemoteKey()
		if err != nil {
			return err
		}
		err = m.VerifyWithContext(key, signed, sig, context)
		if err != nil {
			return fmt.Errorf("verify: %w", err)
		}
		return nil
	}

	// Refuse an identity that the router does not accept before checking
	// the address and the signature, which costs much more for post-quantum
	// key pair types, so that a hop of a refused type costs no verification.
	if !h.r.instance.Config().AcceptsIdentity(a.Router.Type) {
		return state.IdentityNotAccepted(a.Router.Type)
	}
	key, err := a.Router.VerifiedKey()
	if err != nil {
		return fmt.Errorf("address data invalid: %w", err)
	}
	err = m.VerifyWithContext(key, signed, sig, context)
	if err != nil {
		return fmt.Errorf("verify: %w", err)
	}
	err = h.r.instance.State().AddRouter(&a.Router, false)
	if err != nil {
		return fmt.Errorf("add router to state: %w", err)
	}
	return nil
}

// announceWorker announces this router: on all its links, announceDelay after
// it started and then every announceInterval, or as soon as it has a link; and
// on each link that comes up in between, so that the routers behind it learn
// of the way through the link at once, also when the link was lost and they
// removed their routes over it. The routes to other routers over a new link
// come only with the next announcements of those. Announcements are at least
// announceSpacing apart: links that come up in between wait for the next one,
// so that routers that connect again and again do not make this router
// announce itself more often.
func (r *Router) announceWorker(w *mgr.WorkerCtx) error {
	// Subscribe to peering events.
	sub := r.instance.Peering().PeeringEvents.Subscribe("announce on new links", 100)
	defer sub.Cancel()

	var (
		// newLinks holds the peers of the links that came up since the last
		// announcement, also of those that went down again.
		newLinks  = make(map[netip.Addr]struct{})
		nextCycle = time.Now().Add(announceDelay)
		next      = nextCycle
	)
	// Look for something to announce announceOffset after the other workers
	// look for something to send.
	select {
	case <-time.After(announceOffset):
	case <-w.Done():
		return nil
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case event := <-sub.Events():
			if event.State == peering.EventStateUp {
				newLinks[event.Peer] = struct{}{}
			}

		case now := <-ticker.C:
			cycle := !now.Before(nextCycle)
			if now.Before(next) || (!cycle && len(newLinks) == 0) {
				continue
			}
			links := r.AnnouncePing.links()
			if !cycle {
				links = slices.DeleteFunc(links, func(link peering.Link) bool {
					_, isNew := newLinks[link.Peer()]
					return !isNew
				})
			}
			clear(newLinks)
			if len(links) == 0 {
				continue
			}
			if cycle {
				nextCycle = now.Add(announceInterval)
			}
			next = now.Add(announceSpacing)
			r.AnnouncePing.Send(w, links, r.instance.Peering().IsStub(), now)

		case <-w.Done():
			return nil
		}
	}
}
