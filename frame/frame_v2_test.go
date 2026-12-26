package frame

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math/big"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/state"
)

var (
	testData        = []byte("The quick brown fox jumps over the lazy dog. ")
	testSwitchBlock = []byte{1, 2, 3}
	testAppendix    = []byte("appendix")
	testSrc         = netip.MustParseAddr("fd00::a")
	testDst         = netip.MustParseAddr("fd00::b")
)

// Margins as the link layer sets them.
const (
	testOffset   = 16
	testOverhead = 28
)

// newTestBuilder returns a frame builder with the link layer's margins.
func newTestBuilder() *Builder {
	b := NewFrameBuilder()
	b.SetFrameMargins(testOffset, testOverhead)
	return b
}

// newTestFrame returns a frame from testSrc to testDst with the test switch
// block, message and appendix.
func newTestFrame(t *testing.T, b *Builder, msgType MessageType) *FrameV2 {
	t.Helper()

	f, err := b.NewFrameV2(testSrc, testDst, msgType, testSwitchBlock, testData, testAppendixOf(msgType))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// testAppendixOf returns the test appendix for a signed message type, and none
// for a sealed one, as only signed frames carry one.
func testAppendixOf(msgType MessageType) []byte {
	if msgType.IsEncrypted() {
		return nil
	}
	return testAppendix
}

// transfer returns a parsed copy of the frame, as a link that received it
// would have it: its data ends where the link frame ended.
func transfer(t *testing.T, f *FrameV2) *FrameV2 {
	t.Helper()

	data, err := f.FrameDataWithMargins(testOffset, testOverhead)
	if err != nil {
		t.Fatal(err)
	}
	pooled := f.builder.GetPooledSlice(len(data))
	copy(pooled, data)
	parsed, err := f.builder.ParseFrameV2(pooled[testOffset:len(data)-testOverhead:len(data)], pooled, testOffset)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

// newKnownSession returns an encryption session of the suite between from and
// to, with the keys of a fixed key maker.
func newKnownSession(tb testing.TB, suite string, from, to netip.Addr) *state.EncryptionSession {
	tb.Helper()

	cropSuite, _ := m.GetSuite(suite)
	keyMaker, err := crop.NewKeyMaker(cropSuite.KeyMakerType(), bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		tb.Fatal(err)
	}
	s, err := state.NewEncryptionSessionWithKeys(from, to, suite, "frames", keyMaker)
	if err != nil {
		tb.Fatal(err)
	}
	return s
}

// testKey returns a fixed Ed25519 key pair.
func testKey() crop.KeyPair {
	kp, err := crop.MakeEd25519KeyPair(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x01}, ed25519.SeedSize)), nil)
	if err != nil {
		panic(err)
	}
	return kp
}

// TestFrameV2KnownAnswers pins the layout of frame v2: a signed frame, and a
// sealed one of each cipher, sealed with fixed keys, as their senders send
// them. A change of the layout, of what the authentication covers or of the
// signature context, which would break the frames between releases, fails.
func TestFrameV2KnownAnswers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		msgType MessageType
		suite   string
		want    string
	}{
		{name: "signed", msgType: RouterPing, want: "020702000103002d0000019af232b200fd00000000000000000000000000000afd00000000000000000000000000000b01020354686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f672e2000406b7dd4d8961d0ce4036fdc2939a0b57988dc8045c5ed633e3a72c229062f6d92c98f0d984d547156e58eebd5be49c4e13a6cc032520c7a66c6e69e4dfd5fc90b617070656e646978"},
		{name: "sealed with ChaCha20-Poly1305", msgType: NetworkTraffic, suite: "LiteV1", want: "02070264080300410000000000000000fd00000000000000000000000000000afd00000000000000000000000000000b01020300000001d35fde02c3e5c80e6ab94bb1daabf2147ae2c3b5b382e352b04f48aec165b632bd5f28b9a61ed96fb602276f293f045a50cdb525d102269d2f8dccda16"},
		{name: "sealed with AES-256-GCM", msgType: RouterCtrl, suite: "SolidV1", want: "020702640203004d0000000000000000fd00000000000000000000000000000afd00000000000000000000000000000b01020300000001aa607bf746b1336290baf5354450971de333da4ce3f425bfa57ffab158edd77d6b125db3ba90b071f4ce392770cd99c332e380e376ab276a46efa9508ce0dfcae40000000000000001"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			b := newTestBuilder()
			f := newTestFrame(t, b, tt.msgType)
			f.SetTTL(7)
			f.SetFlowFlag(FlowControlFlagHoldFlow)
			var err error
			if tt.suite == "" {
				f.SetSequenceTime(time.UnixMilli(1_765_000_000_000))
				err = f.Sign(testKey())
			} else {
				err = f.seal(newKnownSession(t, tt.suite, testSrc, testDst), tt.msgType.IsPriority())
			}
			if err != nil {
				t.Fatalf("%s: %s", tt.name, err)
			}
			if got := hex.EncodeToString(f.data); got != tt.want {
				t.Errorf("%s: frame %s, want %s", tt.name, got, tt.want)
			}
			f.ReturnToPool()
		})
	}
}

// TestFrameV2 checks that frames of every message type keep their fields
// through a transfer, and that a sealed frame opens and a signed one verifies
// at the destination, with the TTL and flow control changed on the way.
func TestFrameV2(t *testing.T) {
	t.Parallel()

	_, sAB, _, sBA := newTestSessions(t)
	b := newTestBuilder()

	for _, msgType := range []MessageType{
		RouterHopPing,
		RouterPing,
		RouterCtrl,
		NetworkTraffic,
		SessionCtrl,
		SessionData,
	} {
		f, err := b.NewFrameV2(sAB.Address().IP, sBA.Address().IP, msgType, testSwitchBlock, testData, testAppendixOf(msgType))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(f.MessageData(), testData) {
			t.Fatalf("%s: message before sealing %q", msgType, f.MessageData())
		}
		err = f.Seal(sAB)
		if err != nil {
			t.Fatalf("%s: seal: %s", msgType, err)
		}
		f.ReduceTTL(1)
		f.SetFlowFlag(FlowControlFlagDecreaseFlow)

		r := transfer(t, f)
		switch {
		case r.Version() != V2:
			t.Errorf("%s: version %d", msgType, r.Version())
		case r.TTL() != 31:
			t.Errorf("%s: TTL %d", msgType, r.TTL())
		case !r.HasFlowFlag(FlowControlFlagDecreaseFlow):
			t.Errorf("%s: flow control flag lost", msgType)
		case r.MessageType() != msgType:
			t.Errorf("%s: message type %s", msgType, r.MessageType())
		case r.SrcIP() != sAB.Address().IP || r.DstIP() != sBA.Address().IP:
			t.Errorf("%s: addresses %s -> %s", msgType, r.SrcIP(), r.DstIP())
		case !bytes.Equal(r.SwitchBlock(), testSwitchBlock):
			t.Errorf("%s: switch block %x", msgType, r.SwitchBlock())
		case !bytes.Equal(r.AppendixData(), testAppendixOf(msgType)):
			t.Errorf("%s: appendix %q", msgType, r.AppendixData())
		}
		_, err = r.FrameDataWithMargins(testOffset, testOverhead)
		if err != nil {
			t.Errorf("%s: transferred frame lost its margins: %s", msgType, err)
		}
		if msgType.IsEncrypted() == (len(r.Signature()) != 0) {
			t.Errorf("%s: signature of %d bytes", msgType, len(r.Signature()))
		}

		err = r.Unseal(sBA)
		if err != nil {
			t.Fatalf("%s: unseal: %s", msgType, err)
		}
		if !bytes.Equal(r.MessageData(), testData) || !bytes.Equal(r.AppendixData(), testAppendixOf(msgType)) {
			t.Fatalf("%s: unsealed message %q, appendix %q", msgType, r.MessageData(), r.AppendixData())
		}
		withOffset, err := r.MessageDataWithOffset(10)
		if err != nil || !bytes.Equal(withOffset[10:], testData) {
			t.Fatalf("%s: message with offset: %x, %v", msgType, withOffset, err)
		}

		f.ReturnToPool()
		r.ReturnToPool()
		// Wait, as the signed frames' times have millisecond precision.
		time.Sleep(2 * time.Millisecond)
	}
}

// TestFrameV2Tamper checks that a frame whose authenticated parts changed on
// the way fails to unseal: every byte of the header but the TTL and flow
// control, the switch block, the message and the signature. It also checks
// that a sealed frame opens once, so that a replay fails.
func TestFrameV2Tamper(t *testing.T) {
	t.Parallel()

	_, sAB, _, sBA := newTestSessions(t)
	b := newTestBuilder()

	for _, msgType := range []MessageType{RouterPing, NetworkTraffic} {
		f, err := b.NewFrameV2(sAB.Address().IP, sBA.Address().IP, msgType, testSwitchBlock, testData, testAppendixOf(msgType))
		if err != nil {
			t.Fatal(err)
		}
		err = f.Seal(sAB)
		if err != nil {
			t.Fatal(err)
		}
		authenticated := f.appendixIndex
		for i := range authenticated {
			if i == 1 || i == 2 {
				continue // TTL and flow control.
			}
			r := transfer(t, f)
			r.data[i] ^= 0x01
			// A change of a length may make the frame unparsable: parse
			// the changed bytes again.
			parsed, err := b.ParseFrameV2(r.data, r.pooledSlice, r.psDataOffset)
			if err == nil {
				err = parsed.Unseal(sBA)
				parsed.ReturnToPool()
			}
			if err == nil {
				t.Fatalf("%s: frame with byte %d changed unsealed", msgType, i)
			}
		}

		r := transfer(t, f)
		if len(r.AppendixData()) > 0 {
			r.data[r.appendixIndex] ^= 0x01
		}
		err = r.Unseal(sBA)
		if err != nil {
			t.Fatalf("%s: frame with a changed appendix: %s", msgType, err)
		}
		if msgType.IsEncrypted() {
			err = transfer(t, f).Unseal(sBA)
			if err == nil {
				t.Fatalf("%s: replayed frame unsealed", msgType)
			}
		}
	}
}

// TestFrameV2SealOnce checks that a frame cannot be signed or sealed twice,
// which would put a second signature or encryption over the first, and that
// a frame of a sealed message type that is not sealed can neither be unsealed
// nor go out, which would send its plaintext.
func TestFrameV2SealOnce(t *testing.T) {
	t.Parallel()

	_, sAB, _, sBA := newTestSessions(t)
	b := newTestBuilder()

	for _, msgType := range []MessageType{RouterPing, NetworkTraffic} {
		f := newTestFrame(t, b, msgType)
		if msgType.IsEncrypted() {
			err := f.Unseal(sBA)
			if !errors.Is(err, errNotSealed) {
				t.Fatalf("%s: unsealed a frame that is not sealed: %v", msgType, err)
			}
			_, err = f.FrameDataWithMargins(testOffset, testOverhead)
			if !errors.Is(err, errNotSealed) {
				t.Fatalf("%s: a frame that is not sealed would go out: %v", msgType, err)
			}
		}
		err := f.Seal(sAB)
		if err != nil {
			t.Fatal(err)
		}
		before := bytes.Clone(f.data)
		err = f.Seal(sAB)
		if !errors.Is(err, errAlreadySigned) && !errors.Is(err, errAlreadySealed) {
			t.Fatalf("%s: sealed twice: %v", msgType, err)
		}
		if !bytes.Equal(f.data, before) {
			t.Fatalf("%s: a refused seal changed the frame", msgType)
		}
	}
}

// TestFrameV2FailedSealKeepsFrame checks that a frame that fails to be sealed
// or signed is left as it was, a signed frame's appendix included, so that
// nothing half-sealed goes out.
func TestFrameV2FailedSealKeepsFrame(t *testing.T) {
	t.Parallel()

	b := newTestBuilder()

	sealed := newTestFrame(t, b, NetworkTraffic)
	enc := newKnownSession(t, "SolidV1", testSrc, testDst)
	_, regular := (&state.EncryptionSessionTestHelper{EncryptionSession: enc}).Ciphers()
	regular.Burn()
	before := bytes.Clone(sealed.data)
	err := sealed.seal(enc, false)
	if !errors.Is(err, crop.ErrBurned) {
		t.Fatalf("sealed with a burned cipher: %v", err)
	}
	if !bytes.Equal(sealed.data, before) || !bytes.Equal(sealed.MessageData(), testData) || len(sealed.AppendixData()) != 0 {
		t.Fatal("a failed seal changed the frame")
	}

	signed := newTestFrame(t, b, RouterPing)
	before = bytes.Clone(signed.data)
	err = signed.Sign(testKey().ToPublic())
	if err == nil {
		t.Fatal("signed with a public key")
	}
	if !bytes.Equal(signed.data, before) || !bytes.Equal(signed.AppendixData(), testAppendix) {
		t.Fatal("a failed signature changed the frame")
	}
}

// TestVerifyWrongKey checks that verification fails, instead of panicking,
// without a key, and with a key of another type than the signature's.
func TestVerifyWrongKey(t *testing.T) {
	t.Parallel()

	f := newTestFrame(t, newTestBuilder(), RouterPing)
	defer f.ReturnToPool()
	err := f.Sign(testKey())
	if err != nil {
		t.Fatal(err)
	}

	if f.Verify(nil) == nil {
		t.Fatal("verified without a key")
	}
	other, err := crop.NewKeyPair(crop.KeyPairTypeMLDSA65Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	err = f.Verify(other.ToPublic())
	if !errors.Is(err, ErrVerificationFailed) {
		t.Fatalf("got %v, want %v", err, ErrVerificationFailed)
	}
}

// TestAppendixOnlyOnSignedFrames checks that a frame gets an appendix only
// if it is of a signed message type, when built and when cloned for
// forwarding, as receivers refuse one on any other frame; see
// TestParseFrameV2Rejects.
func TestAppendixOnlyOnSignedFrames(t *testing.T) {
	t.Parallel()

	b := newTestBuilder()
	for _, msgType := range []MessageType{RouterHopPing, RouterPing, RouterCtrl, NetworkTraffic, SessionCtrl, SessionData} {
		t.Run(msgType.String(), func(t *testing.T) {
			t.Parallel()

			signed := msgType.Class() == MessageClassSigned
			f, err := b.NewFrameV2(testSrc, testDst, msgType, testSwitchBlock, testData, testAppendix)
			if (err == nil) != signed || (err != nil && !errors.Is(err, errAppendixNotSigned)) {
				t.Fatalf("built with an appendix: %v", err)
			}
			if f != nil {
				f.ReturnToPool()
			}

			f = newTestFrame(t, b, msgType)
			defer f.ReturnToPool()
			c, err := f.CloneWithAppendix(testAppendix)
			if (err == nil) != signed || (err != nil && !errors.Is(err, errAppendixNotSigned)) {
				t.Fatalf("cloned with an appendix: %v", err)
			}
			if c != nil {
				c.ReturnToPool()
			}
			c, err = f.CloneWithAppendix(nil)
			if err != nil {
				t.Fatalf("cloned without an appendix: %v", err)
			}
			c.ReturnToPool()
		})
	}
}

// TestParseFrameV2Rejects checks that parsing fails for frames whose lengths
// do not fit their data, for unknown message types, whose layout is not
// known, and for sealed frames with an appendix, which no router sends and
// which would let a peer pad its frames.
func TestParseFrameV2Rejects(t *testing.T) {
	t.Parallel()

	b := newTestBuilder()
	signed := newTestFrame(t, b, RouterPing)
	err := signed.Sign(testKey())
	if err != nil {
		t.Fatal(err)
	}
	sealed := newTestFrame(t, b, NetworkTraffic)
	err = sealed.seal(newKnownSession(t, "LiteV1", testSrc, testDst), false)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		data []byte
		want error
	}{
		{"short header", signed.data[:frameV2HeaderSize-1], ErrInsufficientFrameData},
		{"no signature length", signed.data[:signed.dataEnd+1], ErrInsufficientFrameData},
		{"short signature", signed.data[:signed.appendixIndex-1], ErrInsufficientFrameData},
		{"short sealed message", sealed.data[:sealed.appendixIndex-1], ErrInsufficientFrameData},
		{"sealed message shorter than its sequence number", func() []byte {
			d := bytes.Clone(sealed.data[:sealed.messageIndex+frameV2SeqSize-1])
			m.PutUint16(d[6:8], frameV2SeqSize-1)
			return d
		}(), ErrInsufficientFrameData},
		{"unknown message type", func() []byte { d := bytes.Clone(signed.data); d[4] = 99; return d }(), ErrUnknownMessageType},
		{"sealed frame with an appendix", slices.Concat(sealed.data, testAppendix), ErrIncorrectLength},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := b.ParseFrameV2(tt.data, nil, 0)
			if !errors.Is(err, tt.want) {
				t.Errorf("%s: got %v, want %v", tt.name, err, tt.want)
			}
		})
	}
}

// TestCloneLargeFrame checks that Clone copies frames of every size with their
// margins. Announcements are cloned to forward them, so a clone that fits only
// small frames lets any node panic the router with a large announcement.
func TestCloneLargeFrame(t *testing.T) {
	t.Parallel()

	b := newTestBuilder()
	for _, size := range []int{10, 600, 2000, 10000} {
		f, err := b.NewFrameV2(
			testSrc, testDst,
			RouterPing, nil, bytes.Repeat([]byte{1}, size), bytes.Repeat([]byte{2}, size),
		)
		if err != nil {
			t.Fatal(err)
		}

		c := f.Clone()
		if !bytes.Equal(c.MessageData(), f.MessageData()) || !bytes.Equal(c.AppendixData(), f.AppendixData()) {
			t.Fatalf("size %d: clone differs", size)
		}
		_, err = c.FrameDataWithMargins(testOffset, testOverhead)
		if err != nil {
			t.Fatalf("size %d: clone lost its margins: %s", size, err)
		}
		c.ReturnToPool()
		f.ReturnToPool()
	}
}

// newTestSessions returns the states of two routers, A and B, and the
// session of each with the other, with encryption set up between them: frames
// that sAB seals unseal with sBA.
func newTestSessions(t *testing.T) (stA *state.State, sAB *state.Session, stB *state.State, sBA *state.Session) {
	t.Helper()

	ctx := context.Background()
	a, _, err := m.GeneratePrivacyAddress(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := m.GeneratePrivacyAddress(ctx)
	if err != nil {
		t.Fatal(err)
	}
	newState := func(identity *m.Address, other *m.PublicAddress) (*state.State, *state.Session) {
		st := state.New(&instanceStub{
			IdentityStub: identity,
			ConfigStub:   &config.Config{},
		}, nil)
		err := st.AddRouter(other, false)
		if err != nil {
			t.Fatal(err)
		}
		return st, st.GetSession(other.IP)
	}
	stA, sAB = newState(a, &b.PublicAddress)
	stB, sBA = newState(b, &a.PublicAddress)

	// Set up encryption.
	offers, err := sAB.Encryption().InitKeyClientStart([]string{m.DefaultSuite})
	if err != nil {
		t.Fatal(err)
	}
	kxKey, kxType, err := sBA.Encryption().InitKeyServer(offers, []string{m.DefaultSuite})
	if err != nil {
		t.Fatal(err)
	}
	err = sAB.Encryption().InitKeyClientComplete(kxKey, kxType)
	if err != nil {
		t.Fatal(err)
	}

	return stA, sAB, stB, sBA
}

// instanceStub is a stub to easily create an inst.Ance.
type instanceStub struct {
	IdentityStub *m.Address
	ConfigStub   *config.Config
}

// Identity returns the identity.
func (stub *instanceStub) Identity() *m.Address {
	return stub.IdentityStub
}

// Config returns the config.
func (stub *instanceStub) Config() *config.Config {
	return stub.ConfigStub
}

// TestUnsealHoldsRouter checks that unsealing a signed frame records its time
// for the replay check and holds the router until a replay of the frame is
// refused as too old, and that sealing a frame to a router and opening one
// from it hold it longer, as uses of the keys, so that keys used in one
// direction only are not dropped as unused.
func TestUnsealHoldsRouter(t *testing.T) {
	t.Parallel()

	stA, sAB, stB, sBA := newTestSessions(t)
	a, b := sBA.Address().IP, sAB.Address().IP
	builder := newTestBuilder()

	signed, err := builder.NewFrameV2(a, b, RouterPing, nil, testData, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = signed.Seal(sAB)
	if err != nil {
		t.Fatal(err)
	}
	err = signed.Unseal(sBA)
	if err != nil {
		t.Fatal(err)
	}
	info := stB.ReplayInfo(a)
	// The hold is maxTimeSkew plus replayMargin after the frame's time.
	if !info.Known || !info.Latest.Equal(signed.SequenceTime()) ||
		info.KeepUntil.Before(info.Latest.Add(16*time.Minute)) {
		t.Fatalf("table entry %+v, want the frame's time, held 16 minutes beyond it", info)
	}

	sealed, err := builder.NewFrameV2(a, b, NetworkTraffic, nil, testData, nil)
	if err != nil {
		t.Fatal(err)
	}
	beforeSeal := time.Now()
	err = sealed.Seal(sAB)
	if err != nil {
		t.Fatal(err)
	}
	if keepUntil := stA.ReplayInfo(b).KeepUntil; keepUntil.Before(beforeSeal.Add(time.Hour)) {
		t.Fatal("sealing a frame did not hold its destination as long as its keys")
	}
	err = sealed.Unseal(sBA)
	if err != nil {
		t.Fatal(err)
	}
	if keepUntil := stB.ReplayInfo(a).KeepUntil; !keepUntil.After(info.KeepUntil) {
		t.Fatal("an opened sealed frame did not hold the router longer")
	}
}

// TestFrameV2SignsParsedFrame checks that signing a parsed frame grows it into
// its pooled slice, past the end of the link frame that carried it, so that
// signing a frame that a link read cannot panic.
func TestFrameV2SignsParsedFrame(t *testing.T) {
	t.Parallel()

	b := newTestBuilder()
	r := transfer(t, newTestFrame(t, b, RouterPing))
	err := r.Sign(testKey())
	if err != nil {
		t.Fatal(err)
	}
	err = transfer(t, r).Verify(testKey().ToPublic())
	if err != nil {
		t.Fatal(err)
	}
}

// failingCipher is a session cipher whose Seal fails with err.
type failingCipher struct {
	crop.SessionCipher

	err error
}

func (c failingCipher) Seal(_, _, _ []byte) ([]byte, uint64, error) {
	return nil, 0, c.err
}

// TestUnsealDropsKeysWhenAckLags checks that a frame whose ack lags more
// than half a key period behind what the receiver sealed in its class makes
// the receiver drop its keys, so that a router gets new ones before it can no
// longer open its frames; that the frame itself opens; that an ack within the
// limit leaves the keys alone; and that a forged frame with a lagging ack,
// which does not open, leaves them too, so that no one but the router can
// make the receiver drop them through an ack. The steps run in order on one
// pair of sessions.
func TestUnsealDropsKeysWhenAckLags(t *testing.T) {
	t.Parallel()

	_, sAB, _, sBA := newTestSessions(t)
	a, b := sBA.Address().IP, sAB.Address().IP
	builder := newTestBuilder()
	enc := sAB.Encryption()
	helper := &state.EncryptionSessionTestHelper{EncryptionSession: enc}

	// state's ackLagLimit: half of AES-256-GCM's key period.
	const ackLagLimit = 1 << 19
	helper.SetHighestSealed(false, ackLagLimit+1)
	forged, err := builder.NewFrameV2(b, a, NetworkTraffic, nil, testData, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = forged.Seal(sBA)
	if err != nil {
		t.Fatal(err)
	}
	msg := forged.MessageData()
	msg[len(msg)-1] ^= 1
	if forged.Unseal(sAB) == nil {
		t.Fatal("a forged frame opened")
	}
	if sAB.Encryption() != enc || !enc.IsSetUp() {
		t.Fatal("a forged frame with a lagging ack dropped the keys")
	}

	for _, tt := range []struct {
		sealed uint64
		drop   bool
	}{
		{ackLagLimit, false},
		{ackLagLimit + 1, true},
	} {
		helper.SetHighestSealed(false, tt.sealed)
		f, err := builder.NewFrameV2(b, a, NetworkTraffic, nil, testData, nil)
		if err != nil {
			t.Fatal(err)
		}
		err = f.Seal(sBA)
		if err != nil {
			t.Fatal(err)
		}
		err = f.Unseal(sAB)
		if err != nil || !bytes.Equal(f.MessageData(), testData) {
			t.Fatalf("highest sealed %d: frame did not open: %v", tt.sealed, err)
		}
		if dropped := sAB.Encryption() != enc || !enc.IsSetUp(); dropped != tt.drop {
			t.Fatalf("highest sealed %d, ack %d: keys dropped %v, want %v", tt.sealed, f.Ack(), dropped, tt.drop)
		}
	}
}

// TestUnsealRecordsQuality checks that the acknowledgement and the receive
// rate of a frame that opens become the quality of the router's session, so
// that a router sees how many of its frames get lost on the way.
func TestUnsealRecordsQuality(t *testing.T) {
	t.Parallel()

	_, sAB, _, sBA := newTestSessions(t)
	a, b := sBA.Address().IP, sAB.Address().IP
	builder := newTestBuilder()
	seal := func(src, dst netip.Addr, session *state.Session) *FrameV2 {
		f, err := builder.NewFrameV2(src, dst, NetworkTraffic, nil, testData, nil)
		if err != nil {
			t.Fatal(err)
		}
		err = f.Seal(session)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	// Every second one of 65 frames gets there: 32 of the 64 before the last.
	for i := range 65 {
		f := seal(a, b, sAB)
		if i%2 != 0 {
			continue
		}
		err := f.Unseal(sBA)
		if err != nil {
			t.Fatal(err)
		}
	}
	err := seal(b, a, sBA).Unseal(sAB)
	if err != nil {
		t.Fatal(err)
	}
	quality, ok := sAB.Encryption().Quality()
	if !ok || quality.Loss != 50 {
		t.Errorf("quality %+v, %v; want a loss of 50 %%", quality, ok)
	}
}

// TestSealDropsKeysThatNeedRenewal checks that a seal that fails because the
// session cipher needs a new key drops the session's keys, so that the next
// frame to the router sets up new ones instead of failing for good; and that
// another seal error leaves them.
func TestSealDropsKeysThatNeedRenewal(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		err  error
		drop bool
	}{
		{"other error", errors.New("message too large"), false},
		{"key needs renewal", crop.ErrLimitReached, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, sAB, _, sBA := newTestSessions(t)
			a, b := sBA.Address().IP, sAB.Address().IP
			enc := sAB.Encryption()
			(&state.EncryptionSessionTestHelper{EncryptionSession: enc}).WrapCipher(false, func(c crop.SessionCipher) crop.SessionCipher {
				return failingCipher{SessionCipher: c, err: tt.err}
			})
			f, err := newTestBuilder().NewFrameV2(a, b, NetworkTraffic, nil, testData, nil)
			if err != nil {
				t.Fatal(err)
			}
			err = f.Seal(sAB)
			if !errors.Is(err, tt.err) {
				t.Fatalf("got %v, want %v", err, tt.err)
			}
			if dropped := sAB.Encryption() != enc || !enc.IsSetUp(); dropped != tt.drop {
				t.Fatalf("%v: keys dropped %v, want %v", tt.err, dropped, tt.drop)
			}
		})
	}
}

// TestCloneWithAppendix checks that a copy of a received frame with a longer
// appendix in place of its own keeps the frame's header, message and
// signature, still verifies and still has room for a link's margins, also
// when the received frame filled its pooled slice, so that a router forwards
// an announcement with its hop attachment however close to a pool size the
// announcement came in; and that the received frame is left as it was.
func TestCloneWithAppendix(t *testing.T) {
	t.Parallel()

	b := newTestBuilder()
	pubKey := testKey().ToPublic()
	// Size the message so that the frame with the margins fills the
	// smallest pooled slice.
	fixed := testOffset + frameV2HeaderSize + len(testSwitchBlock) +
		frameV2SigLengthSize + frameV2SigSize + len(testAppendix) + testOverhead
	for _, msgSize := range []int{fiveHByteSize - fixed, 2000, 9000} {
		f, err := b.NewFrameV2(testSrc, testDst, RouterPing, testSwitchBlock, bytes.Repeat([]byte{1}, msgSize), testAppendix)
		if err != nil {
			t.Fatal(err)
		}
		err = f.Sign(testKey())
		if err != nil {
			t.Fatal(err)
		}
		received := transfer(t, f)
		frameEnd := len(received.data) - len(testAppendix)

		// A longer appendix that still fits the slice, but not with its
		// overhead margin.
		appendix := bytes.Repeat([]byte{2}, len(testAppendix)+12)
		c, err := received.CloneWithAppendix(appendix)
		if err != nil {
			t.Fatalf("message of %d bytes: %v", msgSize, err)
		}
		if !bytes.Equal(c.AppendixData(), appendix) {
			t.Fatalf("message of %d bytes: copy has appendix %x", msgSize, c.AppendixData())
		}
		if !bytes.Equal(received.AppendixData(), testAppendix) {
			t.Fatalf("message of %d bytes: frame lost its appendix", msgSize)
		}
		cv2, _ := c.(*FrameV2)
		if !bytes.Equal(cv2.data[:frameEnd], received.data[:frameEnd]) {
			t.Fatalf("message of %d bytes: copy differs before the appendix", msgSize)
		}
		_, err = c.FrameDataWithMargins(testOffset, testOverhead)
		if err != nil {
			t.Fatalf("message of %d bytes: copy cannot be sent: %v", msgSize, err)
		}
		err = transfer(t, cv2).Verify(pubKey)
		if err != nil {
			t.Fatalf("message of %d bytes: copy does not verify: %v", msgSize, err)
		}
		c.ReturnToPool()
		received.ReturnToPool()
		f.ReturnToPool()
	}
}

// TestCloneWithAppendixRefuses checks that a frame is not copied with an
// appendix that takes the copy over MaxFrameSize, which no router may parse,
// nor before it is laid out; and that a copy of MaxFrameSize can be sent.
func TestCloneWithAppendixRefuses(t *testing.T) {
	t.Parallel()

	b := newTestBuilder()
	f := newTestFrame(t, b, RouterPing)
	room := MaxFrameSize - f.appendixIndex
	_, err := f.CloneWithAppendix(make([]byte, room+1))
	if err == nil {
		t.Fatal("copied a frame over MaxFrameSize")
	}
	c, err := f.CloneWithAppendix(make([]byte, room))
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.FrameDataWithMargins(testOffset, testOverhead)
	if err != nil {
		t.Fatalf("copy of MaxFrameSize cannot be sent: %v", err)
	}
	_, err = (&FrameV2{builder: b}).CloneWithAppendix(testAppendix)
	if err == nil {
		t.Fatal("copied a frame that is not laid out")
	}
}

// TestFrameSizeLimits checks that a frame of MaxFrameSize is built, sent and
// parsed, and that a larger one is neither built nor parsed, so that no
// router takes a frame that it could not forward; and that a sealed frame
// with a message of config.MaxTunMTU, the largest packet of a tun device, is
// built and sealed with every suite, and a larger message refused, so that
// the config's bound on the MTU and the frame's on the message agree; and
// that such a frame with the largest switch block takes at most
// MaxForwardedFrameSize bytes with every suite, as built and as parsed, and
// exactly that with the suite whose cipher adds the most, so that routers
// forward every sealed frame, while switches and routes refuse larger ones.
func TestFrameSizeLimits(t *testing.T) {
	t.Parallel()

	b := newTestBuilder()
	fixed := frameV2HeaderSize + frameV2SigLengthSize + frameV2SigSize + len(testData)
	largest, err := b.NewFrameV2(testSrc, testDst, RouterPing, nil, testData, make([]byte, MaxFrameSize-fixed))
	if err != nil {
		t.Fatal(err)
	}
	err = largest.Sign(testKey())
	if err != nil {
		t.Fatal(err)
	}
	if len(largest.data) != MaxFrameSize {
		t.Fatalf("frame of %d bytes, want %d", len(largest.data), MaxFrameSize)
	}
	transfer(t, largest).ReturnToPool()
	_, err = b.NewFrameV2(testSrc, testDst, RouterPing, nil, testData, make([]byte, MaxFrameSize-fixed+1))
	if err == nil {
		t.Fatal("built a frame over MaxFrameSize")
	}

	data, err := largest.FrameDataWithMargins(0, 0)
	if err != nil {
		t.Fatal(err)
	}
	over := append(slices.Clone(data), 0)
	_, err = b.ParseFrameV2(over, nil, 0)
	if !errors.Is(err, ErrIncorrectLength) {
		t.Fatalf("parsed a frame over MaxFrameSize: %v", err)
	}
	largest.ReturnToPool()

	packet := bytes.Repeat([]byte{0x60}, config.MaxTunMTU)
	largestSealed := 0
	for _, suite := range []string{m.LegacySuite, "LiteV1", "SolidV1"} {
		f, err := b.NewFrameV2(testSrc, testDst, NetworkTraffic, make([]byte, 0xFF), packet, nil)
		if err != nil {
			t.Fatalf("%s: %v", suite, err)
		}
		err = f.seal(newKnownSession(t, suite, testSrc, testDst), false)
		if err != nil {
			t.Fatalf("%s: seal the largest packet: %v", suite, err)
		}
		parsed := transfer(t, f)
		for _, size := range []int{f.Size(), parsed.Size()} {
			if size > MaxForwardedFrameSize {
				t.Errorf("%s: sealed frame of %d bytes, more than %d", suite, size, MaxForwardedFrameSize)
			}
		}
		largestSealed = max(largestSealed, parsed.Size())
		parsed.ReturnToPool()
		f.ReturnToPool()
	}
	if largestSealed != MaxForwardedFrameSize {
		t.Errorf("largest sealed frame takes %d bytes, want %d", largestSealed, MaxForwardedFrameSize)
	}
	_, err = b.NewFrameV2(testSrc, testDst, NetworkTraffic, nil, append(packet, 0x60), nil)
	if err == nil {
		t.Fatal("built a frame with a message over config.MaxTunMTU")
	}
}

// TestSignWithIdentityTypes checks that a frame is signed and verifies with a
// key of each identity key pair type, and that the parsed frame holds the
// whole signature and the appendix, so that routers of every suite sign
// frames, also frames that the signature moves into a larger pooled slice,
// and with keys whose signatures vary in length; that a key of another
// router does not verify the frame; that a signature length that moves a
// byte between the signature and the appendix, which the signature does not
// cover, fails verification; and that a signature that would take a frame
// over MaxFrameSize is refused, leaving the frame as it was.
func TestSignWithIdentityTypes(t *testing.T) {
	t.Parallel()

	for _, keyType := range []crop.KeyPairType{
		crop.KeyPairTypeEd25519,
		crop.KeyPairTypeMLDSA65Ed25519,
		crop.KeyPairTypeMLDSA87ECDSAP521,
	} {
		t.Run(string(keyType), func(t *testing.T) {
			t.Parallel()

			key, err := crop.NewKeyPair(keyType)
			if err != nil {
				t.Fatal(err)
			}
			other, err := crop.NewKeyPair(keyType)
			if err != nil {
				t.Fatal(err)
			}
			b := newTestBuilder()
			f := newTestFrame(t, b, RouterPing)
			defer f.ReturnToPool()

			err = f.Sign(key)
			if err != nil {
				t.Fatal(err)
			}
			received := transfer(t, f)
			defer received.ReturnToPool()
			if !bytes.Equal(received.Signature(), f.Signature()) || len(f.Signature()) <= frameV2SigLengthSize {
				t.Fatalf("parsed a signature of %d bytes, want %d", len(received.Signature()), len(f.Signature()))
			}
			if !bytes.Equal(received.AppendixData(), testAppendix) {
				t.Fatal("appendix changed")
			}
			err = received.Verify(key.ToPublic())
			if err != nil {
				t.Fatal(err)
			}
			if received.Verify(other.ToPublic()) == nil {
				t.Fatal("verified with another key")
			}

			for _, by := range []int{-1, 1} {
				data, err := f.FrameDataWithMargins(0, 0)
				if err != nil {
					t.Fatal(err)
				}
				data = slices.Clone(data)
				length := data[f.dataEnd : f.dataEnd+frameV2SigLengthSize]
				m.PutUint16(length, uint16(int(m.GetUint16(length))+by)) //nolint:gosec // A signature takes less than 0xFFFF bytes.
				moved, err := parseFrame(b, data)
				if err != nil {
					t.Fatal(err)
				}
				if moved.Verify(key.ToPublic()) == nil {
					t.Errorf("verified with a signature length off by %d", by)
				}
				moved.ReturnToPool()
			}

			// A frame that fits MaxFrameSize with an Ed25519 signature, but
			// not with this one.
			if len(f.Signature()) == frameV2SigSize {
				return
			}
			fixed := frameV2HeaderSize + frameV2SigLengthSize + frameV2SigSize + len(testData)
			large, err := b.NewFrameV2(testSrc, testDst, RouterPing, nil, testData, make([]byte, MaxFrameSize-fixed))
			if err != nil {
				t.Fatal(err)
			}
			defer large.ReturnToPool()
			before := bytes.Clone(large.data)
			if large.Sign(key) == nil {
				t.Fatal("signed a frame over MaxFrameSize")
			}
			if !bytes.Equal(large.data, before) {
				t.Fatal("a refused signature changed the frame")
			}
		})
	}
}

// TestVerifyRequiresLowS checks that a frame signed with an
// ML-DSA-87+ECDSA-P521 key does not verify with the high-s twin of its
// signature's ECDSA half, which anyone can make from the signature and which
// the key pair accepts without RequireLowS, so that a frame has no second
// signature of that kind.
func TestVerifyRequiresLowS(t *testing.T) {
	t.Parallel()

	key, err := crop.NewKeyPair(crop.KeyPairTypeMLDSA87ECDSAP521)
	if err != nil {
		t.Fatal(err)
	}
	b := newTestBuilder()
	f := newTestFrame(t, b, RouterPing)
	defer f.ReturnToPool()
	err = f.Sign(key)
	if err != nil {
		t.Fatal(err)
	}

	// Make the twin: the ECDSA half follows the ML-DSA signature, in DER.
	sig := f.Signature()
	mldsaSize := mldsa.MLDSA87().SignatureSize()
	var ecSig struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(sig[mldsaSize:], &ecSig)
	if err != nil || len(rest) != 0 {
		t.Fatalf("ECDSA half: %v, %d bytes left", err, len(rest))
	}
	ecSig.S.Sub(elliptic.P521().Params().N, ecSig.S)
	der, err := asn1.Marshal(ecSig)
	if err != nil {
		t.Fatal(err)
	}
	twin := slices.Concat(sig[:mldsaSize], der)

	// The twin verifies where low-s is not required.
	lenient, err := crop.WithSignatureOptions(key.ToPublic(), crop.SignatureOptions{Context: []byte(signatureContext)})
	if err != nil {
		t.Fatal(err)
	}
	done := f.putFieldsIntoCryptoState()
	err = lenient.Verify(f.data[:f.dataEnd], twin)
	done()
	if err != nil {
		t.Fatalf("twin does not verify without RequireLowS: %v", err)
	}

	length := make([]byte, frameV2SigLengthSize)
	m.PutUint16(length, uint16(len(twin))) //nolint:gosec // A signature takes less than 0xFFFF bytes.
	data := slices.Concat(f.data[:f.dataEnd], length, twin, testAppendix)
	withTwin, err := parseFrame(b, data)
	if err != nil {
		t.Fatal(err)
	}
	defer withTwin.ReturnToPool()
	if withTwin.Verify(key.ToPublic()) == nil {
		t.Fatal("verified with a high-s signature")
	}
}

// parseFrame returns the frame that data, the bytes of a frame, parse as, in a
// pooled slice with the link layer's margins.
func parseFrame(b *Builder, data []byte) (*FrameV2, error) {
	pooled := b.GetPooledSlice(testOffset + len(data) + testOverhead)
	n := testOffset + copy(pooled[testOffset:], data)
	return b.ParseFrameV2(pooled[testOffset:n:n+testOverhead], pooled, testOffset)
}
