package frame

import (
	"bytes"
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/state"
)

var (
	testData          = []byte("The quick brown fox jumps over the lazy dog. ")
	testSeqNum uint32 = 123456789
	testSeqAck uint32 = 987654321

	testFrameV1 = []byte{
		/* 00 */ 0x01, 0xff, 0x02, 0x63, 0x01, 0x00, 0x00, 0x00 /**/, 0x07, 0x5b, 0xcd, 0x15, 0x3a, 0xde, 0x68, 0xb1, // |...c...+.[..:.h.|
		/* 10 */ 0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 /**/, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // |................|
		/* 20 */ 0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 /**/, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, // |................|
		/* 30 */ 0x2d, 0x54, 0x68, 0x65, 0x20, 0x71, 0x75, 0x69 /**/, 0x63, 0x6b, 0x20, 0x62, 0x72, 0x6f, 0x77, 0x6e, // |-The quick brown|
		/* 40 */ 0x20, 0x66, 0x6f, 0x78, 0x20, 0x6a, 0x75, 0x6d /**/, 0x70, 0x73, 0x20, 0x6f, 0x76, 0x65, 0x72, 0x20, // | fox jumps over |
		/* 50 */ 0x74, 0x68, 0x65, 0x20, 0x6c, 0x61, 0x7a, 0x79 /**/, 0x20, 0x64, 0x6f, 0x67, 0x2e, 0x20, 0x00, 0x2d, // |the lazy dog. .-|
		/* 60 */ 0x54, 0x68, 0x65, 0x20, 0x71, 0x75, 0x69, 0x63 /**/, 0x6b, 0x20, 0x62, 0x72, 0x6f, 0x77, 0x6e, 0x20, // |The quick brown |
		/* 70 */ 0x66, 0x6f, 0x78, 0x20, 0x6a, 0x75, 0x6d, 0x70 /**/, 0x73, 0x20, 0x6f, 0x76, 0x65, 0x72, 0x20, 0x74, // |fox jumps over t|
		/* 80 */ 0x68, 0x65, 0x20, 0x6c, 0x61, 0x7a, 0x79, 0x20 /**/, 0x64, 0x6f, 0x67, 0x2e, 0x20, 0x00, 0x00, 0x00, // |he lazy dog. ...|
		/* 90 */ 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 /**/, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // |................|
		/* a0 */ 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 /**/, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // |................|
		/* b0 */ 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 /**/, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // |................|
		/* c0 */ 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 /**/, 0x00, 0x00, 0x00, 0x00, 0x00, 0x54, 0x68, 0x65, // |.............The|
		/* d0 */ 0x20, 0x71, 0x75, 0x69, 0x63, 0x6b, 0x20, 0x62 /**/, 0x72, 0x6f, 0x77, 0x6e, 0x20, 0x66, 0x6f, 0x78, // | quick brown fox|
		/* e0 */ 0x20, 0x6a, 0x75, 0x6d, 0x70, 0x73, 0x20, 0x6f /**/, 0x76, 0x65, 0x72, 0x20, 0x74, 0x68, 0x65, 0x20, // | jumps over the |
		/* f0 */ 0x6c, 0x61, 0x7a, 0x79, 0x20, 0x64, 0x6f, 0x67 /**/, 0x2e, 0x20, // |lazy dog. |
	}
)

func TestFrameV1(t *testing.T) {
	t.Parallel()

	// Build frame.
	b := NewFrameBuilder()
	b.SetFrameMargins(12, 16)
	f, err := b.NewFrameV1(
		netip.IPv6LinkLocalAllNodes(),
		netip.IPv6LinkLocalAllRouters(),
		RouterPing,
		testData,
		testData,
		testData,
	)
	if err != nil {
		t.Fatal(err)
	}
	f.SetSequenceNum(testSeqNum)
	f.SetSequenceAck(testSeqAck)
	f.SetFlowFlag(FlowControlFlagHoldFlow)
	f.SetRecvRate(99)
	f.SetTTL(255)
	// Remove random nonce for comparison.
	clear(f.data[5:8])

	// DEBUG: Print built frame.
	// fmt.Println(hex.Dump(f.data))

	// Check against test frame.
	assert.Equal(t, testFrameV1, f.data, "frames should match")

	// Copy frame data to simulate transfer.
	copied := b.GetPooledSlice(len(f.pooledSlice))
	copy(copied, f.pooledSlice)

	// Parse frame again.
	f2, err := b.ParseFrame(copied[f.psDataOffset:f.psDataOffset+len(f.data)], copied, f.psDataOffset)
	if err != nil {
		t.Fatal(err)
	}

	// Check if we can the frame with the margins we want.
	start := 12 + frameV1SwitchBlockIndex + frameV1SwitchBlockLengthSize
	end := start + len(testData)
	withMargins1, err := f.FrameDataWithMargins(12, 16)
	if err != nil {
		t.Fatal(err)
	}
	withMargins2, err := f2.FrameDataWithMargins(12, 16)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, testData, withMargins1[start:end], "data with margins (1) must match")
	assert.Equal(t, testData, withMargins2[start:end], "data with margins (2) must match")

	// Make a detailed comparison.

	assert.Equal(t, uint8(V1), f.Version(), "version should match")
	assert.Equal(t, uint8(V1), f2.Version(), "version should match")

	assert.Equal(t, uint8(255), f.TTL(), "TTL should match")
	assert.Equal(t, uint8(255), f2.TTL(), "TTL should match")

	assert.Equal(t, false, f.HasFlowFlag(FlowControlFlagDecreaseFlow), "flow control should match")
	assert.Equal(t, false, f2.HasFlowFlag(FlowControlFlagDecreaseFlow), "flow control should match")
	assert.Equal(t, true, f.HasFlowFlag(FlowControlFlagHoldFlow), "flow control should match")
	assert.Equal(t, true, f2.HasFlowFlag(FlowControlFlagHoldFlow), "flow control should match")
	assert.Equal(t, false, f.HasFlowFlag(FlowControlFlagIncreaseFlow), "flow control should match")
	assert.Equal(t, false, f2.HasFlowFlag(FlowControlFlagIncreaseFlow), "flow control should match")

	assert.Equal(t, RouterPing, f.MessageType(), "message type should match")
	assert.Equal(t, RouterPing, f2.MessageType(), "message type should match")

	assert.Equal(t, testSeqNum, f.SequenceNum(), "sequence numbers should match")
	assert.Equal(t, testSeqNum, f2.SequenceNum(), "sequence numbers should match")

	assert.Equal(t, testSeqAck, f.SequenceAck(), "sequence acks should match")
	assert.Equal(t, testSeqAck, f2.SequenceAck(), "sequence acks should match")

	assert.Equal(t, netip.IPv6LinkLocalAllNodes(), f.SrcIP(), netip.IPv6LinkLocalAllNodes(), "src IP should match")
	assert.Equal(t, netip.IPv6LinkLocalAllNodes(), f2.SrcIP(), netip.IPv6LinkLocalAllNodes(), "src IP should match")

	assert.Equal(t, netip.IPv6LinkLocalAllRouters(), f.DstIP(), netip.IPv6LinkLocalAllRouters(), "dst IP should match")
	assert.Equal(t, netip.IPv6LinkLocalAllRouters(), f2.DstIP(), netip.IPv6LinkLocalAllRouters(), "dst IP should match")

	assert.Equal(t, testData, f.SwitchBlock(), "switch block should match")
	assert.Equal(t, testData, f2.SwitchBlock(), "switch block should match")

	assert.Equal(t, testData, f.MessageData(), "message data should match")
	assert.Equal(t, testData, f2.MessageData(), "message data should match")

	assert.Equal(t, testData, f.AppendixData(), "appendix data should match")
	assert.Equal(t, testData, f2.AppendixData(), "appendix data should match")

	// Test signing and encryption.

	s1, s2 := getTestSessions(t)

	for _, msgType := range []MessageType{
		RouterHopPing,
		RouterPing,
		RouterCtrl,
		NetworkTraffic,
		SessionCtrl,
		SessionData,
	} {
		// Reset frame for next msg type test.
		err = f.initFrame(
			s1.Address().IP, s2.Address().IP, msgType,
			testData, testData, testData,
		)
		if err != nil {
			t.Fatalf("failed to init frame %s: %s", msgType, err)
		}
		clear(f.authData())

		// Router identity is s1.
		if err := f.Seal(s2); err != nil { // Seal for s2.
			t.Fatalf("failed to seal %s: %s", msgType, err)
		}
		if err := f.Unseal(s1); err != nil { // Unseal from s1.
			t.Fatalf("failed to unseal %s: %s", msgType, err)
		}

		// Wait for 2ms, because the signature sequence is ms based.
		time.Sleep(2 * time.Millisecond)
	}

	f.ReturnToPool()
	f2.ReturnToPool()
}

// TestKeyRollover checks that frames keep opening while the sender's
// regular sequence wraps and the key of its direction rolls over, that both
// ends restart that direction's sequences, and that the receiver's outgoing
// priority sequence keeps counting, as its key stays and a sequence number
// that repeats under a key repeats a nonce.
func TestKeyRollover(t *testing.T) { //nolint:paralleltest // Key iteration must be done exlusively.
	// Setup.
	b := NewFrameBuilder()
	s1, s2 := getTestSessions(t)
	e1h := state.EncryptionSessionTestHelper{
		EncryptionSession: s1.Encryption(),
	}
	e2h := state.EncryptionSessionTestHelper{
		EncryptionSession: s2.Encryption(),
	}
	e1h.ReglSetOut(0xFFFF_FFFF - 50)
	e1h.PrioSetOut(0xFFFF)
	e2h.PrioSetOut(0xFFFF)
	s1OldOutKey := e1h.OutKey()
	s2OldInKey := e2h.InKey()

	// Create test frame.
	f, err := b.NewFrameV1(
		s1.Address().IP,
		s2.Address().IP,
		NetworkTraffic,
		testData,
		testData,
		testData,
	)
	if err != nil {
		t.Fatal(err)
	}

	// Send a priority frame, which moves the receiver's incoming priority
	// sequence that the rollover restarts.
	ctrl, err := b.NewFrameV1(s1.Address().IP, s2.Address().IP, RouterCtrl, testData, testData, testData)
	if err != nil {
		t.Fatal(err)
	}
	err = ctrl.Seal(s1)
	if err != nil {
		t.Fatal(err)
	}
	err = ctrl.Unseal(s2)
	if err != nil {
		t.Fatal(err)
	}
	ctrl.ReturnToPool()

	// Encrypt 100 frames, and roll over the sequence number and keys.
	for i := range 100 {
		// Clear auth data.
		clear(f.authData())

		err = f.Seal(s1)
		if err != nil {
			t.Fatalf("failed to seal at %d: %s", i, err)
		}
		err = f.Unseal(s2)
		if err != nil {
			t.Fatalf("failed to unseal at %d: %s", i, err)
		}
	}

	nextReglSeq, _ := e1h.ReglSeq().NextOut()
	nextPrioSeq, _ := e1h.PrioSeq().NextOut()
	recvReglSeq, _ := e2h.ReglSeq().Ack()
	recvPrioSeq, _ := e2h.PrioSeq().Ack()
	nextPrioSeq2, _ := e2h.PrioSeq().NextOut()
	switch {
	case nextReglSeq != 51:
		t.Errorf("sender's next regular seq is %d, want 51", nextReglSeq)
	case nextPrioSeq != 1:
		t.Errorf("sender's next prio seq is %d, want 1", nextPrioSeq)
	case recvReglSeq != 50:
		t.Errorf("receiver's regular seq is at %d, want 50", recvReglSeq)
	case recvPrioSeq != 0:
		t.Errorf("receiver's prio seq is at %d, want 0", recvPrioSeq)
	case nextPrioSeq2 != 0x1_0000:
		t.Errorf("receiver's next outgoing prio seq is %#x, want 0x10000", nextPrioSeq2)
	case bytes.Equal(e1h.OutKey(), s1OldOutKey):
		t.Error("sender's out key did not roll over")
	case bytes.Equal(e2h.InKey(), s2OldInKey):
		t.Error("receiver's in key did not roll over")
	}
}

// TODO: Delete if not used anymore.
// var (
// 	fakeSrc         = netip.MustParseAddr(gofakeit.IPv6Address())
// 	fakeDst         = netip.MustParseAddr(gofakeit.IPv6Address())
// 	fakeSwitchBlock = []byte{1, 2, 3, 4, 5}
// )

// func fakeFrame(b *Builder, msgType MessageType) *FrameV1 {
// 	f, err := b.NewFrameV1(
// 		fakeSrc,
// 		fakeDst,
// 		msgType,
// 		fakeSwitchBlock,
// 		testData,
// 		nil,
// 	)
// 	if err != nil {
// 		panic(err)
// 	}
// 	return f
// }

var (
	generateTestSessions sync.Once
	generatedS1          *state.Session
	generatedS2          *state.Session
)

func getTestSessions(t *testing.T) (s1, s2 *state.Session) {
	t.Helper()

	generateTestSessions.Do(func() {
		_, generatedS1, generatedS2 = newTestSessions(t)
	})

	return generatedS1, generatedS2
}

// newTestSessions returns a new state, whose identity is the router of s1,
// and two of its sessions with encryption set up between them: frames that
// s1's router seals for s2 unseal with s1.
func newTestSessions(t *testing.T) (st *state.State, s1, s2 *state.Session) {
	t.Helper()

	ctx := context.Background()
	config := &config.Config{}

	a1, _, err := m.GeneratePrivacyAddress(ctx)
	if err != nil {
		t.Fatal(err)
	}
	a2, _, err := m.GeneratePrivacyAddress(ctx)
	if err != nil {
		t.Fatal(err)
	}
	state := state.New(&instanceStub{
		IdentityStub: a1,
		ConfigStub:   config,
	}, nil)
	err = state.AddRouter(&a1.PublicAddress, false)
	if err != nil {
		t.Fatal(err)
	}
	err = state.AddRouter(&a2.PublicAddress, false)
	if err != nil {
		t.Fatal(err)
	}

	s1 = state.GetSession(a1.IP)
	if s1 == nil {
		t.Fatal("failed to get session 1")
	}
	s2 = state.GetSession(a2.IP)
	if s1 == nil {
		t.Fatal("failed to get session 2")
	}

	// Setup encryption.
	e1 := s1.Encryption()
	e2 := s2.Encryption()
	// Client
	kxKey1, kxType1, err := e1.InitKeyClientStart(m.DefaultSuite)
	if err != nil {
		t.Fatal(err)
	}
	// Server
	kxKey2, kxType2, err := e2.InitKeyServer(kxKey1, kxType1)
	if err != nil {
		t.Fatal(err)
	}
	// Client
	err = e1.InitKeyClientComplete(kxKey2, kxType2)
	if err != nil {
		t.Fatal(err)
	}

	return state, s1, s2
}

// instanceStub is a stub to easily create an inst.Ance.
type instanceStub struct {
	VersionStub      string
	UniverseStub     string
	IdentityStub     *m.Address
	ConfigStub       *config.Config
	FrameBuilderStub *Builder
	StateStub        *state.State
}

// Version returns the version.
func (stub *instanceStub) Version() string {
	return stub.VersionStub
}

// Universe returns the universe.
func (stub *instanceStub) Universe() string {
	return stub.UniverseStub
}

// Identity returns the identity.
func (stub *instanceStub) Identity() *m.Address {
	return stub.IdentityStub
}

// Config returns the config.
func (stub *instanceStub) Config() *config.Config {
	return stub.ConfigStub
}

// FrameBuilder returns the frame builder.
func (stub *instanceStub) FrameBuilder() *Builder {
	return stub.FrameBuilderStub
}

// State returns the state manager.
func (stub *instanceStub) State() *state.State {
	return stub.StateStub
}

// TestUnsealHoldsRouter checks that unsealing a signed frame records its time
// for the replay check and holds the router until a replay of the frame is
// refused as too old, and that sealing a frame to a router and opening one
// from it hold it longer, as uses of the keys, so that keys used in one
// direction only are not dropped as unused.
func TestUnsealHoldsRouter(t *testing.T) {
	t.Parallel()

	st, s1, s2 := newTestSessions(t)
	ip := s1.Address().IP
	b := NewFrameBuilder()

	signed, err := b.NewFrameV1(ip, s2.Address().IP, RouterPing, nil, testData, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = signed.Seal(s2)
	if err != nil {
		t.Fatal(err)
	}
	err = signed.Unseal(s1)
	if err != nil {
		t.Fatal(err)
	}
	info := st.ReplayInfo(ip)
	// The hold is maxTimeSkew plus replayMargin after the frame's time.
	if !info.Known || !info.Latest.Equal(signed.SequenceTime()) ||
		info.KeepUntil.Before(info.Latest.Add(16*time.Minute)) {
		t.Fatalf("table entry %+v, want the frame's time, held 16 minutes beyond it", info)
	}

	sealed, err := b.NewFrameV1(ip, s2.Address().IP, NetworkTraffic, nil, testData, nil)
	if err != nil {
		t.Fatal(err)
	}
	beforeSeal := time.Now()
	err = sealed.Seal(s2)
	if err != nil {
		t.Fatal(err)
	}
	if keepUntil := st.ReplayInfo(s2.Address().IP).KeepUntil; keepUntil.Before(beforeSeal.Add(time.Hour)) {
		t.Fatal("sealing a frame did not hold its destination as long as its keys")
	}
	err = sealed.Unseal(s1)
	if err != nil {
		t.Fatal(err)
	}
	if keepUntil := st.ReplayInfo(ip).KeepUntil; !keepUntil.After(info.KeepUntil) {
		t.Fatal("an opened sealed frame did not hold the router longer")
	}
}
