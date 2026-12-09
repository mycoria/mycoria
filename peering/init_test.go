package peering

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/state"
	"github.com/mycoria/mycoria/tun"
)

var testData = []byte("The quick brown fox jumps over the lazy dog. ")

// TestPeeringInit checks that two routers peer, and that the link encryption
// they set up works both ways. Both have Ed25519 identities, of the legacy
// suite, so the client offers that suite rather than the one it selected:
// either may run a release from before suites.
func TestPeeringInit(t *testing.T) {
	t.Parallel()

	cA := config.MakeTestConfig(config.Store{
		Router: config.Router{
			Universe:       "test",
			UniverseSecret: "password",
			Suite:          "LiteV1",
		},
	})
	cB := config.MakeTestConfig(config.Store{
		Router: config.Router{
			Universe:       "test",
			UniverseSecret: "password",
		},
	})

	instA := getTestInstance(t, cA)
	instB := getTestInstance(t, cB)
	peeringA := New(instA, nil)
	peeringB := New(instB, nil)

	// Initialize connection.
	stateA, msgFromA, err := peeringA.createPeeringRequest(true)
	if err != nil {
		t.Fatal(err)
	}
	stateB, msgFromB, err := peeringB.createPeeringRequest(false)
	if err != nil {
		t.Fatal(err)
	}

	for {
		newMsgFromA, err := stateA.handle(msgFromB)
		if err != nil {
			t.Fatal(err)
		}
		newMsgFromB, err := stateB.handle(msgFromA)
		if err != nil {
			t.Fatal(err)
		}

		msgFromB = newMsgFromB
		msgFromA = newMsgFromA

		if msgFromA == nil && msgFromB == nil {
			break
		}
	}

	// Derive encryption session for link layer.
	linkEncA, err := stateA.finalize()
	if err != nil {
		t.Fatal(err)
	}
	linkEncB, err := stateB.finalize()
	if err != nil {
		t.Fatal(err)
	}
	for _, linkEnc := range []*state.EncryptionSession{linkEncA, linkEncB} {
		if got := linkEnc.Suite(); got != m.LegacySuite {
			t.Fatalf("link encryption uses suite %q, want %s", got, m.LegacySuite)
		}
	}

	// Send some messages as test.
	testFrameData := make([]byte, FrameOffset+len(testData)+FrameOverhead)
	testFrame := LinkFrame(testFrameData)
	copy(testFrame.LinkData(), testData)

	for i := 1; i <= 10; i++ {
		if err := testFrame.Seal(linkEncA); err != nil {
			t.Fatalf("%d.a: %s", i, err)
		}
		if err := testFrame.Unseal(linkEncB); err != nil {
			t.Fatalf("%d.b: %s", i, err)
		}
		if err := testFrame.Seal(linkEncB); err != nil {
			t.Fatalf("%d.a: %s", i, err)
		}
		if err := testFrame.Unseal(linkEncA); err != nil {
			t.Fatalf("%d.b: %s", i, err)
		}
	}

	if !bytes.Equal(testData, testFrame.LinkData()) {
		t.Fatal("link data does not match")
	}
}

// TestRefusalReason checks that the reason of an error reply is read and
// cleaned as this router logs it: without control and other unprintable
// characters, which could rewrite the log in a terminal, nor backslashes,
// which the colour log handler turns into escapes, and cut to
// maxRefusalReason bytes of valid UTF-8 after that, or "(unprintable)" if
// nothing is left, so that the refusal still reads as one; and that other
// messages, and an error reply without a reason, give none.
func TestRefusalReason(t *testing.T) {
	t.Parallel()

	marshal := func(v any) []byte {
		data, err := cbor.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	// The cut falls inside the last character, which takes two bytes.
	long := strings.Repeat("a", maxRefusalReason-1) + "\u00e9"
	for _, test := range []struct {
		name string
		data []byte
		want string
	}{
		{"error reply", marshal(peeringErr{Err: "already linked"}), "already linked"},
		{"long reason", marshal(peeringErr{Err: long}), strings.Repeat("a", maxRefusalReason-1)},
		{"control characters", marshal(peeringErr{Err: "\x1b[1A\x1b[2Kfake \\x1b\r\nline\u202e"}), "[1A[2Kfake x1bline"},
		{"long reason with control characters", marshal(peeringErr{Err: strings.Repeat("\x1b", 300) + long}), strings.Repeat("a", maxRefusalReason-1)},
		{"only control characters", marshal(peeringErr{Err: "\x1b\n\\"}), "(unprintable)"},
		{"no reason", marshal(peeringErr{}), ""},
		{"peering response", marshal(peeringResponse{Challenge: []byte("challenge")}), ""},
		{"not CBOR", []byte{0xff, 0x00}, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := refusalReason(test.data); got != test.want {
				t.Errorf("got %q, want %q", got, test.want)
			}
		})
	}
}

func getTestInstance(t *testing.T, c *config.Config) instance {
	t.Helper()

	id, _, err := m.GeneratePrivacyAddress(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	instance := &testInstance{
		VersionStub:      "v0.0.0",
		ConfigStub:       c,
		IdentityStub:     id,
		FrameBuilderStub: frame.NewFrameBuilder(),
		RoutingTableStub: m.NewRoutingTable(m.RoutingTableConfig{}),
	}
	stateMgr := state.New(instance, nil)
	instance.StateStub = stateMgr

	// Set margins.
	instance.FrameBuilderStub.SetFrameMargins(FrameOffset, FrameOverhead)

	// Requests are dated up to a millisecond and a half back; wait, so that
	// those of the test are not older than the router's start, before which
	// the replay table refuses signed frames.
	time.Sleep(2 * time.Millisecond)

	return instance
}

type testInstance struct {
	VersionStub      string
	ConfigStub       *config.Config
	IdentityStub     *m.Address
	StateStub        *state.State
	TunDeviceStub    *tun.Device
	FrameBuilderStub *frame.Builder
	RoutingTableStub *m.RoutingTable
}

var _ instance = &testInstance{}

// Version returns the version.
func (stub *testInstance) Version() string {
	return stub.VersionStub
}

// Config returns the config.
func (stub *testInstance) Config() *config.Config {
	return stub.ConfigStub
}

// Identity returns the identity.
func (stub *testInstance) Identity() *m.Address {
	return stub.IdentityStub
}

// State returns the state manager.
func (stub *testInstance) State() *state.State {
	return stub.StateStub
}

// TunDevice returns the tun device.
func (stub *testInstance) TunDevice() *tun.Device {
	return stub.TunDeviceStub
}

// FrameBuilder returns the frame builder.
func (stub *testInstance) FrameBuilder() *frame.Builder {
	return stub.FrameBuilderStub
}

// RoutingTable returns the routing table.
func (stub *testInstance) RoutingTable() *m.RoutingTable {
	return stub.RoutingTableStub
}
