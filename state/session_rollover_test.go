package state

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/mycoria/mycoria/m"
)

// testFrameAD is the additional data of the test frames.
var testFrameAD = []byte("test frame header")

// newLegacySessionPair returns a client and a server session that completed a
// key exchange of the legacy suite, whose sessions roll their keys over.
func newLegacySessionPair(t *testing.T) (client, server *EncryptionSession) {
	t.Helper()

	client, server = NewEncryptionSession(), NewEncryptionSession()
	err := runKeyExchange(t, client, server, m.LegacySuite, nil)
	if err != nil {
		t.Fatal(err)
	}
	return client, server
}

// sealTestFrame seals testData as the next frame of s, as frames do: the
// sequence number and the ack are part of the nonce. It returns the sequence
// number, the nonce and the sealed data.
func sealTestFrame(t *testing.T, s *EncryptionSession, prio bool) (seqNum uint32, nonce, sealed []byte) {
	t.Helper()

	seqNum, ack, recvRate, c, err := s.Out(prio)
	if err != nil {
		t.Fatal(err)
	}
	nonce = make([]byte, chacha20poly1305.NonceSize)
	binary.BigEndian.PutUint32(nonce[0:4], seqNum)
	binary.BigEndian.PutUint32(nonce[4:8], ack)
	nonce[8] = recvRate
	if prio {
		nonce[9] = 1
	}
	sealed = c.Seal(nil, nonce, testData, testFrameAD)
	return seqNum, nonce, sealed
}

// sendTestFrame seals a frame on from and opens it on to.
func sendTestFrame(t *testing.T, from, to *EncryptionSession, prio bool) {
	t.Helper()

	seqNum, nonce, sealed := sealTestFrame(t, from, prio)
	err := to.Open(seqNum, prio, nonce, sealed, testFrameAD)
	if err != nil {
		t.Fatalf("open frame %#x (prio %v): %s", seqNum, prio, err)
	}
	if !bytes.Equal(sealed[:len(testData)], testData) {
		t.Fatalf("frame %#x (prio %v) opened to other data", seqNum, prio)
	}
}

// TestRolloverForgedFrame checks that a frame whose sequence number starts the
// next key period, but which does not authenticate, changes neither the key nor
// the sequence, so that a forged frame cannot desynchronize the keys of a
// session; and that the session keeps working afterwards.
func TestRolloverForgedFrame(t *testing.T) {
	t.Parallel()

	for _, prio := range []bool{false, true} {
		name := "regular"
		if prio {
			name = "prio"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client, server := newLegacySessionPair(t)
			sh, peerSH := server.reglSeqHandler, client.reglSeqHandler
			if prio {
				sh, peerSH = server.prioSeqHandler, client.prioSeqHandler
			}
			peerSH.outSeq.Store(rolloverUpperBound)
			sendTestFrame(t, client, server, prio)
			inKey := bytes.Clone(server.inKey)
			highest := sh.highest

			forged := make([]byte, len(testData)+chacha20poly1305.Overhead)
			_, _ = rand.Read(forged) // Never fails.
			err := server.Open(1, prio, make([]byte, chacha20poly1305.NonceSize), forged, testFrameAD)
			switch {
			case err == nil:
				t.Fatal("forged frame opened")
			case !bytes.Equal(server.inKey, inKey):
				t.Fatal("forged frame changed the key")
			case sh.highest != highest:
				t.Fatalf("forged frame changed the highest sequence number to %#x", sh.highest)
			}
			sendTestFrame(t, client, server, prio)
		})
	}
}

// TestRolloverOneDirection checks that a rollover of the key of one direction
// restarts that direction's sequences on both sides and leaves the other
// direction's alone: on the sender, the incoming priority sequence keeps its
// place; on the receiver, the outgoing priority sequence keeps counting, as
// its key stays and a sequence number that repeats under a key repeats a
// nonce. Frames keep opening in both directions.
func TestRolloverOneDirection(t *testing.T) {
	t.Parallel()

	client, server := newLegacySessionPair(t)
	client.prioSeqHandler.outSeq.Store(0x1000)
	server.prioSeqHandler.outSeq.Store(0x1000)
	sendTestFrame(t, server, client, true)
	sendTestFrame(t, client, server, true)
	clientOutKey := bytes.Clone(client.outKey)
	clientInKey := bytes.Clone(client.inKey)

	// Roll the client's outgoing key over.
	client.reglSeqHandler.outSeq.Store(0xFFFF_FFFF - 5)
	for range 10 {
		sendTestFrame(t, client, server, false)
	}
	wantKey, _, err := rolloverKey(clientOutKey)
	if err != nil {
		t.Fatal(err)
	}
	switch {
	case !bytes.Equal(client.outKey, wantKey):
		t.Fatal("client's out key did not roll over")
	case !bytes.Equal(server.inKey, wantKey):
		t.Fatal("server's in key did not roll over")
	case !bytes.Equal(client.inKey, clientInKey):
		t.Fatal("client's in key changed")
	case server.reglSeqHandler.highest != 5:
		t.Fatalf("server's regular sequence is at %#x, want 5", server.reglSeqHandler.highest)
	case client.prioSeqHandler.outSeq.Load() != 0:
		t.Fatalf("client's outgoing priority sequence is at %#x, want 0", client.prioSeqHandler.outSeq.Load())
	case client.prioSeqHandler.highest != 0x1001:
		t.Fatalf("client's incoming priority sequence is at %#x, want 0x1001", client.prioSeqHandler.highest)
	case server.prioSeqHandler.outSeq.Load() != 0x1001:
		t.Fatalf("server's outgoing priority sequence is at %#x, want 0x1001", server.prioSeqHandler.outSeq.Load())
	case server.prioSeqHandler.highest != 0:
		t.Fatalf("server's incoming priority sequence is at %#x, want 0", server.prioSeqHandler.highest)
	}

	// Both directions keep working, for both sequences.
	sendTestFrame(t, server, client, true)
	sendTestFrame(t, server, client, false)
	sendTestFrame(t, client, server, true)
	sendTestFrame(t, client, server, false)
}

// TestRolloverBothDirections checks that both directions of a session roll
// their keys over in turn, and that frames keep opening.
func TestRolloverBothDirections(t *testing.T) {
	t.Parallel()

	client, server := newLegacySessionPair(t)
	client.reglSeqHandler.outSeq.Store(0xFFFF_FFFF - 5)
	server.reglSeqHandler.outSeq.Store(0xFFFF_FFFF - 3)
	clientOutKey := bytes.Clone(client.outKey)
	serverOutKey := bytes.Clone(server.outKey)
	for range 10 {
		sendTestFrame(t, client, server, false)
		sendTestFrame(t, server, client, false)
		sendTestFrame(t, client, server, true)
		sendTestFrame(t, server, client, true)
	}
	if bytes.Equal(client.outKey, clientOutKey) || bytes.Equal(server.outKey, serverOutKey) {
		t.Fatal("keys did not roll over")
	}
	checkSessionKeys(t, client, server)
}

// TestRolloverKeyDerivation pins the derivation of the next key of a key
// period, from a fixed key, as routers from before suites derive it: BLAKE3's
// key derivation of the key under "mycoria key exch - key rollover ". A change
// would break the encryption with them after 2³² frames.
func TestRolloverKeyDerivation(t *testing.T) {
	t.Parallel()

	const (
		want1 = "8643d0b4614cf8b594dda9f12bb57fdaad723a2dd7c3d59038b904bc32d5a3e4"
		want2 = "bd391b375449c1b374811ff8eb42a60935019d120cbffef7fc50f6f7a706ac39"
	)
	key1, _, err := rolloverKey(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	key2, _, err := rolloverKey(key1)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(key1); got != want1 {
		t.Errorf("first key %s, want %s", got, want1)
	}
	if got := hex.EncodeToString(key2); got != want2 {
		t.Errorf("second key %s, want %s", got, want2)
	}
}
