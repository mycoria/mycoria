package state

import (
	"testing"

	"github.com/mycoria/mycoria/m"
)

// FuzzKeyExchange feeds the key exchange of a session the exchange keys that
// another router sends: an offer, which a server completes, and a server's
// reply, which a client completes. Whatever their suite names and keys are,
// completing fails or succeeds, but never panics, so that no hello or peering
// message can stop a router's handlers; that a completed exchange leaves the
// session set up, and a failed one leaves the new session without keys; and
// that a server replies with an exchange key for the suite that was offered.
func FuzzKeyExchange(f *testing.F) {
	for _, suite := range m.DefaultEncryptionSuites() {
		client, server := newSessionPair()
		offers, err := client.InitKeyClientStart([]string{suite})
		if err != nil {
			f.Fatal(err)
		}
		reply, replyType, err := server.InitKeyServer(offers, m.DefaultEncryptionSuites())
		if err != nil {
			f.Fatal(err)
		}
		f.Add(suite, offers[0].Key, replyType, reply)
		f.Add(suite, offers[0].Key[:len(offers[0].Key)-1], replyType, reply[1:])
	}
	f.Add("", []byte(nil), "", []byte(nil))
	f.Add("unknown", []byte("kx"), "unknown", []byte("kx"))

	f.Fuzz(func(t *testing.T, offerType string, offerKey []byte, replyType string, replyKey []byte) {
		server := sessionOfB()
		serverReply, serverReplyType, err := server.InitKeyServer([]KeyShare{{Type: offerType, Key: offerKey}}, m.DefaultEncryptionSuites())
		switch {
		case err != nil && server.IsSetUp():
			t.Fatalf("server failed a %q key exchange and has keys: %v", offerType, err)
		case err == nil && !server.IsSetUp():
			t.Fatalf("server completed a %q key exchange and has no keys", offerType)
		case err == nil && (len(serverReply) == 0 || serverReplyType != offerType):
			t.Fatalf("server completed a %q key exchange with a %d-byte reply of %q",
				offerType, len(serverReply), serverReplyType)
		}

		client := sessionOfA()
		_, err = client.InitKeyClientStart(m.DefaultEncryptionSuites())
		if err != nil {
			t.Fatal(err)
		}
		err = client.InitKeyClientComplete(replyKey, replyType)
		switch {
		case err != nil && client.IsSetUp():
			t.Fatalf("client failed a %q key exchange and has keys: %v", replyType, err)
		case err == nil && !client.IsSetUp():
			t.Fatalf("client completed a %q key exchange and has no keys", replyType)
		}
	})
}
