package mycoria

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
)

// TestNewHints checks that a state file that does not load and an API
// address that does not listen stop the start with a hint: a broken state
// file, which the router must not replace with an empty state, as it holds
// the domain mappings; one that the router may not read, here as its mode
// denies its owner access, which gets the access hint, also for that case
// and for Windows; one that it may read but not write back, which gets the
// hint to make it writable, also on Windows, rather than the hint to move it
// away or to run the router as its owner; and an API address in use.
func TestNewHints(t *testing.T) {
	t.Parallel()

	identity, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// Closes after the parallel subtests, unlike a deferred call.
	t.Cleanup(func() {
		_ = busy.Close() // Only listens.
	})

	for _, tt := range []struct {
		name      string
		state     string // The state file's content; none if empty.
		noAccess  bool   // Whether the router may not read the state file.
		readOnly  bool   // Whether the router may read but not write it.
		apiListen string
		hint      string
	}{
		{name: "broken state", state: "{", hint: "or move it away to start with an empty state, which loses the domain mappings"},
		{name: "unreadable state", state: "{}", noAccess: true, hint: "and give that user access with chmod u+rw on it, and let that user search the directories that hold it; " +
			"on Windows, give that user access in its security settings and clear its read-only attribute"},
		{name: "read-only state", state: "{}", readOnly: true, hint: "back when it stops: make it writable for the user who runs the router, such as with chmod u+w or chown, " +
			"or on Windows by clearing its read-only attribute or giving that user write access in its security settings"},
		{name: "API address in use", apiListen: busy.Addr().String(), hint: "set system.apiListen to a free port"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			store := config.Store{System: config.System{DisableTun: true, APIListen: tt.apiListen}}
			if tt.state != "" {
				store.System.StatePath = filepath.Join(t.TempDir(), "state.json")
				err := os.WriteFile(store.System.StatePath, []byte(tt.state), 0o600)
				if err != nil {
					t.Fatal(err)
				}
			}
			if tt.noAccess || tt.readOnly {
				if runtime.GOOS == "windows" {
					t.Skip("no Unix file modes")
				}
				mode := os.FileMode(0o000)
				if tt.readOnly {
					mode = 0o400
				}
				err := os.Chmod(store.System.StatePath, mode)
				if err != nil {
					t.Fatal(err)
				}
				f, err := os.OpenFile(store.System.StatePath, os.O_RDWR, 0)
				if err == nil {
					_ = f.Close() // Only a probe.
					t.Skip("the file opens here, as for root")
				}
			}

			_, err := New("test", config.MakeTestConfig(store), identity)
			if err == nil || !strings.Contains(err.Error(), tt.hint) {
				t.Fatalf("got error %v, want one with %q", err, tt.hint)
			}
		})
	}
}
