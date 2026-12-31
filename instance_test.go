package mycoria

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mycoria/mycoria/api/httpapi"
	"github.com/mycoria/mycoria/config"
	configstorage "github.com/mycoria/mycoria/config/storage"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/testutil"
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

// TestNewDashboardKey checks that a router with a state directory keeps the key
// of the dashboard's login there, where `mycoria dashboard` reads it, and uses it,
// as its codes would not work otherwise; and that it starts without one: for a library user without a state directory, and
// where the file cannot be written, as the router works without the dashboard.
func TestNewDashboardKey(t *testing.T) {
	t.Parallel()

	identity, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name    string
		noState bool
		blocked bool  // Whether a directory takes the key file's place.
		login   *bool // As system.dashboard_login.
		hasKey  bool
		hasCode bool
	}{
		{name: "state directory", hasKey: true, hasCode: true},
		{name: "no state directory", noState: true, hasCode: true},
		{name: "key not writable", blocked: true, hasCode: true},
		{name: "login turned off", login: new(false)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			store := config.Store{System: config.System{
				DisableTun: true, APIListen: "127.0.0.1:0", DashboardLogin: tt.login,
			}}
			if !tt.noState {
				store.System.StatePath = filepath.Join(dir, "state.json")
			}
			if tt.blocked {
				err := os.MkdirAll(filepath.Join(dir, "dashboard-key", "x"), 0o700)
				if err != nil {
					t.Fatal(err)
				}
			}
			instance, err := New("test", config.MakeTestConfig(store), identity)
			if err != nil {
				t.Fatal(err)
			}

			key, err := configstorage.ReadDashboardKey(dir)
			if (err == nil) != tt.hasKey {
				t.Fatalf("reading the key gave the error %v, want a key: %v", err, tt.hasKey)
			}
			if tt.hasKey {
				login, err := httpapi.NewLogin(key)
				if err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequest(http.MethodGet, "http://myserver/info", nil)
				err = login.Authorize(req)
				if err != nil {
					t.Fatal(err)
				}
				rec := httptest.NewRecorder()
				instance.API().ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Errorf("a login with the key in the file got status %d", rec.Code)
				}
			}
			link, err := instance.API().LoginURL(httpapi.URL(instance.Config(), identity.IP))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(link, "code=") != tt.hasCode {
				t.Errorf("got the link %s, want one with a code: %v", link, tt.hasCode)
			}
		})
	}
}

// TestNewDashboardForOthers checks that a router opens its dashboard to other
// routers only if system.dashboard_for names some, also without a tun device, and
// serves it to them there; and that this opens no port of the host, through which others could get in who the
// setting does not name.
func TestNewDashboardForOthers(t *testing.T) {
	t.Parallel()

	identity, _, err := m.GeneratePrivacyAddress(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	portOpen := func() bool {
		dialer := net.Dialer{Timeout: time.Second}
		conn, err := dialer.DialContext(t.Context(), "tcp", net.JoinHostPort("localhost", strconv.Itoa(config.RemoteDashboardPort)))
		if err == nil {
			_ = conn.Close() // Only a probe.
		}
		return err == nil
	}
	usedByOther := portOpen()
	for _, names := range [][]string{nil, {}, {"fd1f::1"}} {
		instance, err := New("test", config.MakeTestConfig(config.Store{
			System: config.System{DisableTun: true, DashboardFor: names},
		}), identity)
		if err != nil {
			t.Fatal(err)
		}
		open := len(names) > 0
		if (instance.DashboardStack() != nil) != open || (instance.API() != nil) != open {
			t.Errorf("dashboard for %v: got a stack %v and an API %v, want both: %v",
				names, instance.DashboardStack() != nil, instance.API() != nil, open)
		}
		if !open {
			continue
		}
		err = instance.API().Start()
		if err != nil {
			t.Fatal(err)
		}
		// The page that starts a visit, which only the server for them gives.
		client := testutil.HTTPClient(t, netip.MustParseAddr("fd1f::1"), instance.Config().TunMTU(),
			netip.AddrPortFrom(identity.IP, config.RemoteDashboardPort),
			instance.DashboardStack().SubmitPacket, instance.DashboardStack().ReadPacket)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, httpapi.RemoteURL(identity.IP), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Accept", "text/html")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("another router cannot open the dashboard: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("another router got status %d for the dashboard", resp.StatusCode)
		}
		if portOpen() && !usedByOther {
			t.Error("the host has the port open")
		}
		err = instance.API().Stop()
		if err != nil {
			t.Error(err)
		}
	}
}
