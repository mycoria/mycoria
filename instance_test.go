package mycoria

import (
	"errors"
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
	"github.com/mycoria/mycoria/storage"
	"github.com/mycoria/mycoria/testutil"
)

// onWindows is whether the test runs on Windows, which has no Unix file modes.
const onWindows = runtime.GOOS == "windows"

// TestNewHints checks that a state file that does not load and an API
// address that does not listen stop the start with a hint: a broken state
// file, which the router must not replace with an empty state, as that of an
// older release holds the domain mappings; a broken file with what the user
// saved, which the router must not replace either; one that the router may not
// read, which gets the access hint and not the one to move it away, as that loses
// what it holds; domain mappings that the
// router cannot move to that file; a state file that the router may not read,
// here as its mode denies its owner access, which gets the access hint, also
// for that case and for Windows; one that it may read but not write back, which
// gets the hint to make it writable, also on Windows, rather than the hint to
// move it away or to run the router as its owner, and so does one in a directory
// where the router may create no files, which names the directory of the file
// that a symbolic link points to; and an API address in use.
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
		saved     string // The content of saved.json; none if empty.
		noAccess  bool   // Whether the router may not read the state file.
		noSaved   bool   // Whether the router may not read saved.json.
		readOnly  bool   // Whether the router may read but not write it.
		closedDir bool   // Whether the router may create no files next to it.
		linked    bool   // Whether the state file is a link into the directory disk.
		apiListen string
		hint      string
	}{
		{name: "broken state", state: "{", hint: "or move it away to start with an empty state, which loses the domain mappings in it if an older release wrote it"},
		{name: "broken saved file", state: "{}", saved: "{", hint: "saved.json, or move it away to start without what you saved in the dashboard"},
		{name: "unreadable saved file", state: "{}", saved: "{}", noSaved: true, hint: "and give that user access with chmod u+r on it"},
		{name: "unreadable state", state: "{}", noAccess: true, hint: "and give that user access with chmod u+rw on it, and let that user search the directories that hold it; " +
			"on Windows, give that user access in its security settings and clear its read-only attribute"},
		{name: "read-only state", state: "{}", readOnly: true, hint: "when it starts and stops: make it writable for the user who runs the router, such as with chmod u+w or chown, " +
			"or on Windows by clearing its read-only attribute or giving that user write access in its security settings"},
		{
			name: "mappings to move, closed directory", closedDir: true, hint: "let the user who runs the router create files in ",
			state: `{"mappings": {"a.myco": {"Domain": "a.myco", "Router": "fd00::1", "Created": "2026-01-02T03:04:05Z"}}}`,
		},
		{name: "closed directory", state: "{}", closedDir: true, hint: "let that user create files in "},
		{name: "closed directory of a linked file", state: "{}", closedDir: true, linked: true, hint: "disk, and if the file is mounted by itself"},
		{name: "API address in use", apiListen: busy.Addr().String(), hint: "set system.api_listen to a free port"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			store := config.Store{System: config.System{DisableTun: true, APIListen: tt.apiListen}}
			if tt.state != "" {
				dir := t.TempDir()
				store.System.StatePath = filepath.Join(dir, "state.json")
				file := store.System.StatePath
				if tt.linked {
					file = filepath.Join(dir, "disk", "state.json")
					err := errors.Join(os.Mkdir(filepath.Dir(file), 0o700), os.Symlink(file, store.System.StatePath))
					if err != nil {
						t.Skipf("cannot create a symbolic link here: %v", err) // Windows needs a privilege for it.
					}
				}
				err := os.WriteFile(file, []byte(tt.state), 0o600)
				if err != nil {
					t.Fatal(err)
				}
			}
			if tt.saved != "" {
				err := os.WriteFile(filepath.Join(filepath.Dir(store.System.StatePath), storage.SavedFileName), []byte(tt.saved), 0o600)
				if err != nil {
					t.Fatal(err)
				}
			}
			if tt.noAccess || tt.noSaved || tt.readOnly {
				if onWindows {
					t.Skip("no Unix file modes")
				}
				mode, file := os.FileMode(0o000), store.System.StatePath
				if tt.readOnly {
					mode = 0o400
				}
				if tt.noSaved {
					file = filepath.Join(filepath.Dir(file), storage.SavedFileName)
				}
				err := os.Chmod(file, mode)
				if err != nil {
					t.Fatal(err)
				}
				f, err := os.OpenFile(file, os.O_RDWR, 0)
				if err == nil {
					_ = f.Close() // Only a probe.
					t.Skip("the file opens here, as for root")
				}
			}

			if tt.closedDir {
				if onWindows {
					t.Skip("no Unix file modes")
				}
				dir := filepath.Dir(store.System.StatePath)
				if tt.linked {
					dir = filepath.Join(dir, "disk")
				}
				err := os.Chmod(dir, 0o500) //nolint:gosec // A directory, which needs x.
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					_ = os.Chmod(dir, 0o700) //nolint:gosec // A directory; the test's cleanup removes it.
				})
				f, err := os.CreateTemp(dir, "")
				if err == nil {
					_ = f.Close() // Only a probe.
					t.Skip("a read-only directory takes files here, as for root")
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
