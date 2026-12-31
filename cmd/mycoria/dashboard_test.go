package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mycoria/mycoria/api/httpapi"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/config/storage"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/state"
)

const (
	// testPage is a page of the dashboard.
	testPage = "table"
	// testAPIListen is an address for system.api_listen, on which nothing
	// listens.
	testAPIListen = "127.0.0.1:8080"
	// testDefaultLine is the line with the dashboard's default address.
	testDefaultLine = "http://[fd00::b909]\n"
	// testRemoteLine is the line with the address of the test router's dashboard
	// for other routers.
	testRemoteLine = "http://[fd1f::909]:909\n"
	// testRemoteLogin starts the link that logs in there.
	testRemoteLogin = "http://[fd1f::909]:909/login?code="
	// testOtherIP is the address of a router in system.dashboard_for.
	testOtherIP = "fd1f::1"
	// testOnlyHere is part of the hint that no other device can open the dashboard.
	testOnlyHere = "only on this device"
)

// testRouterIP is the address of the test router.
var testRouterIP = netip.MustParseAddr("fd1f::909")

// apiInstance is the instance of an API that only has a config.
type apiInstance struct {
	config *config.Config
}

func (i *apiInstance) Version() string        { return "test" }
func (i *apiInstance) Config() *config.Config { return i.config }
func (i *apiInstance) Identity() *m.Address {
	return &m.Address{IP: testRouterIP}
}
func (i *apiInstance) State() *state.State { return nil }

// openConfig returns the config of a router that sets an address to listen on
// and turns the login off.
func openConfig(listen string) *config.Config {
	return config.MakeTestConfig(config.Store{System: config.System{APIListen: listen, DashboardLogin: new(false)}})
}

// loginConfig returns the config of a router whose dashboard needs a login.
func loginConfig() *config.Config {
	return config.MakeTestConfig(config.Store{System: config.System{DashboardLogin: new(true)}})
}

// testDashboard returns the paths of a router whose dashboard needs a login, and
// its API, which uses the key in its state directory. It holds the lock on that
// directory until the test ends, as a router that runs.
func testDashboard(t *testing.T) (paths, *httpapi.API) {
	t.Helper()

	p := paths{stateDir: t.TempDir()}
	lock, err := lockState(p.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lock.Close() })
	key, err := storage.DashboardKey(p.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	api, err := httpapi.New(&apiInstance{config: loginConfig()}, nil, key)
	if err != nil {
		t.Fatal(err)
	}
	return p, api
}

// TestDashboardLogin checks that `mycoria dashboard` prints a link and a code
// that log in to the router whose state directory it reads, and with --code or
// --url nothing else, as a script takes the output as it is.
func TestDashboardLogin(t *testing.T) {
	t.Parallel()

	p, api := testDashboard(t)
	c := loginConfig()
	login, err := loadLogin(c, p)
	if err != nil {
		t.Fatal(err)
	}
	const link = "http://[fd00::b909]/login?code="

	for _, tt := range []struct {
		name              string
		codeOnly, urlOnly bool
		code              func(out string) string
	}{
		{name: "code", codeOnly: true, code: func(out string) string { return strings.TrimSuffix(out, "\n") }},
		{name: "url", urlOnly: true, code: func(out string) string {
			return strings.TrimSuffix(strings.TrimPrefix(out, link), "\n")
		}},
		{name: "link and code", code: func(out string) string {
			_, rest, _ := strings.Cut(out, link)
			code, rest, _ := strings.Cut(rest, "\n")
			if !strings.Contains(rest, "\n"+code+"\n") {
				t.Errorf("code %s not on a line of its own in %q", code, out)
			}
			return code
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			out := new(bytes.Buffer)
			err := printLogin(out, c, testRouterIP, login, tt.codeOnly, tt.urlOnly)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost:8080/login?code="+tt.code(out.String()), nil))
			if rec.Code != http.StatusSeeOther || len(rec.Result().Cookies()) != 1 {
				t.Errorf("no login with the output %q: status %d", out, rec.Code)
			}
		})
	}
}

// TestDashboardWithoutLogin checks what `mycoria dashboard` does without a
// login: it prints the URL if the dashboard needs none, but no empty code that a
// script would use; and it says what to do if there is no dashboard or no key. It
// makes no login while the router is stopped, as another user's program could listen
// at the address of the dashboard and get it.
func TestDashboardWithoutLogin(t *testing.T) {
	t.Parallel()

	off := config.MakeTestConfig(config.Store{})
	login, err := loadLogin(off, paths{stateDir: t.TempDir()})
	if err != nil || login != nil {
		t.Fatalf("no login needed, but got %v and error %v", login, err)
	}
	out := new(bytes.Buffer)
	err = printLogin(out, off, netip.Addr{}, nil, false, true)
	if err != nil || out.String() != testDefaultLine {
		t.Errorf("printed %q with error %v, want the URL of the dashboard", out, err)
	}
	out.Reset()
	err = printLogin(out, off, netip.Addr{}, nil, false, false)
	if err != nil || !strings.HasPrefix(out.String(), testDefaultLine) || !strings.Contains(out.String(), "system.dashboard_login") {
		t.Errorf("printed %q with error %v, want the URL and how to open it from elsewhere", out, err)
	}
	out.Reset()
	err = printLogin(out, openConfig(testAPIListen), netip.Addr{}, nil, false, false)
	if err != nil || !strings.HasPrefix(out.String(), "http://"+testAPIListen+"\n") || !strings.Contains(out.String(), "Everyone who can reach") {
		t.Errorf("printed %q with error %v, want the URL and who can use it", out, err)
	}
	out.Reset()
	err = printLogin(out, off, netip.Addr{}, nil, true, false)
	if err == nil || out.Len() != 0 {
		t.Errorf("printed the code %q with error %v, want only an error", out, err)
	}

	broken := t.TempDir()
	err = os.WriteFile(filepath.Join(broken, "dashboard-key"), []byte("x"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	stopped := t.TempDir()
	lock, err := lockState(stopped)
	if err != nil {
		t.Fatal(err)
	}
	_, err = storage.DashboardKey(stopped)
	err = errors.Join(err, lock.Close())
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name     string
		system   config.System
		stateDir string
		hint     string
	}{
		{"no dashboard", config.System{DisableTun: true}, t.TempDir(), "set system.api_listen"},
		{"no dashboard, but it could be for others", config.System{DisableTun: true}, t.TempDir(), "system.dashboard_for"},
		{"no key", config.System{DashboardLogin: new(true)}, t.TempDir(), "start the router first, or restart it"},
		{"broken key", config.System{DashboardLogin: new(true)}, broken, "restart the router"},
		{"router stopped", config.System{DashboardLogin: new(true)}, stopped, "no router runs"},
	} {
		_, err := loadLogin(config.MakeTestConfig(config.Store{System: tt.system}), paths{stateDir: tt.stateDir})
		if err == nil || !strings.Contains(err.Error(), tt.hint) {
			t.Errorf("%s: got error %v, want one with %q", tt.name, err, tt.hint)
		}
	}
}

// TestDashboardPage checks that `mycoria dashboard <page>` prints the page of
// the router without what could control the terminal, as pages hold text from
// other routers; and that it fails for a page that does not exist and with the
// key of another router, instead of printing the login page.
func TestDashboardPage(t *testing.T) {
	t.Parallel()

	p, api := testDashboard(t)
	api.HandleFunc("/"+testPage, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != "text/plain" {
			t.Errorf("asked for %q, want text", r.Header.Get("Accept"))
		}
		_, _ = w.Write([]byte("Routing Table\n\n  a \x1b[2Jb\n"))
	})
	server := httptest.NewServer(api)
	defer server.Close()
	c := loginConfig()
	login, err := loadLogin(c, p)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := testDashboard(t)
	otherLogin, err := loadLogin(c, other)
	if err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name  string
		page  string
		login *httpapi.Login
		want  string
		hint  string // Of the error; empty if it succeeds.
	}{
		{name: "page", page: testPage, login: login, want: "Routing Table\n\n  a  [2Jb\n"},
		{name: "path", page: "/" + testPage, login: login, want: "Routing Table\n\n  a  [2Jb\n"},
		{name: "unknown page", page: "x", login: login, hint: "use overview"},
		{name: "another router's key", page: testPage, login: otherLogin, hint: "refused the login"},
		{name: "no login", page: testPage, hint: "asks for a login"},
	} {
		out := new(bytes.Buffer)
		err := printPage(t.Context(), out, server.URL, tt.page, tt.login)
		if out.String() != tt.want {
			t.Errorf("%s: printed %q, want %q", tt.name, out, tt.want)
		}
		if (tt.hint == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tt.hint)) {
			t.Errorf("%s: got error %v, want one with %q", tt.name, err, tt.hint)
		}
	}
}

// TestDashboardPageOfAnother checks that `mycoria dashboard <page>` fails for what
// another program answers at the address of the dashboard, as while the router does
// not run: an endless page must not fill the memory, and a status with a text of
// its own must not control the terminal. It also checks that the client uses no
// proxy, which would get the login.
func TestDashboardPageOfAnother(t *testing.T) {
	t.Parallel()

	transport, ok := newDashboardClient().Transport.(*http.Transport)
	if !ok || transport.Proxy != nil {
		t.Error("the client can use a proxy")
	}

	for _, tt := range []struct {
		name   string
		answer func(w io.Writer)
		hint   string
	}{
		{"endless page", func(w io.Writer) {
			_, err := io.WriteString(w, "HTTP/1.1 200 OK\r\n\r\n")
			for err == nil {
				_, err = w.Write(make([]byte, 1<<20)) // Fails when the client hangs up.
			}
		}, "has more than"},
		{"status with an escape sequence", func(w io.Writer) {
			_, _ = io.WriteString(w, "HTTP/1.1 500 a\x1b[2Jb\r\nContent-Length: 0\r\n\r\n")
		}, "500 a [2Jb"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				conn, _, err := http.NewResponseController(w).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				tt.answer(conn)
				_ = conn.Close()
			}))
			defer server.Close()

			out := new(bytes.Buffer)
			err := printPage(t.Context(), out, server.URL, testPage, nil)
			if err == nil || !strings.Contains(err.Error(), tt.hint) || out.Len() > 0 {
				t.Errorf("printed %d bytes with error %v, want none and an error with %q", out.Len(), err, tt.hint)
			}
		})
	}
}

// TestDashboardPageWithoutLogin checks that `mycoria dashboard <page>` prints a
// page of a router whose dashboard needs no login, which lets in only browsers
// and programs that say that they are one.
func TestDashboardPageWithoutLogin(t *testing.T) {
	t.Parallel()

	api, err := httpapi.New(&apiInstance{config: config.MakeTestConfig(config.Store{})}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	api.HandleFunc("/"+testPage, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("Routing Table\n")) })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Host = "[fd00::b909]" // As at the router's own address.
		api.ServeHTTP(w, r)
	}))
	defer server.Close()

	out := new(bytes.Buffer)
	err = printPage(t.Context(), out, server.URL, testPage, nil)
	if err != nil || out.String() != "Routing Table\n" {
		t.Errorf("printed %q with error %v, want the page", out, err)
	}

	// At an address that the config sets, with the login turned off.
	server = httptest.NewUnstartedServer(nil)
	c := openConfig(server.Listener.Addr().String())
	api, err = httpapi.New(&apiInstance{config: c}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	api.HandleFunc("/"+testPage, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("Routing Table\n")) })
	server.Config.Handler = api
	server.Start()
	defer server.Close()
	login, err := loadLogin(c, paths{stateDir: t.TempDir()})
	if err != nil || login != nil {
		t.Fatalf("no login needed, but got %v and error %v", login, err)
	}
	out.Reset()
	err = printPage(t.Context(), out, httpapi.URL(c, netip.Addr{}), testPage, login)
	if err != nil || out.String() != "Routing Table\n" {
		t.Errorf("printed %q with error %v, want the page", out, err)
	}
}

// TestDashboardConfig checks that `mycoria dashboard` does without the config
// only where the user cannot know better: if another user keeps it closed, or if
// there is none in the default place. A config that does not load and a flag
// that names none are mistakes to report, and a script gets every error, or it
// would take a URL without a code for one that logs in.
func TestDashboardConfig(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	broken := filepath.Join(dir, "broken.yaml")
	err := os.WriteFile(broken, []byte("x: ["), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	closed := filepath.Join(dir, "closed")
	err = os.Mkdir(closed, 0)
	if err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing.yaml")

	for _, tt := range []struct {
		name          string
		file          string
		flags, script bool
		ok            bool
	}{
		{name: "none in the default place", file: missing, ok: true},
		{name: "none in the default place, script", file: missing, script: true},
		{name: "none where a flag says", file: missing, flags: true},
		{name: "broken", file: broken},
		{name: "closed", file: filepath.Join(closed, "config.yaml"), flags: true, ok: true},
		{name: "closed, script", file: filepath.Join(closed, "config.yaml"), flags: true, script: true},
	} {
		if strings.HasPrefix(tt.name, "closed") && (os.Geteuid() == 0 || onWindows) {
			continue // Root may read every file, and Windows has no such modes.
		}
		c, known, err := dashboardConfig(paths{configDir: dir, configFile: tt.file}, tt.flags, tt.script)
		if (err == nil) != tt.ok || (c != nil) != tt.ok || known {
			t.Errorf("%s: got config %v, known %v and error %v, want a config: %v, and an unknown one", tt.name, c != nil, known, err, tt.ok)
		}
	}

	valid := filepath.Join(dir, "valid.yaml")
	err = os.WriteFile(valid, []byte("router:\n  listen: [\"tcp:47369\"]\nsystem:\n  dashboard_login: true\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	c, known, err := dashboardConfig(paths{configDir: dir, configFile: valid}, false, false)
	if err != nil || !known || !c.DashboardNeedsLogin() {
		t.Errorf("config of the router: known %v and error %v, want its settings", known, err)
	}
}

// TestDashboardUnknownConfig checks that `mycoria dashboard` claims nothing
// about the settings of a router whose config it could not read: it may listen
// elsewhere, ask for a login already, or be open to others.
func TestDashboardUnknownConfig(t *testing.T) {
	t.Parallel()

	out := new(bytes.Buffer)
	err := printDefault(out, "/home/user/.mycoria/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{testDefaultLine, "default address", "/home/user/.mycoria/config.yaml", "as root", "--dir"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("printed %q without %q", out, want)
		}
	}
	for _, claim := range []string{testOnlyHere, "set system.", "code"} {
		if strings.Contains(out.String(), claim) {
			t.Errorf("printed %q, which claims %q", out, claim)
		}
	}
}

// TestDashboardForeignConfig checks what the command says about a config that
// holds the router's key and belongs to another user, also to a script: to run
// it as the user who runs the router, before the change of the owner, which
// would lock that user's router out.
func TestDashboardForeignConfig(t *testing.T) {
	t.Parallel()

	const file = "/home/user/.mycoria/config.yaml"
	loadErr := fmt.Errorf("failed to load config: %w: chown it", storage.ErrForeignKeyFile)
	for _, script := range []bool{false, true} {
		c, err := unknownConfig(file, true, script, loadErr)
		if c != nil || err == nil {
			t.Fatalf("script %v: got config %v and error %v, want only an error", script, c != nil, err)
		}
		asUser := strings.Index(err.Error(), "if that user runs the router, run this command as them")
		asRoot := strings.Index(err.Error(), "if root runs it, change the file's owner")
		if !strings.Contains(err.Error(), file) || asUser < 0 || asRoot < asUser {
			t.Errorf("script %v: got error %q, want the file, and what to do if its owner or root runs the router", script, err)
		}
	}
}

// TestDashboardDefaultPageError checks that the command says that it only
// guessed the address if nothing answers there, or the user would take a router
// that listens elsewhere for one that does not run; and that it does not send a
// user who mistyped a page to root.
func TestDashboardDefaultPageError(t *testing.T) {
	t.Parallel()

	const file = "/home/user/.mycoria/config.yaml"
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	const nobody = "http://127.0.0.1:0" // Nothing can listen on port 0.

	for _, tt := range []struct {
		name, url, page string
		known           bool
		guess           bool
	}{
		{name: "no answer", url: nobody, page: testPage, guess: true},
		{name: "no answer, known config", url: nobody, page: testPage, known: true},
		{name: "unknown page", url: server.URL, page: "tables"},
		{name: "no page", url: server.URL, page: "%zz"},
	} {
		pageErr := printPage(t.Context(), io.Discard, tt.url, tt.page, nil)
		if pageErr == nil {
			t.Fatalf("%s: got no error", tt.name)
		}
		err := defaultPageError(pageErr, tt.known, file)
		if !errors.Is(err, pageErr) {
			t.Errorf("%s: got error %q, which hides %q", tt.name, err, pageErr)
		}
		guess := strings.Contains(err.Error(), "default address") && strings.Contains(err.Error(), file)
		if guess != tt.guess || strings.Contains(err.Error(), "as root") != tt.guess {
			t.Errorf("%s: got error %q, want the hint that the address was a guess: %v", tt.name, err, tt.guess)
		}
	}
	err := defaultPageError(nil, false, file)
	if err != nil {
		t.Errorf("got error %v for a page that printed", err)
	}
}

// TestAnnounceDashboard checks that the router tells how to open the dashboard,
// and gives a link that logs in only to a terminal: others may read where else
// its output goes, such as a log.
func TestAnnounceDashboard(t *testing.T) {
	t.Parallel()

	_, loginAPI := testDashboard(t)
	open := config.MakeTestConfig(config.Store{})
	openAPI, err := httpapi.New(&apiInstance{config: open}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	listening := openConfig(testAPIListen)
	listeningAPI, err := httpapi.New(&apiInstance{config: listening}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Other routers open the dashboard too, or they alone.
	shared := config.MakeTestConfig(config.Store{System: config.System{DashboardFor: []string{testOtherIP}}})
	sharedAPI, err := httpapi.New(&apiInstance{config: shared}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	sharedLogin := config.MakeTestConfig(config.Store{System: config.System{DashboardFor: []string{testOtherIP}, DashboardLogin: new(true)}})
	sharedLoginAPI, err := httpapi.New(&apiInstance{config: sharedLogin}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	remote := config.MakeTestConfig(config.Store{System: config.System{DisableTun: true, DashboardFor: []string{testOtherIP}}})
	remoteAPI, err := httpapi.New(&apiInstance{config: remote}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name     string
		config   *config.Config
		api      *httpapi.API
		terminal bool
		out, log string // What they contain; nothing at all if empty.
	}{
		{"login, terminal", loginConfig(), loginAPI, true, "http://[fd00::b909]/login?code=", ""},
		{"login, log", loginConfig(), loginAPI, false, "", "run `mycoria dashboard`"},
		{"no login, terminal", open, openAPI, true, testDefaultLine, ""},
		{"no login, log", open, openAPI, false, "", "http://[fd00::b909]"},
		{"login turned off, terminal", listening, listeningAPI, true, "http://" + testAPIListen + "\nEveryone who can reach", ""},
		{"login turned off, log", listening, listeningAPI, false, "", "Everyone who can reach"},
		{"for other routers too, terminal", shared, sharedAPI, true, testDefaultLine + "The routers in system.dashboard_for open it at " + testRemoteLine, ""},
		{"for other routers too, log", shared, sharedAPI, false, "", "http://[fd1f::909]:909"},
		{"for other routers too, login, terminal", sharedLogin, sharedLoginAPI, true, "open it at " + testRemoteLogin, ""},
		{"for other routers only, terminal", remote, remoteAPI, true, testRemoteLine + "Only the routers in system.dashboard_for", ""},
		{"for other routers only, log", remote, remoteAPI, false, "", "http://[fd1f::909]:909"},
		{"no dashboard", open, nil, true, "", ""},
	} {
		out, log := new(bytes.Buffer), new(bytes.Buffer)
		announceDashboard(out, slog.New(slog.NewTextHandler(log, nil)), tt.config, testRouterIP, tt.api, tt.terminal)
		if !strings.Contains(out.String(), tt.out) || (tt.out == "") != (out.Len() == 0) {
			t.Errorf("%s: printed %q, want %q", tt.name, out, tt.out)
		}
		if !strings.Contains(log.String(), tt.log) || (tt.log == "") != (log.Len() == 0) {
			t.Errorf("%s: logged %q, want %q", tt.name, log, tt.log)
		}
		if strings.Contains(log.String(), "code=") {
			t.Errorf("%s: logged a link that logs in: %q", tt.name, log)
		}
	}
}

// TestDashboardForOtherRouters checks what `mycoria dashboard` prints for a
// router whose dashboard other routers may open: where they do, also if the
// command cannot read the router's identity; and if this device cannot open the
// dashboard, a link that works for them, not one to an address of this device.
// With a login, they get a link that logs in: this device's link would open the
// dashboard of their own router.
func TestDashboardForOtherRouters(t *testing.T) {
	t.Parallel()

	key := bytes.Repeat([]byte{1}, 32)
	login, err := httpapi.NewLogin(key)
	if err != nil {
		t.Fatal(err)
	}
	system := func(disableTun bool, needsLogin *bool) config.System {
		return config.System{DisableTun: disableTun, DashboardLogin: needsLogin, DashboardFor: []string{testOtherIP}}
	}
	for _, tt := range []struct {
		name    string
		system  config.System
		own     netip.Addr
		login   *httpapi.Login
		urlOnly bool
		want    []string
		not     string
	}{
		{
			name: "this device too", system: system(false, nil), own: testRouterIP,
			want: []string{testDefaultLine, testRemoteLine}, not: testOnlyHere,
		},
		{
			name: "this device too, unknown address", system: system(false, nil),
			want: []string{testDefaultLine, "at port 909 of this router's address"}, not: "invalid",
		},
		{
			name: "this device too, login", system: system(false, new(true)), own: testRouterIP, login: login,
			want: []string{"Open http://[fd00::b909]/login?code=", "SSH tunnel", testRemoteLogin}, not: testRemoteLine,
		},
		{
			name: "others only", system: system(true, nil), own: testRouterIP,
			want: []string{testRemoteLine, "not this device"}, not: "b909",
		},
		{
			name: "others only, login", system: system(true, new(true)), own: testRouterIP, login: login,
			want: []string{"Open " + testRemoteLogin, "not this device"}, not: "SSH tunnel",
		},
		{
			name: "others only, login, script", system: system(true, new(true)), own: testRouterIP, login: login, urlOnly: true,
			want: []string{testRemoteLogin}, not: "Only",
		},
	} {
		out := new(bytes.Buffer)
		err := printLogin(out, config.MakeTestConfig(config.Store{System: tt.system}), tt.own, tt.login, false, tt.urlOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range tt.want {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s: printed %q without %q", tt.name, out, want)
			}
		}
		if strings.Contains(out.String(), tt.not) {
			t.Errorf("%s: printed %q with %q", tt.name, out, tt.not)
		}
	}
}

// TestOwnAddress checks that `mycoria dashboard` finds the address at which
// other routers open the dashboard, and reads the router's identity, which holds
// its private key, only if they may.
func TestOwnAddress(t *testing.T) {
	t.Parallel()

	id, _, err := m.GeneratePrivacyAddress(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	stored, err := id.Store()
	if err != nil {
		t.Fatal(err)
	}
	p := paths{configDir: t.TempDir()}
	suite, _ := m.SuiteOfKeyPairType(id.Type)
	err = storage.WriteIdentity(storage.IdentityFile(p.configDir, suite), stored, false)
	if err != nil {
		t.Fatal(err)
	}
	shared := config.MakeTestConfig(config.Store{System: config.System{DashboardFor: []string{testOtherIP}}})

	own, err := ownAddress(shared, p, "")
	if err != nil || own != id.IP {
		t.Errorf("got the address %s and error %v, want %s", own, err, id.IP)
	}
	missing := paths{configDir: t.TempDir()}
	own, err = ownAddress(shared, missing, "")
	if err == nil || own.IsValid() {
		t.Errorf("without an identity, got the address %s and error %v", own, err)
	}
	own, err = ownAddress(config.MakeTestConfig(config.Store{}), missing, "")
	if err != nil || own.IsValid() {
		t.Errorf("without other routers, got the address %s and error %v, want neither", own, err)
	}
}
