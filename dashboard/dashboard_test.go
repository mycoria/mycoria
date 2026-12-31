package dashboard

import (
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/mycoria/mycoria/api/httpapi"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/router"
	"github.com/mycoria/mycoria/state"
	"github.com/mycoria/mycoria/testutil"
)

// TestNewGivesManager checks that New gives the dashboard a manager, so that
// the module group starts and stops it as it does the other modules, and that
// a page that fails to render is logged through it instead of panicking on a
// nil manager.
func TestNewGivesManager(t *testing.T) {
	t.Parallel()

	identity, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	inst := &testInstance{config: config.MakeTestConfig(config.Store{}), identity: identity}
	inst.api, err = httpapi.New(inst, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(inst)
	if err != nil {
		t.Fatal(err)
	}
	if d.Manager() == nil {
		t.Fatal("dashboard has no manager")
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept", acceptHTML)
	d.render(httptest.NewRecorder(), req, "missing", nil)
}

// brokenWriter is the writer of an answer whose connection is gone.
type brokenWriter struct {
	*httptest.ResponseRecorder
}

func (brokenWriter) Write([]byte) (int, error) { return 0, net.ErrClosed }

// TestRenderLogs checks that the dashboard logs a page that it cannot render, but
// not one that the client does not take: a program on the device of another
// router, which need not be logged in, could else fill the disk. It changes the
// default logger, so it does not run in parallel.
func TestRenderLogs(t *testing.T) { //nolint:paralleltest // Changes the default logger.
	logged := testutil.CaptureLog(t)
	identity, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	inst := &testInstance{config: config.MakeTestConfig(config.Store{}), identity: identity}
	inst.api, err = httpapi.New(inst, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(inst)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept", acceptHTML)
	for _, tt := range []struct {
		name   string
		render func()
		logged bool
	}{
		{"good", func() { d.loginPage(httptest.NewRecorder(), req, false) }, false},
		{"connection gone", func() { d.loginPage(brokenWriter{httptest.NewRecorder()}, req, false) }, false},
		{"no such template", func() { d.render(httptest.NewRecorder(), req, "missing", nil) }, true},
	} {
		logged.Reset()
		tt.render()
		if got := logged.Len() > 0; got != tt.logged {
			t.Errorf("%s: logged %v, want %v: %s", tt.name, got, tt.logged, logged)
		}
	}
}

// TestOverviewShowsRouters checks that the overview page shows the round trip
// and the loss of the frames to each router, as HTML and as text, and a dash
// for a round trip that was not measured, which would read as an immediate
// answer otherwise.
func TestOverviewShowsRouters(t *testing.T) {
	t.Parallel()

	identity, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	d := &Dashboard{
		mgr:      mgr.New("dashboard"),
		instance: &testInstance{config: config.MakeTestConfig(config.Store{}), identity: identity},
	}
	err = d.loadTemplates(templateFS)
	if err != nil {
		t.Fatal(err)
	}
	measured, unmeasured := netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2")
	data := overviewData{
		RequestToken: &RequestToken{},
		MemStats:     new(runtime.MemStats),
		Routers: []state.RouterQuality{
			{Router: measured, Loss: 25, RoundTrip: 23456 * time.Microsecond},
			{Router: unmeasured},
		},
	}
	for accept, want := range map[string][]string{
		acceptHTML:   {measured.StringExpanded(), "23.5ms", "25%", unmeasured.StringExpanded(), "-", "0%"},
		"text/plain": {measured.StringExpanded() + " 23.5ms round trip, 25% loss\n", unmeasured.StringExpanded() + " - round trip, 0% loss\n"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Accept", accept)
		rec := httptest.NewRecorder()
		d.render(rec, req, "overview", data)
		_, page, ok := strings.Cut(rec.Body.String(), "Encrypted Traffic")
		if !ok {
			t.Fatalf("%s: no section of the routers", accept)
		}
		if accept == acceptHTML {
			// Compare the texts of the cells.
			page, _, _ = strings.Cut(page, "</table>")
			_, page, _ = strings.Cut(page, "<tbody>")
			page = regexp.MustCompile(`<[^>]*>`).ReplaceAllString(page, "")
			if got := strings.Fields(page); !slices.Equal(got, want) {
				t.Errorf("%s: got the cells %q, want %q", accept, got, want)
			}
			continue
		}
		for _, line := range want {
			if !strings.Contains(page, line) {
				t.Errorf("%s: %q not on the page:\n%s", accept, line, page)
			}
		}
	}
}

// TestOverviewNamesDirections checks that the overview page names the
// direction of each connection and of its traffic in words. The arrows are
// icons, which give a screen reader nothing to read.
func TestOverviewNamesDirections(t *testing.T) {
	t.Parallel()

	identity, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	d := &Dashboard{
		mgr:      mgr.New("dashboard"),
		instance: &testInstance{config: config.MakeTestConfig(config.Store{}), identity: identity},
	}
	err = d.loadTemplates(templateFS)
	if err != nil {
		t.Fatal(err)
	}
	remote, now := netip.MustParseAddr("fd00::1"), time.Now()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept", acceptHTML)
	rec := httptest.NewRecorder()
	d.render(rec, req, "overview", overviewData{
		RequestToken: &RequestToken{},
		MemStats:     new(runtime.MemStats),
		Connections: []router.ExportedConnection{
			{RemoteIP: remote, Protocol: 6, LocalPort: 1, RemotePort: 2, StatusName: "allowed", FirstSeen: now, LastSeen: now, DataIn: 3, DataOut: 4},
			{RemoteIP: remote, Protocol: 58, Inbound: true, StatusName: "allowed", FirstSeen: now, LastSeen: now, DataIn: 5, DataOut: 6},
		},
	})

	// Compare the texts of the cells.
	_, page, ok := strings.Cut(rec.Body.String(), "<strong>Connections</strong>")
	if !ok {
		t.Fatal("no section of the connections")
	}
	page, _, _ = strings.Cut(page, "</table>")
	page = regexp.MustCompile(`<[^>]*>`).ReplaceAllString(page, "")
	want := strings.Fields("Direction Protocol Status Router Time Traffic" +
		" OUT 1 TCP 2 allowed " + remote.StringExpanded() + " now In: 3 bytes Out: 4 bytes" +
		" IN ICMP6 allowed " + remote.StringExpanded() + " now In: 5 bytes Out: 6 bytes")
	if got := strings.Fields(page); !slices.Equal(got, want) {
		t.Errorf("got the cells %q, want %q", got, want)
	}
}

// TestViewsHaveNoSymbolCharacters checks that the views have no symbols, such
// as arrows, as characters. A browser shows a rectangle for a character that
// no font on the system has; the icons come with their own font.
func TestViewsHaveNoSymbolCharacters(t *testing.T) {
	t.Parallel()

	err := fs.WalkDir(templateFS, "views", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := fs.ReadFile(templateFS, name)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(data), "\n") {
			for _, r := range line {
				if r > unicode.MaxASCII && unicode.IsSymbol(r) {
					t.Errorf("%s:%d has the symbol %#U: use an icon", name, i+1, r)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
