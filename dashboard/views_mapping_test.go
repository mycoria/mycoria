package dashboard

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mycoria/mycoria/api/dns"
	"github.com/mycoria/mycoria/api/httpapi"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/peering"
	"github.com/mycoria/mycoria/router"
	"github.com/mycoria/mycoria/state"
	"github.com/mycoria/mycoria/storage"
	"github.com/mycoria/mycoria/tun"
)

// acceptHTML and acceptText are the Accept headers of the requests for a page
// as HTML and as text.
const (
	acceptHTML = "text/html"
	acceptText = "text/plain"
)

// actionSave and actionDelete are the actions of the forms that change what the
// user saved.
const (
	actionSave   = "save"
	actionDelete = "delete"
)

// testVersion is the version of a testInstance: a text that a page has only if it
// shows the version.
const testVersion = "v0.0.0-test"

// testInstance is an instance with only a config, an identity, unless it
// stands for one with system.disable_tun, a DNS server, for the tests that
// change what the user saved, a storage and a router, and, for the tests that
// call New, the HTTP API, and a state for the one that lists routers.
type testInstance struct {
	config   *config.Config
	identity *m.Address
	dns      *dns.Server
	store    storage.Storage
	state    *state.State
	router   *router.Router
	api      *httpapi.API
}

func (i *testInstance) Version() string           { return testVersion }
func (i *testInstance) Config() *config.Config    { return i.config }
func (i *testInstance) Identity() *m.Address      { return i.identity }
func (i *testInstance) Storage() storage.Storage  { return i.store }
func (i *testInstance) State() *state.State       { return i.state }
func (i *testInstance) API() *httpapi.API         { return i.api }
func (i *testInstance) DNS() *dns.Server          { return i.dns }
func (i *testInstance) TunDevice() *tun.Device    { return nil }
func (i *testInstance) Router() *router.Router    { return i.router }
func (i *testInstance) Peering() *peering.Peering { return nil }

// TestMappingOpenPageErrors checks that the page that opens a domain mapping
// answers each invalid request, and a router whose system.disable_tun leaves
// out the DNS server that mappings need, with the error, the HTTP status of
// the error and a complete page without the form, as HTML and as text; and,
// for a domain that does not clean, also an internationalized one, without
// the note on internationalized domains, which would name an empty ASCII
// form.
func TestMappingOpenPageErrors(t *testing.T) {
	t.Parallel()

	identity, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	d := &Dashboard{
		mgr: mgr.New("dashboard"),
		instance: &testInstance{
			config:   config.MakeTestConfig(config.Store{System: config.System{DisableTun: true}}),
			identity: identity,
		},
	}
	err = d.loadTemplates(templateFS)
	if err != nil {
		t.Fatal(err)
	}

	const invalidDomain = "Invalid domain."
	routerIP := m.RoutingAddressPrefix.Addr().Next().String()
	tests := []struct {
		name   string
		domain string
		router string
		status int
		err    string
	}{
		{name: "not .myco", domain: "test.com", router: routerIP, status: http.StatusBadRequest, err: "Invalid domain. Must end with .myco"},
		{name: "invalid domain", domain: "te st.myco", router: routerIP, status: http.StatusBadRequest, err: invalidDomain},
		{name: "only .myco", domain: ".myco", router: routerIP, status: http.StatusBadRequest, err: invalidDomain},
		{name: "invalid IDN", domain: "bü cher.myco", router: routerIP, status: http.StatusBadRequest, err: invalidDomain},
		{name: "invalid router", domain: testMapDomain, router: "192.0.2.1", status: http.StatusBadRequest, err: "Invalid Mycoria router address."},
		{name: "no TUN", domain: "test.myco", router: routerIP, status: http.StatusServiceUnavailable, err: "Domain mappings need the TUN device"},
	}
	for _, tt := range tests {
		for _, accept := range []string{acceptHTML, acceptText} {
			t.Run(tt.name+" "+accept, func(t *testing.T) {
				t.Parallel()

				req := httptest.NewRequest(http.MethodGet, "/open/x.myco/"+routerIP+"/", nil)
				req.SetPathValue("domain", tt.domain)
				req.SetPathValue("router", tt.router)
				req.Header.Set("Accept", accept)
				rec := httptest.NewRecorder()
				d.mappingOpenPage(rec, req)

				body := rec.Body.String()
				if rec.Code != tt.status {
					t.Errorf("got status %d, want %d", rec.Code, tt.status)
				}
				if !strings.Contains(body, "Error: "+tt.err) {
					t.Errorf("page does not say %q:\n%s", tt.err, body)
				}
				if accept == acceptHTML && !strings.Contains(body, "</html>") {
					t.Errorf("page is cut off:\n%s", body)
				}
				if strings.Contains(body, "<form") {
					t.Errorf("error page has the form:\n%s", body)
				}
				// A domain that does not clean has no other form to show.
				if strings.Contains(body, "internationalized") {
					t.Errorf("error page has the note on internationalized domains:\n%s", body)
				}
			})
		}
	}
}

// TestMappingManualOpen checks that the form that asks for a domain leads to the
// page of the mapping, under open.myco and with /open, whether or not the domain was
// entered with the .myco that the form shows behind it: the page would otherwise map
// test.myco.myco, without an error. It must never lead to another host, whatever
// values it has: any website can link there, and could otherwise use the dashboard's
// address to lead the user to a page that asks for a login code.
func TestMappingManualOpen(t *testing.T) {
	t.Parallel()

	const (
		router = "fd00::1"
		page   = "/test.myco/fd00::1/"
	)
	for _, tt := range []struct {
		name   string
		domain string
		router string
		want   string // Where it leads, after /open.
	}{
		{"mapping", "test", router, page},
		{"with .myco", "test.myco", router, page},
		{"with .myco and a dot", "test.myco.", router, page},
		{"upper case and spaces", "  Test.MYCO ", router, page},
		{"subdomain", "www.test", router, "/www.test.myco/fd00::1/"},
		{"internationalized", "B\u00fccher.myco", router, "/b%C3%BCcher.myco/fd00::1/"},
		{"ending like .myco", "testmyco", router, "/testmyco.myco/fd00::1/"},
		{"only .myco", ".myco", router, "/.myco/fd00::1/"},
		{"only spaces", "  ", router, "/.myco/fd00::1/"},
		{"backslash host", `../\evil.example/x`, "y", "/..%2F%5Cevil.example%2Fx.myco/y/"},
		{"slash host", "..//evil.example/x", "y", "/..%2F%2Fevil.example%2Fx.myco/y/"},
		{"slash host first", "//evil.example/x", "y", "/%2F%2Fevil.example%2Fx.myco/y/"},
		{"backslash host first", `\evil.example/x`, "y", "/%5Cevil.example%2Fx.myco/y/"},
		{"URL", "http://evil.example/x", "y", "/http:%2F%2Fevil.example%2Fx.myco/y/"},
		{"host in the router", "x", `../../\evil.example`, "/x.myco/..%2F..%2F%5Cevil.example/"},
		{"query", "x?a=b#c", "y", "/x%3Fa=b%23c.myco/y/"},
		{"parent directories", "x", "..", "/"},
		{"dot", ".", "y", "/.myco/y/"},
	} {
		for from, base := range map[string]string{"/": "", openPath: openPath} {
			t.Run(tt.name+", "+from, func(t *testing.T) {
				t.Parallel()

				query := url.Values{"domain": {tt.domain}, "router": {tt.router}}
				rec := httptest.NewRecorder()
				new(Dashboard).mappingManualOpen(rec, httptest.NewRequest(http.MethodGet, from+"?"+query.Encode(), nil))
				got := rec.Header().Get("Location")
				if got != base+tt.want {
					t.Errorf("leads to %q, want %q", got, base+tt.want)
				}
			})
		}
	}
}

// TestMappingOpenPageLookup checks that the page that opens a domain mapping
// answers a domain that the DNS server resolves otherwise with the error and
// its HTTP status, without the form, and a new or a mapped domain with the
// form that sets the mapping, as HTML and as text; and that the HTML page
// notes an internationalized domain's ASCII form, also one whose non-ASCII
// runes lowercase to ASCII, but not a domain that only differs from it in
// case.
func TestMappingOpenPageLookup(t *testing.T) {
	t.Parallel()

	identity, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	routerIP := m.RoutingAddressPrefix.Addr().Next()
	mappedIP := routerIP.Next()
	inst := &testInstance{
		config: config.MakeTestConfig(config.Store{
			FriendConfigs: []config.FriendConfig{{Name: "friend", IP: m.ExperimentsPrefix.Addr().Next().String()}},
			ResolveConfig: map[string]string{"resolved.myco": routerIP.String()},
		}),
		identity: identity,
	}
	mappings := storage.NewMemStorage()
	err = mappings.SaveMapping("mapped.myco", mappedIP)
	if err != nil {
		t.Fatal(err)
	}
	inst.dns, err = dns.New(inst, nil, mappings)
	if err != nil {
		t.Fatal(err)
	}
	d := &Dashboard{mgr: mgr.New("dashboard"), instance: inst}
	err = d.loadTemplates(templateFS)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		domain string
		status int
		text   string // What the page says, in HTML and in text.
		form   bool   // Whether the HTML page has the form that sets the mapping.
		idn    bool   // Whether the HTML page notes the domain's ASCII form.
	}{
		{name: "internal", domain: "router.myco", status: http.StatusConflict, text: "Error: Domain is reserved for internal use."},
		{name: "resolve config", domain: "resolved.myco", status: http.StatusConflict, text: "Error: Domain is already used by resolve configuration."},
		{name: "forbidden", domain: "wpad.myco", status: http.StatusForbidden, text: "Error: Domain can have dangerous side-effects"},
		{name: "friend", domain: "friend.myco", status: http.StatusConflict, text: "Error: Domain is already used by configured friend."},
		{name: "new", domain: "new.myco", status: http.StatusOK, text: "New: new.myco", form: true},
		{name: "mapped", domain: "mapped.myco", status: http.StatusOK, text: "Change: mapped.myco", form: true},
		{name: "upper case", domain: "Upper.myco", status: http.StatusOK, text: "New: Upper.myco", form: true},
		{name: "IDN", domain: "bücher.myco", status: http.StatusOK, text: "New: bücher.myco", form: true, idn: true},
		{name: "IDN lowercasing to ASCII", domain: "\u212Aey.myco", status: http.StatusOK, text: "New: \u212Aey.myco", form: true, idn: true},
	}
	for _, tt := range tests {
		for _, accept := range []string{acceptHTML, acceptText} {
			t.Run(tt.name+" "+accept, func(t *testing.T) {
				t.Parallel()

				req := httptest.NewRequest(http.MethodGet, "/open/"+tt.domain+"/"+routerIP.String()+"/", nil)
				req.SetPathValue("domain", tt.domain)
				req.SetPathValue("router", routerIP.String())
				req.Header.Set("Accept", accept)
				rec := httptest.NewRecorder()
				d.mappingOpenPage(rec, req)

				body := rec.Body.String()
				if rec.Code != tt.status {
					t.Errorf("got status %d, want %d", rec.Code, tt.status)
				}
				if !strings.Contains(body, tt.text) {
					t.Errorf("page does not say %q:\n%s", tt.text, body)
				}
				html := accept == acceptHTML
				if html && !strings.Contains(body, "</html>") {
					t.Errorf("page is cut off:\n%s", body)
				}
				wantForm := html && tt.form
				if strings.Contains(body, "<form") != wantForm {
					t.Errorf("page has the form: %v, want %v:\n%s", !wantForm, wantForm, body)
				}
				wantIDN := html && tt.idn
				if strings.Contains(body, "internationalized") != wantIDN {
					t.Errorf("page notes the ASCII form: %v, want %v:\n%s", !wantIDN, wantIDN, body)
				}
			})
		}
	}
}

// TestMappingChangeFails checks that the dashboard reports a domain mapping that
// it cannot save or delete, as when the disk is full, instead of going on as if
// it had; the user would find out only after the next start of the router. The
// steps run in order on one storage.
func TestMappingChangeFails(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	store, err := storage.NewJSONFileStorage(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	d := &Dashboard{mgr: mgr.New("dashboard"), instance: &testInstance{store: store}}
	err = d.loadTemplates(templateFS)
	if err != nil {
		t.Fatal(err)
	}
	const domain = "test.myco"
	routerIP := m.RoutingAddressPrefix.Addr().Next().String()
	post := func(handler http.HandlerFunc, form url.Values, actions ...string) *httptest.ResponseRecorder {
		token, err := d.CreateRequestToken(actions...)
		if err != nil {
			t.Fatal(err)
		}
		form.Set("nonce", token.Nonce)
		form.Set("token", token.Token)
		req := httptest.NewRequest(http.MethodPost, "/open/"+domain+"/"+routerIP+"/", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetPathValue("domain", domain)
		req.SetPathValue("router", routerIP)
		rec := httptest.NewRecorder()
		handler(rec, req)
		return rec
	}
	save := func() *httptest.ResponseRecorder {
		return post(d.mappingOpenSet, url.Values{}, "create domain mapping", domain, routerIP)
	}
	remove := func() *httptest.ResponseRecorder {
		return post(d.mappingsManage, url.Values{"domain": {domain}, "action": {actionDelete}}, "manage domain mapping")
	}

	if rec := save(); rec.Code != http.StatusSeeOther {
		t.Fatalf("saving got status %d, want one that makes the browser get the site: %s", rec.Code, rec.Body)
	}
	// A directory that is not empty takes the file's place, which no rename
	// replaces.
	saved := filepath.Join(dir, storage.SavedFileName)
	err = errors.Join(os.Remove(saved), os.MkdirAll(filepath.Join(saved, "x"), 0o700))
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func() *httptest.ResponseRecorder{actionSave: save, actionDelete: remove} {
		rec := change()
		if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "Failed to "+name) {
			t.Errorf("%s: got status %d with %q, want an error", name, rec.Code, rec.Body)
		}
	}
}
