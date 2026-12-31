package dashboard

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mycoria/mycoria/api/httpapi"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/router"
	"github.com/mycoria/mycoria/storage"
)

// newRoutersDashboard returns a dashboard with the storage for the tests of the
// page with the user's routers, and the API that serves it.
func newRoutersDashboard(t *testing.T, store storage.Storage) (*Dashboard, *httpapi.API) {
	t.Helper()

	identity, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	inst := &testInstance{
		config:   config.MakeTestConfig(config.Store{}),
		identity: identity,
		store:    store,
		router:   new(router.Router), // The zero value opened no dashboards.
	}
	inst.api, err = httpapi.New(inst, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(inst)
	if err != nil {
		t.Fatal(err)
	}
	return d, inst.api
}

// TestRoutersPage checks that the page with the user's routers links to the
// dashboard of each, under the name that the user gave it; that it offers the
// routers that were opened to be saved, with the name of the friend filled in,
// but not those that are saved already; and that a name cannot add to the page.
func TestRoutersPage(t *testing.T) {
	t.Parallel()

	const (
		home, unnamed, friend, stranger = "fd1f::1", "fd1f::2", "fd1f::3", "fd1f::4"
		link                            = `href="http://[%]:909/"`
		script                          = "<script>alert(1)</script>"
	)
	c := config.MakeTestConfig(config.Store{FriendConfigs: []config.FriendConfig{{Name: "laptop", IP: friend}, {Name: "other", IP: "fd1f::5"}}})
	saved := []storage.MyRouter{
		{Address: netip.MustParseAddr(unnamed), Created: time.Now()},
		{Address: netip.MustParseAddr(home), Name: "home" + script, Created: time.Now()},
	}
	opened := []router.OpenedDashboard{
		{Router: netip.MustParseAddr(home)},
		{Router: netip.MustParseAddr(friend)},
		{Router: netip.MustParseAddr(stranger)},
	}
	d, _ := newRoutersDashboard(t, nil)
	data := newRoutersData(c, saved, opened)
	data.RequestToken = &RequestToken{Nonce: "n", Token: "t"}

	for _, tt := range []struct {
		accept       string
		saved, other []string // What the two parts of the page have, in this order.
	}{
		{
			acceptHTML,
			[]string{
				strings.Replace(link, "%", unnamed, 1), "Unnamed", `name="router" value="` + unnamed + `"`,
				strings.Replace(link, "%", home, 1), "home&lt;script&gt;", `name="router" value="` + home + `"`, `value="delete"`,
			},
			[]string{
				strings.Replace(link, "%", friend, 1), `name="router" value="` + friend + `"`, `value="save"`, `maxlength="64" value="laptop"`,
				strings.Replace(link, "%", stranger, 1), `name="router" value="` + stranger + `"`, `maxlength="64" value=""`,
			},
		},
		{
			acceptText,
			[]string{"http://[fd1f::2]:909 \n", "http://[fd1f::1]:909 home"},
			[]string{"http://[fd1f::3]:909 laptop\n", "http://[fd1f::4]:909 \n"},
		},
	} {
		req := httptest.NewRequest(http.MethodGet, "/routers", nil)
		req.Header.Set("Accept", tt.accept)
		rec := httptest.NewRecorder()
		d.render(rec, req, "routers", data)
		first, second, ok := strings.Cut(rec.Body.String(), "Recently Opened")
		if !ok {
			t.Fatalf("%s: no part with the opened routers:\n%s", tt.accept, rec.Body)
		}
		for part, want := range map[string][]string{first: tt.saved, second: tt.other} {
			rest := part
			for _, text := range want {
				_, after, ok := strings.Cut(rest, text)
				if !ok {
					t.Errorf("%s: %q is not there, or not in this order:\n%s", tt.accept, text, part)
				}
				rest = after
			}
		}
		if strings.Contains(second, home) {
			t.Errorf("%s: a saved router is offered to be saved:\n%s", tt.accept, second)
		}
		if tt.accept == acceptHTML && strings.Contains(first, script) {
			t.Errorf("the name is not escaped:\n%s", first)
		}
	}
}

// TestRoutersManage checks that the page saves and deletes a router and then shows
// what is saved, also when it is opened again; and that it changes nothing without
// the page's token, as for a request that a website forged; for an address that is
// not a Mycoria one, to which the page would then link; for a name that could
// change a terminal; and if the file cannot be written, which it reports. The
// steps run in order on one storage.
func TestRoutersManage(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	store, err := storage.NewJSONFileStorage(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	d, api := newRoutersDashboard(t, store)
	home := m.RoutingAddressPrefix.Addr().Next()
	other := home.Next()
	saved := filepath.Join(dir, storage.SavedFileName)
	longName := strings.Repeat("\u00e4", maxRouterName)

	for _, tt := range []struct {
		name    string
		action  string
		router  string
		as      string // The name to save.
		noToken bool
		noFile  bool // Whether the file cannot be written.
		status  int
		want    map[netip.Addr]string // What is saved after.
	}{
		{name: "without token", action: actionSave, router: home.String(), noToken: true, status: http.StatusBadRequest},
		{name: "foreign address", action: actionSave, router: "2001:db8::1", status: http.StatusBadRequest},
		{name: "host name", action: actionSave, router: "evil.example", status: http.StatusBadRequest},
		{name: "address with a zone", action: actionSave, router: home.String() + "%eth0", status: http.StatusBadRequest},
		{name: "control character", action: actionSave, router: home.String(), as: "a\x1b[2J", status: http.StatusBadRequest},
		{name: "control character as a byte", action: actionSave, router: home.String(), as: "a\x9b2J", status: http.StatusBadRequest},
		{name: "character that turns the text around", action: actionSave, router: home.String(), as: "a\u202eb", status: http.StatusBadRequest},
		{name: "long name", action: actionSave, router: home.String(), as: longName + "a", status: http.StatusBadRequest},
		{name: "unknown action", action: "x", router: home.String(), status: http.StatusBadRequest},
		{name: "save", action: actionSave, router: home.String(), as: " My home ", status: http.StatusOK, want: map[netip.Addr]string{home: "My home"}},
		{name: "save without a name", action: actionSave, router: other.String(), status: http.StatusOK, want: map[netip.Addr]string{home: "My home", other: ""}},
		{name: "rename", action: actionSave, router: home.String(), as: longName, status: http.StatusOK, want: map[netip.Addr]string{home: longName, other: ""}},
		{name: "delete without token", action: actionDelete, router: home.String(), noToken: true, status: http.StatusBadRequest, want: map[netip.Addr]string{home: longName, other: ""}},
		{name: "delete", action: actionDelete, router: other.String(), status: http.StatusOK, want: map[netip.Addr]string{home: longName}},
		{name: "save without the file", action: actionSave, router: other.String(), noFile: true, status: http.StatusInternalServerError, want: map[netip.Addr]string{home: longName}},
		{name: "delete without the file", action: actionDelete, router: home.String(), noFile: true, status: http.StatusInternalServerError, want: map[netip.Addr]string{home: longName}},
	} {
		token, err := d.CreateRequestToken("manage my routers")
		if err != nil {
			t.Fatal(err)
		}
		form := url.Values{"nonce": {token.Nonce}, "token": {token.Token}, "action": {tt.action}, "router": {tt.router}, "name": {tt.as}}
		if tt.noToken {
			form.Set("token", "")
		}
		if tt.noFile {
			// A directory that is not empty takes the file's place, which no rename
			// replaces.
			err = errors.Join(os.RemoveAll(saved), os.MkdirAll(filepath.Join(saved, "x"), 0o700))
			if err != nil {
				t.Fatal(err)
			}
		}
		request := func(method, body string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(method, "http://router.myco/routers", strings.NewReader(body))
			req.Header.Set(httpapi.ProgramHeader, "1") // Without a visit's cookie.
			req.Header.Set("Accept", acceptText)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, req)
			return rec
		}
		rec := request(http.MethodPost, form.Encode())
		if rec.Code != tt.status {
			t.Errorf("%s: got status %d, want %d: %s", tt.name, rec.Code, tt.status, rec.Body)
		}
		pages := []string{request(http.MethodGet, "").Body.String()}
		if tt.status == http.StatusOK {
			pages = append(pages, rec.Body.String())
		}
		for _, page := range pages {
			for address, name := range tt.want {
				if !strings.Contains(page, httpapi.RemoteURL(address)+" "+name+"\n") {
					t.Errorf("%s: the page does not show %s as %q: %s", tt.name, address, name, page)
				}
			}
			if strings.Count(page, "http://") != len(tt.want) {
				t.Errorf("%s: the page shows other routers than %v: %s", tt.name, tt.want, page)
			}
		}
		got := make(map[netip.Addr]string)
		for _, r := range store.MyRouters() {
			got[r.Address] = r.Name
		}
		if len(got) != len(tt.want) {
			t.Errorf("%s: saved are %v, want %v", tt.name, got, tt.want)
		}
		for address, name := range tt.want {
			if gotName, ok := got[address]; !ok || gotName != name {
				t.Errorf("%s: saved are %v, want %v", tt.name, got, tt.want)
			}
		}
	}
}
