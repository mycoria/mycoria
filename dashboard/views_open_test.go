package dashboard

import (
	stdhtml "html"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mycoria/mycoria/api/dns"
	"github.com/mycoria/mycoria/api/httpapi"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/state"
	"github.com/mycoria/mycoria/storage"
)

const (
	// testDashboardHost and testOpenHost are the names of the dashboard, and
	// testAPIHost is its address.
	testDashboardHost = "router.myco"
	testOpenHost      = "open.myco"
	testAPIHost       = "[fd00::b909]"
	// testMapDomain is a domain that is not mapped yet, and testMapPage the page
	// that opens it for a router, under open.myco. testMapQuery is what the form that
	// asks for a domain sends for both.
	testMapDomain = "test.myco"
	testMapPage   = "/test.myco/fd1f::7/"
	testMapQuery  = "?domain=test&router=fd1f::7"
	// testDomainsPage is the page that lists the mapped domains.
	testDomainsPage = "/mappings"
	// openForm is on the page that asks for a domain under open.myco, ownForm on the
	// one under the other names and addresses, and mapForm on the page that asks
	// whether to map a domain.
	openForm = `action="http://open.myco"`
	ownForm  = `action="/open"`
	mapForm  = "Set and Open"
	// notFound, badHost and badToken are in the answers for a page that does not
	// exist, under a name that is not the router's, and for a form without the
	// request token of its page.
	notFound = "not found"
	badHost  = "Host Not Allowed"
	badToken = "Token mismatch"
)

// newOpenDashboard returns a dashboard with its HTTP API and an empty storage, for
// the tests of the pages that open a domain.
func newOpenDashboard(t *testing.T, system config.System) (*Dashboard, *httpapi.API) {
	t.Helper()

	identity, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	inst := &testInstance{
		config:   config.MakeTestConfig(config.Store{System: system}),
		identity: identity,
		store:    storage.NewMemStorage(),
	}
	inst.dns, err = dns.New(inst, nil, inst.store)
	if err != nil {
		t.Fatal(err)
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

// TestOpenPagePaths checks where the page that opens a domain is: at the root of
// open.myco, which serves nothing else but what that page needs, and at /open under
// every other name and address of the dashboard, where it must work without
// open.myco: its form stays there. A link with /open to open.myco, as websites have,
// must lead to the same one without it, and to no other host.
func TestOpenPagePaths(t *testing.T) {
	t.Parallel()

	_, api := newOpenDashboard(t, config.System{})
	for _, tt := range []struct {
		host, path string
		status     int
		want       string // A part of the page, or where it leads.
	}{
		{testOpenHost, "/", http.StatusOK, openForm},
		{testOpenHost, "/" + testMapQuery, http.StatusTemporaryRedirect, testMapPage},
		{testOpenHost, "/?domain=test", http.StatusOK, openForm},
		{testOpenHost, testMapPage, http.StatusOK, mapForm},
		{testOpenHost, testMapPage + "a/b?c=d", http.StatusOK, mapForm},
		{testOpenHost, "/test.myco/fd1f::7", http.StatusTemporaryRedirect, testMapPage},
		{testOpenHost + ":80", testMapPage, http.StatusOK, mapForm},

		{testOpenHost, openPath, http.StatusTemporaryRedirect, "/"},
		{testOpenHost, openPath + testMapQuery, http.StatusTemporaryRedirect, "/" + testMapQuery},
		{testOpenHost, openPath + testMapPage, http.StatusTemporaryRedirect, testMapPage},
		{testOpenHost, openPath + testMapPage + "a%3Fb/c?d=e", http.StatusTemporaryRedirect, testMapPage + "a%3Fb/c?d=e"},
		{testOpenHost, openPath + testMapPage + "AC%2FDC/%2F..%2Fx", http.StatusTemporaryRedirect, testMapPage + "AC%2FDC/%2F..%2Fx"},
		{testOpenHost, "/op%65n" + testMapPage + "a%2Fb", http.StatusTemporaryRedirect, testMapPage + "a%2Fb"},
		{testOpenHost, "/op%65n" + testMapPage, http.StatusTemporaryRedirect, testMapPage},
		{testOpenHost, "/open/%2Fevil.example/x/", http.StatusTemporaryRedirect, "/%2Fevil.example/x/"},
		{testOpenHost, `/open/%5Cevil.example/x/`, http.StatusTemporaryRedirect, "/%5Cevil.example/x/"},

		{testOpenHost, "/assets/mycoria.css", http.StatusOK, "{"},
		{testOpenHost, "/assets/bootstrap-icons.woff2", http.StatusOK, "wOF2"},
		{testOpenHost, "/login", http.StatusSeeOther, "/"},
		{testOpenHost, "/overview", http.StatusNotFound, notFound},
		{testOpenHost, testDomainsPage, http.StatusNotFound, notFound},
		{testOpenHost, "/info", http.StatusNotFound, notFound},

		{testDashboardHost, openPath, http.StatusOK, ownForm},
		{testDashboardHost, openPath + testMapQuery, http.StatusTemporaryRedirect, openPath + testMapPage},
		{testDashboardHost, openPath + testMapPage, http.StatusOK, mapForm},
		{testAPIHost, openPath, http.StatusOK, ownForm},
		{testAPIHost, openPath + testMapQuery, http.StatusTemporaryRedirect, openPath + testMapPage},
		{testAPIHost, openPath + testMapPage, http.StatusOK, mapForm},
		{testDashboardHost, testMapPage, http.StatusNotFound, notFound},
		{testAPIHost, testMapPage, http.StatusNotFound, notFound},
		{testDashboardHost, testDomainsPage, http.StatusOK, openForm},
		{testDashboardHost, testDomainsPage, http.StatusOK, `href="/open"`}, // The way without open.myco.
		{testAPIHost, testDomainsPage, http.StatusOK, ownForm},
	} {
		req := httptest.NewRequest(http.MethodGet, tt.path, nil)
		req.Host = tt.host
		req.Header.Set("Accept", acceptHTML)
		req.Header.Set(httpapi.ProgramHeader, "1") // In place of a visit.
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, req)
		got := rec.Body.String()
		if location := rec.Header().Get("Location"); location != "" {
			got = location
		}
		if rec.Code != tt.status || !strings.Contains(got, tt.want) || (tt.status/100 == 3 && got != tt.want) {
			t.Errorf("%s%s: got status %d and %q, want status %d and %q", tt.host, tt.path, rec.Code, got, tt.status, tt.want)
		}
	}
}

// TestOpenPageText checks that the page that asks for a domain, as text, shows a whole
// URL, which works under the name that the page was asked for: a browser can open no
// path alone.
func TestOpenPageText(t *testing.T) {
	t.Parallel()

	_, api := newOpenDashboard(t, config.System{})
	for host, want := range map[string]string{
		testOpenHost:      "http://open.myco/example.myco/fd1f::1/",
		testDashboardHost: "http://router.myco/open/example.myco/fd1f::1/",
		testAPIHost:       "http://[fd00::b909]/open/example.myco/fd1f::1/",
	} {
		path := openPath
		if host == testOpenHost {
			path = "/"
		}
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = host
		req.Header.Set("Accept", acceptText)
		req.Header.Set(httpapi.ProgramHeader, "1")
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "\n"+want+"\n") {
			t.Errorf("%s: got status %d, want the URL %s:\n%s", host, rec.Code, want, rec.Body)
		}
	}
}

// TestOpenPageGuards checks that a link without /open is guarded as every other
// page: a mapping needs the token of its page, for its domain and router, from the
// user's own visit; no website gets the page, with its token, under a name that it
// points at the router, or changes anything with a request from another origin; and
// a mapping leads only to the domain that it is for, whatever the rest of the link,
// which the site gets with its query, but without the request token.
func TestOpenPageGuards(t *testing.T) {
	t.Parallel()

	const (
		evil    = "evil.example"
		ownPage = "http://" + testOpenHost
	)
	d, api := newOpenDashboard(t, config.System{})
	router := netip.MustParseAddr("fd1f::7")
	token := func(domain string) string {
		token, err := d.CreateRequestToken("create domain mapping", domain, router.String())
		if err != nil {
			t.Fatal(err)
		}
		return url.Values{"nonce": {token.Nonce}, "token": {token.Token}}.Encode()
	}

	// The steps run in order on one storage: only the last ones save a mapping.
	for _, tt := range []struct {
		name          string
		method        string
		host, path    string
		form          string
		origin        string
		outsideVisit  bool
		status        int
		want          string // A part of the answer, or where it leads.
		mapped        bool
		withoutAccept bool
	}{
		{name: "page under another name", host: evil, path: testMapPage, status: http.StatusForbidden, want: badHost},
		{name: "page as part of another name", host: "open.myco.evil.example", path: testMapPage, status: http.StatusForbidden, want: badHost},
		{name: "page without a visit", host: testOpenHost, path: testMapPage, outsideVisit: true, status: http.StatusOK, want: "http-equiv"},
		{name: "page for a website's script", host: testOpenHost, path: testMapPage, outsideVisit: true, withoutAccept: true, status: http.StatusForbidden, want: "This is for browsers"},
		{name: "asset of the login page without a visit", host: testOpenHost, path: "/assets/mycoria.css", outsideVisit: true, status: http.StatusOK, want: "{"},
		{name: "change under another name", method: http.MethodPost, host: evil, path: testMapPage, form: token(testMapDomain), origin: "http://" + evil, status: http.StatusForbidden, want: badHost},
		{name: "change without a visit", method: http.MethodPost, host: testOpenHost, path: testMapPage, form: token(testMapDomain), origin: ownPage, outsideVisit: true, status: http.StatusForbidden, want: "belongs to no visit"},
		{name: "change by a website", method: http.MethodPost, host: testOpenHost, path: testMapPage, form: token(testMapDomain), origin: "http://" + evil, status: http.StatusForbidden, want: "Cross-Origin"},
		{name: "change by router.myco", method: http.MethodPost, host: testOpenHost, path: testMapPage, form: token(testMapDomain), origin: "http://" + testDashboardHost, status: http.StatusForbidden, want: "Cross-Origin"},
		{name: "change without a token", method: http.MethodPost, host: testOpenHost, path: testMapPage, origin: ownPage, status: http.StatusBadRequest, want: badToken},
		{name: "change with the token of another domain", method: http.MethodPost, host: testOpenHost, path: testMapPage, form: token("other.myco"), origin: ownPage, status: http.StatusBadRequest, want: badToken},
		{name: "change with the token in the query", method: http.MethodPost, host: testOpenHost, path: testMapPage + "?" + token(testMapDomain), origin: ownPage, status: http.StatusBadRequest, want: badToken},
		{name: "change without /open under router.myco", method: http.MethodPost, host: testDashboardHost, path: testMapPage, form: token(testMapDomain), origin: "http://" + testDashboardHost, status: http.StatusNotFound, want: notFound},
		{name: "domain with a slash", host: testOpenHost, path: "/evil.example%2F.myco/fd1f::7/", status: http.StatusBadRequest, want: "Invalid domain"},
		{name: "domain with a user name", host: testOpenHost, path: "/a@evil.myco/fd1f::7/", status: http.StatusBadRequest, want: "Invalid domain"},
		{name: "no .myco domain", host: testOpenHost, path: "/evil.example/fd1f::7/", status: http.StatusBadRequest, want: "Must end with .myco"},
		{name: "address of a website", host: testOpenHost, path: "/test.myco/2001:db8::1/", status: http.StatusBadRequest, want: "Invalid Mycoria router address"},

		{name: "change", method: http.MethodPost, host: testOpenHost, path: testMapPage + "a/b", form: token(testMapDomain), origin: ownPage, status: http.StatusSeeOther, want: "http://test.myco/a/b", mapped: true},
		{name: "change with a query", method: http.MethodPost, host: testOpenHost, path: testMapPage + "a?b=c&token=site&nonce=site", form: token(testMapDomain), origin: ownPage, status: http.StatusSeeOther, want: "http://test.myco/a?b=c&token=site&nonce=site", mapped: true},
		{name: "mapped already", host: testOpenHost, path: testMapPage + "a", status: http.StatusSeeOther, want: "http://test.myco/a", mapped: true},
		{name: "mapped already, with /open", host: testDashboardHost, path: openPath + testMapPage + "a/b", status: http.StatusSeeOther, want: "http://test.myco/a/b", mapped: true},
		{name: "change with a query that is no form", method: http.MethodPost, host: testOpenHost, path: testMapPage + "?100%;a", form: token(testMapDomain), origin: ownPage, status: http.StatusSeeOther, want: "http://test.myco/?100%;a", mapped: true},
		{name: "change with a form that is none", method: http.MethodPost, host: testOpenHost, path: testMapPage, form: "%;" + token(testMapDomain), origin: ownPage, status: http.StatusBadRequest, want: badToken, mapped: true},
		{name: "mapped already, with a query", host: testOpenHost, path: testMapPage + "a?b=%26+%2F&b=&c", status: http.StatusSeeOther, want: "http://test.myco/a?b=%26+%2F&b=&c", mapped: true},
		{name: "mapped already, with /open and a query", host: testDashboardHost, path: openPath + testMapPage + "?b=c", status: http.StatusSeeOther, want: "http://test.myco/?b=c", mapped: true},
		{name: "question mark in the path", host: testOpenHost, path: testMapPage + "a%3Fb%23c?d=e", status: http.StatusSeeOther, want: "http://test.myco/a%3Fb%23c?d=e", mapped: true},
		{name: "another host in the path", host: testOpenHost, path: testMapPage + "%5C%5Cevil.example/%2F..%2F@evil.example", status: http.StatusSeeOther, want: "http://test.myco/%5C%5Cevil.example/%2F..%2F@evil.example", mapped: true},
		{name: "escaped slash in the path", host: testOpenHost, path: testMapPage + "AC%2FDC/a?b=c", status: http.StatusSeeOther, want: "http://test.myco/AC%2FDC/a?b=c", mapped: true},
		{name: "escaped slash in the path, with /open", host: testDashboardHost, path: "/op%65n" + testMapPage + "AC%2FDC/a", status: http.StatusSeeOther, want: "http://test.myco/AC%2FDC/a", mapped: true},
		{name: "another host in the query", host: testOpenHost, path: testMapPage + "?@evil.example/%0D%0ALocation:%20http://evil.example", status: http.StatusSeeOther, want: "http://test.myco/?@evil.example/%0D%0ALocation:%20http://evil.example", mapped: true},
		{name: "change with the old path", method: http.MethodPost, host: testOpenHost, path: openPath + testMapPage, form: token(testMapDomain), origin: ownPage, status: http.StatusBadRequest, want: "Invalid", mapped: true},
	} {
		method := tt.method
		if method == "" {
			method = http.MethodGet
		}
		req := httptest.NewRequest(method, tt.path, strings.NewReader(tt.form))
		req.Host = tt.host
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if !tt.withoutAccept {
			req.Header.Set("Accept", acceptHTML)
		}
		if tt.origin != "" {
			req.Header.Set("Origin", tt.origin)
		}
		if !tt.outsideVisit {
			req.Header.Set(httpapi.ProgramHeader, "1")
		}
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, req)

		got := rec.Body.String()
		if location := rec.Header().Get("Location"); location != "" {
			got = location
		}
		if rec.Code != tt.status || !strings.Contains(got, tt.want) || (tt.status == http.StatusSeeOther && got != tt.want) {
			t.Errorf("%s: got status %d and %q, want status %d and %q", tt.name, rec.Code, got, tt.status, tt.want)
		}
		if tt.outsideVisit && strings.Contains(got, "token") {
			t.Errorf("%s: got the page with its token:\n%s", tt.name, got)
		}
		mapped, err := d.instance.Storage().GetMapping(testMapDomain)
		if (err == nil && mapped == router) != tt.mapped {
			t.Errorf("%s: %s leads to %v (%v), want it mapped: %v", tt.name, testMapDomain, mapped, err, tt.mapped)
		}
	}
}

// TestOpenPageSaves checks that the whole way from the form to the saved mapping
// works under router.myco and under the address of the dashboard as under open.myco,
// and stays under the name that it started with until the domain opens: these are the
// ways that are left when open.myco does not work. What a link has after the router,
// with its query, must get to the site, also through the form that saves the mapping.
func TestOpenPageSaves(t *testing.T) {
	t.Parallel()

	tokenField := regexp.MustCompile(`name="(nonce|token)" value="([^"]+)"`)
	for host, start := range map[string]string{
		testOpenHost:      "/",
		testDashboardHost: openPath,
		testAPIHost:       openPath,
	} {
		t.Run(host, func(t *testing.T) {
			t.Parallel()

			d, api := newOpenDashboard(t, config.System{})
			send := func(method, path, form string) *httptest.ResponseRecorder {
				req := httptest.NewRequest(method, path, strings.NewReader(form))
				req.Host = host
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.Header.Set("Accept", acceptHTML)
				req.Header.Set("Origin", "http://"+host)
				req.Header.Set(httpapi.ProgramHeader, "1") // In place of a visit.
				rec := httptest.NewRecorder()
				api.ServeHTTP(rec, req)
				return rec
			}

			page := send(http.MethodGet, start+testMapQuery, "").Header().Get("Location")
			if !strings.HasPrefix(page, "/") {
				t.Fatalf("the form leads to %q, want a page under %s", page, host)
			}
			page += "a%3Fb/?c=d&token=site"
			question := send(http.MethodGet, page, "").Body.String()
			// Without an action, a browser sends the form to the whole URL of its page.
			if !strings.Contains(question, `<form action="" method="POST">`) {
				t.Errorf("the form does not go to the URL of its page:\n%s", question)
			}
			form := url.Values{}
			for _, field := range tokenField.FindAllStringSubmatch(question, -1) {
				form.Set(field[1], stdhtml.UnescapeString(field[2]))
			}
			rec := send(http.MethodPost, page, form.Encode())
			// Another status could make the browser send the form on, with its token.
			if got, want := rec.Header().Get("Location"), "http://test.myco/a%3Fb/?c=d&token=site"; rec.Code != http.StatusSeeOther || got != want {
				t.Errorf("saved with status %d, then %q, want %d and %q:\n%s", rec.Code, got, http.StatusSeeOther, want, rec.Body)
			}
			mapped, err := d.instance.Storage().GetMapping(testMapDomain)
			if err != nil || mapped.String() != "fd1f::7" {
				t.Errorf("%s leads to %v (%v), want fd1f::7", testMapDomain, mapped, err)
			}
		})
	}
}

// TestOpenLinks checks where the dashboard's pages open a domain: with open.myco only
// if the browser that shows them finds it, and finds this router there, without another
// login; and the services of other routers on the device of who looks at them, also
// if that is not the router's own, with the link that v0.6.2 knows too. A link would
// lead nowhere otherwise, or map a domain on a router whose device does not open it.
func TestOpenLinks(t *testing.T) {
	t.Parallel()

	const (
		short  = "http://open.myco"
		long   = "http://open.myco/open"
		listen = "127.0.0.1:8080"
	)
	for _, tt := range []struct {
		name     string
		system   config.System
		host     string
		remote   bool
		form     string // Where the form of the domains leads.
		services string // The base of the links of the services, form if it is not set.
	}{
		{name: "router.myco", host: testDashboardHost, form: short},
		{name: "address, without DNS", host: testAPIHost, form: openPath},
		{name: "name from the config", host: "status.myco", form: openPath},

		{name: "router.myco with the login", system: config.System{DashboardLogin: new(true)}, host: testDashboardHost, form: openPath},
		{name: "tunnel", system: config.System{DashboardLogin: new(true)}, host: "localhost:8080", form: openPath},

		{name: "own address for the API", system: config.System{APIListen: listen, DashboardLogin: new(false)}, host: listen, form: openPath},
		{name: "own port for the API", system: config.System{APIListen: listen, DashboardLogin: new(false)}, host: "open.myco:8080", form: openPath},
		{name: "own address for the API, router.myco", system: config.System{APIListen: "192.0.2.1:80", DashboardLogin: new(false)}, host: testDashboardHost, form: openPath},

		{name: "other router", host: "[fd1f::909]:909", remote: true, form: openPath, services: long},
		{name: "other router, by a name", host: "home.myco:909", remote: true, form: openPath, services: long},
		{name: "other router, by the name router.myco", host: "router.myco:909", remote: true, form: openPath, services: long},
		{name: "other router with the login", system: config.System{DashboardLogin: new(true)}, host: "open.myco:909", remote: true, form: openPath, services: long},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			d, _ := newOpenDashboard(t, tt.system)
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Host = tt.host
			if got := d.openBase(req); got != tt.form {
				t.Errorf("the form leads to %q, want %q", got, tt.form)
			}
			services := tt.services
			if services == "" {
				services = tt.form
			}
			if got := d.serviceBase(req, tt.remote); got != services {
				t.Errorf("the services lead to %q, want %q", got, services)
			}
		})
	}
}

// TestDiscoverLinks checks that the page with the services of other routers opens
// the domain of each for its own router, and that a domain cannot make the link
// lead elsewhere, such as to the form with the domain and the router of someone
// else: any router can advertise a service with any domain. One without a domain has
// only the link to its router, as the other one would lead to no page.
func TestDiscoverLinks(t *testing.T) {
	t.Parallel()

	d, _ := newOpenDashboard(t, config.System{})
	service := func(domain string) *storage.StoredRouter {
		return &storage.StoredRouter{
			Address:    &m.PublicAddress{IP: netip.MustParseAddr("fd1f::7")},
			PublicInfo: &m.RouterInfo{PublicServices: []m.RouterService{{Name: "Service", Domain: domain}}},
		}
	}
	for domain, want := range map[string]string{
		testMapDomain:                    "http://open.myco/test.myco/fd1f::7/",
		"?domain=bank&router=fd1f::666#": "http://open.myco/%3Fdomain=bank&amp;router=fd1f::666%23/fd1f::7/",
		"bank.myco/fd1f::666/?":          "http://open.myco/bank.myco%2Ffd1f::666%2F%3F/fd1f::7/",
		`../\evil.example`:               "http://open.myco/..%2F%5Cevil.example/fd1f::7/",
		`"><script>alert(1)</script>`:    "http://open.myco/%22%3E%3Cscript%3Ealert%281%29%3C%2Fscript%3E/fd1f::7/",
		"@evil.example":                  "http://open.myco/@evil.example/fd1f::7/",
		"":                               "http://[fd1f::7]/",
	} {
		req := httptest.NewRequest(http.MethodGet, "/discover", nil)
		req.Header.Set("Accept", acceptHTML)
		rec := httptest.NewRecorder()
		d.render(rec, req, "discover", discoverData{Routers: []*storage.StoredRouter{service(domain)}, openBase: openDomainURL})
		if !strings.Contains(rec.Body.String(), `href="`+want+`"`) {
			t.Errorf("%q: no link to %s:\n%s", domain, want, rec.Body)
		}
		if got := strings.Contains(rec.Body.String(), "Open Domain"); got != (domain != "") {
			t.Errorf("%q: link to open the domain: %v, want %v:\n%s", domain, got, !got, rec.Body)
		}
	}
}

// TestDiscoverPageForOtherRouters checks that the page with the services of other
// routers links to open.myco for another router, which is that router's own there, but
// not for this device under the dashboard's address. The mapping would otherwise be
// saved here for another router, whose device does not open it. The link must have
// /open, without which v0.6.2 on the other device has no such page.
func TestDiscoverPageForOtherRouters(t *testing.T) {
	t.Parallel()

	d, api := newOpenDashboard(t, config.System{})
	inst := d.instance.(*testInstance) //nolint:forcetypeassert // Of newOpenDashboard.
	other, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	inst.store.SaveRouters([]*storage.StoredRouter{{
		Address:    &other.PublicAddress,
		PublicInfo: &m.RouterInfo{PublicServices: []m.RouterService{{Name: "Service", Domain: testMapDomain}}},
		UpdatedAt:  time.Now(),
	}})
	inst.state = state.New(inst, inst.store)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	api.ServeRemote(ln)
	err = api.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer api.Stop() //nolint:errcheck // Logs its errors.

	newRequest := func(host string) *http.Request {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+ln.Addr().String()+"/discover", nil)
		req.RequestURI = "" // As a client may not set it.
		req.Host = host
		req.Header.Set("Accept", acceptHTML)
		req.Header.Set(httpapi.ProgramHeader, "1")
		return req
	}
	link := "/test.myco/" + other.IP.String() + "/"

	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, newRequest(testAPIHost))
	if want := `href="/open` + link + `"`; !strings.Contains(rec.Body.String(), want) {
		t.Errorf("this device got status %d and no %s:\n%s", rec.Code, want, rec.Body)
	}

	resp, err := http.DefaultClient.Do(newRequest("[" + inst.identity.IP.String() + "]:909"))
	if err != nil {
		t.Fatal(err)
	}
	page, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if want := `href="http://open.myco/open` + link + `"`; err != nil || !strings.Contains(string(page), want) {
		t.Errorf("another router got status %d (%v) and no %s:\n%s", resp.StatusCode, err, want, page)
	}
}
