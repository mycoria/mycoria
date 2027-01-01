package dashboard

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/mycoria/mycoria/api/httpapi"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
)

// TestLoginPage checks that every page of the dashboard answers who is not
// logged in with the login page, as HTML and as text, that this page says how
// to log in and whether the code was wrong, and that it shows neither the code
// nor anything about the router, as any website that points its name at the
// router can read it; and that the assets, which the page needs, are served.
func TestLoginPage(t *testing.T) {
	t.Parallel()

	identity, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	inst := &testInstance{config: config.MakeTestConfig(config.Store{System: config.System{DashboardLogin: new(true)}}), identity: identity}
	inst.api, err = httpapi.New(inst, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = New(inst)
	if err != nil {
		t.Fatal(err)
	}
	get := func(method, path, accept string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://evil.example"+path, nil)
		req.Header.Set("Accept", accept)
		req.Header.Set("Origin", "http://evil.example")
		rec := httptest.NewRecorder()
		inst.api.ServeHTTP(rec, req)
		return rec
	}

	const badCode = "This code is wrong"
	for _, accept := range []string{acceptHTML, "text/plain"} {
		for _, target := range []struct {
			method, path string
			bad          bool
		}{
			{http.MethodGet, "/", false},
			{http.MethodPost, "/", false},
			{http.MethodGet, "/overview", false},
			{http.MethodGet, "/discover", false},
			{http.MethodGet, "/table", false},
			{http.MethodGet, "/mappings", false},
			{http.MethodPost, "/mappings", false},
			{http.MethodGet, "/routers", false},
			{http.MethodPost, "/routers", false},
			{http.MethodGet, "/info", false},
			{http.MethodGet, "/open/test.myco/fd00::1", false},
			{http.MethodPost, "/open/test.myco/fd00::1", false},
			{http.MethodGet, "/unknown", false},
			{http.MethodGet, "/login", false},
			{http.MethodGet, "/login?code=leaked<b>", true},
		} {
			rec := get(target.method, target.path, accept)
			body := rec.Body.String()
			name := target.method + " " + target.path + " as " + accept
			if rec.Code != http.StatusForbidden || !strings.Contains(body, "mycoria dashboard") {
				t.Errorf("%s: got status %d without the login page: %s", name, rec.Code, body)
			}
			if strings.Contains(body, badCode) != target.bad {
				t.Errorf("%s: the page says that the code is wrong: %v, want %v", name, !target.bad, target.bad)
			}
			for _, private := range []string{identity.IP.String(), identity.IP.StringExpanded()[:19], testVersion, "leaked"} {
				if strings.Contains(body, private) {
					t.Errorf("%s: the page shows %q", name, private)
				}
			}
		}
	}

	// The form returns to the page that was asked for: it has no action, and
	// keeps the query.
	body := get(http.MethodGet, `/open?domain=te"st&router=fd00::1&code=x`, acceptHTML).Body.String()
	_, form, _ := strings.Cut(body, "<form ")
	form, _, _ = strings.Cut(form, "</form>")
	for _, want := range []string{`name="domain" value="te&#34;st"`, `name="router" value="fd00::1"`} {
		if !strings.Contains(form, want) {
			t.Errorf("the login form does not have %s: %s", want, form)
		}
	}
	if strings.Contains(form, "action=") || strings.Count(form, `name="code"`) != 1 {
		t.Errorf("the login form does not return to its page with one code: %s", form)
	}

	if !strings.Contains(body, "allow cookies") {
		t.Errorf("the page does not tell a browser without cookies why it shows again: %s", body)
	}

	rec := get(http.MethodGet, "/assets/mycoria.css", "*/*")
	if rec.Code != http.StatusOK {
		t.Errorf("the login page's style sheet got status %d", rec.Code)
	}
}

// TestAssetsETag checks that the ETag of the assets, which any website that
// points its name at the router can read if the dashboard needs a login, is the
// same for every router, so that it neither tells when the router started nor
// recognizes a user; and that it changes with the files, or browsers would keep
// those of an older release.
func TestAssetsETag(t *testing.T) {
	t.Parallel()

	var etags [2]string
	for i := range etags {
		inst := &testInstance{config: config.MakeTestConfig(config.Store{System: config.System{DashboardLogin: new(true)}})}
		var err error
		inst.api, err = httpapi.New(inst, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = New(inst)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		inst.api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://evil.example/assets/mycoria.css", nil))
		etags[i] = rec.Header().Get("ETag")
	}
	if etags[0] == "" || etags[0] != etags[1] {
		t.Errorf("two routers have the ETags %q, want the same one", etags)
	}

	seen := make(map[string]string)
	for name, files := range map[string]fstest.MapFS{
		"files":          {"a": {Data: []byte("x")}, "b": {Data: []byte("y")}},
		"other content":  {"a": {Data: []byte("x")}, "b": {Data: []byte("z")}},
		"other name":     {"a": {Data: []byte("x")}, "c": {Data: []byte("y")}},
		"moved content":  {"a": {Data: []byte("xy")}, "b": {Data: nil}},
		"a file is gone": {"a": {Data: []byte("x")}},
	} {
		etag, err := filesETag(files)
		if err != nil {
			t.Fatal(err)
		}
		if other, ok := seen[etag]; ok {
			t.Errorf("%s: same ETag %s as %s", name, etag, other)
		}
		seen[etag] = name
	}
}
