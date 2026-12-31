package httpapi

import (
	"cmp"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/mycoria/mycoria/config"
)

const (
	acceptHTML = "text/html,application/xhtml+xml,*/*;q=0.8"
	acceptAny  = "*/*"
)

// refreshURL matches the URL that a page makes the browser load.
var refreshURL = regexp.MustCompile(`<meta http-equiv="refresh" content="0;url=([^"]*)">`)

// serve returns the answer of the API to a browser that opens target, a path
// and query, at the API's own address with the cookies.
func serve(t *testing.T, api *API, target string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, "http://router.myco/", nil)
	var err error
	req.URL, err = url.ParseRequestURI(target)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", acceptHTML)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, req)
	return rec
}

// setCookies returns the cookies that the answer sets.
func setCookies(rec *httptest.ResponseRecorder) []*http.Cookie {
	resp := rec.Result()
	defer resp.Body.Close() //nolint:errcheck // Of a recorder.
	return resp.Cookies()
}

// TestVisit checks the way of a browser: a page without data
// sets a cookie that no other website can make the browser send, and leads to
// the page that it asked for, without the mark of the second request; a browser
// that keeps no cookies is told so instead of loading the page forever; and
// after a restart of the router, the browser gets there in the same way.
func TestVisit(t *testing.T) {
	t.Parallel()

	const target = "/open?domain=test&router=fd00%3A%3A1"
	api := newTestAPI(t, config.System{})

	first := serve(t, api, target)
	if first.Code != http.StatusOK || strings.Contains(first.Body.String(), testAnswer) {
		t.Fatalf("the first request got status %d and %q", first.Code, first.Body)
	}
	if got := first.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("the browser may show the first page again later: got Cache-Control %q", got)
	}
	cookies := setCookies(first)
	if len(cookies) != 1 {
		t.Fatalf("got the cookies %v, want one", cookies)
	}
	if c := cookies[0]; !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Domain != "" || c.Path != "/" {
		t.Errorf("scripts or other websites can use the cookie %+v", c)
	}
	match := refreshURL.FindStringSubmatch(first.Body.String())
	if match == nil {
		t.Fatalf("the page does not load itself again: %s", first.Body)
	}
	next := html.UnescapeString(match[1])

	second := serve(t, api, next, cookies...)
	if got := second.Header().Get("Location"); second.Code != http.StatusSeeOther || got != target {
		t.Errorf("the second request got status %d and location %q, want %q", second.Code, got, target)
	}
	if rec := serve(t, api, target, cookies...); rec.Code != http.StatusOK || rec.Body.String() != testAnswer {
		t.Errorf("with the cookie, got status %d and %q", rec.Code, rec.Body)
	}

	noCookies := serve(t, api, next)
	if noCookies.Code != http.StatusForbidden || !strings.Contains(noCookies.Body.String(), "Allow cookies") ||
		refreshURL.MatchString(noCookies.Body.String()) {
		t.Errorf("a browser without cookies got status %d and %s", noCookies.Code, noCookies.Body)
	}

	restarted := serve(t, newTestAPI(t, config.System{}), target, cookies...)
	if len(setCookies(restarted)) != 1 || !refreshURL.MatchString(restarted.Body.String()) {
		t.Errorf("after a restart, got status %d and %s", restarted.Code, restarted.Body)
	}
}

// TestVisitGuardsHandlers checks that the API serves no handler to a request
// that is neither part of a visit nor from a program that says so: these are all
// requests that a website can make the user's browser send, and those of a
// service that loads a URL for others.
func TestVisitGuardsHandlers(t *testing.T) {
	t.Parallel()

	api := newTestAPI(t, config.System{})
	visitCookie := func(value string) *http.Cookie { return requestCookie(visitName, value) }

	for _, tt := range []struct {
		name    string
		method  string
		path    string
		accept  string
		program string // The value of ProgramHeader.
		cookies []*http.Cookie
		want    string // Empty if the request is refused.
	}{
		{name: "link", accept: acceptHTML},
		{name: "image", accept: "image/avif,image/webp,*/*;q=0.8"},
		{name: "script", accept: acceptAny},
		{name: "no accept header"},
		{name: "form", method: http.MethodPost, accept: acceptHTML},
		{name: "marked form", method: http.MethodPost, path: "/?" + visitName + "=1", accept: acceptHTML},
		{name: "marked link", path: "/?" + visitName + "=1", accept: acceptHTML},
		{name: "preflight for the header of programs", method: http.MethodOptions, accept: acceptAny},
		{name: "empty cookie", accept: acceptHTML, cookies: []*http.Cookie{visitCookie("")}},
		{name: "guessed cookie", accept: acceptHTML, cookies: []*http.Cookie{visitCookie(strings.Repeat("0", len(api.visitToken)))}},
		{name: "part of the cookie", accept: acceptHTML, cookies: []*http.Cookie{visitCookie(api.visitToken[:8])}},

		{name: "visit", accept: acceptHTML, cookies: []*http.Cookie{visitCookie(api.visitToken)}, want: testAnswer},
		{name: "visit with an old cookie too", accept: acceptHTML, cookies: []*http.Cookie{visitCookie("old"), visitCookie(api.visitToken)}, want: testAnswer},
		{name: "form of a visit", method: http.MethodPost, accept: acceptHTML, cookies: []*http.Cookie{visitCookie(api.visitToken)}, want: testAnswer},
		{name: "program", accept: acceptAny, program: "1", want: testAnswer},
		{name: "change by a program", method: http.MethodPost, program: "1", want: testAnswer},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			req := httptest.NewRequest(cmp.Or(tt.method, http.MethodGet), "http://router.myco"+cmp.Or(tt.path, "/"), nil)
			if tt.accept != "" {
				req.Header.Set("Accept", tt.accept)
			}
			if tt.program != "" {
				req.Header.Set(ProgramHeader, tt.program)
			}
			for _, cookie := range tt.cookies {
				req.AddCookie(cookie)
			}
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, req)

			body := rec.Body.String()
			switch {
			case tt.want != "" && (rec.Code != http.StatusOK || body != tt.want):
				t.Errorf("got status %d with %q, want %q", rec.Code, body, tt.want)
			case tt.want == "" && strings.Contains(body, testAnswer):
				t.Errorf("served with status %d: %q", rec.Code, body)
			case tt.want == "" && rec.Code == http.StatusOK && !refreshURL.MatchString(body):
				t.Errorf("neither refused nor led to a visit: %q", body)
			}
		})
	}
}

// TestVisitReturns checks that a visit leads to no other host, which a link
// could name in its path, and that nothing in a link becomes a part of the
// page.
func TestVisitReturns(t *testing.T) {
	t.Parallel()

	api := newTestAPI(t, config.System{})
	for target, want := range map[string]string{
		"/":                                "/?mycoria-visit=1",
		testLink:                           "/open/test.myco/fd00::1/?mycoria-visit=1",
		"/open/b%C3%BCcher.myco/fd00::1":   "/open/b%C3%BCcher.myco/fd00::1?mycoria-visit=1",
		"/open?router=x&domain=y":          "/open?domain=y&router=x&mycoria-visit=1",
		"//evil.example/":                  "/evil.example/?mycoria-visit=1",
		`/\evil.example/`:                  "/%5Cevil.example/?mycoria-visit=1",
		`/x?a="><script>alert(1)</script>`: "/x?a=%22%3E%3Cscript%3Ealert%281%29%3C%2Fscript%3E&mycoria-visit=1",
		`/x"><b>;url=http://evil.example`:  "/x%22%3E%3Cb%3E;url=http://evil.example?mycoria-visit=1",
	} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()

			body := serve(t, api, target).Body.String()
			match := refreshURL.FindStringSubmatch(body)
			if match == nil || html.UnescapeString(match[1]) != want {
				t.Errorf("got %q, want the URL %s", match, want)
			}
			if strings.Contains(body, "<script") || strings.Contains(body, "<b>") {
				t.Errorf("a link adds to the page: %s", body)
			}
		})
	}
}
