package httpapi

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mycoria/mycoria/config"
)

// testLogin returns the login of a key of 32 times the byte b.
func testLogin(t *testing.T, b byte) *Login {
	t.Helper()

	l, err := NewLogin(bytes.Repeat([]byte{b}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// testToken returns a token of the login l.
func testToken(t *testing.T, l *Login, context string, end time.Time) string {
	t.Helper()

	token, err := l.newToken(context, end)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// TestLoginTokens checks that a code or a cookie is valid only as such, until
// its end, and only as the key made it: anything else would let a program that
// does not have the key use the dashboard, or a code that anyone saw keep
// working.
func TestLoginTokens(t *testing.T) {
	t.Parallel()

	l := testLogin(t, 1)
	now := time.Now()
	valid := testToken(t, l, loginCodeContext, now.Add(time.Minute))
	flip := func(i int) string {
		data, err := base64.RawURLEncoding.DecodeString(valid)
		if err != nil {
			t.Fatal(err)
		}
		data[i] ^= 1
		return base64.RawURLEncoding.EncodeToString(data)
	}

	for _, tt := range []struct {
		name  string
		token string
		ok    bool
	}{
		{"valid", valid, true},
		{"of the same key in another process", testToken(t, testLogin(t, 1), loginCodeContext, now.Add(time.Minute)), true},
		{"empty", "", false},
		{"short", valid[:len(valid)-1], false},
		{"long", valid + "A", false},
		{"not base64", strings.Repeat("!", len(valid)), false},
		{"line breaks", strings.Repeat("\n", len(valid)), false},
		{"expired", testToken(t, l, loginCodeContext, now), false},
		{"of another use", testToken(t, l, loginCookieContext, now.Add(time.Minute)), false},
		{"of another key", testToken(t, testLogin(t, 2), loginCodeContext, now.Add(time.Minute)), false},
		{"other end", flip(loginEndSize - 1), false},
		{"other nonce", flip(loginEndSize), false},
		{"other proof", flip(loginTokenSize - 1), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, _, ok := l.checkToken(loginCodeContext, tt.token, now)
			if ok != tt.ok {
				t.Errorf("valid %v, want %v", ok, tt.ok)
			}
		})
	}

	for _, key := range [][]byte{nil, make([]byte, 32), bytes.Repeat([]byte{1}, 31)} {
		_, err := NewLogin(key)
		if err == nil {
			t.Errorf("made a login of the key %x, which can be guessed", key)
		}
	}
}

// TestLoginLifetimes checks how long a new code works, the cookie that a browser
// gets for it, and the login of a single request: as long as the README says, and
// not longer, or a code in a chat or a screenshot would let others in for days. It
// also checks that the cookies of two routers have different names: a browser
// sends both to localhost, where each login would end the other one otherwise.
func TestLoginLifetimes(t *testing.T) {
	t.Parallel()

	if testLogin(t, 1).cookieName == testLogin(t, 2).cookieName {
		t.Error("the cookies of two routers have the same name")
	}

	synctest.Test(t, func(t *testing.T) {
		l, now := testLogin(t, 1), time.Now()
		check := func(name string, lifetime time.Duration, valid func(at time.Time) bool) {
			t.Helper()
			if !valid(now.Add(lifetime-time.Second)) || valid(now.Add(lifetime)) {
				t.Errorf("%s: want it to work for %s and not longer", name, lifetime)
			}
		}

		code, err := l.NewCode()
		if err != nil {
			t.Fatal(err)
		}
		check("code", 5*time.Minute, func(at time.Time) bool {
			_, _, ok := l.checkToken(loginCodeContext, code, at)
			return ok
		})

		cookie, ok := l.redeem(code, now)
		if !ok {
			t.Fatal("valid code refused")
		}
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(cookie)
		const month = 30 * 24 * time.Hour
		check("cookie", month, func(at time.Time) bool { return l.loggedIn(req, at) })
		if !cookie.Expires.Equal(now.Add(month)) {
			t.Errorf("the browser keeps the cookie until %s, want %s", cookie.Expires, now.Add(month))
		}

		req = httptest.NewRequest(http.MethodGet, "/", nil)
		err = l.Authorize(req)
		if err != nil {
			t.Fatal(err)
		}
		check("single request", time.Minute, func(at time.Time) bool { return l.loggedIn(req, at) })
	})
}

// TestLoginCodeOnce checks that a code logs in one browser only, so that a link
// that others see after its use is worthless, also when they write it in another
// way that decodes alike; that no cookie goes to other hosts, on which the
// login's protection against websites rests; and that the router forgets used
// codes once they ended, so that they do not fill its memory. The steps run in
// order on one login.
func TestLoginCodeOnce(t *testing.T) {
	t.Parallel()

	l := testLogin(t, 1)
	now := time.Now()
	code := testToken(t, l, loginCodeContext, now.Add(time.Minute))
	cookie, ok := l.redeem(" "+code+"\n", now) // As pasted from a terminal.
	if !ok {
		t.Fatal("valid code refused")
	}
	if cookie.Domain != "" {
		t.Errorf("the browser sends the cookie to the hosts of %s, want only to the one that set it", cookie.Domain)
	}
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode {
		t.Errorf("scripts or other websites can use the cookie %+v", cookie)
	}
	_, ok = l.redeem(code, now)
	if ok {
		t.Fatal("code works twice")
	}
	// The last character holds four bits of the proof and two that base64 skips.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, code[len(code)-1])
	other := code[:len(code)-1] + alphabet[last^1:last^1+1]
	_, _, ok = l.checkToken(loginCodeContext, other, now)
	if !ok {
		t.Error("the other spelling of the code does not decode alike, so it tests nothing")
	}
	_, ok = l.redeem(other, now)
	if ok {
		t.Error("code works again in another spelling")
	}

	_, ok = l.redeem(testToken(t, l, loginCodeContext, now.Add(time.Hour)), now.Add(time.Minute))
	if !ok {
		t.Fatal("second code refused")
	}
	if len(l.used) != 1 {
		t.Errorf("%d used codes held, want only the one that has not ended", len(l.used))
	}
}

// TestLoginGuardsHandlers checks that the API serves no handler without a
// valid cookie but the public ones, whatever the host, the method and the form
// of the path, so that neither a program on the host nor a website that points
// its name at the API can use the dashboard; and that with the cookie, it
// serves every host.
func TestLoginGuardsHandlers(t *testing.T) {
	t.Parallel()

	api := newTestAPI(t, config.System{DashboardLogin: new(true)})
	api.HandlePublicFunc("/assets/", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(testAsset)) })
	l := testLogin(t, 1)
	valid := testToken(t, l, loginCookieContext, time.Now().Add(time.Minute))

	for _, tt := range []struct {
		name   string
		method string
		path   string
		cookie string // The value of the login cookie; none if empty.
		want   string // Empty if the request is refused.
	}{
		{name: "no cookie", path: "/"},
		{name: "change without cookie", method: http.MethodPost, path: "/"},
		{name: "preflight without cookie", method: http.MethodOptions, path: "/"},
		{name: "valid cookie", path: "/", cookie: valid, want: testAnswer},
		{name: "change with valid cookie", method: http.MethodPost, path: "/", cookie: valid, want: testAnswer},
		{name: "code as cookie", path: "/", cookie: testToken(t, l, loginCodeContext, time.Now().Add(time.Minute))},
		{name: "expired cookie", path: "/", cookie: testToken(t, l, loginCookieContext, time.Now().Add(-time.Minute))},
		{name: "cookie of another router", path: "/", cookie: testToken(t, testLogin(t, 2), loginCookieContext, time.Now().Add(time.Minute))},
		{name: "code in the wrong path", path: "/?code=" + testToken(t, l, loginCodeContext, time.Now().Add(time.Minute))},
		{name: testAsset, path: "/assets/x.css", want: testAsset},
		{name: "path through the assets", path: "/assets/../"},
		{name: "escaped path through the assets", path: "/assets%2f..%2f"},
		{name: "unclean path through the assets", method: http.MethodConnect, path: "/x/../assets/../"},
		{name: "path like the assets", path: "/assetsx"},
		{name: "path below the login", path: "/login/x"},
		{name: "other method of the login", method: http.MethodPost, path: "/login"},
	} {
		for _, host := range []string{"192.0.2.1", "localhost:8080", "myserver", testEvilHost} {
			t.Run(tt.name+" on "+host, func(t *testing.T) {
				t.Parallel()

				method := cmp.Or(tt.method, http.MethodGet)
				req := httptest.NewRequest(method, "http://"+host+tt.path, nil)
				req.Header.Set("Origin", "http://"+host)
				if tt.cookie != "" {
					req.Header.Set("Cookie", l.cookieName+"="+tt.cookie)
				}
				rec := httptest.NewRecorder()
				api.ServeHTTP(rec, req)

				body := rec.Body.String()
				switch {
				case tt.want != "" && (rec.Code != http.StatusOK || body != tt.want):
					t.Errorf("got status %d with %q, want %q", rec.Code, body, tt.want)
				case tt.want == "" && (rec.Code < 300 || strings.Contains(body, testAnswer)):
					t.Errorf("served with status %d: %q", rec.Code, body)
				}
			})
		}
	}
}

// TestLoginFlow checks the way of a browser: a page asks for the login, the
// code gives the cookie under any host, the cookie opens the page, also after a
// restart of the router with the same key, and not with a new one. A code that
// is not valid gives no cookie, and the login page learns of it. A code is used
// up also by a browser that is logged in already, or whoever sees it in the
// address could still log in with it. The steps run in order on one API.
func TestLoginFlow(t *testing.T) {
	t.Parallel()

	api := newTestAPI(t, config.System{DashboardLogin: new(true)})
	badCodes := 0
	api.SetLoginPage(func(w http.ResponseWriter, _ *http.Request, badCode bool) {
		if badCode {
			badCodes++
		}
		w.WriteHeader(http.StatusForbidden)
	})
	type response struct {
		status   int
		location string
		cookies  []*http.Cookie
	}
	get := func(api *API, target string, cookies ...*http.Cookie) response {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, req)
		resp := rec.Result()
		defer resp.Body.Close() //nolint:errcheck // Of a recorder.
		return response{resp.StatusCode, resp.Header.Get("Location"), resp.Cookies()}
	}

	loginURL, err := api.LoginURL(URL(api.instance.Config(), netip.MustParseAddr(testRouterIP)))
	if err != nil {
		t.Fatal(err)
	}
	link, err := url.Parse(loginURL)
	if err != nil {
		t.Fatal(err)
	}
	if link.Host != "[fd00::b909]" {
		t.Errorf("link opens %s, want the API address", link.Host)
	}
	link.Host = "myserver:8080" // As a script builds it.

	for _, code := range []string{"", "wrong"} {
		resp := get(api, "http://myserver:8080/login?code="+code)
		if resp.status != http.StatusForbidden || len(resp.cookies) != 0 {
			t.Errorf("code %q: got status %d and the cookies %v", code, resp.status, resp.cookies)
		}
	}
	if badCodes != 1 {
		t.Errorf("login page told of %d bad codes, want 1", badCodes)
	}

	resp := get(api, link.String())
	if resp.status != http.StatusSeeOther || resp.location != "/login" || len(resp.cookies) != 1 {
		t.Fatalf("login got status %d, location %q and the cookies %v", resp.status, resp.location, resp.cookies)
	}
	cookie := resp.cookies[0]
	if resp := get(api, "http://myserver:8080/", cookie); resp.status != http.StatusOK {
		t.Errorf("logged in, but got status %d", resp.status)
	}
	if resp := get(api, link.String()); resp.status != http.StatusForbidden {
		t.Errorf("second browser with the code got status %d", resp.status)
	}
	if resp := get(api, link.String(), cookie); resp.status != http.StatusSeeOther {
		t.Errorf("the same browser with the code again got status %d, want to go to the dashboard", resp.status)
	}
	code, err := api.login.NewCode()
	if err != nil {
		t.Fatal(err)
	}
	resp = get(api, "http://myserver:8080/table?code="+code, cookie)
	if resp.status != http.StatusSeeOther || resp.location != "/table" || len(resp.cookies) != 1 {
		t.Errorf("a new code while logged in got status %d, location %q and the cookies %v, want a new login", resp.status, resp.location, resp.cookies)
	}
	if resp := get(api, "http://myserver:8080/table?code="+code); resp.status != http.StatusForbidden {
		t.Errorf("a code that was used while logged in works again: got status %d", resp.status)
	}
	if resp := get(api, "http://myserver:8080/login", cookie); resp.location != "/" {
		t.Errorf("after the login, the browser goes to %q, want the dashboard", resp.location)
	}

	if resp := get(newTestAPI(t, config.System{DashboardLogin: new(true)}), "http://myserver:8080/", cookie); resp.status != http.StatusOK {
		t.Errorf("after a restart, got status %d", resp.status)
	}
	other, err := New(&testInstance{config: config.MakeTestConfig(config.Store{System: config.System{DashboardLogin: new(true)}})}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	other.HandleFunc("/", func(http.ResponseWriter, *http.Request) {})
	if resp := get(other, "http://myserver:8080/", cookie); resp.status != http.StatusForbidden {
		t.Errorf("after a restart with a new key, got status %d", resp.status)
	}
}

// TestLoginReturns checks that a login sends the browser to the page that it
// asked for, without the code and with the rest of the query as it was, so that links
// from websites to /open/ lead there also for who is not logged in yet; and never to
// another host, which a link could name in its path.
func TestLoginReturns(t *testing.T) {
	t.Parallel()

	const onHost = "/evil.example/" // A path, not a host.
	api := newTestAPI(t, config.System{DashboardLogin: new(true)})
	for _, tt := range []struct {
		target string // The code is added to its query.
		want   string
	}{
		{"/", "/"},
		{testLink, testLink},
		{"/open/test.myco/fd00::1/a/b", "/open/test.myco/fd00::1/a/b"},
		{"/open/b%C3%BCcher.myco/fd00::1/", "/open/b%C3%BCcher.myco/fd00::1/"},
		{"/open?domain=test&router=fd00%3A%3A1", "/open?domain=test&router=fd00%3A%3A1"},
		{"/open/test.myco/fd00::1/?flag&b=2&a=1;c&d=100%", "/open/test.myco/fd00::1/?flag&b=2&a=1;c&d=100%"},
		{"//evil.example/", onHost},
		{"///evil.example/", onHost},
		{`/\evil.example/`, "/%5Cevil.example/"},
		{"/%5C/evil.example/", "/%5C/evil.example/"},
		{"/.//evil.example/", onHost},
	} {
		t.Run(tt.target, func(t *testing.T) {
			t.Parallel()

			code, err := testLogin(t, 1).NewCode()
			if err != nil {
				t.Fatal(err)
			}
			path, query, hasQuery := strings.Cut(tt.target, "?")
			if hasQuery {
				query += "&"
			}
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.URL, err = url.ParseRequestURI(path + "?" + query + "code=" + code)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, req)
			if got := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || got != tt.want {
				t.Errorf("got status %d and location %q, want %q", rec.Code, got, tt.want)
			}
		})
	}
}

// TestURL checks that the URL of the dashboard is one that a browser on the
// host can open, also if system.api_listen names every address; and that of a
// router whose host cannot open it, the one for other routers.
func TestURL(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		system config.System
		want   string
	}{
		{config.System{}, "http://[fd00::b909]"},
		{config.System{APIListen: testListen}, "http://" + testListen},
		{config.System{APIListen: "0.0.0.0:8080"}, "http://" + testListen},
		{config.System{APIListen: "[::]:8080"}, "http://[::1]:8080"},
		{config.System{APIListen: "192.0.2.1:80"}, "http://192.0.2.1:80"},
		{config.System{APIListen: "[2001:db8::1]:8"}, "http://[2001:db8::1]:8"},
		{config.System{DashboardFor: []string{testOtherIP}}, "http://[fd00::b909]"},
		{config.System{DisableTun: true, APIListen: testListen, DashboardFor: []string{testOtherIP}}, "http://" + testListen},
		{config.System{DisableTun: true, DashboardFor: []string{testOtherIP}}, "http://[fd1f::909]:909"},
	} {
		got := URL(config.MakeTestConfig(config.Store{System: tt.system}), netip.MustParseAddr(testRouterIP))
		if got != tt.want {
			t.Errorf("settings %+v: got %s, want %s", tt.system, got, tt.want)
		}
	}
}

// FuzzLoginToken checks that no code or cookie, which any program can send,
// panics the check, and that none passes it that the key did not make.
func FuzzLoginToken(f *testing.F) {
	l, err := NewLogin(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		f.Fatal(err)
	}
	// The fuzzer's processes must agree on the one token, so it has no random
	// nonce and ends in the year 2255.
	payload := append([]byte{0, 0, 0, 2, 0x18, 0x71, 0x1a, 0}, make([]byte, loginNonceSize)...)
	proof, err := l.proof(loginCookieContext, payload)
	if err != nil {
		f.Fatal(err)
	}
	valid := base64.RawURLEncoding.EncodeToString(slices.Concat(payload, proof))
	_, _, ok := l.checkToken(loginCookieContext, valid, time.Now())
	if !ok {
		f.Fatal("valid token refused")
	}
	f.Add("")
	f.Add(valid)
	f.Add(valid[1:])
	f.Add(strings.Repeat("\n", len(valid)))
	f.Fuzz(func(t *testing.T, token string) {
		got, _, ok := l.checkToken(loginCookieContext, token, time.Now())
		if ok && got != string(payload) {
			t.Errorf("accepted %q", token)
		}
	})
}
