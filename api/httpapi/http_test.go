package httpapi

import (
	"cmp"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/state"
)

// testInstance is an instance with only a config.
type testInstance struct {
	config *config.Config
}

func (i *testInstance) Version() string        { return "test" }
func (i *testInstance) Config() *config.Config { return i.config }
func (i *testInstance) Identity() *m.Address   { return nil }
func (i *testInstance) State() *state.State    { return nil }

// TestCrossSiteRequests checks that the API refuses what a page of another
// origin requests where the browser tells of it, also a page on another port of
// the same host; that links from other sites work, as those to /open/ need; and
// that no answer lets a page of another origin read it, or embed it, which the
// browser enforces where it does not tell.
func TestCrossSiteRequests(t *testing.T) {
	t.Parallel()

	const (
		tunnel = "localhost:8080"
		router = "router.myco"

		otherPort = "http://localhost:3000"
	)
	for _, tt := range []struct {
		name    string
		method  string
		host    string
		origin  string
		fetch   string // The headers Sec-Fetch-Site, -Mode and -Dest.
		refused bool
	}{
		{name: "typed address", host: tunnel, fetch: "none navigate document"},
		{name: "own link", host: tunnel, fetch: "same-origin navigate document"},
		{name: "own form", method: http.MethodPost, host: tunnel, origin: "http://localhost:8080", fetch: "same-origin navigate document"},
		{name: "own style sheet", host: tunnel, fetch: "same-origin no-cors style"},
		{name: "link", host: tunnel, fetch: "cross-site navigate document"},
		{name: "link from another port", host: tunnel, fetch: "same-site navigate document"},
		{name: "link without Sec-Fetch headers", host: router},
		{name: "own form without Sec-Fetch headers", method: http.MethodPost, host: router, origin: "http://router.myco"},
		{name: "own form behind a proxy without the port", method: http.MethodPost, host: router, origin: "http://router.myco:8080"},

		{name: "image", host: tunnel, fetch: "cross-site no-cors image", refused: true},
		{name: "image on another port", host: tunnel, fetch: "same-site no-cors image", refused: true},
		{name: "frame", host: tunnel, fetch: "cross-site navigate iframe", refused: true},
		{name: "form", method: http.MethodPost, host: tunnel, fetch: "cross-site navigate document", refused: true},
		{name: "script", host: tunnel, origin: "http://evil.example", fetch: "cross-site cors empty", refused: true},
		{name: "script on another port", host: tunnel, origin: otherPort, fetch: "same-site cors empty", refused: true},
		{name: "script on another port in an old browser", host: tunnel, origin: otherPort, refused: true},
		{name: "form on another port of an IP address", method: http.MethodPost, host: "192.0.2.1:8080", origin: "http://192.0.2.1:3000", refused: true},
		{name: "script on localhost", host: router, origin: otherPort, refused: true},
		{name: "script on [::1]", host: router, origin: "http://[::1]:3000", refused: true},
		{name: "script without Sec-Fetch headers", host: router, origin: "http://evil.example", refused: true},
		{name: "preflight on localhost", method: http.MethodOptions, host: router, origin: otherPort, refused: true},
		{name: "sandboxed page", method: http.MethodPost, host: router, origin: "null", refused: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			api, err := New(&testInstance{config: config.MakeTestConfig(config.Store{})}, nil)
			if err != nil {
				t.Fatal(err)
			}
			api.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
			req := httptest.NewRequest(cmp.Or(tt.method, http.MethodGet), "http://"+tt.host+"/", nil)
			if tt.origin != "" {
				req.Header.Set("Origin", tt.origin)
			}
			for i, value := range strings.Fields(tt.fetch) {
				req.Header.Set([]string{"Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest"}[i], value)
			}
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, req)

			want := http.StatusOK
			if tt.refused {
				want = http.StatusForbidden
			}
			if rec.Code != want {
				t.Errorf("got status %d, want %d", rec.Code, want)
			}
			if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
				t.Errorf("scripts of %s may read the answer", got)
			}
			if got := rec.Header().Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
				t.Errorf("other sites may embed the answer: got the policy %q", got)
			}
		})
	}
}
