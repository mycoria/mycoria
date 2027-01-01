package httpapi

import (
	"crypto/subtle"
	"encoding/hex"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/mycoria/crop"
)

// Without the login, the API serves only the device that the router runs on: it
// listens on an address that exists on that device alone, unless the config sets
// another one and turns the login off, and hostAllowed refuses every name that a
// website could point at it. The routers in system.dashboard_for reach a listener
// of their own, whose hosts hostAllowed checks too, see API.ServeRemote. A visit
// then keeps out the websites that the user opens, whose requests come from the
// same device as the user's own: a browser first gets a page without data, which
// sets a cookie and loads itself again, and only then the page that it asked for.
// It sends the cookie with no request that another website makes, and does not
// take it for what a website loads in the background. A link from a website works,
// as the page that it opens makes the second request itself.
//
// To a browser, a page on another port of the same host is no other website.
// handleRequest refuses its requests where the browser tells of the port. It
// cannot if the API is on port 80, which the Host header leaves out, other than
// at an IPv6 address. The browser lets the page read no answer, and so no
// request token, which a change needs.
//
// It does not keep out other programs that reach the address, which can do all
// that a browser does. That takes the login.

const (
	// ProgramHeader is the header with which a program that is not a browser
	// uses the API without a cookie; any value will do. A website cannot send
	// it: a browser first asks the API, with an OPTIONS request, whether a page
	// of another origin may set it, and the API refuses that.
	ProgramHeader = "Mycoria-Client"

	// visitName is the name of the cookie of a visit, and of the query parameter
	// that marks the second request, so that a browser without cookies does not
	// load the page again and again.
	visitName = "mycoria-visit"
)

// newVisitToken returns the value of the cookie of a visit. It is random, so
// that nothing but an answer of this API has it, and the same for every
// browser: it does not tell who the user is.
func newVisitToken() string {
	// crop.NewSecret returns as many random bytes, at least 32.
	return hex.EncodeToString(crop.NewSecret(32))
}

// visit reports whether the request is part of a visit or comes from a program.
// If not, or if the browser should go on to the page itself, it answers the
// request; remote is whether that is of another router.
func (api *API) visit(w http.ResponseWriter, r *http.Request, remote bool) bool {
	query, second := cutParam(r.URL.RawQuery, visitName)
	page := pageURL(r, query)

	reads := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case r.Header.Get(ProgramHeader) != "":
		return true
	case api.visiting(r) && second && reads:
		http.Redirect(w, r, page, http.StatusSeeOther) //nolint:gosec // pageURL stays on the host.
	case api.visiting(r):
		return true
	case !reads:
		// Such as a form that was opened before the router restarted.
		http.Error(w, "Open the page again, and repeat the change: this request belongs to no visit of the dashboard.", http.StatusForbidden)
	case !strings.Contains(r.Header.Get("Accept"), "text/html"):
		// A program, or something that a website loads.
		own := api.instance.Identity().IP
		base, orRun := URL(api.instance.Config(), own), "\n\nor run `mycoria dashboard table`."
		if remote {
			base, orRun = RemoteURL(own), ""
		}
		http.Error(w, "This is for browsers. In a program, add the header "+ProgramHeader+": 1, such as with\n\n"+
			"  curl -H '"+ProgramHeader+": 1' '"+base+"/table'"+orRun, http.StatusForbidden)
	default:
		api.startVisit(w, page, second)
	}
	return false
}

// visiting reports whether the request has the cookie of a visit.
func (api *API) visiting(r *http.Request) bool {
	for _, cookie := range r.CookiesNamed(visitName) {
		// subtle.ConstantTimeCompare returns 1 only for equal slices, in a time
		// that depends on their length alone, which is public.
		if subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(api.visitToken)) == 1 {
			return true
		}
	}
	return false
}

// startVisit answers with the page that sets the cookie and loads page, the
// path that the browser asked for, a second time. If second is set, the browser
// did so without the cookie, and the page says what to do instead.
func (api *API) startVisit(w http.ResponseWriter, page string, second bool) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Not Secure, as the dashboard uses HTTP.
		Name:     visitName,
		Value:    api.visitToken,
		Path:     "/",
		HttpOnly: true, // Scripts have no use for it.
		SameSite: http.SameSiteStrictMode,
	})
	// The page takes the place of another one, which the browser must ask for.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	next := page
	status := http.StatusForbidden
	if !second {
		status = http.StatusOK
		separator := "?"
		if strings.Contains(page, "?") {
			separator = "&"
		}
		next += separator + visitName + "=1"
	}
	w.WriteHeader(status)
	// An error is one of the connection, which the browser sees too.
	_ = visitPage.Execute(w, struct {
		Next   string
		Second bool
	}{next, second})
}

// visitPage is the page that startVisit sends. It works without scripts, and
// loads nothing, so that it shows for a moment only. Any website can make a
// browser ask for it, so it shows nothing about the router.
var visitPage = template.Must(template.New("visit").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width">
  <meta name="color-scheme" content="light dark">
  <title>Mycoria</title>
{{- if not .Second }}
  <meta http-equiv="refresh" content="0;url={{ .Next }}">
{{- end }}
</head>
<body style="font-family: system-ui, sans-serif; margin: 2rem;">
{{- if .Second }}
  <p>The dashboard needs a cookie, which your browser did not keep. Allow cookies for this address, and <a href="{{ .Next }}">try again</a>.</p>
{{- else }}
  <p><a href="{{ .Next }}">Open the dashboard</a></p>
{{- end }}
</body>
</html>
`))

// cutParam returns the query without the parameter name, and whether it had it. It
// leaves the rest as it is, with its order and what is no form, such as a semicolon:
// a link to open.myco hands it on to a site, which can read its query in its own way.
// It finds the name however it is escaped, as url.ParseQuery does, so that no login
// code stays in the address, and no mark of a visit that would load the page again
// and again. It keeps no list of the parts, as a query of a million separators would
// make that many times bigger than the query, before the visit is checked.
func cutParam(query, name string) (rest string, found bool) {
	var kept strings.Builder
	kept.Grow(len(query) + 1)
	for part := range strings.SplitSeq(query, "&") {
		key, _, _ := strings.Cut(part, "=")
		key, err := url.QueryUnescape(key)
		if err == nil && key == name {
			found = true
			continue
		}
		kept.WriteString(part)
		kept.WriteByte('&')
	}
	return strings.TrimSuffix(kept.String(), "&"), found
}

// pageURL returns the path of the request with the query, to send a browser
// there. It never leads to another host: browsers take a path that starts with
// two slashes, or a slash and a backslash, for one, which a link could name.
func pageURL(r *http.Request, query string) string {
	search := url.URL{RawQuery: query}
	return "/" + strings.TrimLeft(r.URL.EscapedPath(), `/\`) + search.String()
}
