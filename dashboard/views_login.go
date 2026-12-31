package dashboard

import (
	"net/http"
	"net/url"

	"github.com/mycoria/mycoria/api/httpapi"
)

// loginPage answers who is not logged in with a page that asks for a code and
// says how to get one; badCode is whether the request had one that is not
// valid. Its form sends the code to the page that the request asked for, with
// the same query, so that the browser gets there after the login. Any program on
// the host and any website can request it, so it shows nothing about the router,
// not even its address.
func (d *Dashboard) loginPage(w http.ResponseWriter, r *http.Request, badCode bool) {
	query := r.URL.Query()
	query.Del(httpapi.CodeParam)
	d.renderStatus(w, r, "login", http.StatusForbidden, struct {
		BadCode bool
		Query   url.Values
	}{
		BadCode: badCode,
		Query:   query,
	})
}
