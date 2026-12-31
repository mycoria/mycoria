package dashboard

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mycoria/mycoria/api/httpapi"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/router"
	"github.com/mycoria/mycoria/storage"
)

// maxRouterName is the most characters that the name of a saved router may have.
const maxRouterName = 64

// routersData is the data of the page with the user's routers.
type routersData struct {
	*RequestToken

	Saved  []routerEntry
	Opened []routerEntry
	// MaxName is maxRouterName, for the form.
	MaxName int
}

// routerEntry is another router on the page with the user's routers.
type routerEntry struct {
	Address netip.Addr
	// Name is the saved name, or else the name of the friend with the address.
	// It may be empty.
	Name string
	// URL is the address of the router's dashboard.
	URL string
	// Time is when the user saved the router, or when it was last seen.
	Time time.Time
}

// newRoutersData returns the data of the page with the user's routers. A router
// in opened that is saved is left out there.
func newRoutersData(c *config.Config, saved []storage.MyRouter, opened []router.OpenedDashboard) routersData {
	data := routersData{MaxName: maxRouterName}
	isSaved := make(map[netip.Addr]bool, len(saved))
	for _, s := range saved {
		isSaved[s.Address] = true
		data.Saved = append(data.Saved, routerEntry{Address: s.Address, Name: s.Name, URL: httpapi.RemoteURL(s.Address), Time: s.Created})
	}
	for _, o := range opened {
		if isSaved[o.Router] {
			continue
		}
		data.Opened = append(data.Opened, routerEntry{
			Address: o.Router,
			Name:    c.FriendsByIP[o.Router].Name, // Empty if it is no friend.
			URL:     httpapi.RemoteURL(o.Router),
			Time:    o.LastSeen.UTC(), // As the storage has the other times.
		})
	}
	return data
}

func (d *Dashboard) routersPage(w http.ResponseWriter, r *http.Request) {
	data := newRoutersData(d.instance.Config(), d.instance.Storage().MyRouters(), d.instance.Router().OpenedDashboards())

	// Create request token.
	rToken, err := d.CreateRequestToken(
		"manage my routers",
	)
	if err != nil {
		http.Error(w, fmt.Sprintf("failed to create request token: %s", err), http.StatusInternalServerError)
		return
	}
	data.RequestToken = rToken

	d.render(w, r, "routers", data)
}

func (d *Dashboard) routersManage(w http.ResponseWriter, r *http.Request) {
	// Parse from data.
	err := r.ParseForm()
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to parse form data: %s.", err), http.StatusInternalServerError)
		return
	}

	// Check if request token matches.
	if !d.CheckRequestToken(
		r.Form.Get("nonce"),
		r.Form.Get("token"),
		"manage my routers",
	) {
		http.Error(w, "Token mismatch.", http.StatusBadRequest)
		return
	}

	// Parse the router's address. The page links to it, so it must not lead out of
	// the network.
	address, err := netip.ParseAddr(r.Form.Get("router"))
	if err != nil || !m.RoutingAddressPrefix.Contains(address) {
		http.Error(w, "Invalid router address.", http.StatusBadRequest)
		return
	}

	// Execute manage action.
	switch r.Form.Get("action") {
	case "save":
		// The page as text prints the name to a terminal, which control characters
		// could change, also as bytes that are no valid text.
		name := strings.TrimSpace(r.Form.Get("name"))
		if utf8.RuneCountInString(name) > maxRouterName || !utf8.ValidString(name) ||
			strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) {
			http.Error(w, fmt.Sprintf("Invalid name: use at most %d characters, and no special ones.", maxRouterName), http.StatusBadRequest)
			return
		}
		err := d.instance.Storage().SaveMyRouter(address, name)
		if err != nil {
			http.Error(w, fmt.Sprintf("Failed to save %s: %s", address, err), http.StatusInternalServerError)
			return
		}
	case "delete":
		err := d.instance.Storage().DeleteMyRouter(address)
		if err != nil {
			http.Error(w, fmt.Sprintf("Failed to delete %s: %s", address, err), http.StatusInternalServerError)
			return
		}
	default:
		http.Error(w, "Unknown action.", http.StatusBadRequest)
		return
	}

	d.routersPage(w, r)
}
