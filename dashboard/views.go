package dashboard

import (
	"fmt"
	"net/http"
	"net/netip"
	"runtime"
	"runtime/debug"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/mycoria/mycoria/api/httpapi"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/peering"
	"github.com/mycoria/mycoria/router"
	"github.com/mycoria/mycoria/state"
	"github.com/mycoria/mycoria/storage"
)

func (d *Dashboard) registerViews() {
	api := d.instance.API()

	api.HandleFunc("GET /{$}", d.overviewPage)
	api.HandleFunc("GET /overview", d.overviewPage)
	api.HandleFunc("POST /{$}", d.overviewManage)
	api.HandleFunc("POST /overview", d.overviewManage)

	api.HandleFunc("GET /discover", d.discoverPage)
	api.HandleFunc("GET /table", d.tablePage)
	api.HandleFunc("GET /info", d.infoPage)

	api.HandleFunc("GET /mappings", d.mappingsPage)
	api.HandleFunc("POST /mappings", d.mappingsManage)

	api.HandleFunc("GET /routers", d.routersPage)
	api.HandleFunc("POST /routers", d.routersManage)

	// The page that opens a domain.
	const mapping = "/{domain}/{router}/{path...}"
	api.HandleFunc("GET "+openPath, d.mappingManualOpen)
	api.HandleFunc("GET "+openPath+mapping, d.mappingOpenPage)
	api.HandleFunc("POST "+openPath+mapping, d.mappingOpenSet)

	// Under open.myco, it is at the root, and the only page. It has a mux of its own,
	// as the pattern would conflict with the one of the assets.
	open := http.NewServeMux()
	open.HandleFunc("GET /{$}", d.mappingManualOpen)
	open.HandleFunc("GET "+mapping, d.mappingOpenPage)
	open.HandleFunc("POST "+mapping, d.mappingOpenSet)
	// Links from before the page was at the root.
	open.HandleFunc("GET "+openPath, redirectToRoot)
	open.HandleFunc("GET "+openPath+mapping, redirectToRoot)
	api.Handle(config.OpenDomain+"/", open)
}

// overviewData is the data of the overview page.
type overviewData struct {
	*RequestToken

	NumCPU       int
	NumGoroutine int
	MemStats     *runtime.MemStats
	Peerings     []peering.Link
	Routers      []state.RouterQuality
	Connections  []router.ExportedConnection
}

func (d *Dashboard) overviewPage(w http.ResponseWriter, r *http.Request) {
	// Create request token.
	rToken, err := d.CreateRequestToken(
		"manage overview",
	)
	if err != nil {
		http.Error(w, fmt.Sprintf("failed to create request token: %s", err), http.StatusInternalServerError)
		return
	}

	// Get runtime stats.
	memStats := new(runtime.MemStats)
	runtime.ReadMemStats(memStats)

	d.render(w, r, "overview", overviewData{
		RequestToken: rToken,
		NumCPU:       runtime.NumCPU(),
		NumGoroutine: runtime.NumGoroutine(),
		MemStats:     memStats,
		Peerings:     d.instance.Peering().GetLinks(),
		Routers:      d.instance.State().RouterQualities(),
		Connections:  d.instance.Router().ExportConnections(3 * time.Minute),
	})
}

func (d *Dashboard) overviewManage(w http.ResponseWriter, r *http.Request) {
	// Parse from data.
	if err := r.ParseForm(); err != nil {
		http.Error(w, fmt.Sprintf("Failed to parse form data: %s.", err), http.StatusInternalServerError)
		return
	}
	nonce := r.Form.Get("nonce")
	token := r.Form.Get("token")

	// Check if request token matches.
	if !d.CheckRequestToken(
		nonce,
		token,
		"manage overview",
	) {
		http.Error(w, "Token mismatch.", http.StatusBadRequest)
		return
	}

	// Execute manage action
	switch r.Form.Get("action") {
	case "close-link":
		peer, err := netip.ParseAddr(r.Form.Get("peer"))
		if err != nil {
			http.Error(w, "Invalid peer.", http.StatusBadRequest)
			return
		}
		d.instance.Peering().CloseLink(peer)

	default:
		http.Error(w, "Unknown action.", http.StatusBadRequest)
		return
	}

	d.overviewPage(w, r)
}

// discoverData is the data of the page with the services of other routers.
type discoverData struct {
	Routers  []*storage.StoredRouter
	openBase string // See Dashboard.serviceBase.
}

// OpenLink returns the link that opens the domain of a service for its router.
func (data discoverData) OpenLink(domain string, router netip.Addr) string {
	return openLink(data.openBase, domain, router.String())
}

func (d *Dashboard) discoverPage(w http.ResponseWriter, r *http.Request) {
	ip := d.instance.Identity().IP
	newerThan := time.Now().Add(-10 * time.Minute)

	q := storage.NewRouterQuery(
		func(a *storage.StoredRouter) bool {
			return a.PublicInfo != nil &&
				len(a.PublicInfo.PublicServices) > 0 &&
				a.Universe == d.instance.Config().Router.Universe &&
				a.UpdatedAt.After(newerThan)
		},
		func(a, b *storage.StoredRouter) int {
			aDist := m.IPDistance(ip, a.Address.IP)
			bDist := m.IPDistance(ip, b.Address.IP)
			return aDist.Compare(bDist)
		},
		1024, // TODO: Unlimited? Paginated?
	)
	err := d.instance.State().QueryRouters(q)
	if err != nil {
		http.Error(w, fmt.Sprintf("failed to query router: %s", err), http.StatusInternalServerError)
		return
	}

	d.render(w, r, "discover", discoverData{
		Routers:  q.Result(),
		openBase: d.serviceBase(r, httpapi.IsRemote(r)),
	})
}

func (d *Dashboard) tablePage(w http.ResponseWriter, r *http.Request) {
	d.render(w, r, "table", struct {
		Table string
		Stub  bool
		Lite  bool
	}{
		Table: d.instance.Router().Table().Format(),
		Stub:  d.instance.Config().Router.Stub,
		Lite:  d.instance.Config().Router.Lite,
	})
}

func (d *Dashboard) infoPage(w http.ResponseWriter, r *http.Request) {
	// Get build info.
	buildInfo, _ := debug.ReadBuildInfo()
	buildSettings := make(map[string]string)
	for _, setting := range buildInfo.Settings {
		buildSettings[setting.Key] = setting.Value
	}

	// Get runtime stats.
	memStats := new(runtime.MemStats)
	runtime.ReadMemStats(memStats)

	// Get, redact and marshal config. The assignment copies the strings, but not
	// what the lists, maps and pointers of the config hold: to redact something
	// in one of those, copy it first, or the router loses it.
	store := d.instance.Config().Store
	store.Router.Address.PrivateKey = "***"
	if store.Router.UniverseSecret != "" {
		store.Router.UniverseSecret = "***"
	}
	configStoreYaml, err := yaml.Marshal(store)
	if err != nil {
		http.Error(w, fmt.Sprintf("failed to marshal config: %s", err), http.StatusInternalServerError)
		return
	}

	d.render(w, r, "info", struct {
		BuildInfo     *debug.BuildInfo
		BuildSettings map[string]string
		NumCPU        int
		NumGoroutine  int
		MemStats      *runtime.MemStats
		ConfigStore   string
	}{
		BuildInfo:     buildInfo,
		BuildSettings: buildSettings,
		NumCPU:        runtime.NumCPU(),
		NumGoroutine:  runtime.NumGoroutine(),
		MemStats:      memStats,
		ConfigStore:   string(configStoreYaml),
	})
}
