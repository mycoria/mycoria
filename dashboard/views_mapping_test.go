package dashboard

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mycoria/mycoria/api/dns"
	"github.com/mycoria/mycoria/api/httpapi"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/peering"
	"github.com/mycoria/mycoria/router"
	"github.com/mycoria/mycoria/state"
	"github.com/mycoria/mycoria/storage"
)

// tunlessInstance is an instance with system.disableTun: it has no DNS
// server, and no other modules that the tests need.
type tunlessInstance struct {
	config   *config.Config
	identity *m.Address
}

func (i *tunlessInstance) Version() string           { return "test" }
func (i *tunlessInstance) Config() *config.Config    { return i.config }
func (i *tunlessInstance) Identity() *m.Address      { return i.identity }
func (i *tunlessInstance) Storage() storage.Storage  { return nil }
func (i *tunlessInstance) State() *state.State       { return nil }
func (i *tunlessInstance) API() *httpapi.API         { return nil }
func (i *tunlessInstance) DNS() *dns.Server          { return nil }
func (i *tunlessInstance) Router() *router.Router    { return nil }
func (i *tunlessInstance) Peering() *peering.Peering { return nil }

// TestMappingOpenPageWithoutTUN checks that the page that opens a domain
// mapping says that mappings need the TUN device when system.disableTun
// leaves out the DNS server, rather than failing on the missing server.
func TestMappingOpenPageWithoutTUN(t *testing.T) {
	t.Parallel()

	identity, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	routerIP := m.RoutingAddressPrefix.Addr().Next().String()
	d := &Dashboard{
		mgr: mgr.New("dashboard"),
		instance: &tunlessInstance{
			config:   config.MakeTestConfig(config.Store{System: config.System{DisableTun: true}}),
			identity: identity,
		},
	}
	err = d.loadTemplates(templateFS)
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/open/test.myco/"+routerIP+"/", nil)
	req.SetPathValue("domain", "test.myco")
	req.SetPathValue("router", routerIP)
	req.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	d.mappingOpenPage(rec, req)
	if !strings.Contains(rec.Body.String(), "Domain mappings need the TUN device") {
		t.Errorf("page does not say that mappings need the TUN device:\n%s", rec.Body.String())
	}
}
