package dashboard

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
)

// TestInfoPageKeepsConfig checks that the info page shows the config without its
// secrets, and hides them in a copy only: a router whose own config it changed
// would use "***" as its key or as the secret of its universe.
func TestInfoPageKeepsConfig(t *testing.T) {
	t.Parallel()

	identity, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	makeStore := func() config.Store {
		login := true
		return config.Store{
			Router: config.Router{
				Address:        m.AddressStorage{IP: "fd00::1", PrivateKey: "the private key"},
				Universe:       "test",
				UniverseSecret: "the universe secret",
				Listen:         []string{"tcp:47369"},
			},
			System:         config.System{DashboardLogin: &login},
			ServiceConfigs: []config.ServiceConfig{{Name: "web", For: []string{"home"}}},
			FriendConfigs:  []config.FriendConfig{{Name: "home", IP: "fd00::2"}},
			ResolveConfig:  map[string]string{"home.myco": "fd00::2"},
		}
	}
	cfg := config.MakeTestConfig(config.Store{})
	cfg.Store = makeStore()
	d := &Dashboard{
		mgr:      mgr.New("dashboard"),
		instance: &testInstance{config: cfg, identity: identity},
	}
	err = d.loadTemplates(templateFS)
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/info", nil)
	req.Header.Set("Accept", acceptText)
	rec := httptest.NewRecorder()
	d.infoPage(rec, req)

	page := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(page, "home.myco: fd00::2") {
		t.Fatalf("got status %d and a page without the config: %s", rec.Code, page)
	}
	for _, secret := range []string{"the private key", "the universe secret"} {
		if strings.Contains(page, secret) {
			t.Errorf("the page shows %s", secret)
		}
	}
	if want := makeStore(); !reflect.DeepEqual(cfg.Store, want) {
		t.Errorf("the page changed the config to %+v, want %+v", cfg.Store, want)
	}
}
