package dashboard

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mycoria/mycoria/api/httpapi"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
)

// TestNewGivesManager checks that New gives the dashboard a manager, so that
// the module group starts and stops it as it does the other modules, and that
// a page that fails to render is logged through it instead of panicking on a
// nil manager.
func TestNewGivesManager(t *testing.T) {
	t.Parallel()

	identity, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	inst := &testInstance{config: config.MakeTestConfig(config.Store{}), identity: identity}
	inst.api, err = httpapi.New(inst, nil)
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(inst)
	if err != nil {
		t.Fatal(err)
	}
	if d.Manager() == nil {
		t.Fatal("dashboard has no manager")
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept", acceptHTML)
	d.render(httptest.NewRecorder(), req, "missing", nil)
}
