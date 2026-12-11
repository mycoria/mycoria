package config

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/mycoria/mycoria/m"
)

// TestLoadYAML checks that a config with the router's address marshals to
// YAML, as the dashboard shows it, and loads from a YAML file with the same
// address: the YAML library panics on tags it does not know.
func TestLoadYAML(t *testing.T) {
	t.Parallel()

	addr, _, err := m.GeneratePrivacyAddress(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	store := Store{Router: Router{Address: addr.Store(), Listen: []string{"tcp:47369"}}}
	data, err := yaml.Marshal(store)
	if err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"config.yaml", "config.yml"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), name)
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			c, err := LoadConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			if c.Router.Address != store.Router.Address {
				t.Errorf("loaded address %+v, want %+v", c.Router.Address, store.Router.Address)
			}
		})
	}
}
