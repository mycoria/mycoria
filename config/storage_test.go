package config

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/mycoria/mycoria/m"
)

// TestLoadYAML checks that a config with the router's address, of every
// suite's identity type, marshals to YAML, as the dashboard shows it, and
// loads from a YAML file with the same address: the YAML library panics on
// tags it does not know.
func TestLoadYAML(t *testing.T) {
	t.Parallel()

	for _, name := range m.DefaultEncryptionSuites() {
		for _, file := range []string{"config.yaml", "config.yml"} {
			t.Run(name+"/"+file, func(t *testing.T) {
				t.Parallel()

				suite, ok := m.GetSuite(name)
				if !ok {
					t.Fatalf("suite %s unknown", name)
				}
				addr, _, err := m.GeneratePrivacyAddressOfType(t.Context(), suite.KeyPairType())
				if err != nil {
					t.Fatal(err)
				}
				stored, err := addr.Store()
				if err != nil {
					t.Fatal(err)
				}
				data, err := yaml.Marshal(Store{Router: Router{Address: stored, Listen: []string{"tcp:47369"}}})
				if err != nil {
					t.Fatal(err)
				}

				path := filepath.Join(t.TempDir(), file)
				err = os.WriteFile(path, data, 0o600)
				if err != nil {
					t.Fatal(err)
				}
				c, err := LoadConfig(path)
				if err != nil {
					t.Fatal(err)
				}
				if c.Router.Address != stored {
					t.Errorf("loaded address %+v, want %+v", c.Router.Address, stored)
				}
			})
		}
	}
}
