package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/mycoria/mycoria/m"
)

// TestLoadConfigUnknownType checks that a config file of a type that
// LoadConfig does not read fails with an error that names the file and the
// types it reads.
func TestLoadConfigUnknownType(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "mycoria.conf")
	err := os.WriteFile(path, []byte("router: {}\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = LoadConfig(path)
	if err == nil {
		t.Fatal("loaded")
	}
	for _, named := range []string{path, ".yaml"} {
		if !strings.Contains(err.Error(), named) {
			t.Errorf("error %q does not name %q", err, named)
		}
	}
}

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

// TestLoadYAMLAsWritten checks that a YAML config loads as its author wrote
// it: text that looks like a number keeps its digits, yes is true, and a
// UTF-8 byte order mark, which some editors write, is skipped, so that no
// setting changes or goes missing without an error.
func TestLoadYAMLAsWritten(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "config.yaml")
	data := "\ufeffrouter:\n" +
		"  listen: [\"tcp:47369\"]\n" +
		"  universe: u1\n" +
		"  universeSecret: 007\n" +
		"  autoConnect: yes\n" +
		"system:\n" +
		"  tunName: 0123\n"
	err := os.WriteFile(path, []byte(data), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Router.UniverseSecret != "007" || !c.Router.AutoConnect || c.System.TunName != "0123" {
		t.Errorf("loaded universeSecret %q, autoConnect %v, tunName %q; want 007, true, 0123",
			c.Router.UniverseSecret, c.Router.AutoConnect, c.System.TunName)
	}
}
