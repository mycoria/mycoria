package storage

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
)

// testListen is the listener of the configs that the tests write.
const testListen = "tcp:47369"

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
				data, err := yaml.Marshal(config.Store{Router: config.Router{Address: stored, Listen: []string{testListen}}})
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

// TestLoadConfigRefusesExposedKey checks that a config that holds
// router.address, whose private key it holds, loads only if its group and
// others have no access to it, as for an identity file, and that the error
// says how to fix the mode; a config without router.address loads whatever
// its mode.
func TestLoadConfigRefusesExposedKey(t *testing.T) {
	t.Parallel()
	if !hasFileModes {
		t.Skip("no Unix file modes")
	}

	addr, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := addr.Store()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name    string
		address bool
		mode    os.FileMode
		ok      bool
	}{
		{name: "router.address, 0600", address: true, mode: 0o600, ok: true},
		{name: "router.address, 0400", address: true, mode: 0o400, ok: true},
		{name: "router.address, 0640", address: true, mode: 0o640},
		{name: "router.address, 0440", address: true, mode: 0o440},
		{name: "router.address, 0604", address: true, mode: 0o604},
		{name: "no router.address, 0644", mode: 0o644, ok: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			store := config.Store{Router: config.Router{Listen: []string{testListen}}}
			if tt.address {
				store.Router.Address = stored
			}
			data, err := yaml.Marshal(store)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "config.yaml")
			err = os.WriteFile(path, data, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			err = os.Chmod(path, tt.mode)
			if err != nil {
				t.Fatal(err)
			}
			_, err = LoadConfig(path)
			switch {
			case tt.ok && err != nil:
				t.Fatal(err)
			case !tt.ok && (err == nil || !strings.Contains(err.Error(), "chmod 600 "+path)):
				t.Fatalf("got error %v, want one that says to run chmod 600", err)
			}
		})
	}
}

// TestSaveConfigReplaces checks that SaveConfig replaces a config with a new
// file of mode 0600, also if it existed with another, rather than writing it
// in place, which a hard link to the old file shows, and leaves no temporary
// file in the directory: a failed write then keeps the old settings, and the
// private key in router.address is not exposed.
func TestSaveConfigReplaces(t *testing.T) {
	t.Parallel()
	if !hasFileModes {
		t.Skip("no Unix file modes")
	}

	addr, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := addr.Store()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	err = os.WriteFile(path, []byte(strings.Repeat("old: settings\n", 500)), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	err = os.Chmod(path, 0o644) //nolint:gosec // A config that others can read, which SaveConfig replaces.
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(filepath.Dir(path), "old.yaml")
	err = os.Link(path, link)
	if err != nil {
		t.Skipf("no hard links: %v", err)
	}
	c := config.MakeTestConfig(config.Store{Router: config.Router{Address: stored, Listen: []string{testListen}}})
	err = SaveConfig(c, path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("config has mode %s, want 0600", info.Mode().Perm())
	}
	want, err := yaml.Marshal(&c.Store)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("config holds:\n%s\nwant:\n%s", got, want)
	}
	old, err := os.ReadFile(link)
	if err != nil {
		t.Fatal(err)
	}
	if string(old) != strings.Repeat("old: settings\n", 500) {
		t.Error("wrote the config in place, over the old file")
	}
	checkOnlyEntries(t, filepath.Dir(path), "config.yaml", "old.yaml")
	_, err = LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
}

// TestSaveConfigFailsCleanly checks that a SaveConfig that cannot replace
// the config, here as a directory is in its place, returns an error and
// leaves no temporary file, which would hold the private key in
// router.address.
func TestSaveConfigFailsCleanly(t *testing.T) {
	t.Parallel()

	addr, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := addr.Store()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	err = os.Mkdir(path, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(path, "keep"), nil, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	c := config.MakeTestConfig(config.Store{Router: config.Router{Address: stored, Listen: []string{testListen}}})
	err = SaveConfig(c, path)
	if err == nil {
		t.Fatal("replaced a directory")
	}
	checkOnlyEntries(t, dir, "config.yaml")
}

// checkOnlyEntries checks that the directory dir holds exactly the entries
// with the given names.
func checkOnlyEntries(t *testing.T, dir string, names ...string) {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(entries))
	for _, e := range entries {
		got = append(got, e.Name())
	}
	if !reflect.DeepEqual(got, names) {
		t.Errorf("%s holds %v, want %v", dir, got, names)
	}
}

// TestSaveConfigLoads checks that a config that SaveConfig writes, as YAML
// or JSON, loads with the same settings, so that they are not nested under
// the name of the embedded Store, where LoadConfig does not read them.
func TestSaveConfigLoads(t *testing.T) {
	t.Parallel()

	for _, file := range []string{"config.yaml", "config.yml", "config.json"} {
		t.Run(file, func(t *testing.T) {
			t.Parallel()

			c, err := config.Store{
				Router:        config.Router{Listen: []string{testListen}, Universe: "u1", UniverseSecret: "secret"},
				System:        config.System{TunName: "myco1"},
				ResolveConfig: map[string]string{"printer.myco": "fd00::7"},
			}.Parse()
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), file)
			err = SaveConfig(c, path)
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := LoadConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(loaded.Store, c.Store) {
				t.Errorf("loaded %+v, want %+v", loaded.Store, c.Store)
			}
		})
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

// TestDashboardLoginSetting checks that a config file tells a login that is
// turned off from one that is not set, also after it is written again, and that
// a setting without a value counts as not set: with system.apiListen, only an
// explicit false opens the dashboard without a login.
func TestDashboardLoginSetting(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name    string
		setting string // Follows another one, as YAML too: it takes JSON.
		login   bool
	}{
		{"not set", ``, true},
		{"no value", `, "dashboard_login": null`, true},
		{"on", `, "dashboard_login": true`, true},
		{"off", `, "dashboard_login": false`, false},
	} {
		for _, file := range []string{"login.yaml", "login.json"} {
			t.Run(tt.name+", "+file, func(t *testing.T) {
				t.Parallel()

				path := filepath.Join(t.TempDir(), file)
				data := `{"router": {"listen": ["tcp:47369"]}, "system": {"apiListen": "127.0.0.1:8080"` + tt.setting + `}}`
				err := os.WriteFile(path, []byte(data), 0o600)
				if err != nil {
					t.Fatal(err)
				}
				for _, step := range []string{"as written by the user", "as written by SaveConfig"} {
					c, err := LoadConfig(path)
					if err != nil {
						t.Fatal(err)
					}
					if got := c.DashboardNeedsLogin(); got != tt.login {
						t.Errorf("%s: needs a login: %v, want %v", step, got, tt.login)
					}
					err = SaveConfig(c, path)
					if err != nil {
						t.Fatal(err)
					}
				}
			})
		}
	}
}
