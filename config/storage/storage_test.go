package storage

import (
	"bytes"
	"encoding/json"
	"fmt"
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

// testStatePath is an absolute path on every system, for system.state_path; the
// tests do not use the file.
var testStatePath = filepath.ToSlash(filepath.Join(os.TempDir(), "state.json"))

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
		"  universe_secret: 007\n" +
		"  auto_connect: yes\n" +
		"system:\n" +
		"  tun_name: 0123\n"
	err := os.WriteFile(path, []byte(data), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Router.UniverseSecret != "007" || !c.Router.AutoConnect || c.System.TunName != "0123" {
		t.Errorf("loaded universe_secret %q, auto_connect %v, tun_name %q; want 007, true, 0123",
			c.Router.UniverseSecret, c.Router.AutoConnect, c.System.TunName)
	}
}

// TestDashboardLoginSetting checks that a config file tells a login that is
// turned off from one that is not set, also after it is written again, and that
// a setting without a value counts as not set: with system.api_listen, only an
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
				data := `{"router": {"listen": ["tcp:47369"]}, "system": {"api_listen": "127.0.0.1:8080"` + tt.setting + `}}`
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

// TestLoadConfigOldNames checks that a config with the names that settings had
// in v0.6.2 loads with the same settings, as YAML and as JSON, one by one and
// all together; and that SaveConfig writes it with the names of now, and loads
// again. LoadConfig ignores a name that it does not know, so an old name that it
// missed would drop the setting without a word: the universe's secret, the
// suites of the identities that the router accepts, or that it runs without a
// network interface.
func TestLoadConfigOldNames(t *testing.T) {
	t.Parallel()

	settings := []struct {
		old, name string
		value     any
		set       func(s *config.Store)
	}{
		{"router.universeSecret", "router.universe_secret", "007", func(s *config.Store) { s.Router.UniverseSecret = "007" }},
		{"router.autoConnect", "router.auto_connect", true, func(s *config.Store) { s.Router.AutoConnect = true }},
		{"router.minAutoConnect", "router.min_auto_connect", 3, func(s *config.Store) { s.Router.MinAutoConnect = 3 }},
		{"router.encryptionSuites", "router.encryption_suites", []string{"LiteV1", solidV1}, func(s *config.Store) { s.Router.EncryptionSuites = []string{"LiteV1", solidV1} }},
		{"router.identitySuites", "router.identity_suites", []string{solidV1}, func(s *config.Store) { s.Router.IdentitySuites = []string{solidV1} }},
		{"router.networkSize", "router.network_size", 500, func(s *config.Store) { s.Router.NetworkSize = 500 }},
		{"system.tunName", "system.tun_name", "myco2", func(s *config.Store) { s.System.TunName = "myco2" }},
		{"system.tunMTU", "system.tun_mtu", 1400, func(s *config.Store) { s.System.TunMTU = 1400 }},
		{"system.disableTun", "system.disable_tun", true, func(s *config.Store) { s.System.DisableTun = true }},
		{"system.apiListen", "system.api_listen", "127.0.0.1:8080", func(s *config.Store) { s.System.APIListen = "127.0.0.1:8080" }},
		{"system.statePath", "system.state_path", testStatePath, func(s *config.Store) { s.System.StatePath = testStatePath }},
		{"system.disableChromiumWorkaround", "system.disable_chromium_workaround", true, func(s *config.Store) { s.System.DisableChromiumWorkaround = true }},
	}
	type test struct {
		name     string
		sections map[string]string // The settings of each section, as JSON.
		names    []string          // The names that SaveConfig writes.
		want     config.Store
	}
	newStore := func() config.Store {
		return config.Store{
			Router: config.Router{Listen: []string{testListen}},
			// Old names of settings that are values and domains here, and stay as
			// they are.
			FriendConfigs: []config.FriendConfig{{Name: "disableTun", IP: "fd1f::1"}},
			ResolveConfig: map[string]string{"tunName.myco": "fd00::7"},
		}
	}
	all := test{name: "all", sections: make(map[string]string), want: newStore()}
	tests := make([]test, 0, len(settings)+1)
	for _, s := range settings {
		value, err := json.Marshal(s.value)
		if err != nil {
			t.Fatal(err)
		}
		section, old, _ := strings.Cut(s.old, ".")
		_, name, _ := strings.Cut(s.name, ".")
		text := fmt.Sprintf(`, %q: %s`, old, value) // YAML takes JSON too.
		one := test{name: s.old, sections: map[string]string{section: text}, names: []string{name}, want: newStore()}
		s.set(&one.want)
		tests = append(tests, one)
		all.sections[section] += text
		all.names = append(all.names, name)
		s.set(&all.want)
	}
	tests = append(tests, all)

	for _, tt := range tests {
		for _, file := range []string{"old.yaml", "old.json"} {
			t.Run(tt.name+", "+file, func(t *testing.T) {
				t.Parallel()

				path := filepath.Join(t.TempDir(), file)
				data := `{"router": {"listen": ["` + testListen + `"]` + tt.sections["router"] + `}, "system": {"unknown": 1` + tt.sections["system"] + `}, ` +
					`"friends": [{"name": "disableTun", "ip": "fd1f::1"}], "resolve": {"tunName.myco": "fd00::7"}}`
				err := os.WriteFile(path, []byte(data), 0o600)
				if err != nil {
					t.Fatal(err)
				}
				for _, step := range []string{"as written by the user", "as written by SaveConfig"} {
					c, err := LoadConfig(path)
					if err != nil {
						t.Fatal(err)
					}
					if !reflect.DeepEqual(c.Store, tt.want) {
						t.Errorf("%s: loaded %+v, want %+v", step, c.Store, tt.want)
					}
					err = SaveConfig(c, path)
					if err != nil {
						t.Fatal(err)
					}
				}
				saved, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				for _, name := range tt.names {
					if !strings.Contains(string(saved), name) {
						t.Errorf("SaveConfig did not write %s:\n%s", name, saved)
					}
				}
				for _, s := range settings {
					// With a colon, as a friend has the name of a setting.
					_, old, _ := strings.Cut(s.old, ".")
					if strings.Contains(strings.ReplaceAll(string(saved), `"`, ""), old+":") {
						t.Errorf("SaveConfig wrote the old name %s:\n%s", old, saved)
					}
				}
			})
		}
	}
}

// writeTestConfig writes data into a config file, JSON if it starts with a brace
// and else YAML, and returns its path.
func writeTestConfig(t *testing.T, data string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "config.yaml")
	if strings.HasPrefix(data, "{") {
		path = filepath.Join(t.TempDir(), "config.json")
	}
	err := os.WriteFile(path, []byte(data), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// TestLoadConfigOldNamesInPlace checks that an old name is read wherever the
// decoders take the name of a setting: in another case in JSON, in a section that
// is there twice in JSON, and in what a YAML section merges from another part of
// the file; and that one without a value counts as not set.
func TestLoadConfigOldNamesInPlace(t *testing.T) {
	t.Parallel()

	const listen = "router:\n  listen: [\"tcp:47369\"]\n"
	for _, tt := range []struct {
		name, data string
		disableTun bool
	}{
		{"JSON in another case", `{"Router": {"listen": ["tcp:47369"]}, "SYSTEM": {"disabletun": true}}`, true},
		{"JSON section twice", `{"router": {"listen": ["tcp:47369"]}, "system": {"disableTun": true}, "system": {"tunName": "myco1"}}`, true},
		{"JSON null", `{"router": {"listen": ["tcp:47369"]}, "system": {"disableTun": null}}`, false},
		{"JSON section null", `{"router": {"listen": ["tcp:47369"]}, "system": null}`, false},
		{"YAML merge", "relay: &relay\n  disableTun: true\n" + listen + "system:\n  <<: *relay\n  tunName: myco1\n", true},
		{"YAML alias", "on: &on yes\n" + listen + "system:\n  disableTun: *on\n", true},
		{"YAML without a value", listen + "system:\n  disableTun:\n", false},
		{"YAML section without a value", listen + "system:\n", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			c, err := LoadConfig(writeTestConfig(t, tt.data))
			if err != nil {
				t.Fatal(err)
			}
			if c.System.DisableTun != tt.disableTun {
				t.Errorf("disable_tun is %v, want %v", c.System.DisableTun, tt.disableTun)
			}
		})
	}
}

// TestLoadConfigNamesTwice checks that a config that has a setting under both its
// names, or under two spellings of its old one, does not load, whichever values
// they have, and that the error names both: to take either could drop a
// restriction that the user relies on. It also checks that the error for an old
// name with a wrong value names it, as the user has to find it in the file.
func TestLoadConfigNamesTwice(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name, data string
		want       []string
	}{
		{"both in YAML", "system:\n  disableTun: true\n  disable_tun: false\n", []string{"system.disableTun", "system.disable_tun"}},
		{"both in YAML, alike", "router:\n  network_size: 5\n  networkSize: 5\n", []string{"router.networkSize", "router.network_size"}},
		{"both in YAML, one without a value", "router:\n  universeSecret: x\n  universe_secret:\n", []string{"router.universeSecret", "router.universe_secret"}},
		{"both in YAML, one merged", "relay: &relay\n  apiListen: x\nsystem:\n  <<: *relay\n  api_listen: y\n", []string{"system.apiListen", "system.api_listen"}},
		{"both in JSON", `{"router": {"identitySuites": ["SolidV1"], "identity_suites": ["ClassicV1"]}}`, []string{"router.identitySuites", "router.identity_suites"}},
		{"both in JSON, in other cases", `{"system": {"disabletun": true, "Disable_Tun": false}}`, []string{"system.disabletun", "system.Disable_Tun"}},
		{"old name twice in JSON", `{"system": {"tunName": "a", "tunname": "b"}}`, []string{"system.tunName", "system.tunname"}},
		{"wrong value in YAML", "system:\n  tunMTU: big\n", []string{"system.tunMTU"}},
		{"wrong value in JSON", `{"router": {"autoConnect": "x"}}`, []string{"router.autoConnect"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			path := writeTestConfig(t, tt.data)
			_, err := LoadConfig(path)
			if err == nil {
				t.Fatal("loaded")
			}
			for _, name := range append(tt.want, path) {
				if !strings.Contains(err.Error(), name) {
					t.Errorf("error %q does not name %s", err, name)
				}
			}
		})
	}
}
