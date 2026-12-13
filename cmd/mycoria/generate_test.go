package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
)

// TestCountryPrefixPrintsKnownCodes checks that a country code from the geoip
// service is printed only after GetCountryPrefix has accepted it, so that the
// service cannot write escape sequences to the terminal, and that the error
// for an unknown code shows it quoted; and that a code that the user gave is
// not printed.
func TestCountryPrefixPrintsKnownCodes(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name      string
		code      string
		fromGeoIP bool
		wantErr   bool
		printed   string
	}{
		{"known code from geoip", "AT", true, false, "Got country code from geoip: AT\n\n"},
		{"escape sequence from geoip", "\x1b[2K", true, true, ""},
		{"code from the user", "AT", false, false, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			_, err := countryPrefix(&out, test.code, test.fromGeoIP)
			if (err != nil) != test.wantErr {
				t.Fatalf("got error %v, want one: %v", err, test.wantErr)
			}
			if err != nil && strings.ContainsRune(err.Error(), '\x1b') {
				t.Errorf("error holds an escape character: %q", err)
			}
			if out.String() != test.printed {
				t.Errorf("printed %q, want %q", out.String(), test.printed)
			}
		})
	}
}

// TestCountryPrefixHint checks that the error for a country code that is not
// known says how to pass one, as the usage that would show it is silenced.
func TestCountryPrefixHint(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	_, err := countryPrefix(&out, "XX", false)
	if err == nil || !strings.Contains(err.Error(), "as the first argument") {
		t.Fatalf("got error %v, want one that says how to pass the code", err)
	}
}

// TestWriteGenerated checks that "config generate" writes the identity into
// the identity file of its suite with mode 0600, and a config whose
// router.suite selects it, which loads; that it creates the config and the
// state directory with mode 0700; that it keeps an existing config; and that
// it never writes over an identity file without --replace, as that would
// delete the private key of the router's address.
func TestWriteGenerated(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	p := paths{
		configDir:  filepath.Join(root, "config"),
		configFile: filepath.Join(root, "config", configFileName),
	}
	stateDir := filepath.Join(root, "state")
	identityPath := config.IdentityFile(p.configDir, "LiteV1")
	suite, _ := m.GetSuite("LiteV1")
	newAddress := func() *m.Address {
		t.Helper()
		addr, _, err := m.GeneratePrivacyAddressOfType(t.Context(), suite.KeyPairType())
		if err != nil {
			t.Fatal(err)
		}
		return addr
	}
	loadIdentity := func() *m.Address {
		t.Helper()
		c, err := config.LoadConfig(p.configFile)
		if err != nil {
			t.Fatal(err)
		}
		id, err := c.LoadIdentity(p.configDir, "")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	// The steps run in order on one config directory.
	first := newAddress()
	var out bytes.Buffer
	err := writeGenerated(&out, p, stateDir, identityPath, "LiteV1", first, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, printed := range []string{identityPath, "Wrote the config to " + p.configFile, filepath.Join(stateDir, "state.json")} {
		if !strings.Contains(out.String(), printed) {
			t.Errorf("output lacks %q:\n%s", printed, out.String())
		}
	}
	if id := loadIdentity(); id.IP != first.IP {
		t.Fatalf("loaded %s, want %s", id.IP, first.IP)
	}
	if !onWindows {
		for path, want := range map[string]os.FileMode{
			identityPath: 0o600, p.configFile: 0o600, p.configDir: 0o700, stateDir: 0o700,
		} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != want {
				t.Errorf("%s has mode %s, want %s", path, info.Mode().Perm(), want)
			}
		}
	}

	// Without --replace, the identity stays.
	second := newAddress()
	err = writeGenerated(&out, p, stateDir, identityPath, "LiteV1", second, false)
	if err == nil || !strings.Contains(err.Error(), "--replace") {
		t.Fatalf("got error %v, want one that names --replace", err)
	}
	if id := loadIdentity(); id.IP != first.IP {
		t.Fatalf("loaded %s, want the first %s", id.IP, first.IP)
	}

	// With --replace, the identity is replaced and the config kept.
	err = os.WriteFile(p.configFile, []byte("router:\n  suite: LiteV1\n  connect: [\"tcp://[fd00::1]:47369\"]\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	err = writeGenerated(&out, p, stateDir, identityPath, "LiteV1", second, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Kept the config") {
		t.Errorf("output does not say that it kept the config:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "unless the config sets system.statePath") {
		t.Errorf("output names the state file without system.statePath, which the kept config may set:\n%s", out.String())
	}

	// With a directory flag, a system.statePath in the kept config stops the
	// router, so the output says to remove it.
	out.Reset()
	flagged := p
	flagged.stateDir = stateDir
	err = writeGenerated(&out, flagged, stateDir, identityPath, "LiteV1", second, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "remove system.statePath from the config if it sets it") {
		t.Errorf("output does not say to remove system.statePath with --state-dir:\n%s", out.String())
	}
	if id := loadIdentity(); id.IP != second.IP {
		t.Errorf("loaded %s, want the second %s", id.IP, second.IP)
	}
	c, err := config.LoadConfig(p.configFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Router.Listen) != 0 {
		t.Error("wrote over the config")
	}
}

// TestGenerateNextToOldConfig checks that an identity that "config generate"
// writes next to a config whose router.address holds another identity of the
// suite stops the router's start, with a hint, so that the router does not
// switch to the new address while the old key is left in the config.
func TestGenerateNextToOldConfig(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	p := paths{configDir: root, configFile: filepath.Join(root, configFileName)}
	old, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := old.Store()
	if err != nil {
		t.Fatal(err)
	}
	data, err := yaml.Marshal(config.Store{Router: config.Router{
		Address: stored,
		Connect: []string{"tcp://[fd00::1]:47369"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(p.configFile, data, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	addr, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	err = writeGenerated(&out, p, root, config.IdentityFile(root, "ClassicV1"), "ClassicV1", addr, false)
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.LoadConfig(p.configFile)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.LoadIdentity(root, "")
	if err == nil || !strings.Contains(err.Error(), "remove router.address") {
		t.Fatalf("got error %v, want one that says to remove router.address", err)
	}
}

// TestWriteGeneratedAgain checks that "config generate" says what to do when
// it cannot write the config or the identity, naming --identity for a file
// that it names, which the directory flags do not move; and that the same
// command then runs again without --replace, as it writes the config first
// and keeps it, and writes the identity only after the config.
func TestWriteGeneratedAgain(t *testing.T) {
	t.Parallel()

	addr, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		readOnly string // The directory that cannot be written: "config" or "keys".
		hint     string
	}{
		{"config", writeHint},
		{"keys", "pass another file with --identity; the config is kept, so run this command again"},
	} {
		t.Run(test.readOnly, func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			p := paths{configDir: filepath.Join(root, "config")}
			p.configFile = filepath.Join(p.configDir, configFileName)
			identityPath := filepath.Join(root, "keys", "router.json")
			for _, dir := range []string{p.configDir, filepath.Dir(identityPath)} {
				err := os.Mkdir(dir, 0o700)
				if err != nil {
					t.Fatal(err)
				}
			}
			readOnly := filepath.Join(root, test.readOnly)
			readOnlyDir(t, readOnly)

			// The steps run in order on one config directory.
			var out bytes.Buffer
			err := writeGenerated(&out, p, root, identityPath, "ClassicV1", addr, false)
			if err == nil || !strings.Contains(err.Error(), test.hint) {
				t.Fatalf("got error %v, want one with the hint %q", err, test.hint)
			}
			err = os.Chmod(readOnly, 0o700) //nolint:gosec // A directory needs the execute bit to be read.
			if err != nil {
				t.Fatal(err)
			}
			err = writeGenerated(&out, p, root, identityPath, "ClassicV1", addr, false)
			if err != nil {
				t.Fatalf("run again: %v", err)
			}
			c, err := config.LoadConfig(p.configFile)
			if err != nil {
				t.Fatal(err)
			}
			id, err := c.LoadIdentity(p.configDir, identityPath)
			if err != nil {
				t.Fatal(err)
			}
			if id.IP != addr.IP {
				t.Errorf("loaded %s, want %s", id.IP, addr.IP)
			}
		})
	}
}

// TestKeepIdentity checks when "config generate" keeps the identity file and
// writes only the config: when the file exists and the config does not,
// unless --replace is given; and that it refuses before the slow parts when
// both exist, so that it never replaces a router's key without --replace.
func TestKeepIdentity(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name             string
		identity, config bool // Which files exist.
		replace          bool
		keep, fails      bool
	}{
		{name: "nothing"},
		{name: "config only", config: true},
		{name: "identity", identity: true, keep: true},
		{name: "both", identity: true, config: true, fails: true},
		{name: "identity with --replace", identity: true, replace: true},
		{name: "both with --replace", identity: true, config: true, replace: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			identityPath := filepath.Join(dir, "identity.json")
			configFile := filepath.Join(dir, configFileName)
			for path, exists := range map[string]bool{identityPath: tt.identity, configFile: tt.config} {
				if exists {
					err := os.WriteFile(path, nil, 0o600)
					if err != nil {
						t.Fatal(err)
					}
				}
			}
			keep, err := keepIdentity(identityPath, configFile, tt.replace)
			if keep != tt.keep {
				t.Errorf("keep is %v, want %v", keep, tt.keep)
			}
			if tt.fails != (err != nil) {
				t.Errorf("got error %v, want one: %v", err, tt.fails)
			}
		})
	}
}

// TestWriteGeneratedKeepsIdentity checks that "config generate" writes only
// the config when the identity file exists and the config does not, so that
// a router gets a default config back without losing its key; and that it
// refuses when both exist, without changing either.
func TestWriteGeneratedKeepsIdentity(t *testing.T) {
	t.Parallel()

	addr, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := addr.Store()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	p := paths{configDir: root, configFile: filepath.Join(root, configFileName)}
	identityPath := config.IdentityFile(root, "ClassicV1")
	err = config.WriteIdentity(identityPath, stored, false)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := os.ReadFile(identityPath)
	if err != nil {
		t.Fatal(err)
	}

	// The steps run in order on one config directory.
	var out bytes.Buffer
	err = writeGenerated(&out, p, root, identityPath, "ClassicV1", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Kept the identity file "+identityPath) {
		t.Errorf("output %q does not say that it kept the identity", out.String())
	}
	c, err := config.LoadConfig(p.configFile)
	if err != nil {
		t.Fatal(err)
	}
	id, err := c.LoadIdentity(root, "")
	if err != nil {
		t.Fatal(err)
	}
	if id.IP != addr.IP {
		t.Errorf("loaded %s, want the kept %s", id.IP, addr.IP)
	}

	config1, err := os.ReadFile(p.configFile)
	if err != nil {
		t.Fatal(err)
	}
	err = writeGenerated(&out, p, root, identityPath, "ClassicV1", nil, false)
	if err == nil || !strings.Contains(err.Error(), "pass --replace") {
		t.Fatalf("got error %v with both files there, want one that names --replace", err)
	}
	for path, want := range map[string][]byte{identityPath: identity, p.configFile: config1} {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("changed %s", path)
		}
	}
}

// TestWriteGeneratedConfigName checks that "config generate" refuses to write
// a new config whose name the router would not read as YAML, before it
// writes the identity, so that it leaves no config that fails to load.
func TestWriteGeneratedConfigName(t *testing.T) {
	t.Parallel()

	addr, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"config.json", "mycoria.conf", "config.yml"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			p := paths{configDir: root, configFile: filepath.Join(root, name)}
			identityPath := config.IdentityFile(root, "ClassicV1")
			var out bytes.Buffer
			err := writeGenerated(&out, p, root, identityPath, "ClassicV1", addr, false)
			if filepath.Ext(name) == ".yml" {
				if err != nil {
					t.Fatal(err)
				}
				_, err = config.LoadConfig(p.configFile)
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), ".yaml") {
				t.Fatalf("got error %v, want one that names .yaml", err)
			}
			_, err = os.Stat(identityPath)
			if err == nil {
				t.Error("wrote the identity")
			}
		})
	}
}

// TestWriteGeneratedIdentityFlag checks that "config generate --identity"
// writes the identity into the named file and prints the flag that runs the
// router with it, as the config directory does not select it.
func TestWriteGeneratedIdentityFlag(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	p := paths{configDir: root, configFile: filepath.Join(root, configFileName)}
	identityPath := filepath.Join(root, "keys", "router.json")
	addr, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	err = writeGenerated(&out, p, root, identityPath, "ClassicV1", addr, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "--identity "+identityPath) {
		t.Errorf("output lacks the --identity flag:\n%s", out.String())
	}
	c, err := config.LoadConfig(p.configFile)
	if err != nil {
		t.Fatal(err)
	}
	id, err := c.LoadIdentity(p.configDir, identityPath)
	if err != nil {
		t.Fatal(err)
	}
	if id.IP != addr.IP {
		t.Errorf("loaded %s, want %s", id.IP, addr.IP)
	}
}

// TestResolvePaths checks how the flags select the config file and the
// directories: --dir sets both directories, --config the config file and the
// config directory as its folder; and that flags that would disagree are
// refused instead of one of them winning silently.
func TestResolvePaths(t *testing.T) {
	t.Parallel()

	file := filepath.Join("etc", "mycoria", "my.yaml")
	tests := []struct {
		name                                string
		dir, configDir, stateDir, configArg string
		want                                paths
		fails                               bool
	}{
		{name: "none"},
		{name: "dir", dir: "d", want: paths{configDir: "d", stateDir: "d"}},
		{name: "config-dir and state-dir", configDir: "c", stateDir: "s", want: paths{configDir: "c", stateDir: "s"}},
		{name: "config", configArg: file, want: paths{configFile: file, configDir: filepath.Dir(file)}},
		{name: "config and state-dir", configArg: file, stateDir: "s", want: paths{configFile: file, configDir: filepath.Dir(file), stateDir: "s"}},
		{name: "dir and config-dir", dir: "d", configDir: "c", fails: true},
		{name: "dir and state-dir", dir: "d", stateDir: "s", fails: true},
		{name: "dir and config", dir: "d", configArg: file, fails: true},
		{name: "config and config-dir", configArg: file, configDir: "c", fails: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := resolvePaths(tt.dir, tt.configDir, tt.stateDir, tt.configArg)
			if tt.fails {
				if err == nil {
					t.Fatalf("resolved to %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("resolved to %+v, want %+v", got, tt.want)
			}
		})
	}
}

// TestLoadConfigHint checks that a missing config file stops the start with
// an error that names the command that generates one, and one that the
// router may not read, as when another user generated it, with a hint to
// run the router as its owner.
func TestLoadConfigHint(t *testing.T) {
	t.Parallel()

	t.Run("missing", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		_, err := loadConfig(paths{configDir: dir, configFile: filepath.Join(dir, configFileName)})
		if err == nil || !strings.Contains(err.Error(), "`mycoria config generate`, with the same --dir") {
			t.Fatalf("got error %v, want one that names the generate command", err)
		}
	})

	t.Run("no access", func(t *testing.T) {
		t.Parallel()
		if onWindows {
			t.Skip("no Unix file modes")
		}

		path := filepath.Join(t.TempDir(), configFileName)
		err := os.WriteFile(path, nil, 0o000)
		if err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(path)
		if err == nil {
			_ = f.Close() // Only a probe.
			t.Skip("the file opens here, as for root")
		}
		_, err = loadConfig(paths{configFile: path})
		if err == nil || !strings.Contains(err.Error(), "needs access to "+path) || !strings.Contains(err.Error(), "chmod u+r on it") {
			t.Fatalf("got error %v, want one that says it needs to read it", err)
		}
	})
}

// TestPathDefaults checks that the config and the state directory default to
// ~/.mycoria and the config file to config.yaml in the config directory, and
// that a directory set by a flag needs no home directory, so that a service
// without HOME runs with --dir.
func TestPathDefaults(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	def := filepath.Join(home, ".mycoria")

	p, err := paths{}.withConfigDefaults()
	if err != nil {
		t.Fatal(err)
	}
	if want := (paths{configDir: def, configFile: filepath.Join(def, configFileName)}); p != want {
		t.Errorf("defaults %+v, want %+v", p, want)
	}
	stateDir, err := p.stateDirOrDefault()
	if err != nil {
		t.Fatal(err)
	}
	if stateDir != def {
		t.Errorf("state directory %s, want %s", stateDir, def)
	}

	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	t.Setenv("home", "")
	p, err = paths{configDir: "c", stateDir: "s"}.withConfigDefaults()
	if err != nil {
		t.Fatal(err)
	}
	stateDir, err = p.stateDirOrDefault()
	if err != nil {
		t.Fatal(err)
	}
	if p.configFile != filepath.Join("c", configFileName) || stateDir != "s" {
		t.Errorf("got %+v and state directory %s", p, stateDir)
	}
	_, err = paths{}.withConfigDefaults()
	if err == nil || !strings.Contains(err.Error(), "set --dir, or --config-dir and --state-dir") {
		t.Errorf("got error %v without a home directory, want one that names --dir", err)
	}
	_, err = paths{configDir: "c"}.stateDirOrDefault()
	if err == nil || !strings.Contains(err.Error(), "set --state-dir") || strings.Contains(err.Error(), "--dir") {
		t.Errorf("got error %v without a home directory, want one that names only --state-dir", err)
	}
}
