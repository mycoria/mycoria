package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/config/storage"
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

// classicV1 is the name of the suite of the identities that the tests write
// when the suite does not matter, as they generate fast.
const classicV1 = "ClassicV1"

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
	identityPath := storage.IdentityFile(p.configDir, "LiteV1")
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
		c, err := storage.LoadConfig(p.configFile)
		if err != nil {
			t.Fatal(err)
		}
		id, err := storage.LoadIdentity(c, p.configDir, "")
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
	if !strings.Contains(out.String(), "Kept the config") || !strings.Contains(out.String(), "if it holds router.address") {
		t.Errorf("output does not say that it kept the config, which may hold router.address:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "unless the config sets system.state_path (or statePath)") {
		t.Errorf("output names the state file without system.state_path, which the kept config may set:\n%s", out.String())
	}

	// With a directory flag, a system.state_path in the kept config stops the
	// router, so the output says to remove it.
	out.Reset()
	flagged := p
	flagged.stateDir = stateDir
	err = writeGenerated(&out, flagged, stateDir, identityPath, "LiteV1", second, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "if the config sets system.state_path (or statePath), move the file that it names to "+filepath.Join(stateDir, stateFileName)) {
		t.Errorf("output does not say to remove system.state_path with --state-dir:\n%s", out.String())
	}
	if id := loadIdentity(); id.IP != second.IP {
		t.Errorf("loaded %s, want the second %s", id.IP, second.IP)
	}
	c, err := storage.LoadConfig(p.configFile)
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
	err = writeGenerated(&out, p, root, storage.IdentityFile(root, classicV1), classicV1, addr, false)
	if err != nil {
		t.Fatal(err)
	}
	c, err := storage.LoadConfig(p.configFile)
	if err != nil {
		t.Fatal(err)
	}
	_, err = storage.LoadIdentity(c, root, "")
	if err == nil || !strings.Contains(err.Error(), "remove router.address") {
		t.Fatalf("got error %v, want one that says to remove router.address", err)
	}
}

// TestGenerateIdentityInConfig checks that "config generate
// --identity-in-config" writes one file, a config with the new identity in
// router.address, which loads with its mode and from which the router loads
// its identity; and that it refuses an existing config, an identity file in
// the config directory, --identity and --replace, so that it never writes
// over a config or leaves the router two identities to choose from.
//
// It does not run in parallel, as it sets the command's flags, which are
// process-wide; the steps run in order on one config directory.
func TestGenerateIdentityInConfig(t *testing.T) { //nolint:paralleltest // Sets process-wide flags.
	dir := t.TempDir()
	dirs := []*string{dirFlag, configDirFlag, stateDirFlag, identityFlag, configFile}
	saved := make([]string, len(dirs))
	for i, flag := range dirs {
		saved[i] = *flag
	}
	savedSuite, savedReplace, savedInConfig := generateSuite, generateReplace, generateInConfig
	t.Cleanup(func() {
		for i, flag := range dirs {
			*flag = saved[i]
		}
		generateSuite, generateReplace, generateInConfig = savedSuite, savedReplace, savedInConfig
	})
	*dirFlag, *configDirFlag, *stateDirFlag, *identityFlag, *configFile = dir, "", "", "", ""
	generateSuite, generateReplace, generateInConfig = m.DefaultSuite, false, true
	// Execute sets the context, which generate passes to the key generation.
	generateCmd.SetContext(t.Context())

	err := generate(generateCmd, []string{"DE"})
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, configFileName)
	c, err := storage.LoadConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if c.Router.Address == (m.AddressStorage{}) || c.Router.Suite != m.DefaultSuite {
		t.Fatalf("config has router.address %q and router.suite %q, want an identity of %s", c.Router.Address.IP, c.Router.Suite, m.DefaultSuite)
	}
	for _, suite := range m.SuiteNames() {
		_, err := os.Lstat(storage.IdentityFile(dir, suite))
		if err == nil {
			t.Errorf("wrote the identity file of %s", suite)
		}
	}
	id, err := storage.LoadIdentity(c, dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if id.IP.String() != c.Router.Address.IP {
		t.Errorf("loaded %s, want router.address %s", id.IP, c.Router.Address.IP)
	}

	refused := func(want string) {
		t.Helper()
		err := generate(generateCmd, []string{"DE"})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("got error %v, want one with %q", err, want)
		}
	}
	refused("the config " + configPath + " exists")
	err = os.Remove(configPath)
	if err != nil {
		t.Fatal(err)
	}
	identityPath := storage.IdentityFile(dir, classicV1)
	stored, err := id.Store()
	if err != nil {
		t.Fatal(err)
	}
	err = storage.WriteIdentity(identityPath, stored, false)
	if err != nil {
		t.Fatal(err)
	}
	refused("identity file " + identityPath)
	*identityFlag = filepath.Join(t.TempDir(), "router.json")
	refused("drop --identity")
	*identityFlag, generateReplace = "", true
	refused("drop --replace")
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
			err := writeGenerated(&out, p, root, identityPath, classicV1, addr, false)
			if err == nil || !strings.Contains(err.Error(), test.hint) {
				t.Fatalf("got error %v, want one with the hint %q", err, test.hint)
			}
			err = os.Chmod(readOnly, 0o700) //nolint:gosec // A directory needs the execute bit to be read.
			if err != nil {
				t.Fatal(err)
			}
			err = writeGenerated(&out, p, root, identityPath, classicV1, addr, false)
			if err != nil {
				t.Fatalf("run again: %v", err)
			}
			c, err := storage.LoadConfig(p.configFile)
			if err != nil {
				t.Fatal(err)
			}
			id, err := storage.LoadIdentity(c, p.configDir, identityPath)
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
// both exist, so that it never replaces a router's key without --replace,
// naming --replace with the file's --suite for the config directory's
// identity file, as --replace alone leaves it and its key in place.
func TestKeepIdentity(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name             string
		identity, config bool // Which files exist.
		replace          bool
		inConfigDir      bool
		keep, fails      bool
	}{
		{name: "nothing"},
		{name: "config only", config: true},
		{name: "identity", identity: true, keep: true},
		{name: "both", identity: true, config: true, fails: true},
		{name: "both in the config directory", identity: true, config: true, inConfigDir: true, fails: true},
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
			configDirSuite := ""
			if tt.inConfigDir {
				configDirSuite = classicV1
			}
			keep, err := keepIdentity(identityPath, configFile, configDirSuite, tt.replace)
			if keep != tt.keep {
				t.Errorf("keep is %v, want %v", keep, tt.keep)
			}
			if tt.fails != (err != nil) {
				t.Fatalf("got error %v, want one: %v", err, tt.fails)
			}
			if err != nil && strings.Contains(err.Error(), "--replace --suite "+classicV1) != tt.inConfigDir {
				t.Errorf("error %q names --replace --suite %s: %v, want %v", err, classicV1, !tt.inConfigDir, tt.inConfigDir)
			}
			// Only an identity in the config directory has one of another
			// suite next to it.
			if err != nil && strings.Contains(err.Error(), "next to it") != tt.inConfigDir {
				t.Errorf("error %q names an identity next to it: %v, want %v", err, !tt.inConfigDir, tt.inConfigDir)
			}
		})
	}
}

// TestGenerateCommand checks how "config generate" picks the suite from its
// flags: without --suite, it keeps the one identity in the config directory
// and writes a config with its suite, so that a router whose config was lost
// keeps its address; with the config there too, it refuses and names
// --replace with the identity's --suite; with --replace but without --suite,
// it generates an identity of the default suite and leaves the existing one
// alone; it keeps a file that --identity names, whose suite it does not
// know, with a config without router.suite, so that the router uses the
// file, and with the config there too, it names only --replace for that
// file; and --replace with the identity's --suite, as the hint says,
// replaces the identity.
//
// It does not run in parallel, as it sets the command's flags, which are
// process-wide; the steps run in order on one config directory.
func TestGenerateCommand(t *testing.T) { //nolint:paralleltest // Sets process-wide flags.
	dir := t.TempDir()
	dirs := []*string{dirFlag, configDirFlag, stateDirFlag, identityFlag, configFile}
	saved := make([]string, len(dirs))
	for i, flag := range dirs {
		saved[i] = *flag
	}
	savedSuite, savedReplace := generateSuite, generateReplace
	t.Cleanup(func() {
		for i, flag := range dirs {
			*flag = saved[i]
		}
		generateSuite, generateReplace = savedSuite, savedReplace
		generateCmd.Flags().Lookup("suite").Changed = false
	})
	*dirFlag, *configDirFlag, *stateDirFlag, *identityFlag, *configFile = dir, "", "", "", ""
	generateSuite, generateReplace = m.DefaultSuite, false
	// Execute sets the context, which generate passes to the key generation.
	generateCmd.SetContext(t.Context())

	addr, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := addr.Store()
	if err != nil {
		t.Fatal(err)
	}
	classicPath := storage.IdentityFile(dir, classicV1)
	err = storage.WriteIdentity(classicPath, stored, false)
	if err != nil {
		t.Fatal(err)
	}
	classic, err := os.ReadFile(classicPath)
	if err != nil {
		t.Fatal(err)
	}
	checkClassicKept := func() {
		t.Helper()
		got, err := os.ReadFile(classicPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, classic) {
			t.Fatal("changed the ClassicV1 identity file")
		}
	}

	// The config is lost: generate writes one for the ClassicV1 identity.
	err = generate(generateCmd, nil)
	if err != nil {
		t.Fatal(err)
	}
	checkClassicKept()
	c, err := storage.LoadConfig(filepath.Join(dir, configFileName))
	if err != nil {
		t.Fatal(err)
	}
	if c.Router.Suite != classicV1 {
		t.Errorf("config has router.suite %q, want %s", c.Router.Suite, classicV1)
	}

	// Both exist: generate refuses and names --suite.
	err = generate(generateCmd, nil)
	if err == nil || !strings.Contains(err.Error(), "pass --replace --suite "+classicV1) {
		t.Fatalf("got error %v, want one that names --replace --suite %s", err, classicV1)
	}
	checkClassicKept()

	// --replace without --suite generates an identity of the default suite.
	generateReplace = true
	err = generate(generateCmd, []string{"DE"})
	if err != nil {
		t.Fatal(err)
	}
	checkClassicKept()
	_, err = os.Stat(storage.IdentityFile(dir, m.DefaultSuite))
	if err != nil {
		t.Errorf("no identity of the default suite: %v", err)
	}

	// The config is lost again, and --identity names a copy of the ClassicV1
	// identity: generate keeps it with a config without router.suite.
	generateReplace = false
	err = os.Remove(filepath.Join(dir, configFileName))
	if err != nil {
		t.Fatal(err)
	}
	*identityFlag = filepath.Join(t.TempDir(), "router.json")
	err = storage.WriteIdentity(*identityFlag, stored, false)
	if err != nil {
		t.Fatal(err)
	}
	err = generate(generateCmd, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err = storage.LoadConfig(filepath.Join(dir, configFileName))
	if err != nil {
		t.Fatal(err)
	}
	if c.Router.Suite != "" {
		t.Errorf("config has router.suite %q, want none", c.Router.Suite)
	}
	id, err := storage.LoadIdentity(c, dir, *identityFlag)
	if err != nil {
		t.Fatal(err)
	}
	if id.IP != addr.IP {
		t.Errorf("loaded %s, want %s", id.IP, addr.IP)
	}

	// Both exist: generate refuses and names only --replace, as --suite
	// does not choose a file that --identity names.
	err = generate(generateCmd, nil)
	if err == nil || !strings.Contains(err.Error(), "pass --replace to") || strings.Contains(err.Error(), "--suite") {
		t.Fatalf("got error %v, want one that names only --replace", err)
	}

	// --replace with the identity's --suite, as the hint says, replaces it.
	*identityFlag = ""
	generateSuite, generateReplace = classicV1, true
	generateCmd.Flags().Lookup("suite").Changed = true
	err = generate(generateCmd, []string{"DE"})
	if err != nil {
		t.Fatal(err)
	}
	replaced, err := os.ReadFile(classicPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(replaced, classic) {
		t.Error("kept the ClassicV1 identity file")
	}
}

// TestSuiteOfConfigDir checks that "config generate" without --suite takes the
// suite of the one identity file in the config directory, so that a router
// whose ClassicV1 identity came from its old config keeps its address when
// its config is generated again; the default suite if there is none; and that
// it asks for --suite if there are several, rather than pick one.
func TestSuiteOfConfigDir(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name   string
		files  []string // The suites of the identity files in the directory.
		other  string   // Another file in the directory.
		want   string
		errHas string
	}{
		{name: "none", want: m.DefaultSuite},
		{name: classicV1, files: []string{classicV1}, want: classicV1},
		{name: "LiteV1 with a backup", files: []string{"LiteV1"}, other: "identity-classicv1.json.bak", want: "LiteV1"},
		{name: "several", files: []string{classicV1, "SolidV1"}, errHas: "ClassicV1, SolidV1: pass --suite"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			paths := []string{}
			for _, suite := range tt.files {
				paths = append(paths, storage.IdentityFile(dir, suite))
			}
			if tt.other != "" {
				paths = append(paths, filepath.Join(dir, tt.other))
			}
			for _, path := range paths {
				err := os.WriteFile(path, nil, 0o600)
				if err != nil {
					t.Fatal(err)
				}
			}
			got, err := suiteOfConfigDir(dir)
			if tt.errHas != "" {
				if err == nil || !strings.Contains(err.Error(), tt.errHas) {
					t.Fatalf("got %q, error %v, want one with %q", got, err, tt.errHas)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("got %s, want %s", got, tt.want)
			}
		})
	}
}

// TestWriteGeneratedKeepsIdentity checks that "config generate" writes only
// the config when the identity file exists and the config does not, so that
// a router gets a default config back without losing its key; and that it
// refuses when both exist, without changing either, naming the flags that
// replace the identity: with its --suite in the config directory, and only
// --replace for a file that --identity names.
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
	identityPath := storage.IdentityFile(root, classicV1)
	err = storage.WriteIdentity(identityPath, stored, false)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := os.ReadFile(identityPath)
	if err != nil {
		t.Fatal(err)
	}

	// The steps run in order on one config directory.
	var out bytes.Buffer
	err = writeGenerated(&out, p, root, identityPath, classicV1, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Kept the identity file "+identityPath+": pass --replace --suite "+classicV1) {
		t.Errorf("output %q does not say that it kept the identity, and which flags replace it", out.String())
	}
	c, err := storage.LoadConfig(p.configFile)
	if err != nil {
		t.Fatal(err)
	}
	id, err := storage.LoadIdentity(c, root, "")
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
	err = writeGenerated(&out, p, root, identityPath, classicV1, nil, false)
	if err == nil || !strings.Contains(err.Error(), "pass --replace --suite "+classicV1) {
		t.Fatalf("got error %v with both files there, want one that names --replace --suite %s", err, classicV1)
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

	// A file that --identity names, also with --suite: only --replace
	// replaces it, and no identity of another suite goes next to it.
	flagPath := filepath.Join(t.TempDir(), "router.json")
	err = storage.WriteIdentity(flagPath, stored, false)
	if err != nil {
		t.Fatal(err)
	}
	err = writeGenerated(&out, p, root, flagPath, classicV1, nil, false)
	if err == nil || !strings.Contains(err.Error(), "pass --replace to") || strings.Contains(err.Error(), "--suite") {
		t.Fatalf("got error %v for the file that --identity names, want one that names only --replace", err)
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
			identityPath := storage.IdentityFile(root, classicV1)
			var out bytes.Buffer
			err := writeGenerated(&out, p, root, identityPath, classicV1, addr, false)
			if filepath.Ext(name) == ".yml" {
				if err != nil {
					t.Fatal(err)
				}
				_, err = storage.LoadConfig(p.configFile)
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
	err = writeGenerated(&out, p, root, identityPath, classicV1, addr, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "--identity "+identityPath) {
		t.Errorf("output lacks the --identity flag:\n%s", out.String())
	}
	c, err := storage.LoadConfig(p.configFile)
	if err != nil {
		t.Fatal(err)
	}
	id, err := storage.LoadIdentity(c, p.configDir, identityPath)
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
