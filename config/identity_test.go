package config

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mycoria/mycoria/m"
)

// writeTestIdentity generates a privacy address of the suite and writes it
// into the file at path, with mode 0600.
func writeTestIdentity(t *testing.T, path, suite string) *m.Address {
	t.Helper()

	s, ok := m.GetSuite(suite)
	if !ok {
		t.Fatalf("unknown suite %s", suite)
	}
	addr, _, err := m.GeneratePrivacyAddressOfType(t.Context(), s.KeyPairType())
	if err != nil {
		t.Fatal(err)
	}
	stored, err := addr.Store()
	if err != nil {
		t.Fatal(err)
	}
	err = WriteIdentity(path, stored, false)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

// TestLoadIdentitySelection checks which identity LoadIdentity loads: the
// file that --identity names, else the identity of router.suite, else the one
// identity, among the identity files in the config directory and
// router.address, which counts as an identity of its suite; and that it
// refuses to guess between several, refuses an identity of another suite
// than router.suite, refuses router.address next to another identity of its
// suite also if router.suite selects a third, and names the generate command
// when there is none, so that a router never starts with an identity that
// its config did not select.
func TestLoadIdentitySelection(t *testing.T) {
	t.Parallel()

	const address = "router.address"
	tests := []struct {
		name    string
		files   []string // Suites of the identity files in the config directory.
		address string   // Suite of the identity that router.address holds.
		suite   string   // router.suite.
		flag    string   // Suite of an identity file that --identity names.
		want    string   // Suite of the identity file that loads, or address.
		wantErr error
		errText string
	}{
		{name: "the one file", files: []string{solidV1}, want: solidV1},
		{name: "the one file of another suite", files: []string{liteV1}, want: liteV1},
		{name: "several files", files: []string{solidV1, liteV1}, wantErr: errSeveralIdentities, errText: "router.suite"},
		{name: "several files and router.suite", files: []string{solidV1, liteV1}, suite: liteV1, want: liteV1},
		{name: "no file", wantErr: errNoIdentity, errText: "mycoria config generate"},
		{name: "no file of router.suite", files: []string{liteV1}, suite: solidV1, wantErr: errNoIdentity, errText: "--suite SolidV1"},
		{name: "flag", files: []string{solidV1, liteV1}, flag: classicV1, want: classicV1},
		{name: "flag and router.suite", files: []string{solidV1}, suite: liteV1, flag: liteV1, want: liteV1},
		{name: "flag of another suite than router.suite", suite: solidV1, flag: liteV1, errText: "router.suite is SolidV1"},
		{name: "router.address alone", address: classicV1, want: address},
		{name: "router.address of router.suite", address: liteV1, suite: liteV1, want: address},
		{name: "router.address and a file", files: []string{solidV1}, address: liteV1, wantErr: errSeveralIdentities, errText: "router.address (LiteV1)"},
		{name: "router.address and the file of router.suite", files: []string{solidV1}, address: liteV1, suite: solidV1, want: solidV1},
		{name: "router.address of router.suite and a file", files: []string{solidV1}, address: liteV1, suite: liteV1, want: address},
		{name: "router.address of another suite than router.suite", address: liteV1, suite: solidV1, wantErr: errNoIdentity, errText: "set router.suite to LiteV1, and keep no other identity of LiteV1"},
		{name: "router.address, another identity of its suite and router.suite of a third", files: []string{solidV1, liteV1}, address: liteV1, suite: solidV1, wantErr: errIdentityConflict, errText: "remove router.address"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			ids := make(map[string]*m.Address)
			for _, suite := range tt.files {
				ids[suite] = writeTestIdentity(t, IdentityFile(dir, suite), suite)
			}
			var path string
			if tt.flag != "" {
				path = filepath.Join(t.TempDir(), "router.json")
				ids[tt.flag] = writeTestIdentity(t, path, tt.flag)
			}
			// A backup is no identity file.
			err := os.WriteFile(IdentityFile(dir, solidV1)+".bak", []byte("{}"), 0o600)
			if err != nil {
				t.Fatal(err)
			}

			store := Store{Router: Router{Suite: tt.suite}}
			if tt.address != "" {
				s, ok := m.GetSuite(tt.address)
				if !ok {
					t.Fatalf("unknown suite %s", tt.address)
				}
				addr, _, err := m.GeneratePrivacyAddressOfType(t.Context(), s.KeyPairType())
				if err != nil {
					t.Fatal(err)
				}
				store.Router.Address, err = addr.Store()
				if err != nil {
					t.Fatal(err)
				}
				ids[address] = addr
			}

			c := MakeTestConfig(store)
			id, err := c.LoadIdentity(dir, path)
			if tt.want == "" {
				if err == nil {
					t.Fatalf("loaded %s", id.IP)
				}
				if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
					t.Errorf("error %q is not %q", err, tt.wantErr)
				}
				if !strings.Contains(err.Error(), tt.errText) {
					t.Errorf("error %q does not name %q", err, tt.errText)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if id.IP != ids[tt.want].IP {
				t.Errorf("loaded %s, want the %s identity %s", id.IP, tt.want, ids[tt.want].IP)
			}
		})
	}
}

// TestLoadIdentitySuiteMismatch checks that LoadIdentity refuses the identity
// file of router.suite when it holds an identity of another suite, such as
// one that was renamed or copied over it.
func TestLoadIdentitySuiteMismatch(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeTestIdentity(t, IdentityFile(dir, solidV1), liteV1)

	c := MakeTestConfig(Store{Router: Router{Suite: solidV1}})
	_, err := c.LoadIdentity(dir, "")
	if err == nil || !strings.Contains(err.Error(), "holds a LiteV1 identity") {
		t.Fatalf("got error %v, want a suite mismatch", err)
	}
}

// TestReadIdentityRefusesBadFiles checks that an identity file loads only if
// it is a regular file of at most maxIdentityFileSize bytes that only its
// owner has access to, without unknown fields, and with an address that
// verifies, so that a private key that others can read, or a file that was
// tampered with, stops the router instead of becoming its identity.
func TestReadIdentityRefusesBadFiles(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		change  func(t *testing.T, path string) string // Returns the path to load.
		loads   bool
		errText string
		unix    bool // Only on systems with Unix file modes.
	}{
		{name: "owner only", change: nil, loads: true},
		{name: "owner read only", change: chmod(0o400), loads: true},
		{name: "readable by group", change: chmod(0o640), errText: chmodHint, unix: true},
		{name: "read only by owner and group", change: chmod(0o440), errText: chmodHint, unix: true},
		{name: "writable by group", change: chmod(0o620), errText: chmodHint, unix: true},
		{name: "readable by others", change: chmod(0o604), errText: chmodHint, unix: true},
		{name: "writable by others", change: chmod(0o602), errText: chmodHint, unix: true},
		{name: "directory", change: func(t *testing.T, path string) string {
			t.Helper()
			dir := filepath.Join(filepath.Dir(path), "dir.json")
			err := os.Mkdir(dir, 0o700)
			if err != nil {
				t.Fatal(err)
			}
			return dir
		}, errText: "not a regular file"},
		{name: "too large", change: rewrite(func(data []byte) []byte {
			return append(data, make([]byte, maxIdentityFileSize)...)
		}), errText: "larger than"},
		{name: "unknown field", change: rewrite(func(data []byte) []byte {
			return []byte(strings.Replace(string(data), "{", `{"extra": 1,`, 1))
		}), errText: "unknown field"},
		{name: "another address", change: rewriteStored(func(s *m.AddressStorage) {
			s.IP = "fd00::1"
		})},
		{name: "another public key", change: rewriteStored(func(s *m.AddressStorage) {
			s.PublicKey = strings.Repeat("A", len(s.PublicKey))
		})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.unix && !hasFileModes {
				t.Skip("no Unix file modes")
			}

			path := filepath.Join(t.TempDir(), "identity.json")
			want := writeTestIdentity(t, path, liteV1)
			if tt.change != nil {
				path = tt.change(t, path)
			}
			id, err := readIdentity(path, badIdentityHint)
			if !tt.loads {
				if err == nil {
					t.Fatal("loaded")
				}
				if !strings.Contains(err.Error(), tt.errText) {
					t.Errorf("error %q does not name %q", err, tt.errText)
				}
				if !tt.unix && !strings.Contains(err.Error(), badIdentityHint) {
					t.Errorf("error %q lacks the hint", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if id.IP != want.IP {
				t.Errorf("loaded %s, want %s", id.IP, want.IP)
			}
		})
	}
}

// chmodHint is what the error for an identity file that others have access
// to tells to run.
const chmodHint = "chmod 600"

// chmod returns a change for TestReadIdentityRefusesBadFiles that sets the
// mode of the identity file.
func chmod(mode os.FileMode) func(t *testing.T, path string) string {
	return func(t *testing.T, path string) string {
		t.Helper()
		err := os.Chmod(path, mode)
		if err != nil {
			t.Fatal(err)
		}
		return path
	}
}

// rewrite returns a change for TestReadIdentityRefusesBadFiles that rewrites
// the identity file.
func rewrite(change func([]byte) []byte) func(t *testing.T, path string) string {
	return func(t *testing.T, path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		err = os.WriteFile(path, change(data), 0o600)
		if err != nil {
			t.Fatal(err)
		}
		return path
	}
}

// rewriteStored returns a change for TestReadIdentityRefusesBadFiles that
// changes the stored identity in the identity file.
func rewriteStored(change func(*m.AddressStorage)) func(t *testing.T, path string) string {
	return rewrite(func(data []byte) []byte {
		var stored m.AddressStorage
		err := json.Unmarshal(data, &stored)
		if err != nil {
			panic(err)
		}
		change(&stored)
		data, err = json.Marshal(stored) //nolint:gosec // A test identity, into a test file.
		if err != nil {
			panic(err)
		}
		return data
	})
}

// TestLoadIdentityOfAddress checks that router.address is the router's
// identity in place of an identity file: LoadIdentity loads it and writes
// nothing into the config directory; an identity file of its suite with the
// same identity loads too, as does the file of another suite that
// router.suite selects; and an identity file of its suite with another
// identity stops the start, also when --identity names that file or
// router.suite selects another suite, without writing over the file, so
// that the router never switches to another address unnoticed.
func TestLoadIdentityOfAddress(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	first, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := first.Store()
	if err != nil {
		t.Fatal(err)
	}

	// The steps run in order on one config directory.
	c := MakeTestConfig(Store{Router: Router{Address: stored}})
	id, err := c.LoadIdentity(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if id.IP != first.IP {
		t.Fatalf("loaded %s, want router.address %s", id.IP, first.IP)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("wrote %s", entries[0].Name())
	}

	// An identity file of the same identity loads too.
	path := IdentityFile(dir, classicV1)
	err = WriteIdentity(path, stored, false)
	if err != nil {
		t.Fatal(err)
	}
	id, err = c.LoadIdentity(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if id.IP != first.IP {
		t.Fatalf("loaded %s, want %s", id.IP, first.IP)
	}

	// router.suite may select the identity file of another suite.
	lite := writeTestIdentity(t, IdentityFile(dir, liteV1), liteV1)
	c.Router.Suite = liteV1
	id, err = c.LoadIdentity(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if id.IP != lite.IP {
		t.Fatalf("loaded %s, want the LiteV1 identity %s", id.IP, lite.IP)
	}

	// Another router.address stops the start, also with --identity and with
	// router.suite of another suite.
	second, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	c.Router.Address, err = second.Store()
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct{ suite, flag string }{{classicV1, ""}, {classicV1, path}, {liteV1, ""}} {
		c.Router.Suite = step.suite
		_, err = c.LoadIdentity(dir, step.flag)
		if !errors.Is(err, errIdentityConflict) {
			t.Fatalf("got error %v, want %v", err, errIdentityConflict)
		}
		for _, named := range []string{first.IP.String(), second.IP.String(), "remove router.address", "unless you keep a copy"} {
			if !strings.Contains(err.Error(), named) {
				t.Errorf("error %q does not name %q", err, named)
			}
		}
	}
	id, err = readIdentity(path, badIdentityHint)
	if err != nil {
		t.Fatal(err)
	}
	if id.IP != first.IP {
		t.Errorf("identity file holds %s, want %s", id.IP, first.IP)
	}
}

// TestLoadIdentityAccessHints checks that an identity file or config
// directory that the router may not access, as when another user generated
// it, stops the start with a hint to run the router as its owner, rather
// than with the bare system error, also when router.address holds an
// identity, as a file in the directory may select another; and that the hint
// asks only for the access that the router needs: to read the identity file,
// and to search the directory.
func TestLoadIdentityAccessHints(t *testing.T) {
	t.Parallel()
	if !hasFileModes {
		t.Skip("no Unix file modes")
	}

	for _, tt := range []struct {
		name     string
		fileMode fs.FileMode // The identity file's mode.
		dirMode  fs.FileMode // The config directory's mode.
		flag     bool        // Whether --identity names the file.
		address  bool        // Whether the config holds router.address.
	}{
		{name: "file", fileMode: 0o000, dirMode: 0o700},
		{name: "file of --identity", fileMode: 0o000, dirMode: 0o700, flag: true},
		{name: "directory", fileMode: 0o600, dirMode: 0o600},
		{name: "directory with router.address", fileMode: 0o600, dirMode: 0o600, address: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			path := IdentityFile(dir, classicV1)
			writeTestIdentity(t, path, classicV1)
			err := os.Chmod(path, tt.fileMode)
			if err != nil {
				t.Fatal(err)
			}
			err = os.Chmod(dir, tt.dirMode)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = os.Chmod(dir, 0o700) //nolint:gosec // Lets t.TempDir remove it; a failure shows there.
			})
			f, err := os.Open(path)
			if err == nil {
				_ = f.Close() // Only a probe.
				t.Skip("the file opens here, as for root")
			}

			flagPath := ""
			want, wantChmod := "needs access to "+dir, "chmod u+x on it"
			if tt.fileMode == 0 {
				want, wantChmod = "needs access to "+path, "chmod u+r on it"
			}
			if tt.flag {
				flagPath = path
			}
			c := MakeTestConfig(Store{})
			if tt.address {
				addr, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
				if err != nil {
					t.Fatal(err)
				}
				stored, err := addr.Store()
				if err != nil {
					t.Fatal(err)
				}
				c = MakeTestConfig(Store{Router: Router{Address: stored}})
			}
			_, err = c.LoadIdentity(dir, flagPath)
			if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), wantChmod) {
				t.Fatalf("got error %v, want one with %q and %q", err, want, wantChmod)
			}
		})
	}
}

// TestAccessHint checks that the hint for a path that the router may not
// access names the access that it needs, and the search access on the
// directories that hold the path without a chmod, as another user may own
// them; and on Windows the read-only attribute only for a file that the
// router writes, as Windows ignores it on a directory.
func TestAccessHint(t *testing.T) {
	t.Parallel()

	const readOnly = "clear its read-only attribute"
	for _, tt := range []struct {
		chmod    string
		readOnly bool
	}{
		{chmod: "u+r"},
		{chmod: "u+rw", readOnly: true},
		{chmod: "u+x"},
		{chmod: "u+wx"},
	} {
		t.Run(tt.chmod, func(t *testing.T) {
			t.Parallel()

			hint := AccessHint("/p", tt.chmod)
			want := "chmod " + tt.chmod + " on it, and let that user search the directories that hold it;"
			if !strings.Contains(hint, want) {
				t.Errorf("hint %q does not say %q", hint, want)
			}
			if strings.Contains(hint, readOnly) != tt.readOnly {
				t.Errorf("hint %q names the read-only attribute: %v, want %v", hint, !tt.readOnly, tt.readOnly)
			}
		})
	}
}

// TestLoadIdentityOfFlag checks the identity file that --identity names: it
// loads without writing into the config directory, also when the config
// holds router.address of the same identity, so that a copy of router.address
// can be checked in a read-only config directory; a router.address of
// another identity stops the start, so that its key is not left behind
// unnoticed; and a missing or broken file stops it with a hint about
// --identity.
func TestLoadIdentityOfFlag(t *testing.T) {
	t.Parallel()

	// What the flag's file is, and which identity router.address holds.
	const (
		missing  = "missing"
		broken   = "broken"
		identity = "identity"
		same     = "same"
		other    = "other"
	)
	tests := []struct {
		name    string
		address string // Which identity router.address holds: none, same or other.
		suite   string // router.suite.
		file    string // What the flag's file is.
		wantErr error
		errText string
		errLack string // What the error must not offer.
	}{
		{name: "file", file: identity},
		{name: "router.address of the file", address: same, file: identity},
		{name: "router.address of another identity", address: other, file: identity, wantErr: errIdentityConflict, errText: "pass a file that holds it with --identity"},
		{name: "missing file", file: missing, wantErr: errNoIdentity, errText: "router.json`, with the same directory flags, or drop --identity"},
		{name: "missing file of router.suite", suite: classicV1, file: missing, wantErr: errNoIdentity, errText: "router.json --suite ClassicV1`"},
		{name: "missing file with router.address", address: other, file: missing, wantErr: errNoIdentity, errText: "copy router.address into an identity file there", errLack: "config generate"},
		{name: "broken file", file: broken, errText: "pass another identity file with --identity"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			path := filepath.Join(t.TempDir(), "router.json")
			var id *m.Address
			switch tt.file {
			case identity:
				id = writeTestIdentity(t, path, classicV1)
			case broken:
				err := os.WriteFile(path, nil, 0o600)
				if err != nil {
					t.Fatal(err)
				}
			}
			var stored m.AddressStorage
			switch tt.address {
			case same:
				var err error
				stored, err = id.Store()
				if err != nil {
					t.Fatal(err)
				}
			case other:
				other, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
				if err != nil {
					t.Fatal(err)
				}
				stored, err = other.Store()
				if err != nil {
					t.Fatal(err)
				}
			}

			c := MakeTestConfig(Store{Router: Router{Address: stored, Suite: tt.suite}})
			got, err := c.LoadIdentity(dir, path)
			entries, dirErr := os.ReadDir(dir)
			if dirErr != nil {
				t.Fatal(dirErr)
			}
			if len(entries) != 0 {
				t.Errorf("wrote %s into the config directory", entries[0].Name())
			}
			if tt.errText != "" {
				if err == nil {
					t.Fatalf("loaded %s", got.IP)
				}
				if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
					t.Errorf("error %q is not %q", err, tt.wantErr)
				}
				if !strings.Contains(err.Error(), tt.errText) {
					t.Errorf("error %q lacks the hint %q", err, tt.errText)
				}
				if tt.errLack != "" && strings.Contains(err.Error(), tt.errLack) {
					t.Errorf("error %q offers %q", err, tt.errLack)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.IP != id.IP {
				t.Errorf("loaded %s, want %s", got.IP, id.IP)
			}
		})
	}
}

// TestLoadIdentityOfAddressInReadOnlyDir checks that a router whose config
// holds router.address starts in a read-only config directory, as it writes
// nothing there.
func TestLoadIdentityOfAddressInReadOnlyDir(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	readOnlyDir(t, dir)
	addr, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := addr.Store()
	if err != nil {
		t.Fatal(err)
	}

	c := MakeTestConfig(Store{Router: Router{Address: stored}})
	id, err := c.LoadIdentity(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if id.IP != addr.IP {
		t.Errorf("loaded %s, want %s", id.IP, addr.IP)
	}
}

// readOnlyDir makes dir read-only until the test ends, or skips the test
// where that does not keep it from writing into dir, as for root or on
// Windows.
func readOnlyDir(t *testing.T, dir string) {
	t.Helper()

	err := os.Chmod(dir, 0o500) //nolint:gosec // A directory needs the execute bit to be read.
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(dir, 0o700) //nolint:gosec // Lets t.TempDir remove it; a failure shows there.
	})
	probe := filepath.Join(dir, "probe")
	err = os.WriteFile(probe, nil, 0o600)
	if err == nil {
		_ = os.Remove(probe) // Only a probe.
		t.Skip("a read-only directory is writable here")
	}
}

// TestLoadIdentityRefusesBadAddress checks that LoadIdentity refuses a
// router.address that does not verify, so that the router never runs on an
// address whose key does not match it, and writes no identity file from it.
func TestLoadIdentityRefusesBadAddress(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		change func(*m.AddressStorage)
	}{
		{"another address", func(s *m.AddressStorage) { s.IP = "fd00::1" }},
		{"unsupported key pair type", func(s *m.AddressStorage) { s.Type = "X25519" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			addr, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
			if err != nil {
				t.Fatal(err)
			}
			stored, err := addr.Store()
			if err != nil {
				t.Fatal(err)
			}
			tt.change(&stored)

			c := MakeTestConfig(Store{Router: Router{Address: stored}})
			_, err = c.LoadIdentity(dir, "")
			if err == nil || !strings.Contains(err.Error(), "router.address") {
				t.Fatalf("got error %v, want one about router.address", err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Errorf("wrote %s", entries[0].Name())
			}
		})
	}
}

// TestWriteIdentityReplace checks that WriteIdentity never writes over an
// identity file unless told to replace it, as that would delete the private
// key of a router's address; and that a replaced file has mode 0600 and
// leaves no temporary file behind.
func TestWriteIdentityReplace(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := IdentityFile(dir, liteV1)
	first := writeTestIdentity(t, path, liteV1)
	second, _, err := m.GeneratePrivacyAddressOfType(t.Context(), first.Type)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := second.Store()
	if err != nil {
		t.Fatal(err)
	}

	// The steps run in order on one identity file.
	err = WriteIdentity(path, stored, false)
	if !errors.Is(err, fs.ErrExist) {
		t.Fatalf("got error %v, want fs.ErrExist", err)
	}
	id, err := readIdentity(path, badIdentityHint)
	if err != nil {
		t.Fatal(err)
	}
	if id.IP != first.IP {
		t.Fatalf("identity %s, want the first %s", id.IP, first.IP)
	}

	err = WriteIdentity(path, stored, true)
	if err != nil {
		t.Fatal(err)
	}
	id, err = readIdentity(path, badIdentityHint)
	if err != nil {
		t.Fatal(err)
	}
	if id.IP != second.IP {
		t.Errorf("identity %s, want the second %s", id.IP, second.IP)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("directory holds %d files, want the identity file only", len(entries))
	}
}

// TestUseStateDir checks that the router keeps its state in state.json in the
// state directory, which UseStateDir creates with mode 0700, also if the
// deprecated system.statePath names a file, whose folder the caller passes as
// the state directory; and that a directory that cannot be created stops the
// start with a hint about --state-dir.
func TestUseStateDir(t *testing.T) {
	t.Parallel()

	t.Run("directory", func(t *testing.T) {
		t.Parallel()

		dir := filepath.Join(t.TempDir(), "state")
		c := MakeTestConfig(Store{})
		got, err := c.UseStateDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if got != dir {
			t.Errorf("returned %s, want %s", got, dir)
		}
		if want := filepath.Join(dir, "state.json"); c.System.StatePath != want {
			t.Errorf("state path %s, want %s", c.System.StatePath, want)
		}
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if hasFileModes && info.Mode().Perm() != 0o700 {
			t.Errorf("state directory has mode %s, want 0700", info.Mode().Perm())
		}
	})

	t.Run("read-only parent", func(t *testing.T) {
		t.Parallel()

		parent := t.TempDir()
		readOnlyDir(t, parent)
		c := MakeTestConfig(Store{})
		_, err := c.UseStateDir(filepath.Join(parent, "state"))
		if err == nil || !strings.Contains(err.Error(), "pass --state-dir") {
			t.Fatalf("got error %v, want one that names --state-dir", err)
		}
	})

	t.Run("system.statePath", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		c := MakeTestConfig(Store{System: System{StatePath: filepath.Join(dir, "old", "state.json")}})
		_, err := c.UseStateDir(filepath.Join(dir, "state"))
		if err != nil {
			t.Fatal(err)
		}
		if want := filepath.Join(dir, "state", "state.json"); c.System.StatePath != want {
			t.Errorf("state path %s, want %s in the state directory", c.System.StatePath, want)
		}
	})
}

// TestRouterSuiteSetting checks that a config with a router.suite that
// routers do not support fails to load, so that a typo fails at startup with
// the list of suites instead of as a missing identity file.
func TestRouterSuiteSetting(t *testing.T) {
	t.Parallel()

	for _, suite := range []string{"solidv1", "X25519"} {
		t.Run(suite, func(t *testing.T) {
			t.Parallel()

			_, err := Store{Router: Router{Suite: suite}}.parse(true)
			if err == nil || !strings.Contains(err.Error(), "router.suite") {
				t.Fatalf("got error %v, want one about router.suite", err)
			}
		})
	}
	_, err := Store{Router: Router{Suite: solidV1}}.parse(true)
	if err != nil {
		t.Fatal(err)
	}
}
