package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mycoria/mycoria/m"
)

// TestJSONFileStorageKeepsRouters checks that the routers that the state
// saves are written at stop and loaded at the next start, with their holds,
// and that routers without an address are left out.
func TestJSONFileStorageKeepsRouters(t *testing.T) {
	t.Parallel()

	file := filepath.Join(t.TempDir(), "state.json")
	keepUntil := time.Now().Add(time.Hour).Round(0).UTC()
	router := &StoredRouter{
		Address:   &m.PublicAddress{IP: netip.MustParseAddr("fd00::1")},
		KeepUntil: keepUntil,
	}

	s, err := NewJSONFileStorage(file)
	if err != nil {
		t.Fatal(err)
	}
	s.SaveRouters([]*StoredRouter{router, {}, nil})
	err = s.Stop()
	if err != nil {
		t.Fatal(err)
	}

	loaded, err := NewJSONFileStorage(file)
	if err != nil {
		t.Fatal(err)
	}
	routers := loaded.LoadRouters()
	if len(routers) != 1 || routers[0].Address.IP != router.Address.IP || !routers[0].KeepUntil.Equal(keepUntil) {
		t.Fatalf("loaded %+v, want the saved router with its hold", routers)
	}
}

// TestJSONFileStorageReadOnly checks that a state file that the router can
// read but not write fails to load, so that the router does not run and lose
// what it learns when it cannot save it at stop.
func TestJSONFileStorageReadOnly(t *testing.T) {
	t.Parallel()
	if onWindows {
		t.Skip("no Unix file modes")
	}

	path := filepath.Join(t.TempDir(), "state.json")
	err := os.WriteFile(path, []byte("{}"), 0o400)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err == nil {
		_ = f.Close() // Only a probe.
		t.Skip("a read-only file opens for writing here, as for root")
	}
	_, err = NewJSONFileStorage(path)
	if !errors.Is(err, ErrNotWritable) || !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("got error %v, want one that wraps ErrNotWritable and fs.ErrPermission", err)
	}
}

// stateName is the name of the state file in the tests.
const stateName = "state.json"

// onWindows is whether the test runs on Windows, which has no Unix file modes.
const onWindows = runtime.GOOS == "windows"

// addr1 to addr9 are the routers of the domain mappings in the tests.
const (
	addr1 = "fd00::1"
	addr2 = "fd00::2"
	addr3 = "fd00::3"
	addr9 = "fd00::9"
)

// otherDomain is the domain mapping in oldState that the tests do not delete.
const otherDomain = "other.myco"

// oldState is a state file as v0.6.1 writes it, with the domain mappings in it.
const oldState = `{"routers":{"fd00::1":{"address":{"ip":"fd00::1"}}},` +
	`"mappings":{"moved.myco":{"Domain":"moved.myco","Router":"fd00::2","Created":"2026-01-02T03:04:05.000000006Z"},` +
	`"other.myco":{"Domain":"other.myco","Router":"fd00::3","Created":"2026-01-02T03:04:05Z"}}}`

// testFiles writes the content of the state file and of saved.json, if they are
// not empty, to a new directory, and returns the path of the state file.
func testFiles(t *testing.T, state, saved string) string {
	t.Helper()

	dir := t.TempDir()
	for name, content := range map[string]string{stateName: state, SavedFileName: saved} {
		if content == "" {
			continue
		}
		err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600)
		if err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, stateName)
}

// load returns the storage of the state file, as after a start of the router.
func load(t *testing.T, file string) *JSONFileStorage {
	t.Helper()

	s, err := NewJSONFileStorage(file)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// checkMapped checks that the storage has exactly the mappings in want.
func checkMapped(t *testing.T, s *JSONFileStorage, want map[string]string) {
	t.Helper()

	mappings, err := s.QueryMappings("")
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]string)
	for _, mapping := range mappings {
		got[mapping.Domain] = mapping.Router.String()
		router, err := s.GetMapping(mapping.Domain)
		if err != nil || router != mapping.Router {
			t.Errorf("%s resolves to %s with error %v, want %s", mapping.Domain, router, err, mapping.Router)
		}
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got the mappings %v, want %v", got, want)
	}
}

// checkMyRouters checks that the user's routers in the storage are those in want,
// each as its name and address, in this order.
func checkMyRouters(t *testing.T, s Storage, want ...string) {
	t.Helper()

	got := make([]string, 0, len(want))
	for _, router := range s.MyRouters() {
		got = append(got, router.Name+" "+router.Address.String())
	}
	if !slices.Equal(got, want) {
		t.Errorf("got the routers %q, want %q", got, want)
	}
}

// TestMyRouters checks that both storages keep the routers that the user saved,
// sorted by name; and that those in the file outlive a crash of the router, a
// change that does not reach the file, and changes of the domain mappings, which
// share the file. The steps run in order on one storage.
func TestMyRouters(t *testing.T) {
	t.Parallel()

	file := testFiles(t, oldState, "")
	saved := filepath.Join(filepath.Dir(file), SavedFileName)
	for name, s := range map[string]Storage{"memory": NewMemStorage(), "file": load(t, file)} {
		checkMyRouters(t, s)
		err := errors.Join(
			s.SaveMyRouter(netip.MustParseAddr("fd1f::1"), "work"),
			s.SaveMyRouter(netip.MustParseAddr("fd1f::2"), "home"),
			s.SaveMyRouter(netip.MustParseAddr("fd1f::4"), ""),
			s.SaveMyRouter(netip.MustParseAddr("fd1f::3"), ""),
			s.SaveMyRouter(netip.MustParseAddr("fd1f::1"), "attic"),
			s.DeleteMyRouter(netip.MustParseAddr("fd1f::4")),
			s.SaveMapping("new.myco", netip.MustParseAddr(addr1)),
			s.DeleteMapping("moved.myco"),
		)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		checkMyRouters(t, s, " fd1f::3", "attic fd1f::1", "home fd1f::2")
	}

	s := load(t, file)
	checkMyRouters(t, s, " fd1f::3", "attic fd1f::1", "home fd1f::2")
	checkMapped(t, s, map[string]string{"new.myco": addr1, otherDomain: addr3})

	err := errors.Join(os.Remove(saved), os.MkdirAll(filepath.Join(saved, "x"), 0o700))
	if err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{
		s.SaveMyRouter(netip.MustParseAddr("fd1f::5"), "new"),
		s.DeleteMyRouter(netip.MustParseAddr("fd1f::1")),
	} {
		if !errors.Is(err, ErrSavedFile) || !errors.Is(err, ErrNotWritable) {
			t.Errorf("got error %v, want one that wraps ErrSavedFile and ErrNotWritable", err)
		}
	}
	checkMyRouters(t, s, " fd1f::3", "attic fd1f::1", "home fd1f::2")
}

// TestForeignMyRouters checks that a file with a router outside of the network
// stops the start, as the dashboard would link to it.
func TestForeignMyRouters(t *testing.T) {
	t.Parallel()

	for _, address := range []string{"", "2001:db8::1", "192.0.2.1", "fd1f::1%eth0", "evil.example"} {
		_, err := NewJSONFileStorage(testFiles(t, "", `{"my_routers": {"`+address+`": {"name": "home"}}}`))
		if !errors.Is(err, ErrSavedFile) {
			t.Errorf("%q: got error %v, want one that wraps ErrSavedFile", address, err)
		}
	}
}

// TestSavedFormat pins the format of saved.json, which holds what nothing else
// can bring back: a router must load the file of every release since the first
// one that wrote it.
func TestSavedFormat(t *testing.T) {
	t.Parallel()

	const saved = `{
  "mappings": {
    "test.myco": {
      "domain": "test.myco",
      "router": "fd00::1",
      "created": "2026-01-02T03:04:05.000000006Z"
    }
  },
  "my_routers": {
    "fd1f::1": {
      "name": "home",
      "created": "2026-01-02T03:04:05Z"
    }
  }
}
`
	file := testFiles(t, "", saved)
	s := load(t, file)
	checkMapped(t, s, map[string]string{"test.myco": addr1})
	checkMyRouters(t, s, "home fd1f::1")

	// Written again, it is the same.
	err := s.DeleteMapping("missing.myco")
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(filepath.Dir(file), SavedFileName))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != saved {
		t.Errorf("wrote %s, want %s", got, saved)
	}
}

// TestMappingsSavedAtOnce checks that a change of a domain mapping is in the file
// when it returns, so that it outlives a crash of the router, which does not
// stop the storage; that nobody but the router's user may read the file; and that
// no other file stays behind.
func TestMappingsSavedAtOnce(t *testing.T) {
	t.Parallel()

	file := testFiles(t, "", "")
	s := load(t, file)
	for _, domain := range []string{"kept.myco", "deleted.myco", "changed.myco"} {
		err := s.SaveMapping(domain, netip.MustParseAddr(addr1))
		if err != nil {
			t.Fatal(err)
		}
	}
	err := errors.Join(s.DeleteMapping("deleted.myco"), s.SaveMapping("changed.myco", netip.MustParseAddr(addr2)))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"kept.myco": addr1, "changed.myco": addr2}
	checkMapped(t, s, want)
	checkMapped(t, load(t, file), want)

	entries, err := os.ReadDir(filepath.Dir(file))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != SavedFileName {
		t.Fatalf("got the files %v, want only %s", entries, SavedFileName)
	}
	info, err := entries[0].Info()
	if err != nil {
		t.Fatal(err)
	}
	if !onWindows && info.Mode().Perm() != 0o600 {
		t.Errorf("got mode %s, want 0600", info.Mode().Perm())
	}
}

// TestMappingsTakenOver checks that the domain mappings in the state file of an
// older release move to saved.json when the router starts, also if it crashes
// right after that, and that none that the user deletes then comes back; and that
// those that the user changed after going back to an older release count, and the
// others stay.
func TestMappingsTakenOver(t *testing.T) {
	t.Parallel()

	const older = `{"mappings": {
		"moved.myco": {"domain": "moved.myco", "router": "fd00::9", "created": "2025-01-02T03:04:05Z"},
		"saved.myco": {"domain": "saved.myco", "router": "fd00::9", "created": "2025-01-02T03:04:05Z"}
	}}`
	for _, tt := range []struct {
		name  string
		saved string
		want  map[string]string
		left  map[string]string // After the user deletes moved.myco.
	}{
		{
			name: "first start",
			want: map[string]string{"moved.myco": addr2, otherDomain: addr3},
			left: map[string]string{otherDomain: addr3},
		},
		{
			name: "after an older release", saved: older,
			want: map[string]string{"moved.myco": addr2, otherDomain: addr3, "saved.myco": addr9},
			left: map[string]string{otherDomain: addr3, "saved.myco": addr9},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			file := testFiles(t, oldState, tt.saved)
			s := load(t, file)
			checkMapped(t, s, tt.want)
			mapping, err := s.QueryMappings("moved.myco")
			if err != nil || len(mapping) != 1 || mapping[0].Created.Format(time.RFC3339Nano) != "2026-01-02T03:04:05.000000006Z" {
				t.Errorf("got the mapping %+v with error %v, want one with its old time", mapping, err)
			}

			// None of the starts below follows a stop.
			s = load(t, file)
			checkMapped(t, s, tt.want)
			if routers := s.LoadRouters(); len(routers) != 1 {
				t.Errorf("got the routers %v, want the one of the old state", routers)
			}
			err = s.DeleteMapping("moved.myco")
			if err != nil {
				t.Fatal(err)
			}
			checkMapped(t, load(t, file), tt.left)

			err = s.Stop()
			if err != nil {
				t.Fatal(err)
			}
			checkMapped(t, load(t, file), tt.left)
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), "mappings") {
				t.Errorf("the state file still has the mappings: %s", data)
			}
		})
	}
}

// TestEditedMappings checks that a mapping that a user wrote into a file by hand,
// without the domain in it or with another one, loads and shows the domain that
// it resolves: v0.6.1 resolves it too.
func TestEditedMappings(t *testing.T) {
	t.Parallel()

	const edited = `{"mappings": {"a.myco": {"Router": "fd00::1"}, "b.myco": {"Domain": "c.myco", "Router": "fd00::2"}}}`
	for name, file := range map[string]string{
		stateName:     testFiles(t, edited, ""),
		SavedFileName: testFiles(t, "", edited),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			checkMapped(t, load(t, file), map[string]string{"a.myco": addr1, "b.myco": addr2})
		})
	}
}

// TestMappingsNotTakenOver checks that the state file of an older release keeps
// its domain mappings if they cannot be written to saved.json: the router must
// not lose them on the way.
func TestMappingsNotTakenOver(t *testing.T) {
	t.Parallel()
	if onWindows {
		t.Skip("no Unix file modes")
	}

	file := testFiles(t, oldState, "")
	dir := filepath.Dir(file)
	err := os.Chmod(dir, 0o500) //nolint:gosec // A directory, which needs x.
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(dir, 0o700) //nolint:gosec // A directory; the test's cleanup removes it.
	})
	f, err := os.CreateTemp(dir, "")
	if err == nil {
		_ = f.Close() // Only a probe.
		t.Skip("a read-only directory takes files here, as for root")
	}

	_, err = NewJSONFileStorage(file)
	if !errors.Is(err, ErrSavedFile) || !errors.Is(err, ErrNotWritable) {
		t.Errorf("got error %v, want one that wraps ErrSavedFile and ErrNotWritable", err)
	}
	data, err := os.ReadFile(file)
	if err != nil || string(data) != oldState {
		t.Errorf("the state file holds %q with error %v, want it as it was", data, err)
	}
}

// TestMappingNotSaved checks that a change that does not reach the file fails and
// changes nothing, so that the dashboard does not show a mapping that a restart
// would lose; and that the storage works again once the file can be written.
func TestMappingNotSaved(t *testing.T) {
	t.Parallel()

	file := testFiles(t, "", "")
	s := load(t, file)
	err := s.SaveMapping("old.myco", netip.MustParseAddr(addr1))
	if err != nil {
		t.Fatal(err)
	}
	// A directory that is not empty in the place of the file, which no rename
	// replaces, stops root too.
	saved := filepath.Join(filepath.Dir(file), SavedFileName)
	err = errors.Join(os.Remove(saved), os.MkdirAll(filepath.Join(saved, "x"), 0o700))
	if err != nil {
		t.Fatal(err)
	}

	for name, change := range map[string]func() error{
		"save":   func() error { return s.SaveMapping("new.myco", netip.MustParseAddr(addr2)) },
		"change": func() error { return s.SaveMapping("old.myco", netip.MustParseAddr(addr2)) },
		"delete": func() error { return s.DeleteMapping("old.myco") },
	} {
		err := change()
		if !errors.Is(err, ErrSavedFile) || !errors.Is(err, ErrNotWritable) {
			t.Errorf("%s: got error %v, want one that wraps ErrSavedFile and ErrNotWritable", name, err)
		}
		checkMapped(t, s, map[string]string{"old.myco": addr1})
	}
	entries, err := os.ReadDir(filepath.Dir(file))
	if err != nil || len(entries) != 1 {
		t.Errorf("got the files %v with error %v, want no partial ones", entries, err)
	}

	err = errors.Join(os.RemoveAll(saved), s.SaveMapping("new.myco", netip.MustParseAddr(addr2)))
	if err != nil {
		t.Fatal(err)
	}
	checkMapped(t, load(t, file), map[string]string{"old.myco": addr1, "new.myco": addr2})
}

// TestBrokenFiles checks that the storage neither loads nor replaces files that
// it did not write, such as one that a user edited with a mistake: starting
// without the mappings would lose them with the next change. An error of
// saved.json is told apart, as moving that file away loses more.
func TestBrokenFiles(t *testing.T) {
	t.Parallel()

	const noRouter = `{"mappings": {"a.myco": {"Domain": "a.myco", "Router": "", "Created": "2026-01-02T03:04:05Z"}}}`
	for _, content := range []string{"{", "[]", `{"mappings": {"a.myco": {"Router": "x"}}}`, `{"mappings": {"a.myco": null}}`, noRouter, " "} {
		for _, inSaved := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, saved.json %v", content, inSaved), func(t *testing.T) {
				t.Parallel()

				state, saved := content, ""
				if inSaved {
					state, saved = oldState, content
				}
				file := testFiles(t, state, saved)
				_, err := NewJSONFileStorage(file)
				if err == nil || errors.Is(err, ErrSavedFile) != inSaved || errors.Is(err, ErrNotWritable) {
					t.Errorf("got error %v, want one of saved.json: %v", err, inSaved)
				}
				for name, want := range map[string]string{stateName: state, SavedFileName: saved} {
					got, err := os.ReadFile(filepath.Join(filepath.Dir(file), name))
					if string(got) != want || (err != nil && want != "") {
						t.Errorf("%s holds %q with error %v, want it as it was", name, got, err)
					}
				}
			})
		}
	}
}

// TestUnknownSavedFields checks that a saved.json with something that the router
// does not know, such as one of a later release or one with a typo, stops the
// start with an error that names it, and stays as it was: the next change would
// delete it, and nothing else can bring it back.
func TestUnknownSavedFields(t *testing.T) {
	t.Parallel()

	for saved, want := range map[string]string{
		`{"mapping": {}}`: "mapping",
		`{"my_routers": {"fd1f::1": {"name": "home", "color": "red"}}}`: "color",
		`{"mappings": {"a.myco": {"router": "fd00::1", "note": "x"}}}`:  "note",
		`{} {"mappings": {}}`: "more data",
		`{} x`:                "more data",
	} {
		t.Run(saved, func(t *testing.T) {
			t.Parallel()

			file := testFiles(t, "", saved)
			_, err := NewJSONFileStorage(file)
			if !errors.Is(err, ErrSavedFile) || !strings.Contains(err.Error(), want) {
				t.Errorf("got error %v, want one that wraps ErrSavedFile and names %q", err, want)
			}
			got, err := os.ReadFile(filepath.Join(filepath.Dir(file), SavedFileName))
			if err != nil || string(got) != saved {
				t.Errorf("the file holds %q with error %v, want it as it was", got, err)
			}
		})
	}
}

// TestLinkedFiles checks that the storage writes the files that symbolic links
// point to, and leaves the links, also if the files do not exist yet: a user who
// links them to a disk that keeps them would else lose them with the state
// directory.
func TestLinkedFiles(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name                    string
		exists, relative, twice bool
	}{
		{name: "existing files", exists: true},
		{name: "links to links", exists: true, twice: true},
		{name: "new files"},
		{name: "new files, relative links", relative: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			dir, disk := filepath.Join(root, "state"), filepath.Join(root, "disk")
			err := errors.Join(os.Mkdir(dir, 0o700), os.Mkdir(disk, 0o700))
			if err != nil {
				t.Fatal(err)
			}
			for name, content := range map[string]string{stateName: oldState, SavedFileName: "{}"} {
				target := filepath.Join(disk, name)
				if tt.exists {
					err := os.WriteFile(target, []byte(content), 0o600)
					if err != nil {
						t.Fatal(err)
					}
				}
				if tt.relative {
					target = filepath.Join("..", "disk", name)
				}
				if tt.twice {
					err := os.Symlink(target, filepath.Join(root, name)) // Fails where the next one does.
					if err == nil {
						target = filepath.Join(root, name)
					}
				}
				err := os.Symlink(target, filepath.Join(dir, name))
				if err != nil {
					t.Skipf("cannot create a symbolic link here: %v", err) // Windows needs a privilege for it.
				}
			}

			s := load(t, filepath.Join(dir, stateName))
			err = errors.Join(s.SaveMapping("new.myco", netip.MustParseAddr(addr1)), s.Stop())
			if err != nil {
				t.Fatal(err)
			}
			links := []string{filepath.Join(dir, stateName), filepath.Join(dir, SavedFileName)}
			if tt.twice {
				links = append(links, filepath.Join(root, stateName), filepath.Join(root, SavedFileName))
			}
			for _, link := range links {
				info, err := os.Lstat(link)
				if err != nil || info.Mode()&os.ModeSymlink == 0 {
					t.Errorf("%s is not a link any more, with error %v", link, err)
				}
			}
			state, err := os.ReadFile(filepath.Join(disk, stateName))
			if err != nil || strings.Contains(string(state), "mappings") {
				t.Errorf("the linked state file holds %q with error %v, want no mappings", state, err)
			}
			_, err = load(t, filepath.Join(disk, stateName)).GetMapping("new.myco")
			if err != nil {
				t.Errorf("the new mapping is not in the linked file: %v", err)
			}
		})
	}
}

// TestFilesReplaced checks that the storage puts a new file into the place of the
// old one, instead of writing into it: a crash would leave a part of the file
// otherwise, which stops the next start. The state file keeps the mode that the
// user gave it.
func TestFilesReplaced(t *testing.T) {
	t.Parallel()

	const mode = 0o640
	file := testFiles(t, oldState, `{"my_routers": {"fd1f::1": {"name": "home"}}}`)
	dir := filepath.Dir(file)
	err := os.Chmod(file, mode) //nolint:gosec // The test needs another mode than the default.
	if err != nil {
		t.Fatal(err)
	}
	stat := func(name string) os.FileInfo {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		// On Windows, SameFile looks the file up when it is first called.
		_ = os.SameFile(info, info)
		return info
	}

	var s *JSONFileStorage
	for _, step := range []struct {
		name, file string
		write      func() error
	}{
		{"start", stateName, func() error { s = load(t, file); return nil }},
		{"change", SavedFileName, func() error { return s.SaveMapping("new.myco", netip.MustParseAddr(addr1)) }},
		{"stop", stateName, func() error { return s.Stop() }},
	} {
		before := stat(step.file)
		err := step.write()
		if err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if os.SameFile(before, stat(step.file)) {
			t.Errorf("%s: wrote into %s itself", step.name, step.file)
		}
	}
	if got := stat(stateName).Mode().Perm(); !onWindows && got != mode {
		t.Errorf("the state file has mode %s, want %s", got, os.FileMode(mode))
	}
}

// TestStateNotWritten checks that a state file that cannot be written when the
// router stops is reported as such.
func TestStateNotWritten(t *testing.T) {
	t.Parallel()

	file := testFiles(t, oldState, "")
	s := load(t, file)
	err := errors.Join(os.Remove(file), os.Mkdir(file, 0o700)) // Stops root too.
	if err != nil {
		t.Fatal(err)
	}
	err = s.Stop()
	if !errors.Is(err, ErrNotWritable) || errors.Is(err, ErrSavedFile) {
		t.Errorf("got error %v, want one that wraps only ErrNotWritable", err)
	}
}

// TestMappingsConcurrently checks that changes at the same time all reach the
// file, while others read what is saved.
func TestMappingsConcurrently(t *testing.T) {
	t.Parallel()

	file := testFiles(t, "", "")
	s := load(t, file)
	want := make(map[string]string)
	var wg sync.WaitGroup
	for i := range 20 {
		domain := fmt.Sprintf("test%d.myco", i)
		want[domain] = addr1
		wg.Go(func() {
			err := s.SaveMapping(domain, netip.MustParseAddr(addr1))
			if err != nil {
				t.Error(err)
			}
			_, err = s.GetMapping(domain)
			if err != nil {
				t.Errorf("%s: %s", domain, err)
			}
		})
		wg.Go(func() {
			err := s.SaveMyRouter(netip.MustParseAddr(fmt.Sprintf("fd1f::%d", i)), domain)
			if err != nil {
				t.Error(err)
			}
			if len(s.MyRouters()) == 0 {
				t.Error("no router is saved")
			}
		})
	}
	wg.Wait()
	if saved := len(load(t, file).MyRouters()); saved != len(want) {
		t.Errorf("the file has %d routers, want %d", saved, len(want))
	}
	checkMapped(t, load(t, file), want)

	var saved JSONSavedFormat
	data, err := os.ReadFile(filepath.Join(filepath.Dir(file), SavedFileName))
	if err == nil {
		err = json.Unmarshal(data, &saved)
	}
	if err != nil || len(saved.Mappings) != len(want) {
		t.Errorf("the file has %d mappings with error %v, want %d", len(saved.Mappings), err, len(want))
	}
}
