package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
)

// TestLockStateAndLoadIdentity checks that the router locks its state
// directory, which the deprecated system.statePath may set to its folder, and
// keeps its state in state.json there; and that it locks before it loads the
// identity, so that a second router on the same state stops before it moves
// router.address into the config directory.
func TestLockStateAndLoadIdentity(t *testing.T) {
	t.Parallel()

	addr, _, err := m.GeneratePrivacyAddressOfType(t.Context(), m.AddressKeyToolID)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := addr.Store()
	if err != nil {
		t.Fatal(err)
	}

	for _, statePath := range []bool{false, true} {
		name := "state directory"
		if statePath {
			name = "system.statePath"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			p := paths{configDir: filepath.Join(root, "config")}
			store := config.Store{Router: config.Router{Address: stored}}
			stateDir := filepath.Join(root, "state")
			if statePath {
				stateDir = filepath.Join(root, "old")
				store.System.StatePath = filepath.Join(stateDir, stateFileName)
			} else {
				p.stateDir = stateDir
			}
			for _, dir := range []string{p.configDir, stateDir} {
				err := os.Mkdir(dir, 0o700)
				if err != nil {
					t.Fatal(err)
				}
			}

			// The steps run in order on one state directory.
			// Another router holds the state: nothing is moved.
			other, err := lockState(stateDir)
			if err != nil {
				t.Fatal(err)
			}
			c := config.MakeTestConfig(store)
			_, _, err = lockStateAndLoadIdentity(c, p, "")
			if err == nil || !strings.Contains(err.Error(), "another router runs") {
				t.Fatalf("got error %v, want one that another router runs", err)
			}
			entries, err := os.ReadDir(p.configDir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Errorf("moved router.address into %s while another router holds the state", entries[0].Name())
			}

			// Once it stopped, the router starts and holds the lock.
			err = other.Close()
			if err != nil {
				t.Fatal(err)
			}
			c = config.MakeTestConfig(store)
			id, lock, err := lockStateAndLoadIdentity(c, p, "")
			if err != nil {
				t.Fatal(err)
			}
			defer lock.Close() //nolint:errcheck // Only releases the lock.
			if id.IP != addr.IP {
				t.Errorf("loaded %s, want %s", id.IP, addr.IP)
			}
			if want := filepath.Join(stateDir, stateFileName); c.System.StatePath != want {
				t.Errorf("state file %s, want %s", c.System.StatePath, want)
			}
			_, err = lockState(stateDir)
			if err == nil {
				t.Errorf("state directory %s is not locked", stateDir)
			}
		})
	}
}

// TestStateDirOf checks that the deprecated system.statePath sets the state
// directory to its folder; that it fails together with --state-dir or
// --dir, which set it too, with a hint to move the state file where it is
// not in that directory, so that domain mappings are not left behind; and
// that it fails if its file is not state.json, which the router would not
// load.
func TestStateDirOf(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	old := filepath.Join(root, "old", stateFileName)
	for _, tt := range []struct {
		name      string
		stateDir  string
		statePath string
		want      string
		errText   string // Empty if it succeeds.
		notInErr  string
	}{
		{name: "flag", stateDir: "s", want: "s"},
		{name: "system.statePath", statePath: old, want: filepath.Dir(old)},
		{name: "both", stateDir: filepath.Join(root, "new"), statePath: old, errText: "move " + old + " to " + filepath.Join(root, "new", stateFileName)},
		{name: "both on one file", stateDir: filepath.Dir(old), statePath: old, errText: "remove system.statePath from the config", notInErr: "to keep the router's state"},
		{name: "other file name", statePath: filepath.Join(root, "old", "router.json"), errText: "move the file to state.json in a directory of its own"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := paths{stateDir: tt.stateDir}.stateDirOf(tt.statePath)
			if tt.errText == "" {
				if err != nil {
					t.Fatal(err)
				}
				if got != tt.want {
					t.Errorf("got %s, want %s", got, tt.want)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.errText) {
				t.Fatalf("got error %v, want one with %q", err, tt.errText)
			}
			if tt.notInErr != "" && strings.Contains(err.Error(), tt.notInErr) {
				t.Errorf("error %q says %q", err, tt.notInErr)
			}
		})
	}
}

// TestLogLevelOf checks that --log takes the names of slog's levels, info by
// default, and that an unknown name fails with the names to use.
func TestLogLevelOf(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"", "debug", "WARN"} {
		_, err := logLevelOf(name)
		if err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
	_, err := logLevelOf("verbose")
	if err == nil || !strings.Contains(err.Error(), "use debug, info, warn or error") {
		t.Errorf("got error %v, want one that names the levels", err)
	}
}
