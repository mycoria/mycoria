package storage

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDashboardKey checks that the router keeps the key of the dashboard's
// login across restarts, so that browsers stay logged in, that the command
// reads the same key, and that only the router's user may read the file. The
// steps run in order on one state directory.
func TestDashboardKey(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	_, err := ReadDashboardKey(dir)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("before the first start, got error %v, want %v", err, fs.ErrNotExist)
	}
	key, err := DashboardKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != dashboardKeySize {
		t.Fatalf("key of %d bytes, want %d", len(key), dashboardKeySize)
	}
	for name, read := range map[string]func(string) ([]byte, error){
		"the next start": DashboardKey,
		"the command":    ReadDashboardKey,
	} {
		got, err := read(dir)
		if err != nil || !bytes.Equal(got, key) {
			t.Errorf("%s got another key, or the error %v", name, err)
		}
	}

	info, err := os.Stat(filepath.Join(dir, dashboardKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if hasFileModes && info.Mode().Perm() != 0o600 {
		t.Errorf("key file has mode %s, want 0600", info.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Errorf("state directory holds %v (error %v), want only the key file", entries, err)
	}

	// Deleting the file ends every login.
	err = os.Remove(filepath.Join(dir, dashboardKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	other, err := DashboardKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(other, key) {
		t.Error("got the same key after its file was deleted")
	}
}

// TestDashboardKeyReplaced checks that the router makes a new key instead of
// one that others may know, or that could be guessed or make it fail, and that
// the error of the command does not show what the file holds.
func TestDashboardKeyReplaced(t *testing.T) {
	t.Parallel()

	known := strings.Repeat("ab", dashboardKeySize) + "\n"
	for _, tt := range []struct {
		name    string
		content string
		mode    os.FileMode
	}{
		{"open to its group", known, 0o640},
		{"open to others", known, 0o604},
		{"writable for others", known, 0o602},
		{"empty", "", 0o600},
		{"short", known[2:], 0o600},
		{"long", known + "ab", 0o600},
		{"not hex", strings.Repeat("xy", dashboardKeySize) + "\n", 0o600},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if tt.mode != 0o600 && !hasFileModes {
				t.Skip("no Unix file modes")
			}
			dir := t.TempDir()
			path := filepath.Join(dir, dashboardKeyFile)
			err := os.WriteFile(path, []byte(tt.content), 0o600)
			if err != nil {
				t.Fatal(err)
			}
			err = os.Chmod(path, tt.mode) // Whatever the umask.
			if err != nil {
				t.Fatal(err)
			}

			if tt.content != known {
				_, err = ReadDashboardKey(dir)
				if err == nil || (tt.content != "" && strings.Contains(err.Error(), tt.content[:2])) {
					t.Errorf("got error %v, want one without the content", err)
				}
			}
			key, err := DashboardKey(dir)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(key, bytes.Repeat([]byte{0xab}, dashboardKeySize)) {
				t.Error("router uses the key that others may know")
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if hasFileModes && info.Mode().Perm() != 0o600 {
				t.Errorf("new key file has mode %s, want 0600", info.Mode().Perm())
			}
		})
	}

	// A directory in its place cannot be replaced: the router starts without
	// the command, and must not take that for a key.
	dir := t.TempDir()
	err := os.MkdirAll(filepath.Join(dir, dashboardKeyFile, "x"), 0o700)
	if err != nil {
		t.Fatal(err)
	}
	key, err := DashboardKey(dir)
	if err == nil {
		t.Errorf("got a key of %d bytes from a directory", len(key))
	}
}
