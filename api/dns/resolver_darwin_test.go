package dns

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// ownMark is the first line that the router writes. It must not change:
// routers of other releases recognize the file by it.
const ownMark = "# Written by Mycoria, which replaces and removes this file. Remove this line to keep your own version.\n"

// ownResolverFile is all that the router writes, byte by byte.
const ownResolverFile = ownMark + "nameserver fd00::b909\nflags a aaaa\n"

// TestResolverFile checks that the router writes, replaces and removes its
// own resolver file, and leaves every file that it did not write as it is:
// it runs as root, so a mistake would destroy the user's DNS setup, or write
// to wherever a symbolic link points.
func TestResolverFile(t *testing.T) {
	t.Parallel()

	const foreign = "nameserver 192.0.2.1\n"
	file := func(content string) func(t *testing.T, path string) {
		return func(t *testing.T, path string) {
			t.Helper()
			writeTestFile(t, path, content)
		}
	}
	link := func(content string) func(t *testing.T, path string) {
		return func(t *testing.T, path string) {
			t.Helper()
			target := filepath.Join(t.TempDir(), "target")
			writeTestFile(t, target, content)
			err := os.Symlink(target, path)
			if err != nil {
				t.Fatal(err)
			}
		}
	}

	tests := []struct {
		name string
		// prepare creates what is at path before the router starts.
		prepare func(t *testing.T, path string)
		foreign bool
	}{
		{name: "no file", prepare: func(*testing.T, string) {}},
		{name: "own file left by a crash", prepare: file(ownResolverFile)},
		{name: "own file of another release", prepare: file(ownMark + "nameserver fd00::1\n")},
		{name: "foreign file", prepare: file(foreign), foreign: true},
		{name: "foreign file with the mark further down", prepare: file(foreign + ownMark), foreign: true},
		{name: "empty file", prepare: file(""), foreign: true},
		{name: "part of the mark", prepare: file(ownMark[:20]), foreign: true},
		{name: "link to a foreign file", prepare: link(foreign), foreign: true},
		{name: "link to a file with the mark", prepare: link(ownResolverFile), foreign: true},
		{name: "link to nothing", prepare: func(t *testing.T, path string) {
			t.Helper()
			err := os.Symlink(filepath.Join(t.TempDir(), "missing"), path)
			if err != nil {
				t.Fatal(err)
			}
		}, foreign: true},
		// Opening it would wait for a writer.
		{name: "named pipe", prepare: func(t *testing.T, path string) {
			t.Helper()
			err := syscall.Mkfifo(path, 0o600)
			if err != nil {
				t.Fatal(err)
			}
		}, foreign: true},
		{name: "directory", prepare: func(t *testing.T, path string) {
			t.Helper()
			err := os.Mkdir(path, 0o700)
			if err != nil {
				t.Fatal(err)
			}
		}, foreign: true},
	}
	for _, tt := range tests {
		t.Run("write/"+tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := filepath.Join(dir, "myco")
			tt.prepare(t, path)
			before := describe(t, path)

			err := writeResolverFile(dir)
			switch {
			case tt.foreign && !errors.Is(err, errForeignResolverFile):
				t.Errorf("writeResolverFile() = %v, want errForeignResolverFile", err)
			case tt.foreign && !strings.Contains(err.Error(), path):
				t.Errorf("writeResolverFile() = %q, does not name the file to remove", err)
			case !tt.foreign && err != nil:
				t.Errorf("writeResolverFile() = %v", err)
			}
			want := "---------- " + ownResolverFile
			if tt.foreign {
				want = before
			}
			if got := describe(t, path); got != want {
				t.Errorf("after writing:\n%s\nwant:\n%s", got, want)
			}
		})

		t.Run("remove/"+tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := filepath.Join(dir, "myco")
			tt.prepare(t, path)
			before := describe(t, path)

			err := removeResolverFile(dir)
			if err != nil {
				t.Errorf("removeResolverFile() = %v", err)
			}
			want := "missing"
			if tt.foreign {
				want = before
			}
			if got := describe(t, path); got != want {
				t.Errorf("after removing:\n%s\nwant:\n%s", got, want)
			}
			_, err = os.Stat(dir)
			if err != nil {
				t.Errorf("the directory is gone: %v", err)
			}
		})
	}
}

// TestResolverFileDir checks that the router creates the directory, which
// macOS does not have by default, and that removing does not need it.
func TestResolverFileDir(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "resolver")
	err := removeResolverFile(dir)
	if err != nil {
		t.Errorf("removeResolverFile() without the directory = %v", err)
	}
	err = writeResolverFile(dir)
	if err != nil {
		t.Fatalf("writeResolverFile() without the directory = %v", err)
	}
	if got, want := describe(t, filepath.Join(dir, "myco")), "---------- "+ownResolverFile; got != want {
		t.Errorf("after writing:\n%s\nwant:\n%s", got, want)
	}
}

// describe returns the type, as fs.FileMode prints it, and the content of what
// is at path, and for a link, where it points and the content there.
func describe(t *testing.T, path string) string {
	t.Helper()

	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "missing"
	}
	if err != nil {
		t.Fatal(err)
	}
	text := info.Mode().Type().String() + " "
	if info.Mode()&fs.ModeSymlink != 0 {
		target, err := os.Readlink(path)
		if err != nil {
			t.Fatal(err)
		}
		text += target + " "
	}
	if !info.Mode().IsRegular() && info.Mode()&fs.ModeSymlink == 0 {
		return text
	}
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return text + string(data)
}

// writeTestFile writes content into a new file at path.
func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	err := os.WriteFile(path, []byte(content), 0o600)
	if err != nil {
		t.Fatal(err)
	}
}
