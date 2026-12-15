package storage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
	"golang.org/x/sys/unix"

	"github.com/mycoria/mycoria/config"
)

// TestKeyFileOnSecretMount checks that in a Kubernetes pod, an identity file
// and a config with router.address on a writable tmpfs, /dev/shm, which the
// pod's containers share, keep the strict mode rule, and that a read-only
// tmpfs, as Kubernetes mounts secret volumes, gets the rule of a secret only
// in a pod. The read-only step needs a read-only tmpfs, such as Docker's
// /sys/firmware, and skips without one.
//
// It does not run in parallel, as it sets environment variables, which are
// process-wide; the steps run in order on one directory.
func TestKeyFileOnSecretMount(t *testing.T) { //nolint:paralleltest // Sets environment variables.
	dir, err := os.MkdirTemp("/dev/shm", "mycoria-test-") //nolint:usetesting // t.TempDir cannot place it on /dev/shm.
	if err != nil {
		t.Skipf("no /dev/shm: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	tmpfs, _ := statMount(t, dir)
	if !tmpfs {
		t.Skip("/dev/shm is no tmpfs")
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.0.0.1")

	path := filepath.Join(dir, "identity.json")
	id := writeTestIdentity(t, path, liteV1)
	err = os.Chmod(path, 0o644) //nolint:gosec // A key that others may read.
	if err != nil {
		t.Fatal(err)
	}
	_, err = readIdentity(path, badIdentityHint)
	if err == nil || !strings.Contains(err.Error(), chmodHint) {
		t.Fatalf("got error %v on a writable tmpfs in a pod, want one that says to run chmod", err)
	}

	stored, err := id.Store()
	if err != nil {
		t.Fatal(err)
	}
	data, err := yaml.Marshal(config.Store{Router: config.Router{Address: stored, Listen: []string{testListen}}})
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.yaml")
	err = os.WriteFile(configPath, data, 0o644) //nolint:gosec // A key that others may read.
	if err != nil {
		t.Fatal(err)
	}
	_, err = LoadConfig(configPath)
	if err == nil || !strings.Contains(err.Error(), "chmod 600 "+configPath) {
		t.Fatalf("got error %v on a writable tmpfs in a pod, want one that says to run chmod", err)
	}

	var readOnlyTmpfs string
	for _, candidate := range []string{"/sys/firmware", "/proc/scsi"} {
		tmpfs, readOnly := statMount(t, candidate)
		if tmpfs && readOnly {
			readOnlyTmpfs = candidate
			break
		}
	}
	if readOnlyTmpfs == "" {
		t.Skip("no read-only tmpfs")
	}
	f, err := os.Open(readOnlyTmpfs)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // Only read.
	if got := keyFileMask(f); got != secretKeyFileModeMask {
		t.Errorf("keyFileMask(%s) in a pod = %s, want %s", readOnlyTmpfs, got, os.FileMode(secretKeyFileModeMask))
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	if got := keyFileMask(f); got != keyFileModeMask {
		t.Errorf("keyFileMask(%s) outside a pod = %s, want %s", readOnlyTmpfs, got, os.FileMode(keyFileModeMask))
	}
}

// TestMountOf checks that mountOf reports the file system type and the
// read-only flag of the mount of an open file as statfs reports them for its
// path, so that neither a file on disk nor a writable tmpfs passes as a
// read-only tmpfs.
func TestMountOf(t *testing.T) {
	t.Parallel()

	for _, dir := range []string{t.TempDir(), "/dev/shm", "/sys/firmware", "/proc/scsi", "/proc/sys"} {
		t.Run(dir, func(t *testing.T) {
			t.Parallel()

			f, err := os.Open(dir) //nolint:gosec // A test directory.
			if err != nil {
				t.Skipf("cannot open: %v", err)
			}
			defer f.Close() //nolint:errcheck // Only read.
			wantTmpfs, wantReadOnly := statMount(t, dir)
			tmpfs, readOnly := mountOf(f)
			if tmpfs != wantTmpfs || readOnly != wantReadOnly {
				t.Errorf("mountOf = %t, %t, want %t, %t", tmpfs, readOnly, wantTmpfs, wantReadOnly)
			}
		})
	}
}

// TestOpenedPath checks that openedPath returns the path of the file that is
// open, with symbolic links resolved, so that a link under /run/secrets to a
// file elsewhere, or a path that ".." leads out of through a link, is not
// under /run/secrets, that re-pointing the name after the open does not
// change it, and that a memfd, whose name its creator chooses, and a pipe
// have none.
func TestOpenedPath(t *testing.T) {
	t.Parallel()

	const secret, outside, elsewhere = "secrets/key", "key", "other/key"
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"secrets", "other"} {
		err = os.Mkdir(filepath.Join(root, d), 0o700)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{secret, outside, elsewhere} {
		err = os.WriteFile(filepath.Join(root, name), nil, 0o600)
		if err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		"secrets/out":     filepath.Join(root, elsewhere),
		"secrets/linkdir": filepath.Join(root, "other"),
		"alias":           filepath.Join(root, "secrets"),
		"name":            filepath.Join(root, elsewhere),
	} {
		err = os.Symlink(target, filepath.Join(root, link))
		if err != nil {
			t.Fatal(err)
		}
	}

	tests := []struct {
		name string
		path string // Joined to root without filepath.Join, which would remove a "..".
		want string
	}{
		{name: "file in the directory", path: "/" + secret, want: secret},
		{name: "link to a file elsewhere", path: "/secrets/out", want: elsewhere},
		{name: "out through a link and ..", path: "/secrets/linkdir/../" + outside, want: outside},
		{name: "through a link to the directory", path: "/alias/key", want: secret},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			f, err := os.Open(root + tt.path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close() //nolint:errcheck // Only read.
			want := filepath.Join(root, tt.want)
			if got := openedPath(f); got != want {
				t.Errorf("openedPath = %s, want %s", got, want)
			}
		})
	}
	t.Run("name changed after opening", func(t *testing.T) {
		t.Parallel()

		name := filepath.Join(root, "name")
		f, err := os.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close() //nolint:errcheck // Only read.
		// The name now leads into secrets, but the open file is elsewhere.
		err = os.Remove(name)
		if err != nil {
			t.Fatal(err)
		}
		err = os.Symlink(filepath.Join(root, secret), name)
		if err != nil {
			t.Fatal(err)
		}
		want := filepath.Join(root, elsewhere)
		if got := openedPath(f); got != want {
			t.Errorf("openedPath = %s, want %s", got, want)
		}
	})
	t.Run("memfd", func(t *testing.T) {
		t.Parallel()

		fd, err := unix.MemfdCreate("x/../../run/secrets/key", unix.MFD_CLOEXEC)
		if err != nil {
			t.Skipf("no memfd: %v", err)
		}
		f := os.NewFile(uintptr(fd), "memfd")
		defer f.Close() //nolint:errcheck // Only read.
		if got := openedPath(f); got != "" {
			t.Errorf("openedPath = %s, want none", got)
		}
	})
	t.Run("pipe", func(t *testing.T) {
		t.Parallel()

		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close() //nolint:errcheck // Only read.
		defer w.Close() //nolint:errcheck // Never written.
		if got := openedPath(r); got != "" {
			t.Errorf("openedPath = %s, want none", got)
		}
	})
}

// statMount reports whether dir is on a tmpfs and whether its mount is
// read-only. It asks statfs for the path rather than mountOf, which the
// tests check.
func statMount(t *testing.T, dir string) (tmpfs, readOnly bool) {
	t.Helper()

	var st unix.Statfs_t
	err := unix.Statfs(dir, &st)
	if err != nil {
		return false, false
	}
	return st.Type == unix.TMPFS_MAGIC, st.Flags&unix.ST_RDONLY != 0
}
