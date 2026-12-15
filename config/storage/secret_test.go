package storage

import (
	"os"
	"path/filepath"
	"testing"
)

// TestProvidedSecret checks which files count as a secret that Kubernetes or
// Docker provides: only files on a tmpfs, and there those on a read-only
// mount in a Kubernetes pod, or under /run/secrets in a container, so that
// a writable tmpfs in a pod, such as /dev/shm, a read-only tmpfs outside a
// pod, such as /run under systemd's ProtectSystem=strict, and a host's own
// /run/secrets keep the strict mode rule.
func TestProvidedSecret(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                                          string
		tmpfs, readOnly, pod, container, inSecretsDir bool
		want                                          bool
	}{
		{name: "Kubernetes secret", tmpfs: true, readOnly: true, pod: true, want: true},
		{name: "writable tmpfs in a pod", tmpfs: true, pod: true},
		{name: "read-only disk in a pod", readOnly: true, pod: true},
		{name: "read-only tmpfs outside a pod", tmpfs: true, readOnly: true},
		{name: "Docker secret", tmpfs: true, container: true, inSecretsDir: true, want: true},
		{name: "Docker secret on disk", container: true, inSecretsDir: true},
		{name: "host's /run/secrets", tmpfs: true, readOnly: true, inSecretsDir: true},
		{name: "other tmpfs in a container", tmpfs: true, readOnly: true, container: true},
		{name: "/run/secrets in a pod", tmpfs: true, pod: true, inSecretsDir: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := providedSecret(tt.tmpfs, tt.readOnly, tt.pod, tt.container, tt.inSecretsDir)
			if got != tt.want {
				t.Errorf("providedSecret = %t, want %t", got, tt.want)
			}
		})
	}
}

// TestSecretKeyFileModeMask checks that a secret may be readable by its group
// and others, as Kubernetes and Docker Swarm mount secrets by default, but
// never writable by them, so that they cannot replace the router's key.
func TestSecretKeyFileModeMask(t *testing.T) {
	t.Parallel()

	for _, mode := range []os.FileMode{0o400, 0o440, 0o444, 0o600, 0o644} {
		if mode&secretKeyFileModeMask != 0 {
			t.Errorf("mode %s is refused", mode)
		}
	}
	for _, mode := range []os.FileMode{0o620, 0o602, 0o664, 0o646} {
		if mode&secretKeyFileModeMask == 0 {
			t.Errorf("mode %s is allowed", mode)
		}
	}
}

// TestWithin checks that an absolute, resolved path lies inside a directory
// only if it is below it, with the directory's symbolic links resolved, so
// that a file beside /run/secrets, /run/secrets itself or a relative path
// keeps the strict mode rule, while /run/secrets counts as itself also if it
// is a link.
func TestWithin(t *testing.T) {
	t.Parallel()
	if !hasFileModes {
		t.Skip("no Unix symbolic links")
	}

	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "secrets")
	err = os.Mkdir(dir, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "alias")
	err = os.Symlink(dir, alias)
	if err != nil {
		t.Fatal(err)
	}

	inDir := filepath.Join(dir, "identity.json")
	tests := []struct {
		name string
		path string
		dir  string
		want bool
	}{
		{name: "file in the directory", path: inDir, dir: dir, want: true},
		{name: "file in a subdirectory", path: filepath.Join(dir, "sub", "identity.json"), dir: dir, want: true},
		{name: "directory through a link", path: inDir, dir: alias, want: true},
		{name: "directory itself", path: dir, dir: dir},
		{name: "beside the directory", path: dir + "-old/key", dir: dir},
		{name: "parent", path: filepath.Join(root, "identity.json"), dir: dir},
		{name: "relative path", path: "secrets/identity.json", dir: dir},
		{name: "unknown path", path: "", dir: dir},
		{name: "missing directory", path: filepath.Join(root, "missing", "identity.json"), dir: filepath.Join(root, "missing")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := within(tt.path, tt.dir)
			if got != tt.want {
				t.Errorf("within(%s, %s) = %t, want %t", tt.path, tt.dir, got, tt.want)
			}
		})
	}
}

// TestContainerMarked checks that a root counts as a container's only with
// Docker's or Podman's mark, so that /run/secrets on a host keeps the strict
// mode rule.
func TestContainerMarked(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		mark string
		want bool
	}{
		{name: "host"},
		{name: "Docker", mark: ".dockerenv", want: true},
		{name: "Podman", mark: "run/.containerenv", want: true},
		{name: "beside Podman's mark", mark: ".containerenv"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			if tt.mark != "" {
				path := filepath.Join(root, tt.mark)
				err := os.MkdirAll(filepath.Dir(path), 0o700)
				if err != nil {
					t.Fatal(err)
				}
				err = os.WriteFile(path, nil, 0o600)
				if err != nil {
					t.Fatal(err)
				}
			}
			got := containerMarked(root)
			if got != tt.want {
				t.Errorf("containerMarked = %t, want %t", got, tt.want)
			}
		})
	}
}
