package storage

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// secretKeyFileModeMask holds the mode bits that a file with the router's
// private key must not have where Kubernetes or Docker provides it as a
// secret, see providedSecret: write access by its group or others. They may
// read it, as Kubernetes and Docker Swarm let them by default, since only
// the containers that mount such a secret see it. Nomad's secrets are none:
// Nomad mounts them on the host in a directory of mode 0777, where every
// local user can read them.
const secretKeyFileModeMask = 0o022

// secretsDir is where Docker and Podman mount secrets in a container.
const secretsDir = "/run/secrets"

// keyFileMask returns the mode bits that the open file f, which holds the
// router's private key, must not have: secretKeyFileModeMask for a secret
// that Kubernetes or Docker provides, else keyFileModeMask. It asks the
// kernel where f is, rather than resolving its name again, which another
// program may have pointed to another file since it was opened.
func keyFileMask(f *os.File) fs.FileMode {
	tmpfs, readOnly := mountOf(f)
	pod := os.Getenv("KUBERNETES_SERVICE_HOST") != ""
	inSecretsDir := within(openedPath(f), secretsDir)
	if providedSecret(tmpfs, readOnly, pod, containerMarked("/"), inSecretsDir) {
		return secretKeyFileModeMask
	}
	return keyFileModeMask
}

// providedSecret reports whether a file is a secret that Kubernetes or
// Docker provides: a file on a tmpfs, which keeps it off the disk, that is
// mounted read-only in a Kubernetes pod, which $KUBERNETES_SERVICE_HOST
// marks, as Kubernetes mounts secret volumes; or that lies under
// /run/secrets in a container, where Docker and Podman mount secrets.
//
// A writable tmpfs in a pod is none, such as /dev/shm, which the pod's
// containers share, and which with hostIPC is the host's, or an emptyDir of
// medium Memory; a file on another file system is none, such as a Docker
// Compose secret from a file on the host's disk, which others on the host
// may read there; and so is /run/secrets outside a container, where sops-nix
// keeps a host's own secrets. A file that a read-only hostPath volume in a
// pod, or a Docker Compose secret or bind mount under /run/secrets in a
// container, takes from a tmpfs of the host passes as one, as the router
// cannot tell it apart: keep such a file private on the host. Only who
// starts the router, or root, can fake these marks.
func providedSecret(tmpfs, readOnly, pod, container, inSecretsDir bool) bool {
	return tmpfs && (pod && readOnly || container && inSecretsDir)
}

// within reports whether path, which must be absolute and have its symbolic
// links resolved, as openedPath returns it, lies inside the directory dir,
// whose links within resolves, so that dir may be a link. It reports false
// for a relative path, which filepath.Rel refuses to compare with the
// absolute dir, and if dir does not resolve.
func within(path, dir string) bool {
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != "." && rel != ".." &&
		!strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// containerMarked reports whether the file system at root is that of a
// Docker container, which /.dockerenv marks, or of a Podman one, which
// /run/.containerenv marks. Only root can create them on a host.
func containerMarked(root string) bool {
	for _, mark := range []string{".dockerenv", "run/.containerenv"} {
		_, err := os.Lstat(filepath.Join(root, mark))
		if err == nil {
			return true
		}
	}
	return false
}
