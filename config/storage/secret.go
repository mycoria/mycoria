package storage

import (
	"errors"
	"fmt"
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

// keyFileOwnerHint says how to fix the owner of a file that holds the
// router's private key; it takes the file's path.
const keyFileOwnerHint = "chown %s to the user who runs the router, or to root"

// ErrForeignKeyFile is returned for a file with the router's private key that
// belongs to neither the user who asks nor root.
var ErrForeignKeyFile = errors.New("it belongs to another user")

// checkKeyFileOwner returns an error if the owner of the file of which info
// is the Stat may not hold the router's private key. The owner must be the
// user that the router runs as, or root, as sshd's StrictModes requires of a
// user's keys: any other owner may read or replace the key whatever the
// file's mode, which the owner can change. In a container, which container
// reports, as inContainer finds it, any owner passes: a Docker Compose secret
// is a bind mount that keeps its owner on the host, such as the user who
// deploys the router, while the router runs as root in the container, and a
// volume of a pod may keep the owner that another container or an earlier
// user ID gave its files; who may reach them on the host is the host's
// setup. Outside Unix, as on Windows, files have no owner that it checks.
func checkKeyFileOwner(info fs.FileInfo, container bool) error {
	if !hasFileOwners || container {
		return nil
	}
	uid, ok := fileOwner(info)
	switch {
	case !ok:
		return errors.New("its owner is unknown")
	case uid != 0 && uid != int64(os.Geteuid()):
		return fmt.Errorf("%w, %d, who may read or replace it whatever its mode, not to the user who runs the router (%d) or root", ErrForeignKeyFile, uid, os.Geteuid())
	}
	return nil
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

// inContainer reports whether the router runs in a container: one that
// containerMarked finds, or a Kubernetes pod, which $KUBERNETES_SERVICE_HOST
// marks, as the containers of runtimes other than Docker and Podman, such as
// containerd, have no mark file. Only who starts the router, or root, can
// fake these marks.
func inContainer() bool {
	return containerMarked("/") || os.Getenv("KUBERNETES_SERVICE_HOST") != ""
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
