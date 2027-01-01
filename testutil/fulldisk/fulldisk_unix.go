//go:build !windows

// Package fulldisk stands in for a full disk in tests. It is not part of testutil,
// which imports packages that these tests are in.
package fulldisk

import (
	"bytes"
	"os"
	"os/exec"
	"regexp"
	"syscall"
	"testing"
)

// ownProcess is the environment variable that names the test that a process runs
// alone.
const ownProcess = "MYCORIA_TEST_OWN_PROCESS"

// OwnProcess reports whether the test t runs in a process of its own, as Run needs
// it. If not, it runs t in one, with t failing unless it passes there, and returns
// false: the caller then returns. Call it first in a test, not in a subtest, but skip
// a test before the call, as a skip after it counts as a failure. The coverage of
// that process is not measured.
//
// The limit that Run sets would also hold for the files that go test makes the
// process of all tests write, such as the log of the files that they open. That
// process then fails although every test passed.
func OwnProcess(t *testing.T) bool {
	t.Helper()

	if os.Getenv(ownProcess) == t.Name() {
		return true
	}
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Without the flags of this process, which name the files of go test.
	cmd := exec.CommandContext(t.Context(), program,
		"-test.run=^"+regexp.QuoteMeta(t.Name())+"$", "-test.v", "-test.timeout=1m")
	cmd.Env = append(os.Environ(), ownProcess+"="+t.Name())
	out, err := cmd.CombinedOutput()
	// A process that finds no test to run succeeds, too.
	if err != nil || !bytes.Contains(out, []byte("--- PASS: "+t.Name()+" ")) {
		t.Errorf("in a process of its own: %v\n%s", err, out)
	}
	return false
}

// Run runs f while no file can grow above room bytes, as on a disk that is
// almost full, and returns the error of f. The limit holds for the whole process, so
// the test must run in one of its own, see OwnProcess.
func Run(t *testing.T, room uint64, f func() error) error {
	t.Helper()

	if os.Getenv(ownProcess) != t.Name() {
		t.Fatal("the test needs a process of its own, see OwnProcess")
	}
	var old syscall.Rlimit
	err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old)
	if err != nil {
		t.Fatal(err)
	}
	// Go ignores the signal of a write above the limit, so the write fails.
	err = syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: room, Max: old.Max})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old)
		if err != nil {
			t.Error(err)
		}
	}()
	return f()
}
