//go:build !windows

package storage

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mycoria/mycoria/testutil/fulldisk"
)

// TestFullDisk checks that the router starts on a disk that takes no more data, as
// the user may reach the device only through it, and leaves the state file as it
// was. With domain mappings to move, it does not start: it could not save what the
// user changes, or the next start would bring back what they delete. It limits the
// size of files in the process, so it does not run in parallel.
func TestFullDisk(t *testing.T) { //nolint:paralleltest // Changes a limit of the process.
	var routers strings.Builder
	for i := range 100 {
		fmt.Fprintf(&routers, `"fd1f::%x":{},`, i+1)
	}
	manyRouters := strings.Replace(oldState, `"routers":{`, `"routers":{`+routers.String(), 1)

	for _, tt := range []struct {
		name, state string
		room        uint64
		want        error
		saved       bool
	}{
		{name: "nothing to move", state: `{"routers":{}}`},
		{name: "mappings to move", state: oldState, want: ErrSavedFile},
		{name: "room for the mappings only", state: manyRouters, room: 1000, want: ErrNotWritable, saved: true},
	} {
		file := testFiles(t, tt.state, "")
		err := fulldisk.Run(t, tt.room, func() error {
			_, err := NewJSONFileStorage(file)
			return err
		})
		if !errors.Is(err, tt.want) || errors.Is(err, ErrSavedFile) != errors.Is(tt.want, ErrSavedFile) {
			t.Errorf("%s: got error %v, want %v", tt.name, err, tt.want)
		}
		got, err := os.ReadFile(file)
		if err != nil || string(got) != tt.state {
			t.Errorf("%s: the state file holds %q with error %v, want it as it was", tt.name, got, err)
		}
		want := []string{file}
		if tt.saved {
			want = []string{filepath.Join(filepath.Dir(file), SavedFileName), file}
		}
		files, err := os.ReadDir(filepath.Dir(file))
		if err != nil || len(files) != len(want) {
			t.Errorf("%s: got the files %v with error %v, want %v", tt.name, files, err, want)
		}
	}
}
