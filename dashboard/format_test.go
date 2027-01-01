package dashboard

import (
	"math"
	"testing"
)

// TestFormatSize checks the unit and the rounding of sizes at the edges of the
// units, so that the dashboard shows no traffic or memory as 1024 times more or
// less than it is.
func TestFormatSize(t *testing.T) {
	t.Parallel()

	for size, want := range map[uint64]string{
		0:              "0 bytes",
		1023:           "1023 bytes",
		1 << 10:        "1 KB",
		1<<10 + 1<<9:   "1.5 KB",
		1<<20 - 1:      "1024 KB",
		1 << 20:        "1 MB",
		10 << 30:       "10 GB",
		5 << 39:        "2.5 TB",
		1 << 50:        "1 PB",
		math.MaxUint64: "16384 PB",
	} {
		if got := formatSize(size); got != want {
			t.Errorf("%d: got %q, want %q", size, got, want)
		}
	}
}
