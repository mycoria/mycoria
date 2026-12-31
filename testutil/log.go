package testutil

import (
	"bytes"
	"log"
	"log/slog"
	"testing"
)

// CaptureLog returns what is logged at the default level until the test ends, by
// managers that are made after the call. It changes the default logger of the
// process, so the test must not run in parallel. Read the buffer only while
// nothing logs.
func CaptureLog(t *testing.T) *bytes.Buffer {
	t.Helper()

	// Setting a logger that is not the default one redirects the log package,
	// which restoring the default one does not undo.
	old, w, flags := slog.Default(), log.Writer(), log.Flags()
	t.Cleanup(func() {
		slog.SetDefault(old)
		log.SetOutput(w)
		log.SetFlags(flags)
	})
	var logged bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	return &logged
}
