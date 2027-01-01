package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"github.com/lmittmann/tint"
)

// TestCleanLogText checks that control and other unprintable characters
// become spaces and the text \x1b becomes \x1B, also where removing it would
// form it again, so that text from other routers cannot write escape
// sequences or forged lines into the log; and that other text, such as a
// Windows path, stays as it is.
func TestCleanLogText(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name string
		text string
		want string
	}{
		{"plain", "remote denied peering", "remote denied peering"},
		{"windows path", `C:\Users\x\mycoria`, `C:\Users\x\mycoria`},
		{"escape character", "a\x1b[2Kb", "a [2Kb"},
		{"escape text", `a\x1b[2Kb`, `a\x1B[2Kb`},
		{"nested escape text", `\x\x1b1b`, `\x\x1B1b`},
		{"line breaks", "a\r\nb", "a  b"},
		{"bidi override", "a\u202eb", "a b"},
		{"invalid UTF-8", "a\x9b2Kb", "a 2Kb"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := cleanLogText(test.text); got != test.want {
				t.Errorf("got %q, want %q", got, test.want)
			}
		})
	}
}

// nilCalled is what the methods of a nil pointer of the tests return, so that a log
// shows that one was called. They do not fault, as that can crash the test on
// Windows, see cleanLogAttr.
const nilCalled = "called on nil"

// textStringer is a value that the log handler prints with its String method.
type textStringer struct {
	text string
}

func (s *textStringer) String() string {
	if s == nil {
		return nilCalled
	}
	return s.text
}

// textMarshaler marshals to its text, or fails if fail is set, or panics with
// its text if panics is set.
type textMarshaler struct {
	text   string
	fail   bool
	panics bool
}

func (m *textMarshaler) MarshalText() ([]byte, error) {
	switch {
	case m == nil:
		return []byte(nilCalled), nil
	case m.fail:
		return nil, errors.New("cannot marshal")
	case m.panics:
		panic(m.text)
	}
	return []byte(m.text), nil
}

// TestLogHandlerCleansRemoteText checks that the colour log handler, with
// cleanLogAttr, writes no escape sequence that a message, a key, or a string,
// error, text marshaler, panic or other value brings, as raw escape
// characters or as the text \x1b, which the handler turns into escape
// characters; that it prints nil pointers as <nil> without a call of their methods,
// which would fault in most of them; that it still prints a failing text marshaler
// as nothing, the source as a file and line, keeps its own colours and drops an
// empty attribute; and that it writes the escape sequences without cleanLogAttr, the
// attack that cleanLogAttr prevents.
func TestLogHandlerCleansRemoteText(t *testing.T) {
	t.Parallel()

	const attack = "\x1b[2K"
	log := func(replace func([]string, slog.Attr) slog.Attr) string {
		var out bytes.Buffer
		logger := slog.New(tint.NewTextHandler(&out, &tint.Options{AddSource: true, ReplaceAttr: replace}))
		logger.LogAttrs(context.Background(), slog.LevelWarn, "refused"+attack,
			slog.String("reason", "a"+attack),
			slog.String("quoted", `a b\x1b[2K`), // The space makes the handler quote it.
			slog.Any("err", errors.New("b"+attack)),
			slog.Any("text", &textMarshaler{text: "c" + attack}),
			slog.Any("stringer", &textStringer{text: "g" + attack}),
			slog.Any("nil", (*textMarshaler)(nil)),
			slog.Any("nil", (*textStringer)(nil)),
			slog.Any("nil", nil),
			slog.Any("failing", &textMarshaler{text: "e" + attack, fail: true}),
			slog.Any("panics"+attack, &textMarshaler{text: "f " + attack, panics: true}),
			slog.String("k"+attack, "key"),
			slog.Attr{},
			slog.Any("router", netip.MustParseAddr("fd00::1")),
			slog.Group("group", slog.String("reason", "d"+attack)),
		)
		return out.String()
	}

	cleaned := log(cleanLogAttr)
	if strings.Contains(cleaned, attack) {
		t.Errorf("escape sequence in the log: %q", cleaned)
	}
	if got := strings.Count(cleaned, "<nil>"); got != 3 {
		t.Errorf("got %d times <nil>, want 3: %q", got, cleaned)
	}
	for _, want := range []string{"refused [2K", "g [2K", "panics [2K", "!PANIC: f  [2K", "k [2K", "log_test.go:", "fd00::1", "WRN"} {
		if !strings.Contains(cleaned, want) {
			t.Errorf("log lacks %q: %q", want, cleaned)
		}
	}
	for _, unwanted := range []string{"e [2K", "&{Function:", `""=`, nilCalled} {
		if strings.Contains(cleaned, unwanted) {
			t.Errorf("log holds %q: %q", unwanted, cleaned)
		}
	}
	if got := strings.Count(log(nil), attack); got != 10 {
		t.Errorf("without cleanLogAttr, got %d escape sequences, want 10", got)
	}
}
