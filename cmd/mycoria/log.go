package main

import (
	"encoding"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"unicode"
	"unicode/utf8"
)

// cleanLogAttr is the ReplaceAttr of the log handlers. It cleans the message,
// the keys and every value that the handler prints as text with cleanLogText,
// as they may hold text from other routers, such as the reason with which a
// router refused peering or the key exchange type that it offered. It turns
// those values into strings, formatted as the handler formats them, and
// leaves the level and the source, which the handler formats itself. Group
// names do not pass through it, so they must not hold text from other
// routers.
func cleanLogAttr(_ []string, a slog.Attr) (cleaned slog.Attr) {
	// The handler drops an empty attribute, but only after this.
	if a.Equal(slog.Attr{}) {
		return a
	}
	a.Key = cleanLogText(a.Key)
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		// Print a value whose MarshalText panicked as the handler does, with the
		// panic, which may hold text from other routers too.
		cleaned = slog.String(a.Key, cleanLogText(fmt.Sprintf("!PANIC: %v", r)))
	}()

	switch a.Value.Kind() {
	case slog.KindString:
		a.Value = slog.StringValue(cleanLogText(a.Value.String()))
	case slog.KindAny:
		// Print a nil pointer as the handler and fmt do if its method panics, but
		// without a call of MarshalText, String or Error. Most of them read through the
		// pointer, and to recover from that fault can crash the router on some Windows
		// machines, see https://go.dev/issue/81238. What a method that takes a nil
		// pointer would print is lost; those of the types that the router logs print
		// <nil> too.
		if v := reflect.ValueOf(a.Value.Any()); v.Kind() == reflect.Pointer && v.IsNil() {
			a.Value = slog.StringValue("<nil>")
			break
		}
		switch v := a.Value.Any().(type) {
		case slog.Level, *slog.Source:
		case encoding.TextMarshaler:
			// The handler prints nothing if marshalling fails.
			data, err := v.MarshalText()
			if err == nil {
				a.Value = slog.StringValue(cleanLogText(string(data)))
			}
		default:
			a.Value = slog.StringValue(cleanLogText(fmt.Sprintf("%+v", v)))
		}
	case slog.KindBool, slog.KindDuration, slog.KindFloat64, slog.KindInt64,
		slog.KindTime, slog.KindUint64, slog.KindGroup, slog.KindLogValuer:
		// Numbers and times hold no text; the handler passes the attributes
		// of a group one by one, and resolves a LogValuer before it calls
		// ReplaceAttr.
	}
	return a
}

// cleanLogText replaces control and other unprintable characters, invalid
// UTF-8 and U+FFFD, which stands for it, with spaces, and the text \x1b with
// \x1B. The log handler, tint, writes the message as it is, and in colour mode
// an escape character in a value too; there, when it quotes a value, it also
// turns the text \x1b into an escape character, as it means to restore those
// that quoting wrote as that text. Text from other routers could otherwise
// move the cursor or rewrite earlier lines in a terminal, or start a forged
// log line. Invalid UTF-8 could hold a C1 control byte, which some terminals
// obey.
func cleanLogText(s string) string {
	if !strings.ContainsFunc(s, notPrintable) && !strings.Contains(s, `\x1b`) {
		return s
	}
	s = strings.Map(func(r rune) rune {
		if notPrintable(r) {
			return ' '
		}
		return r
	}, s)
	// \x1B cannot form \x1b with the text around it, so one pass is enough.
	return strings.ReplaceAll(s, `\x1b`, `\x1B`)
}

// notPrintable returns whether r is unprintable or U+FFFD, which stands for
// invalid UTF-8.
func notPrintable(r rune) bool {
	return r == utf8.RuneError || !unicode.IsPrint(r)
}
