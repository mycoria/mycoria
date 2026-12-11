package main

import (
	"bytes"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/mycoria/mycoria/m"
)

// TestCountryPrefixPrintsKnownCodes checks that a country code from the geoip
// service is printed only after GetCountryPrefix has accepted it, so that the
// service cannot write escape sequences to the terminal, and that the error
// for an unknown code shows it quoted; and that a code that the user gave is
// not printed.
func TestCountryPrefixPrintsKnownCodes(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name      string
		code      string
		fromGeoIP bool
		wantErr   bool
		printed   string
	}{
		{"known code from geoip", "AT", true, false, "Got country code from geoip: AT\n\n"},
		{"escape sequence from geoip", "\x1b[2K", true, true, ""},
		{"code from the user", "AT", false, false, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			_, err := countryPrefix(&out, test.code, test.fromGeoIP)
			if (err != nil) != test.wantErr {
				t.Fatalf("got error %v, want one: %v", err, test.wantErr)
			}
			if err != nil && strings.ContainsRune(err.Error(), '\x1b') {
				t.Errorf("error holds an escape character: %q", err)
			}
			if out.String() != test.printed {
				t.Errorf("printed %q, want %q", out.String(), test.printed)
			}
		})
	}
}

// TestDefaultConfigYAML checks that the config that "config generate" prints
// marshals to YAML with the router's address: the YAML library panics on tags
// it does not know.
func TestDefaultConfigYAML(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	addr, _, err := m.GeneratePrivacyAddress(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	c, err := makeDefaultConfig(addr)
	if err != nil {
		t.Fatal(err)
	}
	data, err := yaml.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "ip: "+addr.IP.String()) {
		t.Errorf("config lacks the address:\n%s", data)
	}
}
