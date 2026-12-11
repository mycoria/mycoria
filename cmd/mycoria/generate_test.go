package main

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v2"

	"github.com/mycoria/mycoria/m"
)

// TestDefaultConfigYAML checks that the config that "config generate" prints
// marshals to YAML with the router's address: the YAML library panics on tags
// it does not know.
func TestDefaultConfigYAML(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	addr, _, err := m.GeneratePrivacyAddress(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	data, err := yaml.Marshal(makeDefaultConfig(addr))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "ip: "+addr.IP.String()) {
		t.Errorf("config lacks the address:\n%s", data)
	}
}
