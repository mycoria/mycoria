package config

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// oldNames holds the settings that had another name in v0.6.2, by the section that
// holds them: their name by the old one. The decoders of YAML and JSON ignore a
// name that they do not know, without an error, so a setting that is missing here
// would be lost from the configs that still have its old name: a router without its
// universe secret, or with a network interface that its user turned off.
var oldNames = map[string]map[string]string{
	"router": {
		"universeSecret":   "universe_secret",
		"autoConnect":      "auto_connect",
		"minAutoConnect":   "min_auto_connect",
		"encryptionSuites": "encryption_suites",
		"identitySuites":   "identity_suites",
		"networkSize":      "network_size",
	},
	"system": {
		"tunName":                   "tun_name",
		"tunMTU":                    "tun_mtu",
		"disableTun":                "disable_tun",
		"apiListen":                 "api_listen",
		"statePath":                 "state_path",
		"disableChromiumWorkaround": "disable_chromium_workaround",
	},
}

// UnmarshalYAML reads the section router of a config, also with the old names
// of settings. It returns an error if a setting has both its names. It ignores
// names that it does not know, also for a decoder that refuses them elsewhere.
func (r *Router) UnmarshalYAML(node *yaml.Node) error {
	type router Router // Without this method, which would call itself.
	return unmarshalYAML("router", node, (*router)(r))
}

// UnmarshalJSON reads the section router of a config, like UnmarshalYAML.
func (r *Router) UnmarshalJSON(data []byte) error {
	type router Router // Without this method, which would call itself.
	return unmarshalJSON("router", data, (*router)(r))
}

// UnmarshalYAML reads the section system of a config, also with the old names
// of settings. It returns an error if a setting has both its names. It ignores
// names that it does not know, also for a decoder that refuses them elsewhere.
func (s *System) UnmarshalYAML(node *yaml.Node) error {
	type system System // Without this method, which would call itself.
	return unmarshalYAML("system", node, (*system)(s))
}

// UnmarshalJSON reads the section system of a config, like UnmarshalYAML.
func (s *System) UnmarshalJSON(data []byte) error {
	type system System // Without this method, which would call itself.
	return unmarshalJSON("system", data, (*system)(s))
}

// unmarshalYAML reads the section from the node into target, also with the old
// names of settings.
func unmarshalYAML(section string, node *yaml.Node, target any) error {
	err := node.Decode(target)
	if err != nil {
		return err
	}
	// Decoded, so that it also has the settings that the section merges from
	// another part of the file, with <<.
	var settings map[string]yaml.Node
	err = node.Decode(&settings)
	if err != nil {
		return err
	}
	sameName := func(a, b string) bool { return a == b }
	return readOldNames(section, settings, sameName, func(name string, value yaml.Node) error {
		setting := yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{{Kind: yaml.ScalarNode, Value: name}, &value}}
		return setting.Decode(target)
	})
}

// unmarshalJSON reads the section from data into target, also with the old names
// of settings. A JSON file can have a section twice, unlike YAML: each one is read
// on its own, so that the last value of a setting counts, whatever its name.
func unmarshalJSON(section string, data []byte, target any) error {
	err := json.Unmarshal(data, target)
	if err != nil {
		return err
	}
	var settings map[string]json.RawMessage
	err = json.Unmarshal(data, &settings)
	if err != nil {
		return err
	}
	// encoding/json ignores the case of names, and so do the old ones, or
	// "disabletun" would lose its setting.
	return readOldNames(section, settings, strings.EqualFold, func(name string, value json.RawMessage) error {
		setting, err := json.Marshal(map[string]json.RawMessage{name: value})
		if err != nil {
			return err
		}
		return json.Unmarshal(setting, target)
	})
}

// readOldNames calls read for each setting of the section that has its old name,
// with its name and its value. settings holds all of the section as the file has
// them, and sameName compares names as the format of the file does. It returns an
// error if a setting is there twice, with both names or with two spellings of
// one: to take either could drop a restriction that the user relies on.
func readOldNames[V any](section string, settings map[string]V, sameName func(a, b string) bool, read func(name string, value V) error) error {
	inFile := slices.Sorted(maps.Keys(settings))
	for _, oldName := range slices.Sorted(maps.Keys(oldNames[section])) {
		name := oldNames[section][oldName]
		var used []string
		for _, n := range inFile {
			if sameName(n, oldName) || sameName(n, name) {
				used = append(used, n)
			}
		}
		switch {
		case len(used) > 1:
			return fmt.Errorf("%s.%s and %s.%s are the same setting: set only %s.%s", section, used[0], section, used[1], section, name)
		case len(used) == 1 && !sameName(used[0], name):
			err := read(name, settings[used[0]])
			if err != nil {
				return fmt.Errorf("%s.%s: %w", section, used[0], err)
			}
		}
	}
	return nil
}
