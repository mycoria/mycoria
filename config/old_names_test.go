package config

import (
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// TestSettingNames checks that every setting has one name in snake_case, the
// same in YAML and JSON, and that each old name leads to a setting of its
// section: the decoders ignore a name that they do not know, so that a typo would
// drop the setting from every config with its old name.
func TestSettingNames(t *testing.T) {
	t.Parallel()

	snakeCase := regexp.MustCompile(`^[a-z0-9]+(_[a-z0-9]+)*$`)
	var check func(section string, of reflect.Type) map[string]bool
	check = func(section string, of reflect.Type) map[string]bool {
		names := make(map[string]bool, of.NumField())
		for field := range of.Fields() {
			name, _, _ := strings.Cut(field.Tag.Get("yaml"), ",")
			nameInJSON, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			if !snakeCase.MatchString(name) || name != nameInJSON {
				t.Errorf("%s.%s has the name %q in YAML and %q in JSON, want one in snake_case", section, field.Name, name, nameInJSON)
			}
			names[name] = true

			inner := field.Type
			if inner.Kind() == reflect.Slice {
				inner = inner.Elem()
			}
			if inner.Kind() == reflect.Struct {
				settings := check(name, inner)
				for oldName, newName := range oldNames[name] {
					if !settings[newName] || settings[oldName] {
						t.Errorf("the old name %s.%s leads to %s, want a setting with another name", name, oldName, newName)
					}
				}
			}
		}
		return names
	}
	sections := check("config", reflect.TypeFor[Store]())
	for section := range oldNames {
		if !sections[section] {
			t.Errorf("there is no section %s", section)
		}
	}
}
