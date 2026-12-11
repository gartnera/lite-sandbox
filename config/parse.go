package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// Parse decodes config file contents and runs the checks Load applies: a mode,
// paths entry, commands entry, or profiles entry that could not mean what it
// says is an error. Keys the config does not define are ignored, so a file
// written by a newer version still loads.
func Parse(data []byte) (*Config, error) {
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ParseStrict is Parse for text a person just wrote (`config edit`), where a
// mistake Load tolerates is almost always a typo that would otherwise sit in
// the file silently doing nothing. On top of Parse's checks it rejects keys
// the config does not define (a misspelled section or field), a second YAML
// document, an override with no path or with a nested overrides list (which
// is ignored), and two overrides for the same path (only one of which could
// ever apply).
func ParseStrict(data []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var cfg Config
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err == nil {
		return nil, fmt.Errorf("line %d: the config must be a single YAML document", extra.Line)
	} else if !errors.Is(err, io.EOF) {
		return nil, err
	}
	// Custom mapping decoders do not inherit KnownFields. Check their keys on the node tree.
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	if err := checkEntryKeys(&root, reflect.TypeOf(profileEntryFields{}), "profiles"); err != nil {
		return nil, err
	}
	if err := checkEntryKeys(&root, reflect.TypeOf(sshHostFields{}), "ssh", "hosts"); err != nil {
		return nil, err
	}
	if err := cfg.validateOverrides(); err != nil {
		return nil, err
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Check each section across the base and overrides before moving to the
// next section, so the first error reported is stable.
func (c *Config) validate() error {
	for _, check := range []func(*Config) error{
		(*Config).validateMode,
		func(c *Config) error { return validateEntries(c.Paths) },
		func(c *Config) error { return validateEntries(c.Commands) },
		func(c *Config) error { return validateEntries(c.Profiles) },
		(*Config).validateSSH,
	} {
		if err := check(c); err != nil {
			return err
		}
		for i := range c.Overrides {
			o := &c.Overrides[i]
			if err := check(&o.Config); err != nil {
				return fmt.Errorf("override %q: %w", o.Path, err)
			}
		}
	}
	return nil
}

func validateEntries[T interface{ Validate() error }](entries []T) error {
	for _, e := range entries {
		if err := e.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// validateOverrides rejects overrides that could never take effect as
// written: one without a path, one nesting overrides of its own, or a second
// override for a path an earlier one already names.
func (c *Config) validateOverrides() error {
	seen := map[string]bool{}
	for i, o := range c.Overrides {
		if strings.TrimSpace(o.Path) == "" {
			return fmt.Errorf("override #%d has no path", i+1)
		}
		if len(o.Overrides) > 0 {
			return fmt.Errorf("override %q: overrides cannot be nested", o.Path)
		}
		key := expandPath(o.Path)
		if seen[key] {
			return fmt.Errorf("override %q: another override already names this path; combine them into one", o.Path)
		}
		seen[key] = true
	}
	return nil
}

// checkEntryKeys checks mapping entries at path in both the base and overrides.
func checkEntryKeys(doc *yaml.Node, fields reflect.Type, path ...string) error {
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return nil
	}
	root := doc.Content[0]
	known := yamlFieldNames(fields)
	check := func(m *yaml.Node) error {
		for _, key := range path {
			m = mappingValue(m, key)
		}
		if m == nil || m.Kind != yaml.SequenceNode {
			return nil
		}
		for _, e := range m.Content {
			if e.Kind != yaml.MappingNode {
				continue
			}
			for i := 0; i+1 < len(e.Content); i += 2 {
				k := e.Content[i]
				if !known[k.Value] {
					return fmt.Errorf("line %d: field %s not found in %s entry (fields: %s)", k.Line, k.Value, strings.Join(path, " "), strings.Join(slices.Sorted(maps.Keys(known)), ", "))
				}
			}
		}
		return nil
	}
	if err := check(root); err != nil {
		return err
	}
	if overrides := mappingValue(root, "overrides"); overrides != nil && overrides.Kind == yaml.SequenceNode {
		for _, o := range overrides.Content {
			if err := check(o); err != nil {
				return err
			}
		}
	}
	return nil
}

// mappingValue returns the value under key in mapping node m, or nil.
func mappingValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// yamlFieldNames returns the YAML keys struct type t decodes.
func yamlFieldNames(t reflect.Type) map[string]bool {
	out := map[string]bool{}
	for i := 0; i < t.NumField(); i++ {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("yaml"), ",")
		if name == "" {
			name = strings.ToLower(t.Field(i).Name)
		}
		out[name] = true
	}
	return out
}
