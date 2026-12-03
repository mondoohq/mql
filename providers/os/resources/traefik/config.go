// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package traefik reads Traefik's configuration: the static configuration
// from a file, command-line flags or environment variables, and the dynamic
// configuration from the file provider and from Docker labels.
package traefik

import (
	"bytes"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
	"gopkg.in/yaml.v3"
)

// Keys is configuration flattened to dotted keys in lowercase, the shape
// Traefik's own loaders bring file, flag and environment configuration to:
// `entrypoints.websecure.http.tls.certresolver`. A list element's key carries
// its index (`entrypoints.web.http.tls.domains[0].main`), and a section
// written empty (`tls: {}`) is a key with an empty value. Values keep their
// case.
type Keys map[string]string

// ParseFile reads a configuration file into a tree, by its extension: TOML
// for .toml, YAML for anything else, as Traefik does.
func ParseFile(name string, content []byte) (map[string]any, error) {
	tree := map[string]any{}
	if strings.EqualFold(path.Ext(name), ".toml") {
		if _, err := toml.NewDecoder(bytes.NewReader(content)).Decode(&tree); err != nil {
			return nil, err
		}
		return tree, nil
	}
	if err := yaml.Unmarshal(content, &tree); err != nil {
		return nil, err
	}
	return tree, nil
}

// Flatten turns a configuration tree into Keys.
func Flatten(tree map[string]any) Keys {
	keys := Keys{}
	flatten(keys, "", tree)
	return keys
}

func flatten(keys Keys, prefix string, v any) {
	join := func(k string) string {
		k = strings.ToLower(k)
		if prefix == "" {
			return k
		}
		return prefix + "." + k
	}
	switch t := v.(type) {
	case map[string]any:
		if len(t) == 0 && prefix != "" {
			keys[prefix] = ""
		}
		for k, child := range t {
			flatten(keys, join(k), child)
		}
	case []any:
		if len(t) == 0 && prefix != "" {
			keys[prefix] = ""
		}
		for i, child := range t {
			flatten(keys, prefix+"["+strconv.Itoa(i)+"]", child)
		}
	case []map[string]any:
		for i, child := range t {
			flatten(keys, prefix+"["+strconv.Itoa(i)+"]", child)
		}
	case nil:
		keys[prefix] = ""
	default:
		keys[prefix] = fmt.Sprint(t)
	}
}

// FlagKeys reads Traefik's command-line flags: `--name=value`, `--name
// value`, or `--name` alone for true. Arguments that are not flags are
// skipped.
func FlagKeys(args []string) Keys {
	keys := Keys{}
	for i := 0; i < len(args); i++ {
		raw, found := strings.CutPrefix(args[i], "-")
		if !found {
			continue
		}
		raw = strings.TrimPrefix(raw, "-")
		if n, v, found := strings.Cut(raw, "="); found {
			keys[strings.ToLower(n)] = v
			continue
		}
		name := strings.ToLower(raw)
		if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			keys[name] = args[i+1]
			i++
			continue
		}
		keys[name] = "true"
	}
	return keys
}

// EnvKeys reads Traefik's TRAEFIK_ environment variables:
// TRAEFIK_ENTRYPOINTS_WEB_ADDRESS is `entrypoints.web.address`.
func EnvKeys(env map[string]string) Keys {
	keys := Keys{}
	for k, v := range env {
		name, found := strings.CutPrefix(strings.ToUpper(k), "TRAEFIK_")
		if !found || name == "" {
			continue
		}
		keys[strings.ReplaceAll(strings.ToLower(name), "_", ".")] = v
	}
	return keys
}

// ConfigFileFlag returns the configuration file a command line names with
// --configFile, "" when it names none.
func ConfigFileFlag(args []string) string {
	return FlagKeys(args)["configfile"]
}

// Has reports whether key is set, or any key below it.
func (k Keys) Has(key string) bool {
	if _, ok := k[key]; ok {
		return true
	}
	for name := range k {
		if strings.HasPrefix(name, key+".") || strings.HasPrefix(name, key+"[") {
			return true
		}
	}
	return false
}

// Enabled reports whether a section is turned on: set, or set below, and not
// set to false.
func (k Keys) Enabled(key string) bool {
	if v, ok := k[key]; ok && strings.EqualFold(v, "false") {
		return false
	}
	return k.Has(key)
}

// Bool returns a boolean setting, def when it is not set.
func (k Keys) Bool(key string, def bool) bool {
	v, ok := k[key]
	if !ok {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return def
	}
	return b
}

// Names returns the names of the entries of a map section, `prefix.<name>`,
// sorted.
func (k Keys) Names(prefix string) []string {
	var names []string
	for key := range k {
		rest, found := strings.CutPrefix(key, prefix+".")
		if !found {
			continue
		}
		name, _, _ := strings.Cut(rest, ".")
		if name != "" && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// List returns a list setting: the elements `key[0]`, `key[1]`, ... of a
// list written as one, or the comma-separated values of a flag or label.
func (k Keys) List(key string) []string {
	if v, ok := k[key]; ok && v != "" {
		var list []string
		for item := range strings.SplitSeq(v, ",") {
			if item = strings.TrimSpace(item); item != "" {
				list = append(list, item)
			}
		}
		return list
	}
	var list []string
	for i := 0; ; i++ {
		v, ok := k[key+"["+strconv.Itoa(i)+"]"]
		if !ok {
			return list
		}
		list = append(list, v)
	}
}
