// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package pubspeclock

import (
	"strings"

	"go.mondoo.com/mql/providers/os/resources/languages"
)

// pubspecLock represents a parsed pubspec.lock file.
type pubspecLock struct {
	Packages map[string]pubspecPackage `yaml:"packages"`

	// evidence is a list of file paths where the pubspec.lock was found.
	evidence []string `yaml:"-"`
}

// pubspecPackage represents a single package entry in pubspec.lock.
type pubspecPackage struct {
	Dependency  string             `yaml:"dependency"`
	Description pubspecDescription `yaml:"description"`
	Source      string             `yaml:"source"`
	Version     string             `yaml:"version"`
}

// pubspecDescription can be either a map (hosted packages) or a string (sdk packages).
type pubspecDescription struct {
	Name   string `yaml:"name"`
	Sha256 string `yaml:"sha256"`
	URL    string `yaml:"url"`
}

// UnmarshalYAML handles the description field which can be a string or a map.
func (d *pubspecDescription) UnmarshalYAML(unmarshal func(any) error) error {
	// Try as string first (sdk packages use a plain string like "flutter")
	var str string
	if err := unmarshal(&str); err == nil {
		d.Name = str
		return nil
	}

	// Try as map (hosted packages)
	type plain pubspecDescription
	var p plain
	if err := unmarshal(&p); err != nil {
		return err
	}
	*d = pubspecDescription(p)
	return nil
}

// direct maps the entry's "dependency" value to whether pubspec.yaml lists the
// package itself: "direct main", "direct dev" and "direct overridden" do,
// "transitive" does not. Nil for a value pub does not write.
func (p *pubspecPackage) direct() *bool {
	switch {
	case strings.HasPrefix(p.Dependency, "direct "):
		return languages.DirectFlag(true)
	case p.Dependency == "transitive":
		return languages.DirectFlag(false)
	}
	return nil
}

// scope maps the entry's "dependency" value to a scope: "direct main" is under
// dependencies, "direct dev" under dev_dependencies. pubspec.lock does not say
// which of the two a transitive or an overridden package was resolved for, so
// those have no scope.
func (p *pubspecPackage) scope() string {
	switch p.Dependency {
	case "direct main":
		return languages.PackageScopeProd
	case "direct dev":
		return languages.PackageScopeDev
	}
	return ""
}

// isDirectMain returns true if this is a direct production dependency.
func (p *pubspecPackage) isDirectMain() bool {
	return p.Dependency == "direct main"
}
