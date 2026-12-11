// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package project

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// ExecutionEnvironment is the project's ansible-builder definition
// (execution-environment.yml), which describes the container image its
// automation runs in.
type ExecutionEnvironment struct {
	Path string
	// Version is the definition schema version. ansible-builder treats a
	// file without one as version 1.
	Version   int
	BaseImage string
	// AnsibleCore and AnsibleRunner are the pip requirements installed for
	// ansible-core and ansible-runner (schema version 3).
	AnsibleCore   string
	AnsibleRunner string
	// Each dependency is either a file reference, relative to the
	// definition's directory, or written inline as a list or a multi-line
	// string.
	PythonRequirementsFile string
	PythonRequirements     []string
	SystemRequirementsFile string
	SystemRequirements     []string
	GalaxyRequirementsFile string
	GalaxyRequirements     any
}

// rawExecutionEnvironment holds the keys of all three ansible-builder schema
// versions. Version 1 names the base image in build_arg_defaults; versions 2
// and 3 name it in images.base_image.
type rawExecutionEnvironment struct {
	Version          any            `yaml:"version"`
	BuildArgDefaults map[string]any `yaml:"build_arg_defaults"`
	Images           struct {
		BaseImage struct {
			Name string `yaml:"name"`
		} `yaml:"base_image"`
	} `yaml:"images"`
	Dependencies struct {
		AnsibleCore struct {
			PackagePip string `yaml:"package_pip"`
		} `yaml:"ansible_core"`
		AnsibleRunner struct {
			PackagePip string `yaml:"package_pip"`
		} `yaml:"ansible_runner"`
		Galaxy any `yaml:"galaxy"`
		Python any `yaml:"python"`
		System any `yaml:"system"`
	} `yaml:"dependencies"`
}

// loadExecutionEnvironment reads execution-environment.yml (or .yaml) at the
// project root. Returns nil when absent and an error when it does not parse.
func loadExecutionEnvironment(root string) (*ExecutionEnvironment, error) {
	for _, name := range []string{"execution-environment.yml", "execution-environment.yaml"} {
		path := filepath.Join(root, name)
		data, ok := readProjectFile(root, path)
		if !ok {
			continue
		}
		ee, err := decodeExecutionEnvironment(data)
		if err != nil {
			return nil, fmt.Errorf("cannot parse %s: %w", path, err)
		}
		ee.Path = path
		return ee, nil
	}
	return nil, nil
}

func decodeExecutionEnvironment(data []byte) (*ExecutionEnvironment, error) {
	var raw rawExecutionEnvironment
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, err
	}

	ee := &ExecutionEnvironment{
		Version:       1,
		BaseImage:     raw.Images.BaseImage.Name,
		AnsibleCore:   raw.Dependencies.AnsibleCore.PackagePip,
		AnsibleRunner: raw.Dependencies.AnsibleRunner.PackagePip,
	}
	if s, ok := scalarText(raw.Version); ok {
		v, err := strconv.Atoi(s)
		if err != nil {
			return nil, fmt.Errorf("invalid version %q", s)
		}
		ee.Version = v
	}
	if ee.BaseImage == "" {
		if s, ok := scalarText(raw.BuildArgDefaults["EE_BASE_IMAGE"]); ok {
			ee.BaseImage = s
		}
	}

	ee.PythonRequirementsFile, ee.PythonRequirements = fileOrList(raw.Dependencies.Python)
	ee.SystemRequirementsFile, ee.SystemRequirements = fileOrList(raw.Dependencies.System)

	switch g := raw.Dependencies.Galaxy.(type) {
	case map[string]any, []any:
		ee.GalaxyRequirements = g
	case string:
		// A one-line value names a file. A multi-line value is the
		// requirements.yml content written inline (schema version 3).
		var inline any
		if strings.Contains(g, "\n") {
			if err := yaml.Unmarshal([]byte(g), &inline); err != nil {
				return nil, fmt.Errorf("invalid inline galaxy requirements: %w", err)
			}
			ee.GalaxyRequirements = inline
		} else {
			ee.GalaxyRequirementsFile = g
		}
	}
	return ee, nil
}

// fileOrList splits a dependency into a file reference or inline
// requirements, the way ansible-builder does: a list, or a string spanning
// several lines, is written inline; a one-line string names a file. Blank
// lines and comments of an inline string are dropped.
func fileOrList(v any) (string, []string) {
	switch x := v.(type) {
	case string:
		if !strings.Contains(x, "\n") {
			return x, nil
		}
		var out []string
		for _, line := range strings.Split(x, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			out = append(out, line)
		}
		return "", out
	case []any:
		return "", stringList(x)
	}
	return "", nil
}

// Navigator holds the execution environment settings of the project's
// ansible-navigator settings file, which pick the image automation runs in.
type Navigator struct {
	Path string
	// ExecutionEnvironmentImage is the image ansible-navigator runs
	// playbooks in; empty when the file does not set one.
	ExecutionEnvironmentImage string
	// ExecutionEnvironmentEnabled is nil when the file does not set it
	// (ansible-navigator then defaults to true).
	ExecutionEnvironmentEnabled *bool
	PullPolicy                  string
}

type rawNavigator struct {
	AnsibleNavigator struct {
		ExecutionEnvironment struct {
			Enabled any    `yaml:"enabled"`
			Image   string `yaml:"image"`
			Pull    struct {
				Policy string `yaml:"policy"`
			} `yaml:"pull"`
			// pull-policy is the ansible-navigator 1.x spelling of
			// pull.policy.
			PullPolicy string `yaml:"pull-policy"`
		} `yaml:"execution-environment"`
	} `yaml:"ansible-navigator"`
}

// loadNavigator reads the ansible-navigator settings file at the project
// root: ansible-navigator.yml, .yaml or .json, the names ansible-navigator
// looks for in the current directory. Returns nil when absent and an error
// when it does not parse.
func loadNavigator(root string) (*Navigator, error) {
	for _, name := range []string{"ansible-navigator.yml", "ansible-navigator.yaml", "ansible-navigator.json"} {
		path := filepath.Join(root, name)
		data, ok := readProjectFile(root, path)
		if !ok {
			continue
		}
		// JSON is a subset of YAML, so one decoder reads all three.
		nav, err := decodeNavigator(data)
		if err != nil {
			return nil, fmt.Errorf("cannot parse %s: %w", path, err)
		}
		nav.Path = path
		return nav, nil
	}
	return nil, nil
}

func decodeNavigator(data []byte) (*Navigator, error) {
	var raw rawNavigator
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	ee := raw.AnsibleNavigator.ExecutionEnvironment
	nav := &Navigator{
		ExecutionEnvironmentImage:   ee.Image,
		ExecutionEnvironmentEnabled: yamlBool(ee.Enabled),
		PullPolicy:                  ee.Pull.Policy,
	}
	if nav.PullPolicy == "" {
		nav.PullPolicy = ee.PullPolicy
	}
	return nav, nil
}

// yamlBool reads a boolean setting. YAML 1.2 decodes only true and false as
// booleans, while these tools load their settings with YAML 1.1 rules, so
// the 1.1 spellings (yes, no, on, off) written as plain strings count too.
// Returns nil when the value is absent or not a boolean.
func yamlBool(v any) *bool {
	switch x := v.(type) {
	case bool:
		return &x
	case string:
		switch x {
		case "y", "Y", "yes", "Yes", "YES", "on", "On", "ON", "true", "True", "TRUE":
			b := true
			return &b
		case "n", "N", "no", "No", "NO", "off", "Off", "OFF", "false", "False", "FALSE":
			b := false
			return &b
		}
	}
	return nil
}
