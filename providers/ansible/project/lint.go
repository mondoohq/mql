// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package project

import (
	"fmt"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// LintConfig is the project's ansible-lint configuration.
type LintConfig struct {
	Path string
	// Profile is nil when the file does not select one.
	Profile      *string
	SkipList     []string
	WarnList     []string
	ExcludePaths []string
	// Offline is nil when the file does not set it.
	Offline *bool
}

// lintConfigPaths returns the ansible-lint configuration files in the order
// ansible-lint looks for them in the project directory.
func lintConfigPaths(root string) []string {
	return []string{
		filepath.Join(root, ".ansible-lint"),
		filepath.Join(root, ".ansible-lint.yml"),
		filepath.Join(root, ".ansible-lint.yaml"),
		filepath.Join(root, ".config", "ansible-lint.yml"),
		filepath.Join(root, ".config", "ansible-lint.yaml"),
	}
}

// loadLintConfig reads the first ansible-lint configuration file found at the
// project root. Returns nil when there is none and an error when it does not
// parse.
func loadLintConfig(root string) (*LintConfig, error) {
	for _, path := range lintConfigPaths(root) {
		data, ok := readProjectFile(root, path)
		if !ok {
			continue
		}
		cfg, err := decodeLintConfig(data)
		if err != nil {
			return nil, fmt.Errorf("cannot parse %s: %w", path, err)
		}
		cfg.Path = path
		return cfg, nil
	}
	return nil, nil
}

func decodeLintConfig(data []byte) (*LintConfig, error) {
	var raw struct {
		Profile      any `yaml:"profile"`
		SkipList     any `yaml:"skip_list"`
		WarnList     any `yaml:"warn_list"`
		ExcludePaths any `yaml:"exclude_paths"`
		Offline      any `yaml:"offline"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	cfg := &LintConfig{
		SkipList:     stringList(raw.SkipList),
		WarnList:     stringList(raw.WarnList),
		ExcludePaths: stringList(raw.ExcludePaths),
		Offline:      yamlBool(raw.Offline),
	}
	if s, ok := scalarText(raw.Profile); ok {
		cfg.Profile = &s
	}
	return cfg, nil
}
