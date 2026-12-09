// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package project

import (
	"os"
	"strings"
)

// Config is a parsed ansible.cfg. Sections holds the full INI contents; the
// typed fields surface high-signal security settings with Ansible's documented
// defaults applied.
type Config struct {
	Path            string
	Sections        map[string]map[string]any
	HostKeyChecking bool
	Become          bool
	BecomeUser      string
}

// loadConfig parses an ansible.cfg file. Returns nil when the file is absent.
func loadConfig(path string) *Config {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}

	cfg := &Config{
		Path:     path,
		Sections: parseINI(data),
		// host_key_checking defaults to true when unset.
		HostKeyChecking: true,
	}

	// The ssh connection plugin reads host_key_checking from [defaults] and
	// then [ssh_connection]; the last section that sets it wins.
	for _, section := range []string{"defaults", "ssh_connection"} {
		if v, ok := boolValue(cfg.Sections[section]["host_key_checking"]); ok {
			cfg.HostKeyChecking = v
		}
	}
	if esc, ok := cfg.Sections["privilege_escalation"]; ok {
		if v, ok := boolValue(esc["become"]); ok {
			cfg.Become = v
		}
		if u, ok := esc["become_user"].(string); ok {
			cfg.BecomeUser = u
		}
	}
	return cfg
}

// parseINI parses a standard INI document ([section] headers with key = value
// lines) into per-section maps. Values are kept as strings. Like Ansible's
// config parser, a `;` preceded by whitespace starts an inline comment.
func parseINI(data []byte) map[string]map[string]any {
	sections := map[string]map[string]any{}
	current := "default"
	sections[current] = map[string]any{}

	for raw := range strings.SplitSeq(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			current = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "["), "]"))
			if _, ok := sections[current]; !ok {
				sections[current] = map[string]any{}
			}
			continue
		}
		if k, v, ok := splitKV(line, "="); ok {
			sections[current][k] = stripInlineComment(v)
		}
	}

	// Drop the synthetic default section when nothing preceded the first header.
	if len(sections["default"]) == 0 {
		delete(sections, "default")
	}
	return sections
}

// stripInlineComment removes a trailing `;` comment from an INI value. As in
// Python's configparser, the `;` only starts a comment when whitespace
// precedes it.
func stripInlineComment(v string) string {
	for i := 1; i < len(v); i++ {
		if v[i] == ';' && (v[i-1] == ' ' || v[i-1] == '\t') {
			return strings.TrimSpace(v[:i])
		}
	}
	return v
}

// boolValue converts a setting the way Ansible converts boolean config
// options (non-strict): the true spellings give true, any other value gives
// false. The second result is false when the setting is absent.
func boolValue(v any) (bool, bool) {
	s, ok := v.(string)
	if !ok {
		return false, false
	}
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "y", "yes", "on", "1", "true", "t":
		return true, true
	}
	return false, true
}
