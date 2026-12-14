// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package solarisadmin

import (
	"fmt"
	"strings"
)

// SxadmStatusFields are the columns read with `sxadm status -p -o`.
const SxadmStatusFields = "extension,status,configuration,flags"

// SecurityExtension is one security extension as `sxadm status -p -o
// extension,status,configuration,flags` prints it.
type SecurityExtension struct {
	Name string
	// Status as printed, such as enabled.all or not supported.
	Status string
	// State is the status without its model: enabled, disabled, or not supported.
	State string
	// Model is nil when the status carries none.
	Model *string
	// Configuration as printed, such as default.default, default, or not
	// supported; nil when sxadm prints none.
	Configuration *string
	// ConfiguredState is the configuration without its model, such as
	// default, enabled, disabled, or not supported.
	ConfiguredState *string
	// ConfiguredModel is nil when the configuration carries none.
	ConfiguredModel *string
	Flags           SxadmFlags
}

// SxadmFlags are the flag letters of an extension.
type SxadmFlags struct {
	Userland       bool // u
	Kernel         bool // k
	Configurable   bool // c
	RebootRequired bool // r
	Pending        bool // p
}

// ParseSxadmStatus reads `sxadm status -p -o
// extension,status,configuration,flags`: one extension per line, fields
// separated by colons, which sxadm(8) does not allow inside a field. A model
// is appended to a status or configuration with a dot, as in
// enabled.tagged-files; flags are letters joined by dots, as in k.c.r, and
// empty when none is set.
func ParseSxadmStatus(out string) ([]SecurityExtension, error) {
	res := []SecurityExtension{}
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) != 4 {
			return nil, fmt.Errorf("sxadm status: unexpected line %q", line)
		}
		name := strings.TrimSpace(fields[0])
		if name == "" {
			return nil, fmt.Errorf("sxadm status: line without an extension name %q", line)
		}
		status := strings.TrimSpace(fields[1])
		state, model := SplitSxadmValue(status)
		if state == nil {
			return nil, fmt.Errorf("sxadm status: extension %s has no status", name)
		}
		ext := SecurityExtension{
			Name:   name,
			Status: status,
			State:  *state,
			Model:  model,
			Flags:  parseSxadmFlags(fields[3]),
		}
		if conf := strings.TrimSpace(fields[2]); conf != "" {
			ext.Configuration = &conf
			ext.ConfiguredState, ext.ConfiguredModel = SplitSxadmValue(conf)
		}
		res = append(res, ext)
	}
	return res, nil
}

// SplitSxadmValue splits a status or configuration into its state and
// model: enabled.all gives enabled and all, not supported gives not
// supported and no model. Either part is nil when absent.
func SplitSxadmValue(v string) (*string, *string) {
	state, model, _ := strings.Cut(strings.TrimSpace(v), ".")
	state = strings.TrimSpace(state)
	model = strings.TrimSpace(model)
	var sp, mp *string
	if state != "" {
		sp = &state
	}
	if model != "" {
		mp = &model
	}
	return sp, mp
}

// parseSxadmFlags reads dot-joined flag letters. A letter sxadm(8) does not
// document is skipped rather than failing every extension.
func parseSxadmFlags(v string) SxadmFlags {
	var f SxadmFlags
	v = strings.TrimSpace(v)
	if v == "" {
		return f
	}
	for letter := range strings.SplitSeq(v, ".") {
		switch letter {
		case "u":
			f.Userland = true
		case "k":
			f.Kernel = true
		case "c":
			f.Configurable = true
		case "r":
			f.RebootRequired = true
		case "p":
			f.Pending = true
		}
	}
	return f
}
