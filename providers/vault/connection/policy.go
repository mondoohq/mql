// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/hcl"
	"go.mondoo.com/mql/llx"
)

// PolicyPath is one `path` block of an ACL policy.
type PolicyPath struct {
	Path               string
	Capabilities       []string
	RequiredParameters []string
	AllowedParameters  map[string][]any
	DeniedParameters   map[string][]any
	MinWrappingTTL     Seconds
	MaxWrappingTTL     Seconds
}

// policyFile is the shape Vault decodes a policy into. HCL and JSON policies
// decode the same way, with the parser Vault uses.
type policyFile struct {
	Paths []struct {
		Name               string           `hcl:",key"`
		Policy             string           `hcl:"policy"`
		Capabilities       []string         `hcl:"capabilities"`
		RequiredParameters []string         `hcl:"required_parameters"`
		AllowedParameters  map[string][]any `hcl:"allowed_parameters"`
		DeniedParameters   map[string][]any `hcl:"denied_parameters"`
		MinWrappingTTL     any              `hcl:"min_wrapping_ttl"`
		MaxWrappingTTL     any              `hcl:"max_wrapping_ttl"`
	} `hcl:"path"`
}

// legacyCapabilities are the capabilities Vault gives the `policy = "..."`
// form that predates `capabilities`.
var legacyCapabilities = map[string][]string{
	"deny":  {"deny"},
	"read":  {"read", "list"},
	"write": {"create", "read", "update", "delete", "list"},
	"sudo":  {"create", "read", "update", "delete", "list", "sudo"},
}

// ParsePolicy reads the path blocks of an ACL policy in the order they are
// written. Two blocks for the same path stay two entries; Vault merges them
// when it evaluates the policy.
func ParsePolicy(name, rules string) ([]PolicyPath, error) {
	var f policyFile
	if err := hcl.Decode(&f, rules); err != nil {
		return nil, llx.MalformedData(fmt.Errorf("cannot parse the rules of policy %q: %w", name, err))
	}
	res := make([]PolicyPath, 0, len(f.Paths))
	for _, p := range f.Paths {
		pp := PolicyPath{
			Path:               strings.TrimPrefix(p.Name, "/"),
			Capabilities:       normalizeCapabilities(p.Capabilities),
			RequiredParameters: p.RequiredParameters,
			AllowedParameters:  p.AllowedParameters,
			DeniedParameters:   p.DeniedParameters,
		}
		if legacy, ok := legacyCapabilities[strings.ToLower(strings.TrimSpace(p.Policy))]; ok {
			pp.Capabilities = normalizeCapabilities(append(pp.Capabilities, legacy...))
		}
		var err error
		if pp.MinWrappingTTL, err = wrappingTTL(p.MinWrappingTTL); err != nil {
			return nil, llx.MalformedData(fmt.Errorf("policy %q, path %q: min_wrapping_ttl: %w", name, p.Name, err))
		}
		if pp.MaxWrappingTTL, err = wrappingTTL(p.MaxWrappingTTL); err != nil {
			return nil, llx.MalformedData(fmt.Errorf("policy %q, path %q: max_wrapping_ttl: %w", name, p.Name, err))
		}
		res = append(res, pp)
	}
	return res, nil
}

// normalizeCapabilities lowercases and removes duplicates, keeping the order.
func normalizeCapabilities(caps []string) []string {
	res := []string{}
	seen := map[string]bool{}
	for _, c := range caps {
		c = strings.ToLower(strings.TrimSpace(c))
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		res = append(res, c)
	}
	return res
}

// wrappingTTL reads a wrapping TTL, written as seconds or as a duration.
func wrappingTTL(v any) (Seconds, error) {
	switch t := v.(type) {
	case nil:
		return 0, nil
	case int:
		return Seconds(t), nil
	case int64:
		return Seconds(t), nil
	case float64:
		return Seconds(t), nil
	case string:
		t = strings.TrimSpace(t)
		if t == "" {
			return 0, nil
		}
		if n, err := strconv.ParseInt(t, 10, 64); err == nil {
			return Seconds(n), nil
		}
		// Vault also takes a whole number of days, which Go durations lack.
		if days, ok := strings.CutSuffix(t, "d"); ok {
			if n, err := strconv.ParseInt(days, 10, 64); err == nil {
				return Seconds(n * 86400), nil
			}
		}
		d, err := time.ParseDuration(t)
		if err != nil {
			return 0, fmt.Errorf("cannot read %q as a duration", t)
		}
		return Seconds(d / time.Second), nil
	default:
		return 0, fmt.Errorf("unexpected value %v", v)
	}
}
