// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package solarisadmin

import (
	"fmt"
	"strings"
)

// AuditSetting is a setting auditconfig reports in an active and a
// configured version.
type AuditSetting struct {
	Active     []string
	Configured []string
}

// ParseAuditFlags reads `auditconfig -getflags` or `-getnaflags`:
//
//	active user default audit flags = lo,ps(0x101000,0x101000)
//	configured user default audit flags = lo,ps(0x101000,0x101000)
//
// Each list holds the class expressions before the mask, such as lo or -fw.
func ParseAuditFlags(out string) (AuditSetting, error) {
	return parseAuditPair(out, func(v string) []string {
		if i := strings.IndexByte(v, '('); i >= 0 {
			v = v[:i]
		}
		return SplitList(v)
	})
}

// ParseAuditPolicy reads `auditconfig -getpolicy`:
//
//	configured audit policies = cnt
//	active audit policies = cnt
//
// The policy "none" yields an empty list.
func ParseAuditPolicy(out string) (AuditSetting, error) {
	return parseAuditPair(out, func(v string) []string {
		if v == "none" {
			return []string{}
		}
		return SplitList(v)
	})
}

func parseAuditPair(out string, values func(string) []string) (AuditSetting, error) {
	var res AuditSetting
	for line := range strings.SplitSeq(out, "\n") {
		label, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		label = strings.TrimSpace(label)
		value = strings.TrimSpace(value)
		switch {
		case strings.HasPrefix(label, "active "):
			res.Active = values(value)
		case strings.HasPrefix(label, "configured "):
			res.Configured = values(value)
		}
	}
	if res.Active == nil || res.Configured == nil {
		return res, fmt.Errorf("auditconfig: no active and configured values in %q", strings.TrimSpace(out))
	}
	return res, nil
}

// ParseAuditCondition reads `auditconfig -getcond`: "audit condition = auditing".
func ParseAuditCondition(out string) (string, error) {
	for line := range strings.SplitSeq(out, "\n") {
		label, value, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(label) == "audit condition" {
			return strings.TrimSpace(value), nil
		}
	}
	return "", fmt.Errorf("auditconfig: no audit condition in %q", strings.TrimSpace(out))
}

// AuditPlugin is one plugin `auditconfig -getplugin` reports.
type AuditPlugin struct {
	Name       string
	Active     bool
	Attributes map[string]string
}

// ParseAuditPlugins reads `auditconfig -getplugin`:
//
//	Plugin: audit_binfile
//	Attributes: p_age=0h;p_dir=/var/audit;p_fsize=4M;p_minfree=1;
//
//	Plugin: audit_syslog (inactive)
//	Attributes: p_flags=;
//
// A plugin without the "(inactive)" marker is active.
func ParseAuditPlugins(out string) ([]AuditPlugin, error) {
	res := []AuditPlugin{}
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Plugin:"):
			f := strings.Fields(strings.TrimPrefix(line, "Plugin:"))
			if len(f) == 0 {
				return nil, fmt.Errorf("auditconfig: plugin without a name in %q", line)
			}
			res = append(res, AuditPlugin{
				Name:       f[0],
				Active:     !(len(f) > 1 && f[1] == "(inactive)"),
				Attributes: map[string]string{},
			})
		case strings.HasPrefix(line, "Attributes:"):
			if len(res) == 0 {
				return nil, fmt.Errorf("auditconfig: attributes before any plugin in %q", line)
			}
			attrs := res[len(res)-1].Attributes
			for item := range strings.SplitSeq(strings.TrimSpace(strings.TrimPrefix(line, "Attributes:")), ";") {
				if item == "" {
					continue
				}
				k, v, _ := strings.Cut(item, "=")
				attrs[k] = v
			}
		}
	}
	return res, nil
}
