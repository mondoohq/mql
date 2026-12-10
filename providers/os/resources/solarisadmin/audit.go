// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package solarisadmin

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// AuditSetting is a setting auditconfig reports in an active and a
// configured version. The masks are set only by ParseAuditFlags.
type AuditSetting struct {
	Active     []string
	Configured []string

	ActiveSuccess     uint64
	ActiveFailure     uint64
	ConfiguredSuccess uint64
	ConfiguredFailure uint64
}

// ParseAuditFlags reads `auditconfig -getflags` or `-getnaflags`:
//
//	active user default audit flags = lo,ps(0x101000,0x101000)
//	configured user default audit flags = lo,ps(0x101000,0x101000)
//
// Each list holds the class expressions before the mask, such as lo or -fw.
// The parenthesized pair is the resolved (success,failure) class mask.
func ParseAuditFlags(out string) (AuditSetting, error) {
	active, configured, err := auditPairValues(out)
	if err != nil {
		return AuditSetting{}, err
	}
	res := AuditSetting{}
	res.Active, res.ActiveSuccess, res.ActiveFailure, err = parseAuditFlagValue(active)
	if err != nil {
		return AuditSetting{}, err
	}
	res.Configured, res.ConfiguredSuccess, res.ConfiguredFailure, err = parseAuditFlagValue(configured)
	if err != nil {
		return AuditSetting{}, err
	}
	return res, nil
}

// parseAuditFlagValue splits "lo,ps(0x101000,0x101000)" into the class
// expressions and the success and failure masks. Masks are 64 bits wide.
func parseAuditFlagValue(v string) ([]string, uint64, uint64, error) {
	open := strings.IndexByte(v, '(')
	if open < 0 || !strings.HasSuffix(v, ")") {
		return nil, 0, 0, fmt.Errorf("auditconfig: no class mask in %q", v)
	}
	success, failure, ok := strings.Cut(v[open+1:len(v)-1], ",")
	if !ok {
		return nil, 0, 0, fmt.Errorf("auditconfig: no failure mask in %q", v)
	}
	s, err := parseAuditMask(success)
	if err != nil {
		return nil, 0, 0, err
	}
	f, err := parseAuditMask(failure)
	if err != nil {
		return nil, 0, 0, err
	}
	return SplitList(v[:open]), s, f, nil
}

func parseAuditMask(v string) (uint64, error) {
	v = strings.TrimSpace(v)
	hex, ok := strings.CutPrefix(strings.ToLower(v), "0x")
	if !ok {
		return 0, fmt.Errorf("audit mask %q is not hexadecimal", v)
	}
	m, err := strconv.ParseUint(hex, 16, 64)
	if err != nil {
		return 0, fmt.Errorf("audit mask %q: %w", v, err)
	}
	return m, nil
}

// AuditClass is one audit_class(5) entry. A meta-class, such as all or
// sstore, has more than one bit in its mask.
type AuditClass struct {
	Name        string
	Mask        uint64
	Description string
}

// ParseAuditClass reads an audit_class(5) file, /etc/security/audit_class
// or /etc/security/audit_class.system, one mask:name:description entry per
// line:
//
//	0x0000000000001000:lo:login or logout
//
// Blank lines and lines starting with # are skipped.
func ParseAuditClass(content string) ([]AuditClass, error) {
	res := []AuditClass{}
	for line := range strings.SplitSeq(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.SplitN(line, ":", 3)
		if len(f) < 2 || strings.TrimSpace(f[1]) == "" {
			return nil, fmt.Errorf("audit_class: malformed entry %q", line)
		}
		m, err := parseAuditMask(f[0])
		if err != nil {
			return nil, fmt.Errorf("audit_class: %w", err)
		}
		c := AuditClass{Name: strings.TrimSpace(f[1]), Mask: m}
		if len(f) == 3 {
			c.Description = strings.TrimSpace(f[2])
		}
		res = append(res, c)
	}
	return res, nil
}

// MergeAuditClasses combines audit_class files in the order the audit
// system searches them, /etc/security/audit_class before
// /etc/security/audit_class.system: the first definition of a name wins.
func MergeAuditClasses(files ...[]AuditClass) []AuditClass {
	seen := map[string]bool{}
	res := []AuditClass{}
	for _, classes := range files {
		for _, c := range classes {
			if seen[c.Name] {
				continue
			}
			seen[c.Name] = true
			res = append(res, c)
		}
	}
	return res
}

// AuditClassesInMask returns the sorted names of the classes whose every
// bit is set in mask. A meta-class is listed when all of its classes are.
// The invalid class no, with mask 0, is never listed.
func AuditClassesInMask(classes []AuditClass, mask uint64) []string {
	res := []string{}
	for _, c := range classes {
		if c.Mask != 0 && c.Mask&mask == c.Mask && !slices.Contains(res, c.Name) {
			res = append(res, c.Name)
		}
	}
	slices.Sort(res)
	return res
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
	active, configured, err := auditPairValues(out)
	if err != nil {
		return AuditSetting{}, err
	}
	return AuditSetting{Active: values(active), Configured: values(configured)}, nil
}

// auditPairValues returns the values of the "active ... =" and
// "configured ... =" lines of auditconfig output.
func auditPairValues(out string) (string, string, error) {
	var active, configured *string
	for line := range strings.SplitSeq(out, "\n") {
		label, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		label = strings.TrimSpace(label)
		value = strings.TrimSpace(value)
		switch {
		case strings.HasPrefix(label, "active "):
			active = &value
		case strings.HasPrefix(label, "configured "):
			configured = &value
		}
	}
	if active == nil || configured == nil {
		return "", "", fmt.Errorf("auditconfig: no active and configured values in %q", strings.TrimSpace(out))
	}
	return *active, *configured, nil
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
				Active:     len(f) <= 1 || f[1] != "(inactive)",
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
