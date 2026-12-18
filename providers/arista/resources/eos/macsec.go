// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package eos

import (
	"regexp"
	"strconv"
	"strings"
)

// MacsecConfig is the `mac security` section of a running-config.
type MacsecConfig struct {
	// FipsRestrictions is true when the section sets `fips restrictions`.
	FipsRestrictions bool
	Profiles         []MacsecProfile
}

// MacsecProfile is one `profile <name>` block under `mac security`.
type MacsecProfile struct {
	Name string
	// Cipher is the suite of the `cipher` line, for example "aes256-gcm-xpn".
	// Empty when the profile carries no cipher line.
	Cipher string
	// KeyNames are the connectivity association key names (CKNs) of the
	// `key` lines, in config order. The keys themselves are never kept.
	KeyNames []string
	// FallbackKeyName is the CKN of the `key` line marked `fallback`.
	FallbackKeyName string
	// KeySource is the rest of the `key source` line, for example
	// "shared-secret profile mka-keys".
	KeySource string
	// KeyServerPriority is from `mka key-server priority`, nil when unset.
	KeyServerPriority *int64
	// RekeyPeriod is from `mka session rekey-period`, in seconds, nil when
	// unset.
	RekeyPeriod *int64
	// IncludeSci is true when the profile sets `sci`.
	IncludeSci bool
	// TrafficUnprotected is the rest of the `traffic unprotected` line, for
	// example "drop" or "allow active-sak".
	TrafficUnprotected string
}

// ckn matches a connectivity association key name, which EOS takes as hex.
var ckn = regexp.MustCompile(`^[0-9A-Fa-f]+$`)

// ParseMacsecConfig reads the `mac security` section of a running-config.
// Profiles come back in config order; a config without the section yields an
// empty profile list.
func ParseMacsecConfig(runningConfig string) MacsecConfig {
	res := MacsecConfig{Profiles: []MacsecProfile{}}
	body := SectionBody(runningConfig, "mac security")
	if body == "" {
		return res
	}
	eachSubBlock(body, func(line, block string) {
		if line == "fips restrictions" {
			res.FipsRestrictions = true
			return
		}
		name, ok := strings.CutPrefix(line, "profile ")
		if !ok {
			return
		}
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		res.Profiles = append(res.Profiles, parseMacsecProfileBlock(name, block))
	})
	return res
}

func parseMacsecProfileBlock(name, block string) MacsecProfile {
	p := MacsecProfile{Name: name, KeyNames: []string{}}
	for _, line := range strings.Split(block, "\n") {
		line = strings.TrimSpace(line)
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch {
		case len(fields) == 2 && fields[0] == "cipher":
			p.Cipher = fields[1]
		case len(fields) >= 3 && fields[0] == "key" && fields[1] == "source":
			p.KeySource = strings.Join(fields[2:], " ")
		case len(fields) >= 3 && fields[0] == "key" && ckn.MatchString(fields[1]):
			p.KeyNames = append(p.KeyNames, fields[1])
			if fields[len(fields)-1] == "fallback" {
				p.FallbackKeyName = fields[1]
			}
		case len(fields) == 4 && fields[0] == "mka" && fields[1] == "key-server" && fields[2] == "priority":
			p.KeyServerPriority = parseInt64(fields[3])
		case len(fields) == 4 && fields[0] == "mka" && fields[1] == "session" && fields[2] == "rekey-period":
			p.RekeyPeriod = parseInt64(fields[3])
		case line == "sci":
			p.IncludeSci = true
		case len(fields) >= 3 && fields[0] == "traffic" && fields[1] == "unprotected":
			p.TrafficUnprotected = strings.Join(fields[2:], " ")
		}
	}
	return p
}

func parseInt64(s string) *int64 {
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return nil
	}
	return &v
}

// MacsecInterfaceBindings maps each MACsec profile name to the interfaces
// that bind it with `mac security profile <name>`, in config order.
func MacsecInterfaceBindings(runningConfig string) map[string][]string {
	res := map[string][]string{}
	EachTopLevelBlock(runningConfig, func(header, body string) {
		iface, ok := strings.CutPrefix(header, "interface ")
		if !ok {
			return
		}
		iface = strings.TrimSpace(iface)
		for _, line := range strings.Split(body, "\n") {
			if name, ok := strings.CutPrefix(strings.TrimSpace(line), "mac security profile "); ok {
				name = strings.TrimSpace(name)
				if name != "" {
					res[name] = append(res[name], iface)
				}
			}
		}
	})
	return res
}
