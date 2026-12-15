// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package solarisadmin

import (
	"fmt"
	"strings"
)

// PoweradmProperty is one line of `poweradm list`. A value poweradm does
// not print is nil.
type PoweradmProperty struct {
	Name     string
	Current  *string
	Platform *string
	Smf      *string
}

// ParsePoweradmList reads `poweradm list` output: the property name, white
// space, then comma-separated key=value pairs, such as
//
//	suspend/suspend-enable                       current=false, smf=false
//	active_config/time-to-full-capacity          current=250, platform=250, smf=250
//	platform-disabled                            current=false
func ParsePoweradmList(out string) ([]PoweradmProperty, error) {
	res := []PoweradmProperty{}
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		name := fields[0]
		rest := strings.TrimSpace(strings.TrimPrefix(line, name))
		if rest == "" {
			return nil, fmt.Errorf("poweradm property %q has no values", name)
		}
		p := PoweradmProperty{Name: name}
		for item := range strings.SplitSeq(rest, ",") {
			k, v, ok := strings.Cut(strings.TrimSpace(item), "=")
			if !ok {
				return nil, fmt.Errorf("poweradm property %q: expected key=value, got %q", name, item)
			}
			switch k {
			case "current":
				p.Current = &v
			case "platform":
				p.Platform = &v
			case "smf":
				p.Smf = &v
			}
		}
		res = append(res, p)
	}
	return res, nil
}
