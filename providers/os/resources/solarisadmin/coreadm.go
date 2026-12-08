// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package solarisadmin

import "strings"

// ParseCoreadm reads the report coreadm(8) prints when run without
// arguments: one "label: value" line per setting, labels right-aligned. The
// result maps each label to its value; a label with no value, such as an
// unset global core file pattern, maps to "".
func ParseCoreadm(out string) map[string]string {
	res := map[string]string{}
	for line := range strings.SplitSeq(out, "\n") {
		label, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		label = strings.TrimSpace(label)
		if label == "" {
			continue
		}
		res[label] = strings.TrimSpace(value)
	}
	return res
}

// CoreadmEnabled reads an "enabled" or "disabled" setting of the report.
func CoreadmEnabled(v string) (bool, bool) {
	switch v {
	case "enabled":
		return true, true
	case "disabled":
		return false, true
	}
	return false, false
}
