// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package solarisadmin

import "strings"

// EepromSecretVariables are the variables whose value ParseEeprom never
// returns. On x86, eeprom prints security-password in clear text once it is
// set in bootenv.rc.
var EepromSecretVariables = map[string]struct{}{
	"security-password": {},
}

// ParseEeprom reads `eeprom` output: one variable=value line per variable,
// the value being everything after the first "=". A variable the firmware
// does not hold prints as "<variable>: data not available." and is left
// out. A line with neither form continues the value of the line before
// it, as a multi-line value such as nvramrc on SPARC does. Variables in
// EepromSecretVariables are left out with any continuation lines.
func ParseEeprom(out string) map[string]string {
	res := map[string]string{}
	prev := ""
	dropping := false
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.HasSuffix(line, ": data not available.") {
			prev, dropping = "", false
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if ok && isEepromName(name) {
			if _, secret := EepromSecretVariables[name]; secret {
				prev, dropping = "", true
				continue
			}
			res[name] = value
			prev, dropping = name, false
			continue
		}
		if dropping || prev == "" {
			continue
		}
		res[prev] += "\n" + line
	}
	for k, v := range res {
		res[k] = strings.TrimRight(v, "\n")
	}
	return res
}

// isEepromName reports whether s can be a variable name: non-empty, no
// white space. It keeps a continuation line that contains "=" from being
// read as a variable when the text before the "=" has spaces.
func isEepromName(s string) bool {
	return s != "" && !strings.ContainsAny(s, " \t")
}
