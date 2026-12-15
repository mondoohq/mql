// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package solarisadmin

import "strings"

// ParseConsadm reads the device list `consadm` and `consadm -p` print: one
// auxiliary console device path per line, nothing when there are none.
func ParseConsadm(out string) []string {
	res := []string{}
	for line := range strings.SplitSeq(out, "\n") {
		if dev := strings.TrimSpace(line); dev != "" {
			res = append(res, dev)
		}
	}
	return res
}
