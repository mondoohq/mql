// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package plugin

import "strings"

// OriginalTempDirEnv holds the TMPDIR the user started the scan with, set only
// when the host gave its providers another directory for their sockets. A
// provider that runs commands on the local system gives them the original.
const OriginalTempDirEnv = "MQL_ORIGINAL_TMPDIR"

// EncodeOriginalTempDir returns the value of OriginalTempDirEnv. It tells an
// empty TMPDIR from one that is not set.
func EncodeOriginalTempDir(value string, isSet bool) string {
	if !isSet {
		return "unset"
	}
	return "set:" + value
}

// RestoreTempDir returns environ with the TMPDIR that OriginalTempDirEnv
// records, and without that variable. An environment that does not have it is
// returned as it is.
func RestoreTempDir(environ []string) []string {
	original, found := "", false
	for _, kv := range environ {
		if v, ok := strings.CutPrefix(kv, OriginalTempDirEnv+"="); ok {
			original, found = v, true
		}
	}
	if !found {
		return environ
	}
	res := make([]string, 0, len(environ))
	for _, kv := range environ {
		if !strings.HasPrefix(kv, OriginalTempDirEnv+"=") && !strings.HasPrefix(kv, "TMPDIR=") {
			res = append(res, kv)
		}
	}
	if v, ok := strings.CutPrefix(original, "set:"); ok {
		res = append(res, "TMPDIR="+v)
	}
	return res
}
