// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package shared

import (
	"go.mondoo.com/mql/providers-sdk/v1/diagnostics"
)

// NativeCall starts timing one native Windows read for diagnostics, counted
// as native/<name>. Call the returned function with the read's error. It
// costs one atomic load unless diagnostics are on (see the SDK's diagnostics
// package), so it is safe on every native path.
//
// A read that fails is counted here, as an error of native/<name>, and again
// by NativeFallback, as fallback/<name>, when the resource then runs its
// command instead. The two counters are separate on purpose: the first is
// what the native attempt cost, the second how often a command followed.
//
// Native reads run inside the provider, but many are answered by a system
// service (the service control manager, LSA, WMI), whose CPU the operating
// system charges to that service, not to the provider. Counting them here is
// what ties that load back to the resource that caused it.
func NativeCall(name string) func(err error) {
	return diagnostics.Time("native/" + name)
}

// NativeFallback records that a native read failed and the resource fell back
// to its command (PowerShell) path, counted as fallback/<name>. A fallback
// costs the native attempt and then a process start, so it is worth seeing.
func NativeFallback(name string, err error) {
	diagnostics.Record("fallback/"+name, 0, err)
}
