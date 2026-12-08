// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/llx"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// creationTimestampData returns an object's creationTimestamp for the created
// field, or null when it is unset. The API server sets it on every object it
// stores; objects read from a manifest usually have none, and the zero value
// would otherwise read as 0001-01-01.
func creationTimestampData(ts metav1.Time) *llx.RawData {
	if ts.IsZero() {
		return llx.NilData
	}
	return llx.TimeData(ts.Time)
}
