// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"time"

	dropboxsdk "github.com/dropbox/dropbox-sdk-go-unofficial/v6/dropbox"
	"go.mondoo.com/mql/llx"
)

// dbxTimePtr converts a *dropboxsdk.DBXTime (as returned throughout the SDK)
// into a *time.Time, preserving nil as nil.
func dbxTimePtr(t *dropboxsdk.DBXTime) *time.Time {
	if t == nil {
		return nil
	}
	tt := time.Time(*t)
	return &tt
}

// optionalString is null for an empty string.
func optionalString(s string) *llx.RawData {
	if s == "" {
		return llx.NilData
	}
	return llx.StringData(s)
}
