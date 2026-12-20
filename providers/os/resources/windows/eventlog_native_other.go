// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package windows

import "errors"

// NativeEventLogChannel reads the live state of an Event Log channel natively,
// which only works on Windows; the caller then uses EventLogChannelScript.
func NativeEventLogChannel(name string) (*EventLogChannel, error) {
	return nil, errors.New("native Event Log channel state is only available on Windows")
}
