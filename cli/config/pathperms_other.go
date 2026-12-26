// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package config

// checksPathPermissions is false where the mode of a file says who can write
// to it.
const checksPathPermissions = false

func pathChangeableBy(string) (string, string, error) { return "", "", nil }
