// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package windows

import "errors"

var errSmbNative = errors.New("native SMB information is only available on Windows")

// NativeSmbShares is only available on Windows; the caller then uses
// PowerShell.
func NativeSmbShares() ([]WindowsSmbShare, error) { return nil, errSmbNative }

// NativeSmbSessions is only available on Windows; the caller then uses
// PowerShell.
func NativeSmbSessions() ([]WindowsSmbSession, error) { return nil, errSmbNative }

// NativeSmbConnections is only available on Windows; the caller then uses
// PowerShell.
func NativeSmbConnections() ([]WindowsSmbConnection, error) { return nil, errSmbNative }
