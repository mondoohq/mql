// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package models

// ResourceGroup is the organization resource group a repository belongs to.
type ResourceGroup struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}
