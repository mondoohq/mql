// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strings"
)

// cardLicense reads the license from repository card front matter. Cards
// declare it as a string or as a list of identifiers; a list is joined with
// ", " rather than printed as a Go slice.
func cardLicense(cd map[string]any) string {
	switch v := cd["license"].(type) {
	case string:
		return v
	case []any:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ", ")
	case nil:
		return ""
	default:
		return fmt.Sprintf("%v", v)
	}
}
