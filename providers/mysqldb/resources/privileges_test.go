// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSchemaGrantMatcher(t *testing.T) {
	patterns := &schemaGrantMatcher{}
	literal := &schemaGrantMatcher{literal: true}

	for _, tc := range []struct {
		name    string
		matcher *schemaGrantMatcher
		grant   string
		schema  string
		want    bool
	}{
		// Measured: MySQL 9.7.4 and MariaDB 12.3.4, 2026-12-21. Each row is
		// whether an account with that grant could read a table of the schema.
		{"escaped underscore", patterns, `my\_app`, "my_app", true},
		{"escaped underscore is not a wildcard", patterns, `my\_app`, "myXapp", false},
		{"underscore matches itself", patterns, "my_app", "my_app", true},
		{"underscore is a wildcard", patterns, "my_app", "myXapp", true},
		{"percent is a wildcard", patterns, "app%", "appdb", true},
		{"percent with another prefix", patterns, "app%", "my_app", false},

		// Measured: MySQL 9.7.4 with partial_revokes=ON, 2026-12-21.
		{"literal name", literal, "my_app", "my_app", true},
		{"literal underscore", literal, "my_app", "myXapp", false},
		{"literal percent", literal, "app%", "appdb", false},
		{"literal escape", literal, `my\_app`, "my_app", false},

		// Synthetic: backtracking, multi-byte names and case folding; no
		// target showed these.
		{"percent matches nothing", patterns, "app%", "app", true},
		{"percent in the middle backtracks", patterns, "a%b_d", "abcbxd", true},
		{"percent in the middle without the end", patterns, "a%bd", "abcbxd", false},
		{"longer schema", patterns, "app", "app2", false},
		{"shorter schema", patterns, "app2", "app", false},
		{"underscore is one character, not one byte", patterns, "caf_", "caf\u00e9", true},
		{"case matters by default", patterns, "app", "App", false},
		{"case is folded", &schemaGrantMatcher{foldCase: true}, "app%", "AppDB", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.matcher.matches(tc.grant, tc.schema))
		})
	}
}
