// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import "testing"

func TestRelationKind(t *testing.T) {
	for relkind, want := range map[string]string{"r": "table", "p": "partitioned table", "v": "view", "m": "materialized view", "S": "sequence", "x": "x"} {
		if got := relationKind(relkind); got != want {
			t.Errorf("relationKind(%q) = %q, want %q", relkind, got, want)
		}
	}
}

func TestObjectIDSeparatesSchemaAndName(t *testing.T) {
	// Measured: YugabyteDB 2026.1.3.3, 2026-12-23, table "b.c" of schema "a" and
	// table "c" of schema "a.b".
	if a, b := objectID("yugabyte.ysql.table", "a", "b.c"), objectID("yugabyte.ysql.table", "a.b", "c"); a == b {
		t.Errorf("both tables have the id %q", a)
	}
}
