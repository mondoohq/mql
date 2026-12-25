// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestTableIDSeparatesParts(t *testing.T) {
	// Measured: CockroachDB v26.4.3, 2026-12-22, two tables that differ only in
	// where the "/" of the name belongs.
	tableID := func(database, schema, name string) string {
		id, err := (&mqlCockroachdbTable{
			Database: plugin.TValue[string]{Data: database},
			Schema:   plugin.TValue[string]{Data: schema},
			Name:     plugin.TValue[string]{Data: name},
		}).id()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	if a, b := tableID("a", "b/c", "t"), tableID("a/b", "c", "t"); a == b {
		t.Errorf("both tables have the id %q", a)
	}
}
