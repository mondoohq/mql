// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import "testing"

// Synthetic: asset.version of a database asset is the version of its server.
func TestDatabasePlatformVersion(t *testing.T) {
	pf := NewMongoDatabasePlatform("host-1", "app", "1.2.3")
	if pf.Name != "mongo-database" || pf.Version != "1.2.3" {
		t.Errorf("got platform %q version %q, want mongo-database 1.2.3", pf.Name, pf.Version)
	}
}
