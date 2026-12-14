// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/oracle/oci-go-sdk/v65/database"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func decodePdbSummary(t *testing.T, raw string) database.PluggableDatabaseSummary {
	t.Helper()
	var p database.PluggableDatabaseSummary
	require.NoError(t, json.Unmarshal([]byte(raw), &p))
	return p
}

func TestOciPluggableDatabaseArgs(t *testing.T) {
	// Synthetic: two-node PDB open read-write on one node and mounted on the other,
	// restricted, with OCI workload identity enabled; no target showed this.
	p := decodePdbSummary(t, `{
		"id": "ocid1.pluggabledatabase.oc1..p1",
		"containerDatabaseId": "ocid1.database.oc1..cdb1",
		"pdbName": "PDB1",
		"lifecycleState": "AVAILABLE",
		"openMode": "READ_WRITE",
		"compartmentId": "ocid1.compartment.oc1..c1",
		"isRestricted": true,
		"pdbNodeLevelDetails": [
			{"nodeName": "node1", "openMode": "READ_WRITE"},
			{"nodeName": "node2", "openMode": "MOUNTED"}
		],
		"connectionStrings": {
			"pdbDefault": "db1.example.oraclevcn.com:1521/pdb1.example.oraclevcn.com",
			"pdbIpDefault": "(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=10.0.0.5)(PORT=1521)))"
		},
		"workloadIdentityConfig": {
			"providerConfigs": [{"provider": "OCI", "desiredState": "ENABLED"}]
		},
		"dataSafeState": "ENABLED",
		"timeCreated": "2026-01-02T03:04:05Z"
	}`)

	args := ociPluggableDatabaseArgs(&p)
	assert.Equal(t, "PDB1", args["name"].Value)
	assert.Equal(t, map[string]any{"node1": "READ_WRITE", "node2": "MOUNTED"}, args["nodeOpenModes"].Value)
	assert.Equal(t, true, args["isRestricted"].Value)
	assert.Equal(t, map[string]any{"OCI": "ENABLED"}, args["workloadIdentityProviders"].Value)
	assert.Equal(t, map[string]any{
		"pdbDefault":   "db1.example.oraclevcn.com:1521/pdb1.example.oraclevcn.com",
		"pdbIpDefault": "(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=10.0.0.5)(PORT=1521)))",
	}, args["connectionStrings"].Value)
	assert.Equal(t, "ENABLED", args["dataSafeState"].Value)
	assert.Equal(t, "AVAILABLE", args["state"].Value)
	assert.NotNil(t, args["created"].Value)
}

func TestOciPluggableDatabaseArgsAbsent(t *testing.T) {
	// Synthetic: a PDB with no optional blocks at all; no target showed this.
	p := decodePdbSummary(t, `{
		"id": "ocid1.pluggabledatabase.oc1..p2",
		"pdbName": "PDB2",
		"lifecycleState": "PROVISIONING",
		"openMode": "MOUNTED"
	}`)

	args := ociPluggableDatabaseArgs(&p)
	// No workload identity configuration is null, not "no providers".
	assert.Nil(t, args["workloadIdentityProviders"].Value)
	assert.Nil(t, args["connectionStrings"].Value)
	assert.Nil(t, args["isRestricted"].Value)
	assert.Nil(t, args["patchVersion"].Value)
	assert.Equal(t, map[string]any{}, args["nodeOpenModes"].Value)
}

// A provider the SDK does not know is decoded into an unexported struct; it
// must still be reported, because an unknown identity the PDB can assume is the
// case an audit most needs to see.
func TestOciPdbWorkloadIdentityProvidersUnknownProvider(t *testing.T) {
	// Synthetic: an OCI provider disabled beside a provider the SDK has no type for; no target showed this.
	var cfg database.WorkloadIdentityConfigDetails
	require.NoError(t, json.Unmarshal([]byte(`{"providerConfigs":[
		{"provider": "OCI", "desiredState": "DISABLED"},
		{"provider": "AZURE", "desiredState": "ENABLED"}
	]}`), &cfg))

	got := ociPdbWorkloadIdentityProviders(&cfg)
	assert.Equal(t, map[string]any{"OCI": "DISABLED", "AZURE": "ENABLED"}, got.Value)
}

func TestOciPdbWorkloadIdentityProvidersEmpty(t *testing.T) {
	// Synthetic: a configuration block with no providers is an empty map, not null; no target showed this.
	got := ociPdbWorkloadIdentityProviders(&database.WorkloadIdentityConfigDetails{})
	assert.Equal(t, map[string]any{}, got.Value)
}

func TestOciPdbConnectionStringsMerge(t *testing.T) {
	// Synthetic: named strings beside the defaults, one default also present by name; no target showed this.
	def := "host-a:1521/pdb"
	cs := &database.PluggableDatabaseConnectionStrings{
		PdbDefault: &def,
		AllConnectionStrings: map[string]string{
			"pdbDefault": "host-b:1521/pdb",
			"pdbTcps":    "host-b:2484/pdb",
		},
	}
	got := ociPdbConnectionStrings(cs)
	// The named entry wins over the default with the same key.
	assert.Equal(t, map[string]any{"pdbDefault": "host-b:1521/pdb", "pdbTcps": "host-b:2484/pdb"}, got.Value)
}

func TestOciPdbNodeOpenModesSkipsUnnamed(t *testing.T) {
	// Synthetic: a node entry without a name cannot be keyed; no target showed this.
	name := "node1"
	got := ociPdbNodeOpenModes([]database.PluggableDatabaseNodeLevelDetails{
		{NodeName: &name, OpenMode: database.PluggableDatabaseNodeLevelDetailsOpenModeReadOnly},
		{OpenMode: database.PluggableDatabaseNodeLevelDetailsOpenModeMigrate},
	})
	assert.Equal(t, map[string]any{"node1": "READ_ONLY"}, got)
}
