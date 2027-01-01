// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/oracle/oci-go-sdk/v65/database"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/types"
)

// No case in this file was measured against a live tenancy. The record below
// follows the shape of the ListAutonomousDatabases response in the OCI API
// reference, with invented host and service names.
const adbSummaryFixture = `{
  "id": "ocid1.autonomousdatabase.oc1.phx.exampleuniqueid",
  "connectionStrings": {
    "profiles": [
      {
        "displayName": "exampledb_high",
        "value": "(description=(address=(protocol=tcps)(port=1522)(host=adb.us-phoenix-1.oraclecloud.com))(connect_data=(service_name=example_exampledb_high.adb.oraclecloud.com))(security=(ssl_server_dn_match=yes)))",
        "consumerGroup": "HIGH",
        "protocol": "TCPS",
        "tlsAuthentication": "MUTUAL",
        "hostFormat": "FQDN",
        "sessionMode": "DIRECT",
        "syntaxFormat": "LONG",
        "isRegional": false
      },
      {
        "displayName": "exampledb_low",
        "value": "(description=(address=(protocol=tcps)(port=1521)(host=adb.us-phoenix-1.oraclecloud.com))(connect_data=(service_name=example_exampledb_low.adb.oraclecloud.com))(security=(ssl_server_dn_match=yes)))",
        "consumerGroup": "LOW",
        "protocol": "TCPS",
        "tlsAuthentication": "SERVER",
        "hostFormat": "FQDN",
        "sessionMode": "DIRECT",
        "syntaxFormat": "LONG"
      }
    ]
  },
  "dbToolsDetails": [
    {"name": "APEX", "isEnabled": true},
    {"name": "ORDS", "isEnabled": false},
    {"name": "GRAPH_STUDIO", "isEnabled": true, "computeCount": 4, "maxIdleTimeInMinutes": 240},
    {"name": "MONGODB_API"}
  ],
  "customerContacts": [
    {"email": "dba@example.com"},
    {},
    {"email": "security@example.com"}
  ],
  "autonomousMaintenanceScheduleType": "EARLY",
  "operationsInsightsStatus": "NOT_ENABLED",
  "databaseManagementStatus": "ENABLED",
  "localDisasterRecoveryType": "BACKUP_BASED"
}`

// Synthetic: a database offering one mutual TLS profile and one one-way TLS
// profile, decoded from the API's JSON shape; no target showed this.
func TestAdbConnectionProfiles(t *testing.T) {
	a := decodeAdbSummary(t, adbSummaryFixture)

	data := adbConnectionProfiles(a.ConnectionStrings)
	assert.Equal(t, types.Array(types.Dict), data.Type)
	profiles := data.Value.([]any)
	require.Len(t, profiles, 2)

	high := profiles[0].(map[string]any)
	assert.Equal(t, "exampledb_high", high["name"])
	assert.Equal(t, "TCPS", high["protocol"])
	assert.Equal(t, "MUTUAL", high["tlsAuthentication"])
	assert.Equal(t, "HIGH", high["consumerGroup"])
	assert.Equal(t, "FQDN", high["hostFormat"])
	assert.Equal(t, "DIRECT", high["sessionMode"])
	assert.Equal(t, "LONG", high["syntaxFormat"])
	assert.Equal(t, false, high["isRegional"])
	assert.Contains(t, high["value"], "(port=1522)")

	low := profiles[1].(map[string]any)
	assert.Equal(t, "exampledb_low", low["name"])
	assert.Equal(t, "SERVER", low["tlsAuthentication"])
	assert.Equal(t, "LOW", low["consumerGroup"])
	assert.Contains(t, low["value"], "(port=1521)")
	// The API left isRegional out for this profile. It must stay null, not
	// read as "not regional".
	assert.Nil(t, low["isRegional"])
}

// Synthetic: a profile on which the API reports only a name; no target showed
// this. The optional enums must read null, because an empty tlsAuthentication
// would match neither MUTUAL nor SERVER and a check for SERVER would pass on a
// profile whose TLS mode is unknown.
func TestAdbConnectionProfilesNullForUnreportedKeys(t *testing.T) {
	data := adbConnectionProfiles(&database.AutonomousDatabaseConnectionStrings{
		Profiles: []database.DatabaseConnectionStringProfile{{DisplayName: new("exampledb_tp")}},
	})
	profiles := data.Value.([]any)
	require.Len(t, profiles, 1)

	p := profiles[0].(map[string]any)
	assert.Equal(t, "exampledb_tp", p["name"])
	for _, k := range []string{"value", "protocol", "tlsAuthentication", "consumerGroup", "hostFormat", "sessionMode", "syntaxFormat", "isRegional"} {
		v, ok := p[k]
		assert.True(t, ok, k)
		assert.Nil(t, v, k)
	}
}

// Synthetic: no connection strings at all, connection strings without a
// profile list, and an explicitly empty profile list; no target showed these.
// Only the last one is an answer, so only it may be an empty list.
func TestAdbConnectionProfilesNullWhenNotReported(t *testing.T) {
	assert.Nil(t, adbConnectionProfiles(nil).Value)
	assert.Nil(t, adbConnectionProfiles(&database.AutonomousDatabaseConnectionStrings{High: new("exampledb_high")}).Value)

	empty := adbConnectionProfiles(&database.AutonomousDatabaseConnectionStrings{Profiles: []database.DatabaseConnectionStringProfile{}})
	assert.Equal(t, []any{}, empty.Value)
}

// Synthetic: enabled, disabled, sized and unreported tools decoded from the
// API's JSON shape; no target showed this.
func TestAdbDatabaseTools(t *testing.T) {
	a := decodeAdbSummary(t, adbSummaryFixture)

	data := adbDatabaseTools(a.DbToolsDetails)
	assert.Equal(t, types.Array(types.Dict), data.Type)
	tools := data.Value.([]any)
	require.Len(t, tools, 4)

	apex := tools[0].(map[string]any)
	assert.Equal(t, "APEX", apex["name"])
	assert.Equal(t, true, apex["isEnabled"])
	assert.Nil(t, apex["computeCount"])
	assert.Nil(t, apex["maxIdleTimeInMinutes"])

	ords := tools[1].(map[string]any)
	assert.Equal(t, "ORDS", ords["name"])
	assert.Equal(t, false, ords["isEnabled"])

	graph := tools[2].(map[string]any)
	assert.Equal(t, "GRAPH_STUDIO", graph["name"])
	assert.Equal(t, float64(4), graph["computeCount"])
	assert.Equal(t, int64(240), graph["maxIdleTimeInMinutes"])

	// A tool without an enabled state must not read as disabled.
	mongo := tools[3].(map[string]any)
	assert.Equal(t, "MONGODB_API", mongo["name"])
	assert.Nil(t, mongo["isEnabled"])
}

// Synthetic: no tool list against an empty one; no target showed this.
func TestAdbDatabaseToolsNullWhenNotReported(t *testing.T) {
	assert.Nil(t, adbDatabaseTools(nil).Value)
	assert.Equal(t, []any{}, adbDatabaseTools([]database.DatabaseTool{}).Value)
}

// Synthetic: two contacts with an entry that carries no address between
// them; no target showed this.
func TestAdbCustomerContacts(t *testing.T) {
	a := decodeAdbSummary(t, adbSummaryFixture)

	data := adbCustomerContacts(a.CustomerContacts)
	assert.Equal(t, types.Array(types.String), data.Type)
	assert.Equal(t, []any{"dba@example.com", "security@example.com"}, data.Value)
}

// Synthetic: no contact list against an empty one; no target showed this.
// "Nobody is notified" is a finding, "not reported" is not.
func TestAdbCustomerContactsNullWhenNotReported(t *testing.T) {
	assert.Nil(t, adbCustomerContacts(nil).Value)
	assert.Equal(t, []any{}, adbCustomerContacts([]database.CustomerContact{}).Value)
}

// Synthetic: the status enums as the API's JSON carries them, and a record
// that leaves them out; no target showed this.
func TestAdbEnumData(t *testing.T) {
	a := decodeAdbSummary(t, adbSummaryFixture)
	assert.Equal(t, "EARLY", adbEnumData(string(a.AutonomousMaintenanceScheduleType)).Value)
	assert.Equal(t, "NOT_ENABLED", adbEnumData(string(a.OperationsInsightsStatus)).Value)
	assert.Equal(t, "ENABLED", adbEnumData(string(a.DatabaseManagementStatus)).Value)
	assert.Equal(t, "BACKUP_BASED", adbEnumData(string(a.LocalDisasterRecoveryType)).Value)

	bare := decodeAdbSummary(t, `{"id": "ocid1.autonomousdatabase.oc1.phx.exampleuniqueid"}`)
	assert.Nil(t, adbEnumData(string(bare.OperationsInsightsStatus)).Value)
	assert.Nil(t, adbEnumData(string(bare.DatabaseManagementStatus)).Value)
	assert.Nil(t, adbEnumData(string(bare.AutonomousMaintenanceScheduleType)).Value)
	assert.Nil(t, adbEnumData(string(bare.LocalDisasterRecoveryType)).Value)
}
