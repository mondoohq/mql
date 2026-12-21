// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: the API reference documents no backups for Caching or Valkey clusters and the Kafka limits page none for Kafka; backups, backupCount, and latestBackupAt answer for them without a request (the runtime answers 404 to any request), while MySQL still asks.
func TestDatabaseBackupsGatedByEngine(t *testing.T) {
	rt := statusRuntime(t, map[string]route{})
	for _, engine := range []string{"redis", "valkey", "kafka"} {
		db := dbWithEngine(rt, engine)
		got, err := db.backups()
		require.NoError(t, err, engine)
		assert.Equal(t, []any{}, got, engine)
		n, err := db.backupCount()
		require.NoError(t, err, engine)
		assert.Equal(t, int64(0), n, engine)
		latest, err := db.latestBackupAt()
		require.NoError(t, err, engine)
		assert.Nil(t, latest, engine)
	}
	_, err := dbWithEngine(rt, "mysql").backups()
	assert.Error(t, err)
}

// Synthetic: a refused backup listing carries the forbidden kind.
func TestDatabaseBackupsRefusalIsClassified(t *testing.T) {
	rt := statusRuntime(t, map[string]route{
		"/v2/databases/db1/backups": {403, `{"id":"forbidden","message":"You are not authorized to perform this operation"}`},
	})
	_, err := dbWithEngine(rt, "pg").backups()
	assert.True(t, errors.Is(err, llx.ErrForbidden), "%v", err)
}

func TestDatabaseFirewallRuleArgs(t *testing.T) {
	// Synthetic: a rule admitting one Kubernetes cluster, shaped like the
	// godo test fixtures; the live cluster had no trusted sources.
	raw := `{"uuid":"11111111-2222-4333-8444-555555555555","cluster_uuid":"db-1","type":"k8s","value":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee","created_at":"2026-11-02T10:00:00Z"}`
	var rule godo.DatabaseFirewallRule
	require.NoError(t, json.Unmarshal([]byte(raw), &rule))

	args, err := databaseFirewallRuleArgs("db-1", &rule)
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.database.firewallRule/db-1/11111111-2222-4333-8444-555555555555", args["__id"].Value)
	assert.Equal(t, "11111111-2222-4333-8444-555555555555", args["uuid"].Value)
	assert.Equal(t, "k8s", args["type"].Value)
	assert.Equal(t, "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", args["value"].Value)
	assertRawTime(t, "2026-11-02T10:00:00Z", args["createdAt"], "createdAt")

	// Synthetic: a rule written before the API reported creation times.
	rule.CreatedAt = time.Time{}
	args, err = databaseFirewallRuleArgs("db-1", &rule)
	require.NoError(t, err)
	assert.Nil(t, args["createdAt"].Value)

	_, err = databaseFirewallRuleArgs("db-1", &godo.DatabaseFirewallRule{Type: "ip_addr"})
	assert.Error(t, err, "a rule without a uuid has no stable key")
}

func TestDatabaseMaintenanceArgs(t *testing.T) {
	// Measured: managed PostgreSQL cluster, DigitalOcean API, 2026-12-10.
	raw := `{"day":"saturday","hour":"09:17:09","pending":false}`
	var mw godo.DatabaseMaintenanceWindow
	require.NoError(t, json.Unmarshal([]byte(raw), &mw))

	args, err := databaseMaintenanceArgs("db-1", &mw)
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.database.maintenanceSchedule/db-1", args["__id"].Value)
	assert.Equal(t, "saturday", args["day"].Value)
	assert.Equal(t, "09:17:09", args["hour"].Value)
	assert.Equal(t, false, args["pending"].Value)
	assert.Equal(t, []any{}, args["description"].Value)

	// Synthetic: pending updates with descriptions; no target showed this.
	raw = `{"pending":true,"description":["Update TimescaleDB to version 1.2.1"]}`
	mw = godo.DatabaseMaintenanceWindow{}
	require.NoError(t, json.Unmarshal([]byte(raw), &mw))
	args, err = databaseMaintenanceArgs("db-1", &mw)
	require.NoError(t, err)
	assert.Nil(t, args["day"].Value)
	assert.Nil(t, args["hour"].Value)
	assert.Equal(t, true, args["pending"].Value)
	assert.Equal(t, []any{"Update TimescaleDB to version 1.2.1"}, args["description"].Value)
}

func TestDatabaseEventArgs(t *testing.T) {
	// Measured: managed PostgreSQL cluster events, DigitalOcean API, 2026-12-10.
	raw := `{"id":"pe0000000001","cluster_name":"overview-test-db","event_type":"cluster_create","create_time":"2026-12-11T03:09:06Z"}`
	var e godo.DatabaseEvent
	require.NoError(t, json.Unmarshal([]byte(raw), &e))

	args, err := databaseEventArgs("db-1", &e)
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.database.event/db-1/pe0000000001", args["__id"].Value)
	assert.Equal(t, "pe0000000001", args["id"].Value)
	assert.Equal(t, "overview-test-db", args["serviceName"].Value)
	assert.Equal(t, "cluster_create", args["eventType"].Value)
	assertRawTime(t, "2026-12-11T03:09:06Z", args["createdAt"], "createdAt")

	// Synthetic: a time that does not parse reads null, not year 1.
	e.CreateTime = "yesterday"
	args, err = databaseEventArgs("db-1", &e)
	require.NoError(t, err)
	assert.Nil(t, args["createdAt"].Value)
}
