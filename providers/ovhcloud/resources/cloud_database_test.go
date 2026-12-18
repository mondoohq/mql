// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// databaseRoutes adds two services to cloudRoutes: a public PostgreSQL open
// to any address and a private MongoDB on the private network.
// Synthetic: from https://eu.api.ovh.com/1.0/cloud.json
// (cloud.project.database.Service); no target showed this.
func databaseRoutes() map[string]apiRoute {
	r := cloudRoutes()
	d := "/cloud/project/" + testProject + "/database/service"
	r[d] = ok(`["db-pg","db-mongo"]`)
	r[d+"/db-pg"] = ok(`{"id":"db-pg","engine":"postgresql","description":"orders","status":"READY","plan":"essential",
		"flavor":"db1-4","version":"16","category":"operational","networkType":"public","networkId":null,"subnetId":null,
		"ipRestrictions":[{"ip":"0.0.0.0/0","description":"anywhere","status":"READY"}],
		"backupTime":"02:00:00","backups":{"time":"03:00:00","regions":["GRA"],"retentionDays":2,"pitr":"2024-06-01T00:00:00Z"},
		"deletionProtection":false,"maintenanceTime":"04:00:00",
		"nodes":[{"id":"n1","name":"postgresql-1","flavor":"db1-4","region":"GRA","role":null,"status":"READY","port":20184,"createdAt":"2024-01-01T00:00:00Z"}],
		"endpoints":[{"component":"postgresql","domain":"postgresql-1.database.cloud.ovh.net","port":20184,"scheme":"postgresql",
			"ssl":true,"sslMode":"require","uri":"postgresql://avnadmin@postgresql-1.database.cloud.ovh.net:20184/defaultdb","path":"/defaultdb"}],
		"createdAt":"2024-01-01T00:00:00Z"}`)
	r[d+"/db-mongo"] = ok(`{"id":"db-mongo","engine":"mongodb","description":"sessions","status":"READY","plan":"business",
		"flavor":"db2-7","version":"7.0","category":"document","networkType":"private","networkId":"net-os-gra11","subnetId":"sub-1",
		"ipRestrictions":[{"ip":"10.0.0.0/16","description":"vrack","status":"READY"}],
		"backupTime":"01:00:00","backups":null,"deletionProtection":null,"maintenanceTime":"05:00:00",
		"nodes":[],"endpoints":[],"createdAt":"2024-02-01T00:00:00Z"}`)
	return r
}

func TestDatabases(t *testing.T) {
	runtime, _ := newTestRuntime(t, databaseRoutes())
	dbs := newProject(t, runtime).GetDatabases()
	require.NoError(t, dbs.Error)
	require.Len(t, dbs.Data, 2)

	pg := dbs.Data[0].(*mqlOvhcloudCloudProjectDatabase)
	assert.Equal(t, "postgresql", pg.Engine.Data)
	assert.Equal(t, "public", pg.NetworkType.Data)
	anyIP := pg.GetAllowsAnyIp()
	require.NoError(t, anyIP.Error)
	assert.True(t, anyIP.Data)
	assert.Equal(t, "03:00:00", pg.BackupTime.Data, "backups.time wins over the deprecated backupTime")
	assert.Equal(t, int64(2), pg.BackupRetentionDays.Data)
	assert.Equal(t, []any{"GRA"}, pg.BackupRegions.Data)
	require.NotNil(t, pg.PointInTimeRecoveryAt.Data)
	assert.False(t, pg.DeletionProtection.Data)
	assert.False(t, pg.DeletionProtection.IsNull())
	require.Len(t, pg.Endpoints.Data, 1)
	ep := pg.Endpoints.Data[0].(map[string]any)
	assert.Equal(t, true, ep["ssl"])
	assert.Equal(t, "require", ep["sslMode"])
	assert.NotContains(t, ep, "uri", "connection URIs can carry a username")
	net := pg.GetPrivateNetwork()
	require.NoError(t, net.Error)
	assert.True(t, pg.PrivateNetwork.IsNull())

	mongo := dbs.Data[1].(*mqlOvhcloudCloudProjectDatabase)
	anyIP = mongo.GetAllowsAnyIp()
	require.NoError(t, anyIP.Error)
	assert.False(t, anyIP.Data)
	assert.Equal(t, "01:00:00", mongo.BackupTime.Data)
	assert.True(t, mongo.BackupRetentionDays.IsNull())
	assert.True(t, mongo.DeletionProtection.IsNull())
	net = mongo.GetPrivateNetwork()
	require.NoError(t, net.Error)
	require.NotNil(t, net.Data)
	assert.Equal(t, int64(10), net.Data.VlanId.Data)
}
