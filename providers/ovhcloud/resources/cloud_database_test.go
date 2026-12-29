// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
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

// databaseAccessRoutes adds the users and the advanced configuration of the
// PostgreSQL service, and a Valkey, an OpenSearch, an M3DB and a Kafka
// MirrorMaker service.
// Synthetic: from the OpenAPI description of the v1 API (cloud.json: the
// cloud.project.database.service.User, service.UserWithRoles, redis.User,
// opensearch.User and m3db.User models); no target showed this.
func databaseAccessRoutes() map[string]apiRoute {
	r := databaseRoutes()
	p := "/cloud/project/" + testProject + "/database"
	service := func(id, engine string) {
		r[p+"/service/"+id] = ok(`{"id":"` + id + `","engine":"` + engine + `","status":"READY","createdAt":"2024-03-01T00:00:00Z"}`)
	}
	r[p+"/service"] = ok(`["db-pg","db-mongo","db-valkey","db-os","db-m3","db-mm"]`)
	service("db-valkey", "valkey")
	service("db-os", "opensearch")
	service("db-m3", "m3db")
	service("db-mm", "kafkaMirrorMaker")

	r[p+"/postgresql/db-pg/user"] = ok(`["u-admin","u-app","u-gone"]`)
	r[p+"/postgresql/db-pg/user/u-admin"] = ok(`{"id":"u-admin","username":"avnadmin","status":"READY",
		"createdAt":"2024-01-01T00:00:00Z","roles":["replication"]}`)
	r[p+"/postgresql/db-pg/user/u-app"] = ok(`{"id":"u-app","username":"orders","status":"PENDING",
		"createdAt":"2024-01-02T00:00:00Z","roles":[]}`)
	r[p+"/postgresql/db-pg/advancedConfiguration"] = ok(`{"log_min_duration_statement":"1000","pg_stat_statements.track":"all"}`)

	r[p+"/mongodb/db-mongo/user"] = ok(`["u-root"]`)
	r[p+"/mongodb/db-mongo/user/u-root"] = ok(`{"id":"u-root","username":"admin@admin","status":"READY",
		"createdAt":"2024-02-01T00:00:00Z","roles":["readWriteAnyDatabase@admin","userAdminAnyDatabase@admin"]}`)

	r[p+"/valkey/db-valkey/user"] = ok(`["u-all"]`)
	r[p+"/valkey/db-valkey/user/u-all"] = ok(`{"id":"u-all","username":"default","status":"READY",
		"createdAt":"2024-03-01T00:00:00Z","categories":["+@all"],"commands":["-flushall"],"keys":["*"],"channels":["*"]}`)
	r[p+"/valkey/db-valkey/advancedConfiguration"] = ok(`{}`)

	r[p+"/opensearch/db-os/user"] = ok(`["u-logs"]`)
	r[p+"/opensearch/db-os/user/u-logs"] = ok(`{"id":"u-logs","username":"shipper","status":"READY",
		"createdAt":"2024-03-01T00:00:00Z","acls":[{"pattern":"logs-*","permission":"write"}]}`)

	r[p+"/m3db/db-m3/user"] = ok(`["u-m3"]`)
	r[p+"/m3db/db-m3/user/u-m3"] = ok(`{"id":"u-m3","username":"metrics","status":"READY",
		"createdAt":null,"group":"writers"}`)
	return r
}

// databaseByID returns the service with the given id from the project.
func databaseByID(t *testing.T, runtime *plugin.Runtime, id string) *mqlOvhcloudCloudProjectDatabase {
	t.Helper()
	dbs := newProject(t, runtime).GetDatabases()
	require.NoError(t, dbs.Error)
	for _, d := range dbs.Data {
		if db := d.(*mqlOvhcloudCloudProjectDatabase); db.Id.Data == id {
			return db
		}
	}
	require.FailNow(t, "no database service "+id)
	return nil
}

func databaseUsers(t *testing.T, db *mqlOvhcloudCloudProjectDatabase) []*mqlOvhcloudCloudProjectDatabaseUser {
	t.Helper()
	users := db.GetUsers()
	require.NoError(t, users.Error)
	res := make([]*mqlOvhcloudCloudProjectDatabaseUser, 0, len(users.Data))
	for _, u := range users.Data {
		res = append(res, u.(*mqlOvhcloudCloudProjectDatabaseUser))
	}
	return res
}

func TestDatabaseUsers(t *testing.T) {
	runtime, api := newTestRuntime(t, databaseAccessRoutes())
	p := "/cloud/project/" + testProject + "/database"

	// Synthetic: a role-based engine; `u-gone` is listed but answers 404, as
	// a user deleted between the two reads would.
	pg := databaseUsers(t, databaseByID(t, runtime, "db-pg"))
	require.Len(t, pg, 2)
	assert.Equal(t, "u-admin", pg[0].Id.Data)
	assert.Equal(t, "avnadmin", pg[0].Username.Data)
	assert.Equal(t, "READY", pg[0].Status.Data)
	require.NotNil(t, pg[0].CreatedAt.Data)
	assert.Equal(t, 2024, pg[0].CreatedAt.Data.Year())
	assert.Equal(t, []any{"replication"}, pg[0].Roles.Data)
	assert.True(t, pg[0].Group.IsNull(), "group is null on an engine that has none")
	assert.Empty(t, pg[0].AclCategories.Data)
	assert.Empty(t, pg[0].IndexAcls.Data)
	assert.Equal(t, "PENDING", pg[1].Status.Data)
	assert.Empty(t, pg[1].Roles.Data)

	// Synthetic: the same user id under two services must not share a cache
	// entry, so the ids carry the service.
	mongo := databaseUsers(t, databaseByID(t, runtime, "db-mongo"))
	require.Len(t, mongo, 1)
	assert.Equal(t, []any{"readWriteAnyDatabase@admin", "userAdminAnyDatabase@admin"}, mongo[0].Roles.Data)
	assert.NotEqual(t, pg[0].MqlID(), mongo[0].MqlID())

	// Synthetic: Valkey reads the redis.User model from its own route.
	valkey := databaseUsers(t, databaseByID(t, runtime, "db-valkey"))
	require.Len(t, valkey, 1)
	assert.Equal(t, []any{"+@all"}, valkey[0].AclCategories.Data)
	assert.Equal(t, []any{"-flushall"}, valkey[0].AclCommands.Data)
	assert.Equal(t, []any{"*"}, valkey[0].AclKeys.Data)
	assert.Equal(t, []any{"*"}, valkey[0].AclChannels.Data)
	assert.Empty(t, valkey[0].Roles.Data)

	// Synthetic: OpenSearch index rules.
	os := databaseUsers(t, databaseByID(t, runtime, "db-os"))
	require.Len(t, os, 1)
	assert.Equal(t, []any{map[string]any{"pattern": "logs-*", "permission": "write"}}, os[0].IndexAcls.Data)

	// Synthetic: M3DB group, and a null creation time.
	m3 := databaseUsers(t, databaseByID(t, runtime, "db-m3"))
	require.Len(t, m3, 1)
	assert.Equal(t, "writers", m3[0].Group.Data)
	assert.Nil(t, m3[0].CreatedAt.Data)

	// Synthetic: an engine without a user route is not asked.
	assert.Empty(t, databaseUsers(t, databaseByID(t, runtime, "db-mm")))
	assert.Equal(t, 0, api.hitCount(p+"/kafkaMirrorMaker/db-mm/user"))
}

func TestDatabaseUsersRefused(t *testing.T) {
	// Synthetic: a consumer key without the user route answers 403 (me.json
	// error model); the field must fail, not read as "no users".
	routes := databaseAccessRoutes()
	routes["/cloud/project/"+testProject+"/database/postgresql/db-pg/user"] = status(403, `{"class":"Client::Forbidden","message":"This call has not been granted"}`)
	runtime, _ := newTestRuntime(t, routes)
	users := databaseByID(t, runtime, "db-pg").GetUsers()
	require.Error(t, users.Error)
	assert.True(t, errors.Is(users.Error, llx.ErrForbidden))
	var lerr *llx.Error
	require.True(t, errors.As(users.Error, &lerr))
	assert.Equal(t, []string{"publicCloudProject:apiovh:database/postgresql/user/get"}, lerr.Permissions)

	// Synthetic: one refused user fails the list, it does not shorten it.
	routes = databaseAccessRoutes()
	routes["/cloud/project/"+testProject+"/database/postgresql/db-pg/user/u-app"] = status(403, `{"class":"Client::Forbidden","message":"This call has not been granted"}`)
	runtime, _ = newTestRuntime(t, routes)
	users = databaseByID(t, runtime, "db-pg").GetUsers()
	require.Error(t, users.Error)
	assert.True(t, errors.Is(users.Error, llx.ErrForbidden))
}

func TestDatabaseAdvancedConfiguration(t *testing.T) {
	runtime, api := newTestRuntime(t, databaseAccessRoutes())
	p := "/cloud/project/" + testProject + "/database"

	// Synthetic: PostgreSQL settings come back as strings whatever their type.
	conf := databaseByID(t, runtime, "db-pg").GetAdvancedConfiguration()
	require.NoError(t, conf.Error)
	assert.Equal(t, map[string]any{"log_min_duration_statement": "1000", "pg_stat_statements.track": "all"}, conf.Data)

	// Synthetic: a service with every setting at its default.
	conf = databaseByID(t, runtime, "db-valkey").GetAdvancedConfiguration()
	require.NoError(t, conf.Error)
	assert.Empty(t, conf.Data)

	// Synthetic: MongoDB has no advanced configuration route and is not asked.
	conf = databaseByID(t, runtime, "db-mongo").GetAdvancedConfiguration()
	require.NoError(t, conf.Error)
	assert.Empty(t, conf.Data)
	assert.Equal(t, 0, api.hitCount(p+"/mongodb/db-mongo/advancedConfiguration"))

	// Synthetic: a route the fake API does not know answers 404, which reads
	// as no settings.
	conf = databaseByID(t, runtime, "db-os").GetAdvancedConfiguration()
	require.NoError(t, conf.Error)
	assert.Empty(t, conf.Data)
	assert.Equal(t, 1, api.hitCount(p+"/opensearch/db-os/advancedConfiguration"))

	// Synthetic: a refusal is an error, not an empty map.
	routes := databaseAccessRoutes()
	routes[p+"/postgresql/db-pg/advancedConfiguration"] = status(403, `{"class":"Client::Forbidden","message":"This call has not been granted"}`)
	runtime, _ = newTestRuntime(t, routes)
	conf = databaseByID(t, runtime, "db-pg").GetAdvancedConfiguration()
	require.Error(t, conf.Error)
	assert.True(t, errors.Is(conf.Error, llx.ErrForbidden))
}
