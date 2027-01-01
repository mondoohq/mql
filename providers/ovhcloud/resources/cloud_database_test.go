// Copyright Mondoo, Inc. 2024, 2027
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

const forbiddenBody = `{"class":"Client::Forbidden","message":"This call has not been granted"}`

// databaseKafkaRoutes adds two Kafka services with their users, topic access
// rules and schema registry access rules, and the engine routes of the first
// Kafka service and of the OpenSearch service.
// Synthetic: from the OpenAPI description of the v1 API (cloud.json: the
// cloud.project.database.kafka.Service, kafka.TopicAcl, kafka.SchemaRegistryAcl
// and opensearch.Service models); no target showed this. The schema gives no
// values for `permission`, `topic` and `resource`, so those here are made up.
func databaseKafkaRoutes() map[string]apiRoute {
	r := databaseAccessRoutes()
	p := "/cloud/project/" + testProject + "/database"
	r[p+"/service"] = ok(`["db-pg","db-mongo","db-valkey","db-os","db-m3","db-mm","db-kafka","db-kafka-2"]`)
	r[p+"/service/db-kafka"] = ok(`{"id":"db-kafka","engine":"kafka","status":"READY","createdAt":"2024-04-01T00:00:00Z"}`)
	r[p+"/service/db-kafka-2"] = ok(`{"id":"db-kafka-2","engine":"kafka","status":"READY","createdAt":"2024-04-02T00:00:00Z"}`)

	r[p+"/kafka/db-kafka"] = ok(`{"id":"db-kafka","engine":"kafka","status":"READY","restApi":true,"schemaRegistry":false}`)
	r[p+"/kafka/db-kafka-2"] = ok(`{"id":"db-kafka-2","engine":"kafka","status":"READY","schemaRegistry":true}`)
	r[p+"/opensearch/db-os"] = ok(`{"id":"db-os","engine":"opensearch","status":"READY","aclsEnabled":true}`)

	r[p+"/kafka/db-kafka/user"] = ok(`["u-producer","u-consumer"]`)
	r[p+"/kafka/db-kafka/user/u-producer"] = ok(`{"id":"u-producer","username":"producer","status":"READY","createdAt":"2024-04-01T00:00:00Z"}`)
	r[p+"/kafka/db-kafka/user/u-consumer"] = ok(`{"id":"u-consumer","username":"consumer","status":"READY","createdAt":"2024-04-01T00:00:00Z"}`)
	r[p+"/kafka/db-kafka-2/user"] = ok(`[]`)

	r[p+"/kafka/db-kafka/topicAcl"] = ok(`["acl-1","acl-2","acl-3","acl-gone"]`)
	r[p+"/kafka/db-kafka/topicAcl/acl-1"] = ok(`{"id":"acl-1","topic":"orders","permission":"write","username":"producer"}`)
	r[p+"/kafka/db-kafka/topicAcl/acl-2"] = ok(`{"id":"acl-2","topic":"orders","permission":"read","username":"consumer"}`)
	r[p+"/kafka/db-kafka/topicAcl/acl-3"] = ok(`{"id":"acl-3","topic":"audit","permission":"read","username":"former-user"}`)
	r[p+"/kafka/db-kafka-2/topicAcl"] = ok(`["acl-1"]`)
	r[p+"/kafka/db-kafka-2/topicAcl/acl-1"] = ok(`{"id":"acl-1","topic":"metrics","permission":"admin","username":"producer"}`)

	r[p+"/kafka/db-kafka/schemaRegistryAcl"] = ok(`["sr-1","sr-2"]`)
	r[p+"/kafka/db-kafka/schemaRegistryAcl/sr-1"] = ok(`{"id":"sr-1","resource":"Subject:orders-value","permission":"schema_registry_read","username":"consumer"}`)
	r[p+"/kafka/db-kafka/schemaRegistryAcl/sr-2"] = ok(`{"id":"sr-2","resource":"Config:","permission":"schema_registry_write","username":""}`)
	r[p+"/kafka/db-kafka-2/schemaRegistryAcl"] = ok(`[]`)
	return r
}

func TestDatabaseEngineSettings(t *testing.T) {
	runtime, api := newTestRuntime(t, databaseKafkaRoutes())
	p := "/cloud/project/" + testProject + "/database"

	// Synthetic: a Kafka service; an explicit false is false, not null, and
	// the two Kafka fields share one read of the engine route.
	kafka := databaseByID(t, runtime, "db-kafka")
	rest := kafka.GetRestApiEnabled()
	require.NoError(t, rest.Error)
	assert.True(t, rest.Data)
	assert.False(t, rest.IsNull())
	registry := kafka.GetSchemaRegistryEnabled()
	require.NoError(t, registry.Error)
	assert.False(t, registry.Data)
	assert.False(t, registry.IsNull())
	assert.Equal(t, 1, api.hitCount(p+"/kafka/db-kafka"))
	acls := kafka.GetAclsEnabled()
	require.NoError(t, acls.Error)
	assert.True(t, acls.IsNull(), "aclsEnabled is an OpenSearch field")

	// Synthetic: an answer that leaves `restApi` out reads as null, not false.
	kafka2 := databaseByID(t, runtime, "db-kafka-2")
	rest = kafka2.GetRestApiEnabled()
	require.NoError(t, rest.Error)
	assert.True(t, rest.IsNull())
	registry = kafka2.GetSchemaRegistryEnabled()
	require.NoError(t, registry.Error)
	assert.True(t, registry.Data)

	// Synthetic: an OpenSearch service.
	search := databaseByID(t, runtime, "db-os")
	acls = search.GetAclsEnabled()
	require.NoError(t, acls.Error)
	assert.True(t, acls.Data)
	assert.False(t, acls.IsNull())
	rest = search.GetRestApiEnabled()
	require.NoError(t, rest.Error)
	assert.True(t, rest.IsNull(), "restApiEnabled is a Kafka field")

	// Synthetic: an engine with none of these settings is null and not asked.
	pg := databaseByID(t, runtime, "db-pg")
	for _, v := range []*plugin.TValue[bool]{pg.GetRestApiEnabled(), pg.GetSchemaRegistryEnabled(), pg.GetAclsEnabled()} {
		require.NoError(t, v.Error)
		assert.True(t, v.IsNull())
	}
	assert.Equal(t, 0, api.hitCount(p+"/postgresql/db-pg"))
}

func TestDatabaseEngineSettingsRefused(t *testing.T) {
	// Synthetic: a 403 on the engine route (me.json error model); the field
	// fails with the IAM action, it does not read as null or false.
	routes := databaseKafkaRoutes()
	p := "/cloud/project/" + testProject + "/database"
	routes[p+"/kafka/db-kafka"] = status(403, forbiddenBody)
	routes[p+"/opensearch/db-os"] = status(403, forbiddenBody)
	runtime, _ := newTestRuntime(t, routes)

	rest := databaseByID(t, runtime, "db-kafka").GetRestApiEnabled()
	require.ErrorIs(t, rest.Error, llx.ErrForbidden)
	var lerr *llx.Error
	require.True(t, errors.As(rest.Error, &lerr))
	assert.Equal(t, []string{"publicCloudProject:apiovh:database/kafka/get"}, lerr.Permissions)

	acls := databaseByID(t, runtime, "db-os").GetAclsEnabled()
	require.ErrorIs(t, acls.Error, llx.ErrForbidden)
	require.True(t, errors.As(acls.Error, &lerr))
	assert.Equal(t, []string{"publicCloudProject:apiovh:database/opensearch/get"}, lerr.Permissions)
}

func topicAcls(t *testing.T, list *plugin.TValue[[]any]) []*mqlOvhcloudCloudProjectDatabaseTopicAcl {
	t.Helper()
	require.NoError(t, list.Error)
	res := make([]*mqlOvhcloudCloudProjectDatabaseTopicAcl, 0, len(list.Data))
	for _, x := range list.Data {
		res = append(res, x.(*mqlOvhcloudCloudProjectDatabaseTopicAcl))
	}
	return res
}

func schemaRegistryAcls(t *testing.T, list *plugin.TValue[[]any]) []*mqlOvhcloudCloudProjectDatabaseSchemaRegistryAcl {
	t.Helper()
	require.NoError(t, list.Error)
	res := make([]*mqlOvhcloudCloudProjectDatabaseSchemaRegistryAcl, 0, len(list.Data))
	for _, x := range list.Data {
		res = append(res, x.(*mqlOvhcloudCloudProjectDatabaseSchemaRegistryAcl))
	}
	return res
}

func TestDatabaseTopicAcls(t *testing.T) {
	runtime, api := newTestRuntime(t, databaseKafkaRoutes())
	p := "/cloud/project/" + testProject + "/database"
	kafka := databaseByID(t, runtime, "db-kafka")

	// Synthetic: three rules; `acl-gone` is listed but answers 404, as a rule
	// deleted between the two reads would.
	acls := topicAcls(t, kafka.GetTopicAcls())
	require.Len(t, acls, 3)
	assert.Equal(t, "acl-1", acls[0].Id.Data)
	assert.Equal(t, "orders", acls[0].Topic.Data)
	assert.Equal(t, "write", acls[0].Permission.Data)
	assert.Equal(t, "producer", acls[0].Username.Data)
	assert.Equal(t, "read", acls[1].Permission.Data)
	assert.Equal(t, "audit", acls[2].Topic.Data)

	// Synthetic: the rule resolves its user by name from the user list of
	// the service, read once for all rules.
	user := acls[0].GetUser()
	require.NoError(t, user.Error)
	require.NotNil(t, user.Data)
	assert.Equal(t, "u-producer", user.Data.Id.Data)
	user = acls[1].GetUser()
	require.NoError(t, user.Error)
	require.NotNil(t, user.Data)
	assert.Equal(t, "u-consumer", user.Data.Id.Data)
	assert.Equal(t, 1, api.hitCount(p+"/kafka/db-kafka/user"))

	// Synthetic: a rule that names no user of the service has a null user.
	user = acls[2].GetUser()
	require.NoError(t, user.Error)
	assert.Nil(t, user.Data)
	assert.True(t, acls[2].User.IsNull())

	// Synthetic: the rules of a user are those that carry its name, taken
	// from the list of the service without another read.
	users := databaseUsers(t, kafka)
	require.Len(t, users, 2)
	ofProducer := topicAcls(t, users[0].GetTopicAcls())
	require.Len(t, ofProducer, 1)
	assert.Equal(t, "acl-1", ofProducer[0].Id.Data)
	ofConsumer := topicAcls(t, users[1].GetTopicAcls())
	require.Len(t, ofConsumer, 1)
	assert.Equal(t, "acl-2", ofConsumer[0].Id.Data)
	assert.Equal(t, 1, api.hitCount(p+"/kafka/db-kafka/topicAcl"))

	// Synthetic: the same rule id under two services must not share a cache
	// entry, so the ids carry the service.
	other := topicAcls(t, databaseByID(t, runtime, "db-kafka-2").GetTopicAcls())
	require.Len(t, other, 1)
	assert.Equal(t, "metrics", other[0].Topic.Data)
	assert.NotEqual(t, acls[0].MqlID(), other[0].MqlID())
	// Synthetic: the second service has no user named `producer`.
	user = other[0].GetUser()
	require.NoError(t, user.Error)
	assert.True(t, other[0].User.IsNull())

	// Synthetic: an engine other than Kafka has no rules and is not asked,
	// for the service and for its users.
	pg := databaseByID(t, runtime, "db-pg")
	assert.Empty(t, topicAcls(t, pg.GetTopicAcls()))
	assert.Empty(t, topicAcls(t, databaseUsers(t, pg)[0].GetTopicAcls()))
	assert.Equal(t, 0, api.hitCount(p+"/postgresql/db-pg/topicAcl"))
}

func TestDatabaseSchemaRegistryAcls(t *testing.T) {
	runtime, api := newTestRuntime(t, databaseKafkaRoutes())
	p := "/cloud/project/" + testProject + "/database"
	kafka := databaseByID(t, runtime, "db-kafka")

	// Synthetic: two rules, the second with an empty user name.
	acls := schemaRegistryAcls(t, kafka.GetSchemaRegistryAcls())
	require.Len(t, acls, 2)
	assert.Equal(t, "sr-1", acls[0].Id.Data)
	assert.Equal(t, "Subject:orders-value", acls[0].Resource.Data)
	assert.Equal(t, "schema_registry_read", acls[0].Permission.Data)
	assert.Equal(t, "consumer", acls[0].Username.Data)

	// Synthetic: an empty user name names no user, and the user list is not
	// read to find that out.
	user := acls[1].GetUser()
	require.NoError(t, user.Error)
	assert.True(t, acls[1].User.IsNull())
	assert.Equal(t, 0, api.hitCount(p+"/kafka/db-kafka/user"))

	user = acls[0].GetUser()
	require.NoError(t, user.Error)
	require.NotNil(t, user.Data)
	assert.Equal(t, "u-consumer", user.Data.Id.Data)

	// Synthetic: the reverse edge; the producer holds no schema registry rule,
	// and the rule without a user name belongs to nobody.
	users := databaseUsers(t, kafka)
	require.Len(t, users, 2)
	assert.Empty(t, schemaRegistryAcls(t, users[0].GetSchemaRegistryAcls()))
	ofConsumer := schemaRegistryAcls(t, users[1].GetSchemaRegistryAcls())
	require.Len(t, ofConsumer, 1)
	assert.Equal(t, "sr-1", ofConsumer[0].Id.Data)
	assert.Equal(t, 1, api.hitCount(p+"/kafka/db-kafka/schemaRegistryAcl"))

	// Synthetic: a Kafka service without rules.
	assert.Empty(t, schemaRegistryAcls(t, databaseByID(t, runtime, "db-kafka-2").GetSchemaRegistryAcls()))

	// Synthetic: an engine other than Kafka is not asked.
	assert.Empty(t, schemaRegistryAcls(t, databaseByID(t, runtime, "db-os").GetSchemaRegistryAcls()))
	assert.Equal(t, 0, api.hitCount(p+"/opensearch/db-os/schemaRegistryAcl"))
}

func TestAclsNaming(t *testing.T) {
	name := func(x any) string { return x.(string) }
	rules := &plugin.TValue[[]any]{Data: []any{"producer", "", "consumer", "producer"}, State: plugin.StateIsSet}

	// Synthetic: only exact matches, in list order.
	got, err := aclsNaming(rules, "producer", name)
	require.NoError(t, err)
	assert.Equal(t, []any{"producer", "producer"}, got)

	// Synthetic: an empty user name does not match rules without a user name.
	got, err = aclsNaming(rules, "", name)
	require.NoError(t, err)
	assert.Empty(t, got)

	// Synthetic: a failed rule list fails the lookup.
	_, err = aclsNaming(&plugin.TValue[[]any]{Error: errors.New("refused")}, "producer", name)
	require.Error(t, err)
}

func TestDatabaseKafkaAclsRefused(t *testing.T) {
	p := "/cloud/project/" + testProject + "/database"

	// Synthetic: a 403 on the rule list fails the field with the IAM action,
	// for the service and for a user that reads the same list.
	routes := databaseKafkaRoutes()
	routes[p+"/kafka/db-kafka/topicAcl"] = status(403, forbiddenBody)
	routes[p+"/kafka/db-kafka/schemaRegistryAcl"] = status(403, forbiddenBody)
	runtime, _ := newTestRuntime(t, routes)
	kafka := databaseByID(t, runtime, "db-kafka")
	topic := kafka.GetTopicAcls()
	require.ErrorIs(t, topic.Error, llx.ErrForbidden)
	var lerr *llx.Error
	require.True(t, errors.As(topic.Error, &lerr))
	assert.Equal(t, []string{"publicCloudProject:apiovh:database/kafka/topicAcl/get"}, lerr.Permissions)
	registry := kafka.GetSchemaRegistryAcls()
	require.ErrorIs(t, registry.Error, llx.ErrForbidden)
	require.True(t, errors.As(registry.Error, &lerr))
	assert.Equal(t, []string{"publicCloudProject:apiovh:database/kafka/schemaRegistryAcl/get"}, lerr.Permissions)
	users := databaseUsers(t, kafka)
	require.ErrorIs(t, users[0].GetTopicAcls().Error, llx.ErrForbidden)
	require.ErrorIs(t, users[0].GetSchemaRegistryAcls().Error, llx.ErrForbidden)

	// Synthetic: one refused rule fails the list, it does not shorten it.
	routes = databaseKafkaRoutes()
	routes[p+"/kafka/db-kafka/topicAcl/acl-2"] = status(403, forbiddenBody)
	runtime, _ = newTestRuntime(t, routes)
	topic = databaseByID(t, runtime, "db-kafka").GetTopicAcls()
	require.ErrorIs(t, topic.Error, llx.ErrForbidden)

	// Synthetic: a refused user list fails the user of a rule, it does not
	// read as "no such user".
	routes = databaseKafkaRoutes()
	routes[p+"/kafka/db-kafka/user"] = status(403, forbiddenBody)
	runtime, _ = newTestRuntime(t, routes)
	acls := topicAcls(t, databaseByID(t, runtime, "db-kafka").GetTopicAcls())
	user := acls[0].GetUser()
	require.ErrorIs(t, user.Error, llx.ErrForbidden)
}

// databasePoolRoutes adds the databases and the connection pools of the
// PostgreSQL service, a second PostgreSQL service that reuses a pool id, and
// a MySQL service with one database.
// Synthetic: from the API schema shipped with ovhcloud-cli v0.17.2 (cloud.json:
// the cloud.project.database.postgresql.ConnectionPool and
// cloud.project.database.service.Database models); no target showed this. The
// schema gives the values of `mode` and `sslMode`; names, ports and ids here
// are made up.
func databasePoolRoutes() map[string]apiRoute {
	r := databaseAccessRoutes()
	p := "/cloud/project/" + testProject + "/database"
	r[p+"/service"] = ok(`["db-pg","db-mongo","db-valkey","db-os","db-m3","db-mm","db-pg-2","db-mysql"]`)
	r[p+"/service/db-pg-2"] = ok(`{"id":"db-pg-2","engine":"postgresql","status":"READY","createdAt":"2024-03-01T00:00:00Z"}`)
	r[p+"/service/db-mysql"] = ok(`{"id":"db-mysql","engine":"mysql","status":"READY","createdAt":"2024-03-01T00:00:00Z"}`)

	r[p+"/postgresql/db-pg/database"] = ok(`["ldb-default","ldb-orders","ldb-bare","ldb-gone"]`)
	r[p+"/postgresql/db-pg/database/ldb-default"] = ok(`{"id":"ldb-default","name":"defaultdb","default":true}`)
	r[p+"/postgresql/db-pg/database/ldb-orders"] = ok(`{"id":"ldb-orders","name":"orders","default":false}`)
	r[p+"/postgresql/db-pg/database/ldb-bare"] = ok(`{"name":"bare"}`)

	r[p+"/postgresql/db-pg/connectionPool"] = ok(`["pool-1","pool-2","pool-3","pool-gone"]`)
	r[p+"/postgresql/db-pg/connectionPool/pool-1"] = ok(`{"id":"pool-1","name":"orders-pool","mode":"transaction","port":20185,
		"size":10,"sslMode":"require","databaseId":"ldb-orders","userId":"u-app",
		"uri":"postgres://postgresql-1.database.example:20185/orders-pool"}`)
	r[p+"/postgresql/db-pg/connectionPool/pool-2"] = ok(`{"id":"pool-2","name":"default-pool","mode":"session","port":20186,
		"size":5,"sslMode":null,"databaseId":"ldb-default","userId":null}`)
	r[p+"/postgresql/db-pg/connectionPool/pool-3"] = ok(`{"name":"stale-pool","mode":"statement",
		"databaseId":"ldb-missing","userId":"u-missing"}`)

	r[p+"/postgresql/db-pg-2/database"] = ok(`[]`)
	r[p+"/postgresql/db-pg-2/connectionPool"] = ok(`["pool-1"]`)
	r[p+"/postgresql/db-pg-2/connectionPool/pool-1"] = ok(`{"id":"pool-1","name":"other-pool","mode":"session","port":20190,
		"sslMode":"require","databaseId":"ldb-orders","userId":""}`)

	r[p+"/mysql/db-mysql/database"] = ok(`["ldb-shop"]`)
	r[p+"/mysql/db-mysql/database/ldb-shop"] = ok(`{"id":"ldb-shop","name":"shop","default":false}`)
	return r
}

func connectionPools(t *testing.T, list *plugin.TValue[[]any]) []*mqlOvhcloudCloudProjectDatabaseConnectionPool {
	t.Helper()
	require.NoError(t, list.Error)
	res := make([]*mqlOvhcloudCloudProjectDatabaseConnectionPool, 0, len(list.Data))
	for _, x := range list.Data {
		res = append(res, x.(*mqlOvhcloudCloudProjectDatabaseConnectionPool))
	}
	return res
}

func logicalDatabases(t *testing.T, list *plugin.TValue[[]any]) []*mqlOvhcloudCloudProjectDatabaseLogicalDatabase {
	t.Helper()
	require.NoError(t, list.Error)
	res := make([]*mqlOvhcloudCloudProjectDatabaseLogicalDatabase, 0, len(list.Data))
	for _, x := range list.Data {
		res = append(res, x.(*mqlOvhcloudCloudProjectDatabaseLogicalDatabase))
	}
	return res
}

func TestDatabaseConnectionPools(t *testing.T) {
	runtime, api := newTestRuntime(t, databasePoolRoutes())
	p := "/cloud/project/" + testProject + "/database"
	pg := databaseByID(t, runtime, "db-pg")

	// Synthetic: three pools; `pool-gone` is listed but answers 404, as a
	// pool deleted between the two reads would.
	pools := connectionPools(t, pg.GetConnectionPools())
	require.Len(t, pools, 3)
	assert.Equal(t, "pool-1", pools[0].Id.Data)
	assert.Equal(t, "orders-pool", pools[0].Name.Data)
	assert.Equal(t, "transaction", pools[0].Mode.Data)
	assert.Equal(t, int64(20185), pools[0].Port.Data)
	assert.Equal(t, "require", pools[0].SslMode.Data)
	assert.False(t, pools[0].AllowsAllUsers.Data)

	// Synthetic: a pool with a null user and a null SSL mode. It allows all
	// users, its user is null without a read of the user list, and its SSL
	// mode is null, not an empty string.
	assert.Equal(t, "session", pools[1].Mode.Data)
	assert.True(t, pools[1].SslMode.IsNull())
	assert.True(t, pools[1].AllowsAllUsers.Data)
	user := pools[1].GetUser()
	require.NoError(t, user.Error)
	assert.True(t, pools[1].User.IsNull())
	assert.Equal(t, 0, api.hitCount(p+"/postgresql/db-pg/user"))

	// Synthetic: the pool resolves its user and its database by identifier
	// from the lists of the service, each read once for all pools.
	user = pools[0].GetUser()
	require.NoError(t, user.Error)
	require.NotNil(t, user.Data)
	assert.Equal(t, "orders", user.Data.Username.Data)
	db := pools[0].GetDatabase()
	require.NoError(t, db.Error)
	require.NotNil(t, db.Data)
	assert.Equal(t, "orders", db.Data.Name.Data)
	db = pools[1].GetDatabase()
	require.NoError(t, db.Error)
	require.NotNil(t, db.Data)
	assert.Equal(t, "defaultdb", db.Data.Name.Data)

	// Synthetic: a detail record without `id` and `port` that names a
	// database and a user the service does not list. It keeps the id it was
	// listed under, its port is null, and both references are null while the
	// pool still names a user.
	assert.Equal(t, "pool-3", pools[2].Id.Data)
	assert.True(t, pools[2].Port.IsNull())
	assert.True(t, pools[2].SslMode.IsNull())
	assert.False(t, pools[2].AllowsAllUsers.Data)
	user = pools[2].GetUser()
	require.NoError(t, user.Error)
	assert.True(t, pools[2].User.IsNull())
	db = pools[2].GetDatabase()
	require.NoError(t, db.Error)
	assert.True(t, pools[2].Database.IsNull())
	assert.Equal(t, 1, api.hitCount(p+"/postgresql/db-pg/user"))
	assert.Equal(t, 1, api.hitCount(p+"/postgresql/db-pg/database"))

	// Synthetic: the same pool id under two services must not share a cache
	// entry, so the ids carry the service. The second service lists no
	// database, and an empty user id names no user.
	other := connectionPools(t, databaseByID(t, runtime, "db-pg-2").GetConnectionPools())
	require.Len(t, other, 1)
	assert.Equal(t, "other-pool", other[0].Name.Data)
	assert.NotEqual(t, pools[0].MqlID(), other[0].MqlID())
	assert.True(t, other[0].AllowsAllUsers.Data)
	db = other[0].GetDatabase()
	require.NoError(t, db.Error)
	assert.True(t, other[0].Database.IsNull())

	// Synthetic: engines other than PostgreSQL have no pools and are not asked.
	assert.Empty(t, connectionPools(t, databaseByID(t, runtime, "db-mysql").GetConnectionPools()))
	assert.Equal(t, 0, api.hitCount(p+"/mysql/db-mysql/connectionPool"))
}

func TestDatabaseLogicalDatabases(t *testing.T) {
	runtime, api := newTestRuntime(t, databasePoolRoutes())
	p := "/cloud/project/" + testProject + "/database"

	// Synthetic: three databases; `ldb-gone` is listed but answers 404, and
	// `ldb-bare` answers without `id` and `default`.
	dbs := logicalDatabases(t, databaseByID(t, runtime, "db-pg").GetLogicalDatabases())
	require.Len(t, dbs, 3)
	assert.Equal(t, "ldb-default", dbs[0].Id.Data)
	assert.Equal(t, "defaultdb", dbs[0].Name.Data)
	assert.True(t, dbs[0].IsDefault.Data)
	assert.False(t, dbs[1].IsDefault.Data)
	assert.False(t, dbs[1].IsDefault.IsNull())
	assert.Equal(t, "ldb-bare", dbs[2].Id.Data)
	assert.Equal(t, "bare", dbs[2].Name.Data)
	assert.True(t, dbs[2].IsDefault.IsNull(), "an absent flag is null, not false")

	// Synthetic: the reverse edge lists the pools that name the database,
	// from the pool list of the service, read once.
	ofOrders := connectionPools(t, dbs[1].GetConnectionPools())
	require.Len(t, ofOrders, 1)
	assert.Equal(t, "pool-1", ofOrders[0].Id.Data)
	ofDefault := connectionPools(t, dbs[0].GetConnectionPools())
	require.Len(t, ofDefault, 1)
	assert.Equal(t, "pool-2", ofDefault[0].Id.Data)
	assert.Empty(t, connectionPools(t, dbs[2].GetConnectionPools()))
	assert.Equal(t, 1, api.hitCount(p+"/postgresql/db-pg/connectionPool"))

	// Synthetic: MySQL has databases and no pools; the pool route is not asked.
	mysql := logicalDatabases(t, databaseByID(t, runtime, "db-mysql").GetLogicalDatabases())
	require.Len(t, mysql, 1)
	assert.Equal(t, "shop", mysql[0].Name.Data)
	assert.Empty(t, connectionPools(t, mysql[0].GetConnectionPools()))
	assert.Equal(t, 0, api.hitCount(p+"/mysql/db-mysql/connectionPool"))

	// Synthetic: an engine without a database route is not asked.
	assert.Empty(t, logicalDatabases(t, databaseByID(t, runtime, "db-mongo").GetLogicalDatabases()))
	assert.Equal(t, 0, api.hitCount(p+"/mongodb/db-mongo/database"))
}

func TestDatabaseConnectionPoolsRefused(t *testing.T) {
	p := "/cloud/project/" + testProject + "/database"

	// Synthetic: a 403 on the pool list fails the field with the IAM action,
	// for the service and for a database that reads the same list.
	routes := databasePoolRoutes()
	routes[p+"/postgresql/db-pg/connectionPool"] = status(403, forbiddenBody)
	runtime, _ := newTestRuntime(t, routes)
	pg := databaseByID(t, runtime, "db-pg")
	pools := pg.GetConnectionPools()
	require.ErrorIs(t, pools.Error, llx.ErrForbidden)
	var lerr *llx.Error
	require.True(t, errors.As(pools.Error, &lerr))
	assert.Equal(t, []string{"publicCloudProject:apiovh:database/postgresql/connectionPool/get"}, lerr.Permissions)
	dbs := logicalDatabases(t, pg.GetLogicalDatabases())
	require.ErrorIs(t, dbs[0].GetConnectionPools().Error, llx.ErrForbidden)

	// Synthetic: one refused pool fails the list, it does not shorten it.
	routes = databasePoolRoutes()
	routes[p+"/postgresql/db-pg/connectionPool/pool-2"] = status(403, forbiddenBody)
	runtime, _ = newTestRuntime(t, routes)
	require.ErrorIs(t, databaseByID(t, runtime, "db-pg").GetConnectionPools().Error, llx.ErrForbidden)

	// Synthetic: a refused database list fails with the IAM action of the
	// engine, and fails the database of a pool instead of reading as null.
	routes = databasePoolRoutes()
	routes[p+"/postgresql/db-pg/database"] = status(403, forbiddenBody)
	routes[p+"/mysql/db-mysql/database"] = status(403, forbiddenBody)
	runtime, _ = newTestRuntime(t, routes)
	pg = databaseByID(t, runtime, "db-pg")
	list := pg.GetLogicalDatabases()
	require.ErrorIs(t, list.Error, llx.ErrForbidden)
	require.True(t, errors.As(list.Error, &lerr))
	assert.Equal(t, []string{"publicCloudProject:apiovh:database/postgresql/database/get"}, lerr.Permissions)
	list = databaseByID(t, runtime, "db-mysql").GetLogicalDatabases()
	require.True(t, errors.As(list.Error, &lerr))
	assert.Equal(t, []string{"publicCloudProject:apiovh:database/mysql/database/get"}, lerr.Permissions)
	db := connectionPools(t, pg.GetConnectionPools())[0].GetDatabase()
	require.ErrorIs(t, db.Error, llx.ErrForbidden)

	// Synthetic: a refused user list fails the user of a pool that names
	// one, it does not read as "no such user".
	routes = databasePoolRoutes()
	routes[p+"/postgresql/db-pg/user"] = status(403, forbiddenBody)
	runtime, _ = newTestRuntime(t, routes)
	user := connectionPools(t, databaseByID(t, runtime, "db-pg").GetConnectionPools())[0].GetUser()
	require.ErrorIs(t, user.Error, llx.ErrForbidden)
}
