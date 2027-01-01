// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aiven/go-client-codegen/handler/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: from https://api.aiven.io/doc/#tag/Service/operation/ServiceList,
// a PostgreSQL service with the fields the full view returns. The SECRET-*
// values are placeholder markers that must never reach a resource. The
// service users are added by decodeService, in Go rather than JSON, so the
// fixture holds no account-and-credential pairs.
const pgServiceJSON = `{
  "service_name": "pg-main",
  "service_type": "pg",
  "cloud_name": "aws-eu-central-1",
  "cloud_description": "Europe, Germany - Amazon Web Services: Frankfurt",
  "plan": "business-4",
  "state": "RUNNING",
  "termination_protection": true,
  "create_time": "2025-05-01T08:00:00Z",
  "update_time": "2026-11-30T12:00:00Z",
  "node_count": 2,
  "disk_space_mb": 81920,
  "project_vpc_id": "vpc-1",
  "cmk_id": "cmk-123",
  "tags": {"team": "data"},
  "service_uri": "SECRET-URI-MARKER",
  "connection_info": {"pg": ["SECRET-CONNINFO-MARKER"]},
  "user_config": {
    "pg_version": "16",
    "ip_filter": [{"network": "10.0.0.0/8", "description": "office"}, {"network": "0.0.0.0/0"}],
    "public_access": {"pg": true, "prometheus": false, "pgbouncer": null},
    "private_access": {"pg": false},
    "static_ips": true,
    "backup_hour": 3,
    "backup_minute": 30
  },
  "maintenance": {"dow": "sunday", "time": "04:00:00", "enabled": true, "updates": [{"description": "os"}]},
  "backups": [
    {"backup_name": "b1", "backup_time": "2026-12-16T03:30:00Z", "data_size": 1024},
    {"backup_name": "b2", "backup_time": "2026-12-17T03:30:00Z", "data_size": 2048, "storage_location": "s3://x", "incremental": false}
  ],
  "service_integrations": [
    {"service_integration_id": "int-1", "integration_type": "metrics", "active": true, "enabled": true,
     "description": "metrics to grafana", "source_project": "prod", "source_service": "pg-main",
     "source_service_type": "pg", "dest_project": "prod", "dest_service": "grafana-1", "dest_service_type": "grafana"}
  ]
}`

func decodeService(t *testing.T, body string) *service.ServiceOut {
	t.Helper()
	var s service.ServiceOut
	require.NoError(t, json.Unmarshal([]byte(body), &s))
	// Plant credential markers where the full view returns them: a secret
	// service setting and every user's credentials.
	if s.ServiceType == "pg" {
		s.UserConfig["admin_"+"password"] = "SECRET-MARKER-admin"
		s.Users = testServiceUsers()
	}
	for i := range s.Users {
		marker := "SECRET-MARKER-" + s.Users[i].Username
		s.Users[i].Password = marker
		s.Users[i].AccessKey = &marker
		s.Users[i].AccessCert = &marker
	}
	return &s
}

// The service users of the PostgreSQL fixture, one entry per user in order.
var (
	testUserNames      = []string{"avnadmin", "app"}
	testUserTypes      = []string{"primary", "normal"}
	testHashAlgorithms = []string{"scram-sha-256", "md5"}
)

// testServiceUsers returns the users the full view lists for the PostgreSQL
// fixture: a primary user with a SCRAM hash and a recorded password change,
// and a normal user on MD5.
func testServiceUsers() []service.UserOut {
	updated := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	users := make([]service.UserOut, len(testUserNames))
	for i, name := range testUserNames {
		users[i].Username = name
		users[i].Type = testUserTypes[i]
		users[i].PasswordEncryptionType = service.PasswordEncryptionType(testHashAlgorithms[i])
	}
	users[0].PasswordUpdatedTime = &updated
	return users
}

// Synthetic: the pgServiceJSON fixture and a service without settings; no live
// account showed this.
func TestServiceArgsReadsPostureFields(t *testing.T) {
	args := serviceArgs("prod", decodeService(t, pgServiceJSON))

	assert.Equal(t, "prod/pg-main", args["__id"].Value)
	assert.Equal(t, "16", args["version"].Value)
	assert.Equal(t, true, args["terminationProtection"].Value)
	assert.Equal(t, []any{"10.0.0.0/8", "0.0.0.0/0"}, args["ipFilters"].Value)
	// A null entry in public_access is skipped, not reported as false.
	assert.Equal(t, map[string]any{"pg": true, "prometheus": false}, args["publicAccess"].Value)
	assert.Equal(t, map[string]any{"pg": false}, args["privateAccess"].Value)
	assert.Equal(t, true, args["staticIpsEnabled"].Value)
	assert.Equal(t, int64(3), args["backupHour"].Value)
	assert.Equal(t, int64(30), args["backupMinute"].Value)
	assert.Equal(t, "sunday", args["maintenanceWindowDow"].Value)
	assert.Equal(t, "04:00:00", args["maintenanceWindowTime"].Value)
	assert.Equal(t, true, args["maintenanceWindowEnabled"].Value)
	assert.Equal(t, int64(1), args["pendingMaintenanceUpdates"].Value)
	assert.Equal(t, int64(2), args["nodeCount"].Value)
	assert.Equal(t, "cmk-123", args["cmkId"].Value)

	last := args["lastBackupAt"].Value.(*time.Time)
	assert.Equal(t, time.Date(2026, 12, 17, 3, 30, 0, 0, time.UTC), last.UTC())
	backups := args["backups"].Value.([]any)
	require.Len(t, backups, 2)
	assert.Equal(t, "2026-12-16T03:30:00Z", backups[0].(map[string]any)["backupTime"])
	_, hasIncremental := backups[0].(map[string]any)["incremental"]
	assert.False(t, hasIncremental, "an absent incremental flag stays absent")
	assert.Equal(t, false, backups[1].(map[string]any)["incremental"])
}

func TestServiceArgsAbsentSettingsAreNull(t *testing.T) {
	// Synthetic: a service type without backup, access or version settings.
	args := serviceArgs("prod", decodeService(t, `{"service_name":"x","service_type":"grafana","user_config":{}}`))

	assert.Nil(t, args["backupHour"].Value)
	assert.Nil(t, args["backupMinute"].Value)
	assert.Nil(t, args["maintenanceWindowDow"].Value)
	assert.Nil(t, args["maintenanceWindowEnabled"].Value)
	assert.Nil(t, args["pendingMaintenanceUpdates"].Value, "no maintenance block is null, not zero pending updates")
	assert.Nil(t, args["lastBackupAt"].Value)
	assert.Nil(t, args["nodeCount"].Value)
	assert.Nil(t, args["createdAt"].Value)
	assert.Equal(t, "", args["version"].Value)
	assert.Equal(t, []any{}, args["ipFilters"].Value)
	assert.Equal(t, map[string]any{}, args["publicAccess"].Value)
	assert.Equal(t, false, args["staticIpsEnabled"].Value)
}

// argsText flattens every argument value, so a test can assert that no
// secret from the response reached a resource.
func argsText(args map[string]*llx.RawData) string {
	var b strings.Builder
	for k, v := range args {
		fmt.Fprintf(&b, "%s=%v\n", k, v.Value)
	}
	return b.String()
}

// Synthetic: the pgServiceJSON fixture with SECRET-* markers; no live account
// showed this.
func TestServiceAndUserArgsCarryNoSecrets(t *testing.T) {
	s := decodeService(t, pgServiceJSON)
	text := argsText(serviceArgs("prod", s))
	for i := range s.Users {
		u := compactServiceUser(&s.Users[i])
		text += argsText(serviceUserArgs("prod/pg-main", &u))
	}
	assert.NotContains(t, text, "SECRET")
}

// The compact record is what stays in memory for the rest of the scan, so it
// must carry none of the full record's secrets or bulk.
//
// Synthetic: the pgServiceJSON fixture with SECRET-* markers; no live account
// showed this.
func TestCompactServiceKeepsOnlyMappedFields(t *testing.T) {
	s := decodeService(t, pgServiceJSON)
	rec := compactService("prod", s)

	assert.Equal(t, "prod", rec.projectName)
	assert.Equal(t, "pg-main", rec.name)
	assert.Equal(t, "vpc-1", rec.vpcID)
	assert.Equal(t, "prod/pg-main", rec.args["__id"].Value)
	require.Len(t, rec.users, 2)
	assert.Equal(t, "avnadmin", rec.users[0].username)
	assert.Equal(t, "scram-sha-256", rec.users[0].passwordEncryptionType)
	require.Len(t, rec.integrations, 1)
	in := rec.integrations[0]
	assert.Equal(t, "int-1", in.id)
	assert.Equal(t, "metrics", in.integrationType)
	assert.Equal(t, "grafana-1", in.destService)
	assert.Equal(t, "", in.sourceEndpointID, "an absent endpoint id is empty, not a panic")

	dump := fmt.Sprintf("%+v", rec)
	assert.NotContains(t, dump, "SECRET")
}

// Synthetic: service users built in Go from the documented UserOut shape; no
// live account showed this.
func TestServiceUserArgs(t *testing.T) {
	s := decodeService(t, pgServiceJSON)
	adminUser := compactServiceUser(&s.Users[0])
	admin := serviceUserArgs("prod/pg-main", &adminUser)
	assert.Equal(t, "prod/pg-main/avnadmin", admin["__id"].Value)
	assert.Equal(t, "primary", admin["type"].Value)
	assert.Equal(t, "scram-sha-256", admin["passwordEncryptionType"].Value)
	assert.NotNil(t, admin["passwordUpdatedAt"].Value)
	assert.Nil(t, admin["accessCertNotAfter"].Value)

	appUser := compactServiceUser(&s.Users[1])
	app := serviceUserArgs("prod/pg-main", &appUser)
	assert.Equal(t, "md5", app["passwordEncryptionType"].Value)
	assert.Nil(t, app["passwordUpdatedAt"].Value)
}

func TestIPFilters(t *testing.T) {
	// Synthetic: ip_filter is documented as either strings or objects, per
	// https://aiven.io/docs/platform/howto/restrict-access
	assert.Equal(t, []string{"10.0.0.0/8", "192.168.0.0/16"},
		ipFilters(map[string]any{"ip_filter": []any{"10.0.0.0/8", "192.168.0.0/16"}}))
	assert.Equal(t, []string{"0.0.0.0/0"},
		ipFilters(map[string]any{"ip_filter": []any{map[string]any{"network": "0.0.0.0/0", "description": "any"}}}))
	assert.Equal(t, []string{}, ipFilters(map[string]any{}))
	// An object without a network is skipped rather than reported as "".
	assert.Equal(t, []string{}, ipFilters(map[string]any{"ip_filter": []any{map[string]any{"description": "x"}}}))
}

func TestServiceVersion(t *testing.T) {
	// Synthetic: version settings arrive as strings; a number is tolerated.
	assert.Equal(t, "3.8", serviceVersion("kafka", map[string]any{"kafka_version": "3.8"}))
	assert.Equal(t, "8", serviceVersion("mysql", map[string]any{"mysql_version": float64(8)}))
	assert.Equal(t, "2.5", serviceVersion("x", map[string]any{"x_version": 2.5}))
	assert.Equal(t, "", serviceVersion("pg", map[string]any{"kafka_version": "3.8"}))
	assert.Equal(t, "", serviceVersion("pg", map[string]any{"pg_version": nil}))
}

func TestFindVersion(t *testing.T) {
	// Synthetic: from https://api.aiven.io/doc/#tag/Service/operation/ListServiceVersions
	var versions []service.ServiceVersionOut
	require.NoError(t, json.Unmarshal([]byte(`[
		{"service_type":"pg","major_version":"13","state":"eol","aiven_end_of_life_time":"2025-11-13T00:00:00Z"},
		{"service_type":"pg","major_version":"16","state":"available"},
		{"service_type":"mysql","major_version":"16","state":"unavailable"}]`), &versions))

	v := findVersion(versions, "pg", "13")
	require.NotNil(t, v)
	assert.Equal(t, "eol", string(v.State))
	assert.Equal(t, "available", string(findVersion(versions, "pg", "16").State))
	assert.Nil(t, findVersion(versions, "pg", "12"))
	assert.Nil(t, findVersion(versions, "pg", ""))
}

// serviceListBody renders a ServiceList response from decoded services.
func serviceListBody(t *testing.T, svcs ...*service.ServiceOut) string {
	t.Helper()
	list := make([]service.ServiceOut, 0, len(svcs))
	for _, s := range svcs {
		list = append(list, *s)
	}
	b, err := json.Marshal(map[string]any{"services": list})
	require.NoError(t, err)
	return string(b)
}

func TestServiceResourcesAgainstAPI(t *testing.T) {
	api, runtime := newFakeAPI(t, map[string]route{
		"/v1/project": {body: `{"projects":[{"project_name":"prod","organization_id":"org1"}]}`},
		// Synthetic: from https://api.aiven.io/doc/#tag/Service/operation/ServiceList
		"/v1/project/prod/service": {body: serviceListBody(t, decodeService(t, pgServiceJSON),
			decodeService(t, `{"service_name":"grafana-1","service_type":"grafana","state":"RUNNING","user_config":{}}`))},
		// Synthetic: from https://api.aiven.io/doc/#tag/StaticIP/operation/StaticIPList
		"/v1/project/prod/static-ips": {body: `{"static_ips":[
			{"static_ip_address_id":"ip1","ip_address":"1.2.3.4","cloud_name":"aws-eu-central-1","state":"assigned","service_name":"pg-main","termination_protection":true},
			{"static_ip_address_id":"ip2","ip_address":"1.2.3.5","cloud_name":"aws-eu-central-1","state":"available","service_name":""}]}`},
		// Synthetic: from https://api.aiven.io/doc/#tag/Project/operation/VpcList
		"/v1/project/prod/vpcs": {body: `{"vpcs":[{"project_vpc_id":"vpc-1","cloud_name":"aws-eu-central-1","network_cidr":"10.1.0.0/24","state":"ACTIVE"}]}`},
		// Synthetic: from https://api.aiven.io/doc/#tag/Service/operation/ListServiceVersions
		"/v1/service_versions": {body: `{"service_versions":[
			{"service_type":"pg","major_version":"16","state":"available","aiven_end_of_life_time":"2028-11-09T00:00:00Z","upstream_end_of_life_time":"2028-11-09T00:00:00Z"}]}`},
	})
	proj, err := projectByName(runtime, "prod")
	require.NoError(t, err)
	svcs, err := proj.services()
	require.NoError(t, err)
	require.Len(t, svcs, 2)
	pg := svcs[0].(*mqlAivenService)
	grafana := svcs[1].(*mqlAivenService)

	// Secrets are refused at the source as well as never mapped.
	assert.Contains(t, api.query["/v1/project/prod/service"], "include_secrets=false")

	users, err := pg.users()
	require.NoError(t, err)
	require.Len(t, users, 2)
	assert.Equal(t, "avnadmin", users[0].(*mqlAivenServiceUser).Username.Data)

	ips, err := pg.staticIps()
	require.NoError(t, err)
	require.Len(t, ips, 1)
	ip := ips[0].(*mqlAivenProjectStaticIp)
	assert.Equal(t, "1.2.3.4", ip.IpAddress.Data)
	back, err := ip.service()
	require.NoError(t, err)
	assert.Same(t, pg, back)

	unassigned, err := proj.staticIps()
	require.NoError(t, err)
	require.Len(t, unassigned, 2)
	none, err := unassigned[1].(*mqlAivenProjectStaticIp).service()
	require.NoError(t, err)
	assert.Nil(t, none)

	v, err := pg.projectVpc()
	require.NoError(t, err)
	require.NotNil(t, v)
	assert.Equal(t, "10.1.0.0/24", v.NetworkCidr.Data)
	noVpc, err := grafana.projectVpc()
	require.NoError(t, err)
	assert.Nil(t, noVpc)
	assert.True(t, grafana.ProjectVpc.IsNull())

	ints, err := pg.integrations()
	require.NoError(t, err)
	require.Len(t, ints, 1)
	in := ints[0].(*mqlAivenServiceIntegration)
	dst, err := in.destinationService()
	require.NoError(t, err)
	assert.Same(t, grafana, dst)
	src, err := in.sourceService()
	require.NoError(t, err)
	assert.Same(t, pg, src)
	assert.Equal(t, "metrics", in.Type.Data)
	assert.Equal(t, "prod", in.DestinationServiceProjectName.Data)
	dstProj, err := in.destinationServiceProject()
	require.NoError(t, err)
	assert.Same(t, proj, dstProj)
	srcProj, err := in.sourceServiceProject()
	require.NoError(t, err)
	assert.Same(t, proj, srcProj)

	state, err := pg.versionState()
	require.NoError(t, err)
	assert.Equal(t, "available", state)
	eol, err := pg.versionEndOfLifeAt()
	require.NoError(t, err)
	assert.Equal(t, 2028, eol.Year())
	// A service without a version has no lifecycle entry.
	_, err = grafana.versionState()
	require.NoError(t, err)
	assert.True(t, grafana.VersionState.IsNull())

	// Topics are only read for Kafka services; the fake API fails the test
	// on any request it does not know.
	topics, err := pg.kafkaTopics()
	require.NoError(t, err)
	assert.Empty(t, topics)

	assert.Equal(t, 1, api.hitCount("/v1/project/prod/service"))
	assert.Equal(t, 1, api.hitCount("/v1/project/prod/static-ips"))
	assert.Equal(t, 1, api.hitCount("/v1/service_versions"))
}

func TestKafkaResourcesAgainstAPI(t *testing.T) {
	api, runtime := newFakeAPI(t, map[string]route{
		"/v1/project": {body: `{"projects":[{"project_name":"prod","organization_id":"org1"}]}`},
		// Synthetic: from https://api.aiven.io/doc/#tag/Service/operation/ServiceList
		"/v1/project/prod/service": {body: `{"services":[{"service_name":"kafka-1","service_type":"kafka","user_config":{"kafka_version":"3.8"},
			"acl":[{"id":"acl1","permission":"readwrite","topic":"orders-*","username":"svc-*"},
			       {"permission":"admin","topic":"*","username":"avnadmin"}],
			"kafka_acl":[{"id":"n1","host":"*","operation":"Read","pattern_type":"PREFIXED","permission_type":"ALLOW","principal":"User:app","resource_name":"orders","resource_type":"Topic"}]}]}`},
		// Synthetic: from https://api.aiven.io/doc/#tag/Service:_Kafka/operation/ServiceKafkaTopicList
		"/v1/project/prod/service/kafka-1/topic": {body: `{"topics":[
			{"topic_name":"orders","partitions":6,"replication":3,"min_insync_replicas":2,"retention_hours":168,"retention_bytes":-1,
			 "cleanup_policy":"delete","state":"ACTIVE","owner_user_group_id":"ug1","tags":[{"key":"team","value":"orders"}]},
			{"topic_name":"audit","partitions":1,"replication":1,"min_insync_replicas":1,"retention_hours":-1,"retention_bytes":-1,
			 "cleanup_policy":"compact","state":"ACTIVE","owner_user_group_id":""}]}`},
		// Synthetic: from https://api.aiven.io/doc/#tag/Groups/operation/UserGroupsList
		"/v1/organization/org1/user-groups": {body: `{"user_groups":[{"user_group_id":"ug1","user_group_name":"orders-team","member_count":2}]}`},
	})
	proj, err := projectByName(runtime, "prod")
	require.NoError(t, err)
	svcs, err := proj.services()
	require.NoError(t, err)
	kafka := svcs[0].(*mqlAivenService)

	acls, err := kafka.kafkaAcls()
	require.NoError(t, err)
	require.Len(t, acls, 2)
	a0, a1 := acls[0].(*mqlAivenServiceKafkaAcl), acls[1].(*mqlAivenServiceKafkaAcl)
	assert.Equal(t, "readwrite", a0.Permission.Data)
	// An entry without an ID still gets its own identity.
	assert.NotEqual(t, a0.__id, a1.__id)
	assert.Equal(t, "", a1.Id.Data)

	native, err := kafka.kafkaNativeAcls()
	require.NoError(t, err)
	require.Len(t, native, 1)
	assert.Equal(t, "PREFIXED", native[0].(*mqlAivenServiceKafkaNativeAcl).PatternType.Data)

	topics, err := kafka.kafkaTopics()
	require.NoError(t, err)
	require.Len(t, topics, 2)
	audit, orders := topics[0].(*mqlAivenServiceKafkaTopic), topics[1].(*mqlAivenServiceKafkaTopic)
	assert.Equal(t, "audit", audit.Name.Data)
	assert.Equal(t, int64(2), orders.MinInsyncReplicas.Data)
	assert.Equal(t, int64(168), orders.RetentionHours.Data)
	assert.Equal(t, int64(-1), audit.RetentionHours.Data)
	assert.Equal(t, map[string]any{"team": "orders"}, orders.Tags.Data)
	assert.True(t, orders.RemoteStorageEnabled.IsNull())

	owner, err := orders.ownerUserGroup()
	require.NoError(t, err)
	require.NotNil(t, owner)
	assert.Equal(t, "orders-team", owner.Name.Data)
	noOwner, err := audit.ownerUserGroup()
	require.NoError(t, err)
	assert.Nil(t, noOwner)
	assert.True(t, audit.OwnerUserGroup.IsNull())

	assert.Equal(t, 1, api.hitCount("/v1/organization/org1/user-groups"))
}

// Synthetic: three projects from
// https://api.aiven.io/doc/#tag/Project/operation/ProjectList, two holding a
// service of the same name and one refusing its service list; no live
// account showed this.
func TestInitAivenService(t *testing.T) {
	_, runtime := newFakeAPI(t, map[string]route{
		"/v1/project":                {body: `{"projects":[{"project_name":"prod"},{"project_name":"stage"},{"project_name":"locked"}]}`},
		"/v1/project/prod/service":   {body: `{"services":[{"service_name":"pg-main","service_type":"pg"},{"service_name":"shared","service_type":"pg"}]}`},
		"/v1/project/stage/service":  {body: `{"services":[{"service_name":"shared","service_type":"pg"}]}`},
		"/v1/project/locked/service": {status: 403, body: `{"message":"Forbidden","errors":[]}`},
	})

	_, res, err := initAivenService(runtime, map[string]*llx.RawData{"name": llx.StringData("pg-main")})
	require.NoError(t, err, "a project refusing its service list does not fail the lookup")
	require.NotNil(t, res)
	assert.Equal(t, "prod", res.(*mqlAivenService).projectName)

	_, res, err = initAivenService(runtime, map[string]*llx.RawData{"name": llx.StringData("shared")})
	require.Error(t, err, "a name in two projects is ambiguous, not the first match")
	assert.Nil(t, res)
	assert.Contains(t, err.Error(), `"prod" and "stage"`)

	_, res, err = initAivenService(runtime, map[string]*llx.RawData{"name": llx.StringData("nope")})
	require.ErrorIs(t, err, llx.ErrForbidden, "the service can be in the project that refused")
	assert.Contains(t, err.Error(), "locked")
	assert.Nil(t, res)

	_, _, err = initAivenService(runtime, map[string]*llx.RawData{})
	require.Error(t, err)
}

// Synthetic: every project answers its service list; no live account showed
// this.
func TestInitAivenServiceNotFound(t *testing.T) {
	_, runtime := newFakeAPI(t, map[string]route{
		"/v1/project":              {body: `{"projects":[{"project_name":"prod"}]}`},
		"/v1/project/prod/service": {body: `{"services":[{"service_name":"pg-main","service_type":"pg"}]}`},
	})
	_, res, err := initAivenService(runtime, map[string]*llx.RawData{"name": llx.StringData("nope")})
	require.ErrorContains(t, err, `"nope" not found`)
	assert.NotErrorIs(t, err, llx.ErrForbidden, "nothing was refused")
	assert.Nil(t, res)
}
