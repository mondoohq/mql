// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	rdb "github.com/scaleway/scaleway-sdk-go/api/rdb/v1"
	redis "github.com/scaleway/scaleway-sdk-go/api/redis/v1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Synthetic: from https://www.scaleway.com/en/developers/api/managed-database-postgre-mysql/ (List Database Instances)
const rdbInstanceJSON = `{"instances":[{
	"created_at": "2024-03-01T10:00:00Z",
	"volume": {"type": "sbs_5k", "size": 10000000000, "class": "sbs"},
	"region": "fr-par",
	"id": "db-1",
	"name": "orders",
	"organization_id": "org",
	"project_id": "proj",
	"status": "ready",
	"engine": "PostgreSQL-16",
	"tags": [],
	"settings": [{"name": "max_connections", "value": "100"}],
	"backup_schedule": {"frequency": 24, "retention": 7, "disabled": false},
	"is_ha_cluster": true,
	"node_type": "DB-DEV-S",
	"init_settings": [],
	"endpoints": [
		{"id": "ep-public", "ip": "51.159.10.20", "port": 5432, "name": null, "load_balancer": {}},
		{"id": "ep-private", "ip": "172.16.4.20", "port": 5432, "name": null,
		 "private_network": {"private_network_id": "pn-1", "service_ip": "172.16.4.20/22", "zone": "fr-par-1", "provisioning_mode": "ipam"}}
	],
	"backup_same_region": false,
	"encryption": {"enabled": true}
}],"total_count":1}`

func TestRDBInstanceArgs(t *testing.T) {
	var resp rdb.ListInstancesResponse
	require.NoError(t, json.Unmarshal([]byte(rdbInstanceJSON), &resp))
	require.Len(t, resp.Instances, 1)
	in := resp.Instances[0]

	args := rdbInstanceArgs(in)
	assert.Equal(t, "scaleway.rdb.instance/fr-par/db-1", args["__id"].Value)
	assert.Equal(t, "PostgreSQL-16", args["engine"].Value)
	assert.Equal(t, false, args["backupDisabled"].Value)
	assert.Equal(t, int64(24), args["backupFrequencyHours"].Value)
	assert.Equal(t, int64(7), args["backupRetentionDays"].Value)
	assert.Equal(t, true, args["encryptionAtRest"].Value)
	assert.Equal(t, int64(10), args["volumeSizeGb"].Value)
	assert.Equal(t, map[string]any{"max_connections": "100"}, args["settings"].Value)
	assert.Equal(t, true, args["hasPublicEndpoint"].Value, "a load balancer endpoint is public")

	endpoints := args["endpoints"].Value.([]any)
	require.Len(t, endpoints, 2)
	assert.Equal(t, "loadBalancer", endpoints[0].(map[string]any)["type"])
	assert.Equal(t, "51.159.10.20", endpoints[0].(map[string]any)["ip"])
	assert.Equal(t, "privateNetwork", endpoints[1].(map[string]any)["type"])
	assert.Equal(t, "pn-1", endpoints[1].(map[string]any)["privateNetworkId"])
	assert.Equal(t, "", endpoints[0].(map[string]any)["readReplicaId"])
	assert.Equal(t, []string{"pn-1"}, rdbPrivateNetworkIDs(in))

	// Synthetic: a private-only instance without backup schedule or encryption; no target showed this.
	in.Endpoints = in.Endpoints[1:]
	in.BackupSchedule = nil
	in.Encryption = nil
	args = rdbInstanceArgs(in)
	assert.Equal(t, false, args["hasPublicEndpoint"].Value)
	assert.Equal(t, llx.NilData, args["backupDisabled"], "no schedule in the answer is unknown, not disabled")

	assert.Equal(t, false, args["encryptionAtRest"].Value)

	// Synthetic: a private-only instance with a read replica that has a direct
	// access endpoint and an endpoint on a second Private Network. The shape
	// follows the read_replicas array of the List Database Instances answer;
	// no target showed this.
	require.NoError(t, json.Unmarshal([]byte(`[{
		"id": "rr-1", "region": "fr-par", "instance_id": "db-1", "status": "ready", "same_zone": true,
		"endpoints": [
			{"id": "ep-direct", "ip": "51.159.10.21", "port": 5432, "name": null, "direct_access": {}},
			{"id": "ep-rr-private", "ip": "172.16.8.4", "port": 5432, "name": null,
			 "private_network": {"private_network_id": "pn-2", "service_ip": "172.16.8.4/22", "zone": "fr-par-1", "provisioning_mode": "ipam"}}
		]
	}]`), &in.ReadReplicas))
	args = rdbInstanceArgs(in)
	assert.Equal(t, true, args["hasPublicEndpoint"].Value, "a read replica's direct access endpoint is public")
	endpoints = args["endpoints"].Value.([]any)
	require.Len(t, endpoints, 3)
	assert.Equal(t, "privateNetwork", endpoints[0].(map[string]any)["type"])
	assert.Equal(t, "", endpoints[0].(map[string]any)["readReplicaId"])
	assert.Equal(t, "directAccess", endpoints[1].(map[string]any)["type"])
	assert.Equal(t, "rr-1", endpoints[1].(map[string]any)["readReplicaId"])
	assert.Equal(t, "51.159.10.21", endpoints[1].(map[string]any)["ip"])
	assert.Equal(t, []string{"pn-1", "pn-2"}, rdbPrivateNetworkIDs(in))

	// Synthetic: a read replica reachable only on a Private Network; no target showed this.
	in.ReadReplicas[0].Endpoints = in.ReadReplicas[0].Endpoints[1:]
	assert.Equal(t, false, rdbInstanceArgs(in)["hasPublicEndpoint"].Value)
}

func TestRDBACLDicts(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/managed-database-postgre-mysql/ (List ACL rules of a Database Instance)
	var resp rdb.ListInstanceACLRulesResponse
	require.NoError(t, json.Unmarshal([]byte(`{"rules":[
		{"ip":"203.0.113.0/24","port":5432,"protocol":"tcp","direction":"inbound","action":"allow","description":"office"},
		{"ip":"0.0.0.0/0","port":5432,"protocol":"tcp","direction":"inbound","action":"allow","description":"allow all"}
	],"total_count":2}`), &resp))
	dicts := rdbACLDicts(resp.Rules)
	require.Len(t, dicts, 2)
	assert.Equal(t, map[string]any{
		"ip": "203.0.113.0/24", "port": int64(5432), "protocol": "tcp",
		"direction": "inbound", "action": "allow", "description": "office",
	}, dicts[0])
	assert.True(t, rdbACLOpenToInternet(resp.Rules))
	assert.False(t, rdbACLOpenToInternet(resp.Rules[:1]), "an office range only")

	// Synthetic: a deny rule for the internet is not an opening; no target showed this.
	resp.Rules[1].Action = rdb.ACLRuleActionDeny
	assert.False(t, rdbACLOpenToInternet(resp.Rules))
	assert.False(t, rdbACLOpenToInternet(nil))
}

func TestCertificateNotAfter(t *testing.T) {
	// Synthetic: a self-signed certificate generated here, standing in for
	// the PEM that GetInstanceCertificate returns.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	notAfter := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "db-1.rdb.fr-par.scw.cloud"},
		NotBefore:    notAfter.AddDate(-1, 0, 0),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	got, err := certificateNotAfter(pemBytes)
	require.NoError(t, err)
	assert.Equal(t, notAfter, got)

	_, err = certificateNotAfter([]byte("not a certificate"))
	assert.Error(t, err)
}

func TestRDBInstanceLogsAndUpgrades(t *testing.T) {
	// Synthetic: logs_policy and upgradable_version of the List Database
	// Instances answer, shaped after the API reference; no target showed this.
	var in rdb.Instance
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "db-1", "region": "fr-par", "engine": "PostgreSQL-15",
		"logs_policy": {"max_age_retention": 30, "total_disk_retention": null},
		"upgradable_version": [
			{"id": "v-16", "name": "PostgreSQL-16", "version": "16", "minor_version": "16.4"}
		]
	}`), &in))
	args := rdbInstanceArgs(&in)
	assert.Equal(t, int64(30), args["logsRetentionDays"].Value)
	assert.Equal(t, []any{map[string]any{
		"id": "v-16", "name": "PostgreSQL-16", "version": "16", "minorVersion": "16.4",
	}}, args["upgradableVersions"].Value)

	// Synthetic: a logs policy without a maximum age, then no logs policy and
	// no upgrade; no target showed this.
	in.LogsPolicy.MaxAgeRetention = nil
	assert.Equal(t, llx.NilData, rdbInstanceArgs(&in)["logsRetentionDays"], "no maximum age is unknown, not 0 days")
	in.LogsPolicy = nil
	in.UpgradableVersion = nil
	args = rdbInstanceArgs(&in)
	assert.Equal(t, llx.NilData, args["logsRetentionDays"])
	assert.Equal(t, []any{}, args["upgradableVersions"].Value)
}

// Synthetic: shaped after the List Database Engines answer of the API
// reference; versions and dates are invented, no target showed this.
const rdbEnginesJSON = `{"engines":[
	{"name": "MySQL", "region": "fr-par", "versions": [
		{"name": "MySQL-8", "version": "8", "end_of_life": "2026-04-30T00:00:00Z", "disabled": false, "beta": false}
	]},
	{"name": "PostgreSQL", "region": "fr-par", "versions": [
		{"name": "PostgreSQL-11", "version": "11", "end_of_life": "2023-11-09T00:00:00Z", "disabled": true, "beta": false},
		{"name": "PostgreSQL-16", "version": "16", "end_of_life": null, "disabled": false, "beta": false},
		{"name": "", "version": "17", "end_of_life": "2029-11-08T00:00:00Z", "disabled": false, "beta": true}
	]}
],"total_count":2}`

func TestFindEngineVersion(t *testing.T) {
	var resp rdb.ListDatabaseEnginesResponse
	require.NoError(t, json.Unmarshal([]byte(rdbEnginesJSON), &resp))

	v := findEngineVersion(resp.Engines, "PostgreSQL-11")
	require.NotNil(t, v)
	assert.True(t, v.Disabled)
	require.NotNil(t, v.EndOfLife)
	assert.Equal(t, time.Date(2023, 11, 9, 0, 0, 0, 0, time.UTC), v.EndOfLife.UTC())

	v = findEngineVersion(resp.Engines, "mysql-8")
	require.NotNil(t, v, "the engine name is matched without regard to case")
	assert.Equal(t, "8", v.Version)

	v = findEngineVersion(resp.Engines, "PostgreSQL-17")
	require.NotNil(t, v, "a version without a name is matched by engine name and version number")
	assert.True(t, v.Beta)

	assert.Nil(t, findEngineVersion(resp.Engines, "PostgreSQL-1"), "a prefix of a listed version is not that version")
	assert.Nil(t, findEngineVersion(resp.Engines, "PostgreSQL-9.6"))
	assert.Nil(t, findEngineVersion(resp.Engines, ""))
	assert.Nil(t, findEngineVersion([]*rdb.DatabaseEngine{nil, {Name: "MySQL", Versions: []*rdb.EngineVersion{nil}}}, "MySQL-8"))
}

// testRDBInstance creates a Database Instance resource in fr-par.
func testRDBInstance(t *testing.T, runtime *plugin.Runtime, id, engine string) *mqlScalewayRdbInstance {
	t.Helper()
	res, err := CreateResource(runtime, "scaleway.rdb.instance", map[string]*llx.RawData{
		"__id":   llx.StringData("scaleway.rdb.instance/fr-par/" + id),
		"id":     llx.StringData(id),
		"region": llx.StringData("fr-par"),
		"engine": llx.StringData(engine),
	})
	require.NoError(t, err)
	return res.(*mqlScalewayRdbInstance)
}

func TestRDBInstanceEngineLifecycle(t *testing.T) {
	// Synthetic: instances on a retired version, on a current version without
	// an end-of-life date, and on a version the catalog does not list.
	runtime := testRuntime()
	rt, err := root(runtime)
	require.NoError(t, err)
	var resp rdb.ListDatabaseEnginesResponse
	require.NoError(t, json.Unmarshal([]byte(rdbEnginesJSON), &resp))
	_, err = rt.rdbEngineCatalog.get(scw.Region("fr-par"), func() ([]*rdb.DatabaseEngine, error) { return resp.Engines, nil })
	require.NoError(t, err)

	retired := testRDBInstance(t, runtime, "db-old", "PostgreSQL-11")
	eol, err := retired.engineEndOfLifeAt()
	require.NoError(t, err)
	require.NotNil(t, eol)
	assert.Equal(t, time.Date(2023, 11, 9, 0, 0, 0, 0, time.UTC), eol.UTC())
	disabled, err := retired.engineDisabled()
	require.NoError(t, err)
	assert.True(t, disabled)
	assert.Zero(t, retired.EngineDisabled.State&plugin.StateIsNull)

	current := testRDBInstance(t, runtime, "db-new", "PostgreSQL-16")
	eol, err = current.engineEndOfLifeAt()
	require.NoError(t, err)
	assert.Nil(t, eol)
	assert.NotZero(t, current.EngineEndOfLifeAt.State&plugin.StateIsNull, "no announced date is null")
	disabled, err = current.engineDisabled()
	require.NoError(t, err)
	assert.False(t, disabled)
	assert.Zero(t, current.EngineDisabled.State&plugin.StateIsNull, "a listed version is known to be enabled")

	unlisted := testRDBInstance(t, runtime, "db-gone", "PostgreSQL-9.6")
	eol, err = unlisted.engineEndOfLifeAt()
	require.NoError(t, err)
	assert.Nil(t, eol)
	assert.NotZero(t, unlisted.EngineEndOfLifeAt.State&plugin.StateIsNull)
	_, err = unlisted.engineDisabled()
	require.NoError(t, err)
	assert.NotZero(t, unlisted.EngineDisabled.State&plugin.StateIsNull, "a version the catalog does not list is unknown, not enabled")
}

func TestRDBDatabaseArgs(t *testing.T) {
	// Synthetic: shaped after the List Databases answer of the API reference;
	// the second database has the size of 0 the API documents for a size it
	// did not retrieve. No target showed this.
	var resp rdb.ListDatabasesResponse
	require.NoError(t, json.Unmarshal([]byte(`{"databases":[
		{"name": "orders", "owner": "app", "managed": true, "size": 8254611},
		{"name": "rdb", "owner": "_rdb_superadmin", "managed": false, "size": 0}
	],"total_count":2}`), &resp))
	require.Len(t, resp.Databases, 2)

	args := rdbDatabaseArgs(resp.Databases[0])
	assert.Equal(t, "orders", args["name"].Value)
	assert.Equal(t, "app", args["ownerName"].Value)
	assert.Equal(t, true, args["managed"].Value)
	assert.Equal(t, int64(8254611), args["sizeBytes"].Value)

	args = rdbDatabaseArgs(resp.Databases[1])
	assert.Equal(t, false, args["managed"].Value)
	assert.Equal(t, llx.NilData, args["sizeBytes"], "a size that was not retrieved is unknown, not 0 bytes")
}

func TestRDBUsersDatabasesPrivileges(t *testing.T) {
	// Synthetic: two instances that both have a user "app" and a database
	// "orders", to show that references stay inside their own instance.
	runtime := testRuntime()
	instances := map[string]*mqlScalewayRdbInstance{}
	for _, id := range []string{"db-1", "db-2"} {
		in := testRDBInstance(t, runtime, id, "PostgreSQL-16")
		instances[id] = in

		users := []any{}
		for _, u := range []struct {
			name  string
			admin bool
		}{{"app", id == "db-2"}, {"root", true}} {
			res, err := CreateResource(runtime, "scaleway.rdb.user", map[string]*llx.RawData{
				"__id":  in.rdbChildID("scaleway.rdb.user", u.name),
				"name":  llx.StringData(u.name),
				"admin": llx.BoolData(u.admin),
			})
			require.NoError(t, err)
			res.(*mqlScalewayRdbUser).cacheInstance = in
			users = append(users, res)
		}
		in.Users = plugin.TValue[[]any]{Data: users, State: plugin.StateIsSet}

		dbs := []any{}
		for _, d := range []struct{ name, owner string }{{"orders", "app"}, {"rdb", "_rdb_superadmin"}} {
			res, err := CreateResource(runtime, "scaleway.rdb.database", map[string]*llx.RawData{
				"__id":      in.rdbChildID("scaleway.rdb.database", d.name),
				"name":      llx.StringData(d.name),
				"ownerName": llx.StringData(d.owner),
			})
			require.NoError(t, err)
			res.(*mqlScalewayRdbDatabase).cacheInstance = in
			dbs = append(dbs, res)
		}
		in.Databases = plugin.TValue[[]any]{Data: dbs, State: plugin.StateIsSet}

		privs := []any{}
		for _, p := range []struct{ user, database, permission string }{
			{"app", "orders", "readwrite"}, {"root", "orders", "all"}, {"root", "rdb", "all"}, {"gone", "dropped", "readonly"},
		} {
			res, err := CreateResource(runtime, "scaleway.rdb.privilege", map[string]*llx.RawData{
				"__id":       in.rdbChildID("scaleway.rdb.privilege", p.user, p.database),
				"permission": llx.StringData(p.permission),
			})
			require.NoError(t, err)
			mp := res.(*mqlScalewayRdbPrivilege)
			mp.cacheInstance, mp.cacheUserName, mp.cacheDatabaseName = in, p.user, p.database
			privs = append(privs, res)
		}
		in.Privileges = plugin.TValue[[]any]{Data: privs, State: plugin.StateIsSet}
	}

	one, two := instances["db-1"], instances["db-2"]
	app1 := one.Users.Data[0].(*mqlScalewayRdbUser)
	app2 := two.Users.Data[0].(*mqlScalewayRdbUser)
	require.NotSame(t, app1, app2, "users of the same name on two instances are two resources")
	assert.False(t, app1.Admin.Data)
	assert.True(t, app2.Admin.Data)

	// privilege -> user and database, inside the privilege's own instance
	appOnOrders := two.Privileges.Data[0].(*mqlScalewayRdbPrivilege)
	u, err := appOnOrders.user()
	require.NoError(t, err)
	assert.Same(t, app2, u)
	d, err := appOnOrders.database()
	require.NoError(t, err)
	assert.Same(t, two.Databases.Data[0], d)

	// a privilege naming a user and a database the instance does not list
	orphan := one.Privileges.Data[3].(*mqlScalewayRdbPrivilege)
	u, err = orphan.user()
	require.NoError(t, err)
	assert.Nil(t, u)
	assert.NotZero(t, orphan.User.State&plugin.StateIsNull)
	d, err = orphan.database()
	require.NoError(t, err)
	assert.Nil(t, d)
	assert.NotZero(t, orphan.Database.State&plugin.StateIsNull)

	// user -> privileges and database -> privileges
	root1 := one.Users.Data[1].(*mqlScalewayRdbUser)
	got, err := root1.privileges()
	require.NoError(t, err)
	assert.Equal(t, []any{one.Privileges.Data[1], one.Privileges.Data[2]}, got)
	orders1 := one.Databases.Data[0].(*mqlScalewayRdbDatabase)
	got, err = orders1.privileges()
	require.NoError(t, err)
	assert.Equal(t, []any{one.Privileges.Data[0], one.Privileges.Data[1]}, got)

	// database -> owner: a user of the instance, or null for an owner that is not one
	owner, err := orders1.owner()
	require.NoError(t, err)
	assert.Same(t, app1, owner)
	system := one.Databases.Data[1].(*mqlScalewayRdbDatabase)
	owner, err = system.owner()
	require.NoError(t, err)
	assert.Nil(t, owner)
	assert.NotZero(t, system.Owner.State&plugin.StateIsNull)
}

// Synthetic: shaped after the List Database Backups answer of the API
// reference; no target showed this. The download link is a placeholder.
const rdbBackupsJSON = `{"database_backups":[
	{"id": "bk-1", "instance_id": "db-1", "database_name": "orders", "name": "nightly", "status": "ready",
	 "size": 1048576, "expires_at": "2024-06-08T02:00:00Z", "created_at": "2024-06-01T02:00:00Z",
	 "updated_at": "2024-06-01T02:05:00Z", "instance_name": "orders-db",
	 "download_url": "https://backups.example.invalid/bk-1", "download_url_expires_at": "2024-06-02T02:00:00Z",
	 "region": "nl-ams", "same_region": false},
	{"id": "bk-2", "instance_id": "db-1", "database_name": "dropped", "name": "in-flight", "status": "creating",
	 "size": null, "expires_at": null, "created_at": "2024-06-02T02:00:00Z", "updated_at": null,
	 "instance_name": "orders-db", "download_url": null, "download_url_expires_at": null,
	 "region": "", "same_region": true}
],"total_count":2}`

func TestRDBBackupArgs(t *testing.T) {
	var resp rdb.ListDatabaseBackupsResponse
	require.NoError(t, json.Unmarshal([]byte(rdbBackupsJSON), &resp))
	require.Len(t, resp.DatabaseBackups, 2)

	args := rdbBackupArgs(resp.DatabaseBackups[0], "fr-par")
	assert.Equal(t, "scaleway.rdb.backup/nl-ams/bk-1", args["__id"].Value)
	assert.Equal(t, "nightly", args["name"].Value)
	assert.Equal(t, "ready", args["status"].Value)
	assert.Equal(t, "orders", args["databaseName"].Value)
	assert.Equal(t, int64(1048576), args["sizeBytes"].Value)
	assert.Equal(t, "nl-ams", args["region"].Value)
	assert.Equal(t, false, args["sameRegion"].Value)
	assert.Equal(t, time.Date(2024, 6, 1, 2, 0, 0, 0, time.UTC), args["createdAt"].Value.(*time.Time).UTC())
	assert.Equal(t, time.Date(2024, 6, 8, 2, 0, 0, 0, time.UTC), args["expiresAt"].Value.(*time.Time).UTC())
	for field, v := range args {
		assert.NotEqual(t, *resp.DatabaseBackups[0].DownloadURL, v.Value, "the download link must not be exposed (%s)", field)
	}

	args = rdbBackupArgs(resp.DatabaseBackups[1], "fr-par")
	assert.Equal(t, "scaleway.rdb.backup/fr-par/bk-2", args["__id"].Value, "a backup without a region is keyed by the instance's")
	assert.Equal(t, "fr-par", args["region"].Value)
	assert.Equal(t, true, args["sameRegion"].Value)
	assert.Equal(t, llx.NilData, args["sizeBytes"], "an absent size is unknown, not 0 bytes")
	assert.Nil(t, args["expiresAt"].Value)
	assert.Nil(t, args["updatedAt"].Value)
}

func TestNewerUsableBackup(t *testing.T) {
	// Synthetic: no target showed these.
	older := time.Date(2024, 6, 1, 2, 0, 0, 0, time.UTC)
	newer := time.Date(2024, 6, 2, 2, 0, 0, 0, time.UTC)

	assert.Equal(t, &older, newerUsableBackup(nil, "ready", &older))
	assert.Equal(t, &newer, newerUsableBackup(&older, "ready", &newer))
	assert.Equal(t, &newer, newerUsableBackup(&newer, "ready", &older), "an older backup does not move the time back")
	assert.Equal(t, &newer, newerUsableBackup(&older, "exporting", &newer), "only a completed backup can be exported")
	assert.Equal(t, &newer, newerUsableBackup(&older, "restoring", &newer))
	for _, status := range []string{"creating", "error", "deleting", "locked", ""} {
		assert.Equal(t, &older, newerUsableBackup(&older, status, &newer), "a %q backup is not usable", status)
		assert.Nil(t, newerUsableBackup(nil, status, &newer))
	}
	assert.Nil(t, newerUsableBackup(nil, "ready", nil), "a backup without a creation time gives no time")
}

func TestRDBInstanceLastBackupAt(t *testing.T) {
	// Synthetic: the backups of rdbBackupsJSON, where the newest one is still
	// being created, then an instance without backups.
	runtime := testRuntime()
	var resp rdb.ListDatabaseBackupsResponse
	require.NoError(t, json.Unmarshal([]byte(rdbBackupsJSON), &resp))

	in := testRDBInstance(t, runtime, "db-1", "PostgreSQL-16")
	backups := []any{}
	for _, b := range resp.DatabaseBackups {
		res, err := CreateResource(runtime, "scaleway.rdb.backup", rdbBackupArgs(b, "fr-par"))
		require.NoError(t, err)
		res.(*mqlScalewayRdbBackup).cacheInstance = in
		backups = append(backups, res)
	}
	in.Backups = plugin.TValue[[]any]{Data: backups, State: plugin.StateIsSet}
	last, err := in.lastBackupAt()
	require.NoError(t, err)
	require.NotNil(t, last)
	assert.Equal(t, time.Date(2024, 6, 1, 2, 0, 0, 0, time.UTC), last.UTC(), "the backup still being created does not count")

	// backup -> database: the instance has "orders" and no longer has "dropped"
	orders, err := CreateResource(runtime, "scaleway.rdb.database", map[string]*llx.RawData{
		"__id": in.rdbChildID("scaleway.rdb.database", "orders"),
		"name": llx.StringData("orders"),
	})
	require.NoError(t, err)
	in.Databases = plugin.TValue[[]any]{Data: []any{orders}, State: plugin.StateIsSet}
	d, err := backups[0].(*mqlScalewayRdbBackup).database()
	require.NoError(t, err)
	assert.Same(t, orders, d)
	gone := backups[1].(*mqlScalewayRdbBackup)
	d, err = gone.database()
	require.NoError(t, err)
	assert.Nil(t, d)
	assert.NotZero(t, gone.Database.State&plugin.StateIsNull)

	empty := testRDBInstance(t, runtime, "db-2", "PostgreSQL-16")
	empty.Backups = plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}
	last, err = empty.lastBackupAt()
	require.NoError(t, err)
	assert.Nil(t, last)
	assert.NotZero(t, empty.LastBackupAt.State&plugin.StateIsNull, "no backup is null, not a time")
}

func TestRDBSnapshotArgs(t *testing.T) {
	// Synthetic: shaped after the List Snapshots answer of the API reference;
	// no target showed this.
	var resp rdb.ListSnapshotsResponse
	require.NoError(t, json.Unmarshal([]byte(`{"snapshots":[
		{"id": "snap-1", "instance_id": "db-1", "name": "before-upgrade", "status": "ready", "size": 5000000000,
		 "expires_at": "2024-07-01T00:00:00Z", "created_at": "2024-06-01T00:00:00Z", "updated_at": "2024-06-01T00:10:00Z",
		 "instance_name": "orders-db", "node_type": "DB-DEV-S", "volume_type": {"type": "sbs_5k", "class": "sbs"},
		 "region": "fr-par"},
		{"id": "snap-2", "instance_id": "db-1", "name": "odd", "status": "unknown", "size": null,
		 "expires_at": null, "created_at": "2024-06-02T00:00:00Z", "updated_at": null,
		 "instance_name": "orders-db", "node_type": "DB-DEV-S", "volume_type": null, "region": ""}
	],"total_count":2}`), &resp))
	require.Len(t, resp.Snapshots, 2)

	args := rdbSnapshotArgs(resp.Snapshots[0], "nl-ams")
	assert.Equal(t, "scaleway.rdb.snapshot/fr-par/snap-1", args["__id"].Value)
	assert.Equal(t, "before-upgrade", args["name"].Value)
	assert.Equal(t, "ready", args["status"].Value)
	assert.Equal(t, int64(5000000000), args["sizeBytes"].Value)
	assert.Equal(t, "DB-DEV-S", args["nodeType"].Value)
	assert.Equal(t, "sbs_5k", args["volumeType"].Value)
	assert.Equal(t, time.Date(2024, 7, 1, 0, 0, 0, 0, time.UTC), args["expiresAt"].Value.(*time.Time).UTC())

	args = rdbSnapshotArgs(resp.Snapshots[1], "nl-ams")
	assert.Equal(t, "scaleway.rdb.snapshot/nl-ams/snap-2", args["__id"].Value)
	assert.Equal(t, "", args["status"].Value, "an unknown status reads empty")
	assert.Equal(t, llx.NilData, args["sizeBytes"])
	assert.Equal(t, "", args["volumeType"].Value)
	assert.Nil(t, args["expiresAt"].Value)
}

func TestRedisClusterArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/managed-database-redis/ (List Redis™ Database Instances)
	var resp redis.ListClustersResponse
	require.NoError(t, json.Unmarshal([]byte(`{"clusters":[{
		"id": "r-1",
		"name": "cache",
		"project_id": "proj",
		"status": "ready",
		"version": "7.2.5",
		"endpoints": [
			{"id": "e-pub", "port": 6379, "public_network": {}, "ips": ["51.159.20.30"]},
			{"id": "e-priv", "port": 6379, "private_network": {"id": "pn-1", "service_ips": ["172.16.4.30/22"], "zone": "fr-par-1"}, "ips": ["172.16.4.30"]}
		],
		"tags": [],
		"node_type": "RED1-MICRO",
		"created_at": "2024-04-01T10:00:00Z",
		"updated_at": "2024-04-01T10:00:00Z",
		"tls_enabled": false,
		"cluster_settings": [{"name": "maxclients", "value": "1000"}],
		"acl_rules": [{"id": "a1", "ip_cidr": "0.0.0.0/0", "description": "Allow all"}],
		"cluster_size": 1,
		"zone": "fr-par-1",
		"user_name": "default",
		"upgradable_versions": ["7.2.6"]
	}],"total_count":1}`), &resp))
	require.Len(t, resp.Clusters, 1)

	args := redisClusterArgs(resp.Clusters[0])
	assert.Equal(t, "scaleway.redis.cluster/fr-par-1/r-1", args["__id"].Value)
	assert.Equal(t, false, args["tlsEnabled"].Value)
	assert.Equal(t, true, args["hasPublicNetwork"].Value)
	assert.Equal(t, true, args["aclOpenToInternet"].Value)
	assert.Equal(t, []any{map[string]any{"ip": "0.0.0.0/0", "description": "Allow all"}}, args["aclRules"].Value)
	assert.Equal(t, map[string]any{"maxclients": "1000"}, args["settings"].Value)
	endpoints := args["endpoints"].Value.([]any)
	assert.Equal(t, "publicNetwork", endpoints[0].(map[string]any)["type"])
	assert.Equal(t, []any{"51.159.20.30"}, endpoints[0].(map[string]any)["ips"])
	assert.Equal(t, "pn-1", endpoints[1].(map[string]any)["privateNetworkId"])

	// Synthetic: private-only cluster with an office ACL; no target showed this.
	c := resp.Clusters[0]
	c.Endpoints = c.Endpoints[1:]
	require.NoError(t, json.Unmarshal([]byte(`[{"id":"a2","ip_cidr":"203.0.113.0/24","description":"office"}]`), &c.ACLRules))
	args = redisClusterArgs(c)
	assert.Equal(t, false, args["hasPublicNetwork"].Value)
	assert.Equal(t, false, args["aclOpenToInternet"].Value)
}

func TestPrivateNetworkDatabases(t *testing.T) {
	// Synthetic: databases with endpoints on pn-1, on pn-2, and on none.
	runtime := testRuntime()
	rt, err := root(runtime)
	require.NoError(t, err)
	rdbs := []any{}
	for i, ids := range [][]string{{"pn-2", "pn-1"}, {"pn-2"}, nil} {
		id := "rdb-" + string(rune('a'+i))
		res, err := CreateResource(runtime, "scaleway.rdb.instance", map[string]*llx.RawData{
			"__id": llx.StringData("scaleway.rdb.instance/fr-par/" + id),
			"id":   llx.StringData(id),
		})
		require.NoError(t, err)
		res.(*mqlScalewayRdbInstance).cachePrivateNetworkIDs = ids
		rdbs = append(rdbs, res)
	}
	rt.RdbInstances = plugin.TValue[[]any]{Data: rdbs, State: plugin.StateIsSet}
	redises := []any{}
	for i, ids := range [][]string{nil, {"pn-1"}} {
		id := "redis-" + string(rune('a'+i))
		res, err := CreateResource(runtime, "scaleway.redis.cluster", map[string]*llx.RawData{
			"__id": llx.StringData("scaleway.redis.cluster/fr-par-1/" + id),
			"id":   llx.StringData(id),
		})
		require.NoError(t, err)
		res.(*mqlScalewayRedisCluster).cachePrivateNetworkIDs = ids
		redises = append(redises, res)
	}
	rt.RedisClusters = plugin.TValue[[]any]{Data: redises, State: plugin.StateIsSet}

	res, err := CreateResource(runtime, "scaleway.vpc.privateNetwork", map[string]*llx.RawData{
		"__id": llx.StringData("scaleway.vpc.privateNetwork/fr-par/pn-1"),
		"id":   llx.StringData("pn-1"),
	})
	require.NoError(t, err)
	pn := res.(*mqlScalewayVpcPrivateNetwork)

	gotRdb, err := pn.rdbInstances()
	require.NoError(t, err)
	assert.Equal(t, []any{rdbs[0]}, gotRdb)
	gotRedis, err := pn.redisClusters()
	require.NoError(t, err)
	assert.Equal(t, []any{redises[1]}, gotRedis)
}
