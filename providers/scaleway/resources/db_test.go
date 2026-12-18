// Copyright Mondoo, Inc. 2024, 2026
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
