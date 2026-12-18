// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDatabaseUserAuthPlugin(t *testing.T) {
	t.Run("reads the MySQL auth plugin", func(t *testing.T) {
		u := &godo.DatabaseUser{MySQLSettings: &godo.DatabaseMySQLUserSettings{AuthPlugin: "caching_sha2_password"}}
		assert.Equal(t, "caching_sha2_password", databaseUserAuthPlugin(u))
	})

	t.Run("is empty on engines without MySQL settings", func(t *testing.T) {
		assert.Empty(t, databaseUserAuthPlugin(&godo.DatabaseUser{}))
	})
}

func TestDatabaseUserKafkaAcls(t *testing.T) {
	t.Run("maps every grant", func(t *testing.T) {
		u := &godo.DatabaseUser{Settings: &godo.DatabaseUserSettings{
			ACL: []*godo.KafkaACL{
				{ID: "acl-1", Topic: "events", Permission: "produce"},
				{ID: "acl-2", Topic: "events", Permission: "consume"},
			},
		}}

		// Two grants on the same topic must both survive — this is why the
		// field is a list rather than a topic-keyed map.
		assert.Equal(t, []any{
			map[string]any{"id": "acl-1", "topic": "events", "permission": "produce"},
			map[string]any{"id": "acl-2", "topic": "events", "permission": "consume"},
		}, databaseUserKafkaAcls(u))
	})

	t.Run("skips nil grants", func(t *testing.T) {
		u := &godo.DatabaseUser{Settings: &godo.DatabaseUserSettings{
			ACL: []*godo.KafkaACL{nil, {ID: "acl-1", Topic: "events", Permission: "produce"}},
		}}
		assert.Len(t, databaseUserKafkaAcls(u), 1)
	})

	t.Run("is empty on engines without settings", func(t *testing.T) {
		assert.Empty(t, databaseUserKafkaAcls(&godo.DatabaseUser{}))
	})
}

func TestDatabaseUserOpenSearchAcls(t *testing.T) {
	t.Run("maps every grant", func(t *testing.T) {
		u := &godo.DatabaseUser{Settings: &godo.DatabaseUserSettings{
			OpenSearchACL: []*godo.OpenSearchACL{{Index: "logs-*", Permission: "read"}},
		}}
		assert.Equal(t, []any{
			map[string]any{"index": "logs-*", "permission": "read"},
		}, databaseUserOpenSearchAcls(u))
	})

	t.Run("skips nil grants", func(t *testing.T) {
		u := &godo.DatabaseUser{Settings: &godo.DatabaseUserSettings{
			OpenSearchACL: []*godo.OpenSearchACL{nil},
		}}
		assert.Empty(t, databaseUserOpenSearchAcls(u))
	})

	t.Run("is empty on engines without settings", func(t *testing.T) {
		assert.Empty(t, databaseUserOpenSearchAcls(&godo.DatabaseUser{}))
	})
}

func TestDatabaseUserMongo(t *testing.T) {
	t.Run("reads the databases and role", func(t *testing.T) {
		u := &godo.DatabaseUser{Settings: &godo.DatabaseUserSettings{
			MongoUserSettings: &godo.MongoUserSettings{
				Databases: []string{"admin", "reporting"},
				Role:      "readAnyDatabase",
			},
		}}
		assert.Equal(t, []any{"admin", "reporting"}, databaseUserMongoDatabases(u))
		assert.Equal(t, "readAnyDatabase", databaseUserMongoRole(u))
	})

	t.Run("is empty when settings are present but not MongoDB", func(t *testing.T) {
		u := &godo.DatabaseUser{Settings: &godo.DatabaseUserSettings{}}
		assert.Empty(t, databaseUserMongoDatabases(u))
		assert.Empty(t, databaseUserMongoRole(u))
	})

	t.Run("is empty on engines without settings", func(t *testing.T) {
		assert.Empty(t, databaseUserMongoDatabases(&godo.DatabaseUser{}))
		assert.Empty(t, databaseUserMongoRole(&godo.DatabaseUser{}))
	})
}

func TestProjectResourceType(t *testing.T) {
	cases := []struct {
		urn  string
		want string
	}{
		{"do:droplet:4126873", "droplet"},
		{"do:kubernetes:bd5f5959-5e1e-4205-a714-a914373942af", "kubernetes"},
		{"do:dbaas:abc-123", "dbaas"},
		{"do:space:my-bucket", "space"},
		{"do:loadbalancer:abc", "loadbalancer"},
		{"not-a-urn", ""},
		{"do:droplet", ""},
		{"", ""},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, projectResourceType(c.urn), "projectResourceType(%q)", c.urn)
	}
}

func TestDatabaseUserKafkaGrantArgs(t *testing.T) {
	// Synthetic: a Kafka user with two grants on one topic, decoded from the
	// API shape; the live account has no Kafka cluster.
	raw := `{"name":"app","settings":{"acl":[{"id":"acl-1","topic":"events","permission":"produce_consume"},{"topic":"audit","permission":"consume"}]}}`
	var u godo.DatabaseUser
	require.NoError(t, json.Unmarshal([]byte(raw), &u))
	require.Len(t, u.Settings.ACL, 2)

	args, err := databaseUserKafkaGrantArgs("db-1", "app", 0, u.Settings.ACL[0])
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.database.user.kafkaAcl/db-1/app/acl-1", args["__id"].Value)
	assert.Equal(t, "acl-1", args["id"].Value)
	assert.Equal(t, "events", args["topic"].Value)
	assert.Equal(t, "produce_consume", args["permission"].Value)

	// A grant without an id is keyed by position and reports a null id.
	args, err = databaseUserKafkaGrantArgs("db-1", "app", 1, u.Settings.ACL[1])
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.database.user.kafkaAcl/db-1/app/#1", args["__id"].Value)
	assert.Nil(t, args["id"].Value)
	assert.Equal(t, "audit", args["topic"].Value)
	assert.Equal(t, "consume", args["permission"].Value)
}

func TestDatabaseUserOpenSearchGrantArgs(t *testing.T) {
	// Synthetic: an OpenSearch user with one index grant; the live account
	// has no OpenSearch cluster.
	raw := `{"name":"reader","settings":{"opensearch_acl":[{"index":"logs-*","permission":"read"}]}}`
	var u godo.DatabaseUser
	require.NoError(t, json.Unmarshal([]byte(raw), &u))
	require.Len(t, u.Settings.OpenSearchACL, 1)

	args, err := databaseUserOpenSearchGrantArgs("db-1", "reader", 0, u.Settings.OpenSearchACL[0])
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.database.user.opensearchAcl/db-1/reader/0", args["__id"].Value)
	assert.Equal(t, "logs-*", args["index"].Value)
	assert.Equal(t, "read", args["permission"].Value)
}
