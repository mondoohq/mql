// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/db/v1/instances"
	"github.com/gophercloud/gophercloud/v2/openstack/db/v1/users"
	"github.com/gophercloud/gophercloud/v2/pagination"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

func TestDatabaseInstanceAccessByID(t *testing.T) {
	// Synthetic: no Trove target was available. The shapes follow the instance
	// view in Trove's source (trove/instance/views.py), which reports the
	// stored `access` object as the user set it, an object with only a derived
	// `is_public` for an instance that has none stored, and an empty object
	// when it has neither. The instance without the key stands for Trove
	// before Victoria.
	raw := `{"instances": [
		{"id": "db-public", "name": "shop", "access": {"is_public": true, "allowed_cidrs": ["203.0.113.0/24", "198.51.100.7/32"]}},
		{"id": "db-private", "name": "ledger", "access": {"is_public": false, "allowed_cidrs": []}},
		{"id": "db-derived", "name": "cache", "access": {"is_public": true}},
		{"id": "db-empty", "name": "queue", "access": {}},
		{"id": "db-old", "name": "legacy"}
	]}`
	var body map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &body))
	page := instances.InstancePage{LinkedPageBase: pagination.LinkedPageBase{
		PageResult: pagination.PageResult{Result: gophercloud.Result{Body: body}},
	}}

	access, err := databaseInstanceAccessByID(page)
	require.NoError(t, err)
	require.Len(t, access, 5)

	t.Run("public flag and CIDR list", func(t *testing.T) {
		a := access["db-public"]
		require.NotNil(t, a.IsPublic)
		assert.True(t, *a.IsPublic)
		assert.Equal(t,
			llx.ArrayData([]any{"203.0.113.0/24", "198.51.100.7/32"}, types.String),
			a.allowedCidrsData())
	})

	t.Run("explicit false and empty list are not null", func(t *testing.T) {
		a := access["db-private"]
		require.NotNil(t, a.IsPublic)
		assert.False(t, *a.IsPublic)
		assert.Equal(t, llx.ArrayData([]any{}, types.String), a.allowedCidrsData())
	})

	t.Run("absent CIDR list is null", func(t *testing.T) {
		a := access["db-derived"]
		require.NotNil(t, a.IsPublic)
		assert.True(t, *a.IsPublic)
		assert.Same(t, llx.NilData, a.allowedCidrsData())
	})

	t.Run("empty access object is null", func(t *testing.T) {
		a := access["db-empty"]
		assert.Nil(t, a.IsPublic)
		assert.Same(t, llx.NilData, a.allowedCidrsData())
	})

	t.Run("absent access object is null", func(t *testing.T) {
		a, ok := access["db-old"]
		require.True(t, ok)
		assert.Nil(t, a.IsPublic)
		assert.Same(t, llx.NilData, a.allowedCidrsData())
	})
}

func TestDatabaseInstanceReplicationByID(t *testing.T) {
	// Synthetic: no Trove target was available. The shapes follow the instance
	// view in Trove's source (trove/instance/views.py), which adds `replica_of`
	// ({id, links}) to a replica and `replicas` ([{id, links}]) to an instance
	// that has replicas, and leaves both keys out otherwise.
	raw := `{"instances": [
		{"id": "db-primary", "name": "shop", "replicas": [
			{"id": "db-replica-1", "links": [{"rel": "self", "href": "https://trove.example/v1.0/p1/instances/db-replica-1"}]},
			{"id": "db-replica-2", "links": []}
		]},
		{"id": "db-replica-1", "name": "shop-r1", "replica_of": {"id": "db-primary", "links": []}},
		{"id": "db-replica-2", "name": "shop-r2", "replica_of": {"id": "db-primary", "links": []}},
		{"id": "db-alone", "name": "ledger"}
	]}`
	var body map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &body))
	page := instances.InstancePage{LinkedPageBase: pagination.LinkedPageBase{
		PageResult: pagination.PageResult{Result: gophercloud.Result{Body: body}},
	}}

	replication, err := databaseInstanceReplicationByID(page)
	require.NoError(t, err)
	require.Len(t, replication, 4)

	t.Run("primary lists its replicas and has no source", func(t *testing.T) {
		r := replication["db-primary"]
		assert.Equal(t, []string{"db-replica-1", "db-replica-2"}, r.replicaIDs())
		assert.Empty(t, r.sourceID())
	})

	t.Run("replica names its source and has no replicas", func(t *testing.T) {
		r := replication["db-replica-2"]
		assert.Equal(t, "db-primary", r.sourceID())
		assert.Empty(t, r.replicaIDs())
	})

	t.Run("instance without replication has neither", func(t *testing.T) {
		r, ok := replication["db-alone"]
		require.True(t, ok)
		assert.Empty(t, r.sourceID())
		assert.Empty(t, r.replicaIDs())
	})
}

func TestExtractDatabaseUserAccounts(t *testing.T) {
	// Synthetic: no Trove target was available. The shape follows UsersView in
	// Trove's source (trove/extensions/common/views.py): name, host and a list
	// of {name} databases per user. The account without a host stands for a
	// datastore whose accounts have none.
	raw := `{"users": [
		{"name": "app", "host": "%", "databases": [{"name": "shop"}, {"name": "audit"}]},
		{"name": "app", "host": "10.0.0.5", "databases": [{"name": "shop"}]},
		{"name": "report", "host": "%", "databases": []},
		{"name": "pguser", "host": null, "databases": [{"name": "ledger"}]}
	]}`
	var body map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &body))
	page := users.UserPage{LinkedPageBase: pagination.LinkedPageBase{
		PageResult: pagination.PageResult{Result: gophercloud.Result{Body: body}},
	}}

	accounts, err := extractDatabaseUserAccounts(page)
	require.NoError(t, err)
	require.Len(t, accounts, 4)

	t.Run("host and database names", func(t *testing.T) {
		require.NotNil(t, accounts[0].Host)
		assert.Equal(t, "%", *accounts[0].Host)
		assert.Equal(t, []string{"shop", "audit"}, accounts[0].databaseNames())
	})

	t.Run("same name on two hosts has two keys", func(t *testing.T) {
		assert.Equal(t, "app", accounts[1].Name)
		assert.Equal(t, "app@%", accounts[0].accountKey())
		assert.Equal(t, "app@10.0.0.5", accounts[1].accountKey())
	})

	t.Run("no databases is an empty list", func(t *testing.T) {
		assert.Empty(t, accounts[2].databaseNames())
	})

	t.Run("absent host is null, not empty", func(t *testing.T) {
		assert.Nil(t, accounts[3].Host)
		assert.Equal(t, "pguser", accounts[3].accountKey())
	})
}

func TestDatabaseRootEnabled(t *testing.T) {
	result := func(raw string) instances.IsRootEnabledResult {
		var body map[string]any
		require.NoError(t, json.Unmarshal([]byte(raw), &body))
		return instances.IsRootEnabledResult{Result: gophercloud.Result{Body: body}}
	}

	// Synthetic: no Trove target was available. RootEnabledView in Trove's
	// source (trove/extensions/common/views.py) answers {"rootEnabled": bool}.
	t.Run("enabled", func(t *testing.T) {
		enabled, err := databaseRootEnabled(result(`{"rootEnabled": true}`))
		require.NoError(t, err)
		require.NotNil(t, enabled)
		assert.True(t, *enabled)
	})

	t.Run("disabled is false, not null", func(t *testing.T) {
		enabled, err := databaseRootEnabled(result(`{"rootEnabled": false}`))
		require.NoError(t, err)
		require.NotNil(t, enabled)
		assert.False(t, *enabled)
	})

	// Synthetic: an answer without the setting; no target showed this.
	t.Run("answer without the setting is null, not false", func(t *testing.T) {
		enabled, err := databaseRootEnabled(result(`{}`))
		require.NoError(t, err)
		assert.Nil(t, enabled)
	})

	// Synthetic: a failed call has no body; no target showed this.
	t.Run("failed call returns its error", func(t *testing.T) {
		failed := instances.IsRootEnabledResult{Result: gophercloud.Result{
			Err: gophercloud.ErrUnexpectedResponseCode{Actual: 501},
		}}
		enabled, err := databaseRootEnabled(failed)
		assert.Error(t, err)
		assert.Nil(t, enabled)
	})
}

func TestDatabaseRootUnanswered(t *testing.T) {
	// Synthetic: the statuses follow the exception map in Trove's source
	// (trove/common/wsgi.py): 401 and 403 for a refused caller, 404 for a
	// missing instance, 422 for an instance that is not running, and 501 for a
	// datastore without root support. No target showed these.
	for _, status := range []int{404, 422, 501} {
		assert.True(t, databaseRootUnanswered(gophercloud.ErrUnexpectedResponseCode{Actual: status}), "status %d", status)
	}
	// A refused call (401, 403) is an error, never a null.
	for _, status := range []int{400, 401, 403, 429, 500, 503} {
		assert.False(t, databaseRootUnanswered(gophercloud.ErrUnexpectedResponseCode{Actual: status}), "status %d", status)
	}
	assert.False(t, databaseRootUnanswered(errors.New("dial tcp: connection refused")))
}

func TestClassifyDatabaseError(t *testing.T) {
	// Synthetic: statuses as Trove maps them (trove/common/wsgi.py); no target
	// showed these.
	t.Run("refused caller is forbidden", func(t *testing.T) {
		err := classifyDatabaseError(gophercloud.ErrUnexpectedResponseCode{Actual: 403})
		assert.ErrorIs(t, err, llx.ErrForbidden)
	})

	t.Run("unsupported datastore is not applicable", func(t *testing.T) {
		err := classifyDatabaseError(gophercloud.ErrUnexpectedResponseCode{Actual: 501})
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(err))
	})

	t.Run("server error stays unclassified", func(t *testing.T) {
		err := classifyDatabaseError(gophercloud.ErrUnexpectedResponseCode{Actual: 500})
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
	})

	t.Run("transport error stays unclassified", func(t *testing.T) {
		err := classifyDatabaseError(errors.New("dial tcp: connection refused"))
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
	})
}
