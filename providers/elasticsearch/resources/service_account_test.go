// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/elasticsearch/connection"
)

// Synthetic: GET /_security/service with one built-in and one user-managed
// account, in the shape the API reference documents; no target showed this.
const serviceAccountsJSON = `{
	"elastic/fleet-server": {
		"type": "built_in",
		"role_descriptor": {
			"cluster": ["monitor", "manage_own_api_key"],
			"indices": [{"names": ["logs-*"], "privileges": ["write", "create_index"], "allow_restricted_indices": false}]
		}
	},
	"acme/ingest": {
		"type": "user_managed",
		"enabled": false,
		"roles": ["ingest_writer"],
		"description": "Ingest pipeline",
		"created_at": 1765400000000,
		"created_by": {"username": "admin", "realm": "native1", "realm_type": "native"},
		"updated_at": 1765500000000,
		"updated_by": {"username": "ops", "realm": "native1", "realm_type": "native"}
	}
}`

func TestServiceAccountArgsBuiltIn(t *testing.T) {
	var resp map[string]esServiceAccount
	require.NoError(t, json.Unmarshal([]byte(serviceAccountsJSON), &resp))

	args := serviceAccountArgs("es", "elastic/fleet-server", resp["elastic/fleet-server"])
	assert.Equal(t, "es/serviceaccount/elastic/fleet-server", args["__id"].Value)
	assert.Equal(t, "elastic", args["namespace"].Value)
	assert.Equal(t, "fleet-server", args["service"].Value)
	assert.Equal(t, "built_in", args["type"].Value)
	assert.Nil(t, args["enabled"].Value)
	assert.Equal(t, []any{}, args["roles"].Value)
	assert.Nil(t, args["description"].Value)
	assert.Nil(t, args["createdAt"].Value)
	assert.Nil(t, args["createdBy"].Value)
	assert.Equal(t, []any{"monitor", "manage_own_api_key"}, args["clusterPrivileges"].Value)
	require.NotNil(t, resp["elastic/fleet-server"].RoleDescriptor)
	assert.Equal(t, []string{"logs-*"}, resp["elastic/fleet-server"].RoleDescriptor.Indices[0].Names)
}

func TestServiceAccountArgsUserManaged(t *testing.T) {
	var resp map[string]esServiceAccount
	require.NoError(t, json.Unmarshal([]byte(serviceAccountsJSON), &resp))

	args := serviceAccountArgs("es", "acme/ingest", resp["acme/ingest"])
	assert.Equal(t, "user_managed", args["type"].Value)
	assert.Equal(t, false, args["enabled"].Value)
	assert.Equal(t, []any{"ingest_writer"}, args["roles"].Value)
	assert.Equal(t, "Ingest pipeline", args["description"].Value)
	assert.Equal(t, time.UnixMilli(1765400000000).UTC(), *args["createdAt"].Value.(*time.Time))
	assert.Equal(t, "admin", args["createdBy"].Value)
	assert.Equal(t, time.UnixMilli(1765500000000).UTC(), *args["updatedAt"].Value.(*time.Time))
	assert.Equal(t, "ops", args["updatedBy"].Value)
	assert.Equal(t, []any{}, args["clusterPrivileges"].Value)
}

func TestServiceAccountArgsLegacyNoType(t *testing.T) {
	// Synthetic: a cluster that predates user-managed accounts omits type; no target showed this.
	var acct esServiceAccount
	require.NoError(t, json.Unmarshal([]byte(`{"role_descriptor": {"cluster": ["monitor"]}}`), &acct))
	args := serviceAccountArgs("es", "elastic/kibana", acct)
	assert.Equal(t, "built_in", args["type"].Value)

	// Synthetic: no type and no role descriptor; type stays null.
	args = serviceAccountArgs("es", "x/y", esServiceAccount{})
	assert.Nil(t, args["type"].Value)
}

func TestServiceCredentialTokenNames(t *testing.T) {
	// Synthetic: GET /_security/service/elastic/fleet-server/credential with
	// two index tokens and one file token; no target showed this.
	var c esServiceCredentials
	require.NoError(t, json.Unmarshal([]byte(`{
		"service_account": "elastic/fleet-server",
		"count": 3,
		"tokens": {"token2": {}, "token1": {}},
		"nodes_credentials": {
			"_nodes": {"total": 2, "successful": 2, "failed": 0},
			"file_tokens": {"file-token": {"nodes": ["node0", "node1"]}}
		}
	}`), &c))
	assert.Equal(t, int64(3), c.Count)
	assert.Equal(t, []any{"token1", "token2"}, indexTokenNames(&c))
	assert.Equal(t, []any{"file-token"}, fileTokenNames(&c))

	// Synthetic: an account with no tokens; both lists empty.
	var none esServiceCredentials
	require.NoError(t, json.Unmarshal([]byte(`{"count": 0, "tokens": {}, "nodes_credentials": {"file_tokens": {}}}`), &none))
	assert.Equal(t, []any{}, indexTokenNames(&none))
	assert.Equal(t, []any{}, fileTokenNames(&none))
}

func TestFetchServiceAccounts(t *testing.T) {
	type answer struct {
		status int
		body   string
	}
	const allTypes = "type=built_in,user_managed"
	tests := []struct {
		name string
		// answers is keyed by the query string of the request.
		answers map[string]answer
		want    []string
	}{
		{
			// Measured: Elasticsearch 9.6.0 container, 2026-12-23. Shortened to
			// one account of each kind, without the role descriptor.
			name: "user-managed accounts are listed only when asked for",
			answers: map[string]answer{
				"": {http.StatusOK, `{"elastic/kibana":{"type":"built_in"}}`},
				allTypes: {http.StatusOK, `{"elastic/kibana":{"type":"built_in"},
					"myns/svc-1":{"type":"user_managed","roles":["mon"],"enabled":true,"created_at":1798012826018}}`},
			},
			want: []string{"elastic/kibana", "myns/svc-1"},
		},
		{
			// Measured: the 400 of an Elasticsearch 9.2.0 container, 2026-12-23.
			// The listing is shortened to one account.
			name: "release without the type parameter",
			answers: map[string]answer{
				"":       {http.StatusOK, `{"elastic/kibana":{"role_descriptor":{"cluster":["monitor"]}}}`},
				allTypes: {http.StatusBadRequest, `{"error":{"root_cause":[{"type":"illegal_argument_exception","reason":"request [/_security/service] contains unrecognized parameter: [type]"}],"type":"illegal_argument_exception","reason":"request [/_security/service] contains unrecognized parameter: [type]"},"status":400}`},
			},
			want: []string{"elastic/kibana"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				a, ok := tt.answers[r.URL.RawQuery]
				if !ok || r.URL.Path != "/_security/service" {
					a = answer{http.StatusNotFound, "{}"}
				}
				w.Header().Set("X-Elastic-Product", "Elasticsearch")
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(a.status)
				_, _ = io.WriteString(w, a.body)
			}))
			defer srv.Close()
			u, err := url.Parse(srv.URL)
			require.NoError(t, err)
			conn, err := connection.NewElasticsearchConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{
				connection.OptionScheme: "http",
				connection.OptionHost:   u.Hostname(),
				connection.OptionPort:   u.Port(),
			}})
			require.NoError(t, err)

			got, err := fetchServiceAccounts(conn)
			require.NoError(t, err)
			assert.Equal(t, tt.want, slices.Sorted(maps.Keys(got)))
		})
	}
}
