// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/buildkite/connection"
)

func gqlServer(t *testing.T, handle func(vars map[string]any) string) (*connection.BuildkiteConnection, *int) {
	t.Helper()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var req struct {
			Variables map[string]any `json:"variables"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		_, _ = io.WriteString(w, handle(req.Variables))
	}))
	t.Cleanup(srv.Close)
	c, err := connection.NewTestConnection("acme", srv.URL+"/", srv.URL+"/graphql", srv.Client())
	require.NoError(t, err)
	return c, &calls
}

// Synthetic: cursor pagination as described at
// https://buildkite.com/docs/apis/graphql/graphql-tutorials/pagination; no
// target showed this.
func TestGraphQLListWalksCursors(t *testing.T) {
	c, calls := gqlServer(t, func(vars map[string]any) string {
		assert.Equal(t, "acme", vars["slug"])
		switch vars["cursor"] {
		case nil:
			return `{"data":{"organization":{"list":{"pageInfo":{"hasNextPage":true,"endCursor":"c1"},"edges":[{"node":{"uuid":"m1","role":"ADMIN"}},{"node":null}]}}}}`
		case "c1":
			return `{"data":{"organization":{"list":{"pageInfo":{"hasNextPage":false,"endCursor":"c2"},"edges":[{"node":{"uuid":"m2","role":"MEMBER"}}]}}}}`
		}
		t.Errorf("unexpected cursor %v", vars["cursor"])
		return `{}`
	})
	got, err := graphQLList[memberRecord](context.Background(), c, membersQuery)
	require.NoError(t, err)
	assert.Equal(t, 2, *calls)
	require.Len(t, got, 2)
	assert.Equal(t, "m1", got[0].UUID)
	assert.Equal(t, "MEMBER", got[1].Role)
}

// Synthetic: a server that repeats its end cursor; no target showed this.
func TestGraphQLListStopsOnRepeatedCursor(t *testing.T) {
	c, calls := gqlServer(t, func(vars map[string]any) string {
		return `{"data":{"organization":{"list":{"pageInfo":{"hasNextPage":true,"endCursor":"same"},"edges":[{"node":{"uuid":"x"}}]}}}}`
	})
	got, err := graphQLList[memberRecord](context.Background(), c, membersQuery)
	require.NoError(t, err)
	assert.Equal(t, 2, *calls)
	assert.Len(t, got, 2)
}

func TestGraphQLListNullOrganizationIsAnError(t *testing.T) {
	c, _ := gqlServer(t, func(vars map[string]any) string {
		return `{"data":{"organization":null}}`
	})
	_, err := graphQLList[memberRecord](context.Background(), c, membersQuery)
	assert.ErrorContains(t, err, "not found or not accessible")
}

func TestGraphQLListNullListIsEmpty(t *testing.T) {
	c, _ := gqlServer(t, func(vars map[string]any) string {
		return `{"data":{"organization":{"list":null}}}`
	})
	got, err := graphQLList[ruleRecord](context.Background(), c, rulesQuery)
	require.NoError(t, err)
	assert.Empty(t, got)
}
