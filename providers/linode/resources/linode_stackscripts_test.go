// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/linode/linodego"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/linode/connection"
)

const (
	// Synthetic: the field set of
	// https://techdocs.akamai.com/linode-api/reference/get-stack-scripts with
	// a placeholder script body; no target showed this.
	stackScriptPublic = `{"created":"2018-01-01T00:01:01","deployments_active":1,"deployments_total":12,"description":"This StackScript installs and configures MySQL","id":10079,"images":["linode/debian13","linode/ubuntu24.04"],"is_public":true,"label":"a-stackscript","mine":true,"rev_note":"Set up MySQL","script":"#!/bin/bash\necho placeholder","updated":"2018-01-02T00:01:01","user_defined_fields":[{"default":"placeholder-default","example":"example-value","label":"Enter the DB password","name":"DB_PASSWORD"},{"label":"Enter the DB name","name":"DB_NAME","oneOf":"app,test"}],"username":"adevi"}`
	// Synthetic: a private StackScript with every optional value unset, made
	// by a user who is no longer on the account; no target showed this.
	stackScriptPrivate = `{"id":2,"label":"bootstrap","images":["any/all"],"is_public":false,"mine":true,"deployments_active":0,"deployments_total":0,"description":"","rev_note":"","script":"#!/bin/sh","user_defined_fields":[],"username":"former_admin"}`
	// Synthetic: a public StackScript of another account, as the endpoint
	// lists it when the filter is not applied; no target showed this.
	stackScriptForeign = `{"id":3,"label":"community-script","images":["any/all"],"is_public":true,"mine":false,"deployments_active":900,"deployments_total":5000,"username":"someone_else"}`
)

func TestStackScripts(t *testing.T) {
	r, calls := testRoot(t, apiRoutes{
		"/linode/stackscripts": page(stackScriptPublic, stackScriptPrivate, stackScriptForeign),
		// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-users
		"/account/users": page(`{"username":"adevi","email":"adevi@example.com","restricted":false,"tfa_enabled":true,"ssh_keys":[]}`),
	})
	list := r.GetStackScripts()
	require.NoError(t, list.Error)
	// The StackScript of another account is left out.
	require.Len(t, list.Data, 2)

	s := list.Data[0].(*mqlLinodeStackScript)
	assert.Equal(t, int64(10079), s.Id.Data)
	assert.Equal(t, "a-stackscript", s.Label.Data)
	assert.Equal(t, "This StackScript installs and configures MySQL", s.Description.Data)
	assert.True(t, s.Public.Data)
	assert.Equal(t, []any{"linode/debian13", "linode/ubuntu24.04"}, s.Images.Data)
	assert.Equal(t, int64(12), s.DeploymentCount.Data)
	assert.Equal(t, int64(1), s.ActiveDeploymentCount.Data)
	assert.Equal(t, "Set up MySQL", s.RevisionNote.Data)
	assert.Equal(t, []any{"DB_PASSWORD", "DB_NAME"}, s.UserDefinedFieldNames.Data)
	assert.Equal(t, "adevi", s.CreatedByName.Data)
	assert.Equal(t, time.Date(2018, 1, 1, 0, 1, 1, 0, time.UTC), s.CreatedAt.Data.UTC())
	assert.Equal(t, time.Date(2018, 1, 2, 0, 1, 1, 0, time.UTC), s.UpdatedAt.Data.UTC())
	creator := s.GetCreatedBy()
	require.NoError(t, creator.Error)
	require.NotNil(t, creator.Data)
	assert.Equal(t, "adevi", creator.Data.Username.Data)

	private := list.Data[1].(*mqlLinodeStackScript)
	assert.False(t, private.Public.Data)
	assert.True(t, private.Description.IsNull())
	assert.True(t, private.RevisionNote.IsNull())
	assert.Empty(t, private.UserDefinedFieldNames.Data)
	assert.True(t, private.CreatedAt.IsNull(), "an absent timestamp is null, not year 1")
	assert.True(t, private.UpdatedAt.IsNull())
	// The name of a deleted creator is kept, the user is null.
	assert.Equal(t, "former_admin", private.CreatedByName.Data)
	assert.True(t, private.GetCreatedBy().IsNull())
	// Both creators resolve through one read of the user list.
	assert.Equal(t, 1, calls.get("/account/users"))
}

// Synthetic: a two-page list. Every page must carry the filter that keeps
// the list to the account's own StackScripts; no target showed this.
func TestStackScriptsFilterAndPages(t *testing.T) {
	pages := map[string]string{
		"1": `{"data":[` + stackScriptPublic + `],"page":1,"pages":2,"results":2}`,
		"2": `{"data":[` + stackScriptPrivate + `],"page":2,"pages":2,"results":2}`,
	}
	var mu sync.Mutex
	var filters []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.TrimPrefix(req.URL.Path, "/v4") != "/linode/stackscripts" {
			t.Errorf("unexpected request: %s", req.URL.Path)
			return
		}
		mu.Lock()
		filters = append(filters, req.Header.Get("X-Filter"))
		mu.Unlock()
		body, ok := pages[req.URL.Query().Get("page")]
		if !ok {
			t.Errorf("unexpected page %q", req.URL.Query().Get("page"))
			body = pages["1"]
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	c, err := connection.NewLinodeConnection(0, &inventory.Asset{}, &inventory.Config{
		Options: map[string]string{connection.OPTION_TOKEN: "t", connection.OPTION_API_URL: srv.URL},
	})
	require.NoError(t, err)
	r, err := root(plugin.NewRuntime(c, nil, false, CreateResource, NewResource, GetData, SetData, nil))
	require.NoError(t, err)

	list := r.GetStackScripts()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 2)
	assert.Equal(t, int64(2), list.Data[1].(*mqlLinodeStackScript).Id.Data)

	require.Len(t, filters, 2)
	for _, f := range filters {
		var got map[string]any
		require.NoError(t, json.Unmarshal([]byte(f), &got), "X-Filter %q", f)
		assert.Equal(t, map[string]any{"mine": true}, got)
	}
}

// Synthetic: a token without the stackscripts scope; no target showed this.
func TestStackScriptsForbidden(t *testing.T) {
	r, _ := testRoot(t, apiRoutes{"/linode/stackscripts": `!403 {"errors":[{"reason":"Your OAuth token is not authorized to use this endpoint."}]}`})
	list := r.GetStackScripts()
	require.Error(t, list.Error)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(list.Error))
	var lErr *llx.Error
	require.True(t, errors.As(list.Error, &lErr))
	assert.Equal(t, []string{"stackscripts:read_only"}, lErr.Permissions)
}

// Synthetic: UDF lists as the SDK decodes them; no target showed this.
func TestUdfNames(t *testing.T) {
	assert.Empty(t, udfNames(nil))
	assert.Empty(t, udfNames(&[]linodego.StackscriptUDF{}))
	assert.Equal(t, []string{"token", "region"}, udfNames(&[]linodego.StackscriptUDF{
		{Name: "token", Label: "API token", Default: "placeholder"},
		{Label: "a field without a name"},
		{Name: "region", OneOf: "us-east,eu-west"},
	}))
}
