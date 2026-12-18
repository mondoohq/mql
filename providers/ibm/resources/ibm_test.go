// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestGetAccount(t *testing.T) {
	var urls []string
	// Synthetic: an account in the shape of the Account Management API's
	// GET /v4/accounts/{account_id} response.
	url := jsonServer(t, http.StatusOK, []string{`{"name": "acct", "id": "acc", "owner": "owner@example.com",
		"owner_userid": "owner@example.com", "owner_iamid": "IBMid-1", "type": "PAYG", "status": "ACTIVE",
		"linked_softlayer_account": "", "team_directory_enabled": false, "traits": {"eu_supported": false, "poc": false, "hippa": false}}`}, &urls)
	a, err := getAccount(accountManagement(t, url), "acc")
	require.NoError(t, err)
	assert.Equal(t, []string{"/v4/accounts/acc"}, urls)
	assert.Equal(t, "acct", derefStr(a.Name))
	assert.Equal(t, "PAYG", derefStr(a.Type))
	assert.Equal(t, "ACTIVE", derefStr(a.Status))
	assert.Equal(t, "IBMid-1", derefStr(a.OwnerIamid))

	refused := jsonServer(t, http.StatusForbidden, []string{`{"errors":[{"code":"x","message":"refused"}]}`}, nil)
	a, err = getAccount(accountManagement(t, refused), "acc")
	assert.Nil(t, a)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err), "a refusal is an error, not an empty account")
}
