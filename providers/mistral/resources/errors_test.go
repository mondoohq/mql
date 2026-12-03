// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/mistral/internal/mistralai"
)

func setStructuredErrors(t *testing.T, on bool) {
	t.Helper()
	if on {
		plugin.ReadFeatures(mql.Features{byte(mql.StructuredErrors)})
	} else {
		// a non-empty feature set without the flag turns it off
		plugin.ReadFeatures(mql.Features{byte(mql.MassQueries)})
	}
	t.Cleanup(func() { plugin.ReadFeatures(mql.Features{byte(mql.MassQueries)}) })
}

// Synthetic: status codes as the in-repo client reports them; no live account was checked.
var (
	errKeyRejected = &mistralai.APIError{Message: "Unauthorized", StatusCode: 401}
	errNotAllowed  = &mistralai.APIError{Message: "Forbidden", StatusCode: 403}
	errServer      = &mistralai.APIError{Message: "Internal Server Error", StatusCode: 500}
)

func TestRefusedList_V13KeepsEmptyList(t *testing.T) {
	setStructuredErrors(t, false)
	for _, refused := range []error{errKeyRejected, errNotAllowed} {
		list, err := refusedList(refused)
		assert.NoError(t, err)
		assert.NotNil(t, list)
		assert.Empty(t, list)
	}
}

func TestRefusedList_Classifies(t *testing.T) {
	setStructuredErrors(t, true)

	list, err := refusedList(errNotAllowed)
	assert.Nil(t, list)
	assert.ErrorIs(t, err, llx.ErrForbidden)
	assert.True(t, mistralai.IsAccessDenied(err), "the wrapped APIError is lost")

	list, err = refusedList(errKeyRejected)
	assert.Nil(t, list)
	assert.ErrorIs(t, err, llx.ErrUnauthenticated)
}

func TestRefusedList_PassesOtherErrorsThrough(t *testing.T) {
	for _, on := range []bool{false, true} {
		setStructuredErrors(t, on)
		list, err := refusedList(errServer)
		assert.Nil(t, list)
		assert.Same(t, errServer, err)

		transport := errors.New("request failed: dial tcp: connection refused")
		_, err = refusedList(transport)
		assert.Same(t, transport, err)
	}
}

func TestRefusal_ClassifiesWithoutTheFlag(t *testing.T) {
	setStructuredErrors(t, false)
	assert.ErrorIs(t, refusal(errNotAllowed), llx.ErrForbidden)
	assert.ErrorIs(t, refusal(errKeyRejected), llx.ErrUnauthenticated)
	assert.Same(t, errServer, refusal(errServer))
}
