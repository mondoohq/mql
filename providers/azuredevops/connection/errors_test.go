// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: the client's error for each status.
func TestClassify(t *testing.T) {
	assert.NoError(t, Classify(nil))
	for status, want := range map[int]llx.ErrorKind{
		401: llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED,
		403: llx.ErrorKind_ERROR_KIND_FORBIDDEN,
		// missing, or not visible to the credential
		404: llx.ErrorKind_ERROR_KIND_UNSPECIFIED,
		429: llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS,
		500: llx.ErrorKind_ERROR_KIND_UNSPECIFIED,
		503: llx.ErrorKind_ERROR_KIND_UNAVAILABLE,
	} {
		cause := &APIError{Status: status, Path: "/x"}
		err := Classify(fmt.Errorf("reading: %w", cause))
		assert.Equal(t, want, llx.KindOf(err), status)
		assert.ErrorIs(t, err, cause, "the cause stays inspectable")
	}

	var e *llx.Error
	require.ErrorAs(t, Classify(&APIError{Status: 429, RetryAfter: 30 * time.Second}), &e)
	assert.Equal(t, 30*time.Second, e.RetryAfter)

	reset := errors.New("connection reset")
	assert.Equal(t, reset, Classify(reset))
}

// Synthetic: Entra's answer to a wrong client secret, and a token request that
// got no answer.
func TestClassifyEntraFailures(t *testing.T) {
	rejected := fmt.Errorf("cannot mint an Entra token: %w", &azidentity.AuthenticationFailedError{
		RawResponse: &http.Response{StatusCode: 401, Request: httptest.NewRequest(http.MethodPost, "/token", nil), Body: http.NoBody},
	})
	assert.ErrorIs(t, Classify(rejected), llx.ErrUnauthenticated)
	noAnswer := fmt.Errorf("cannot mint an Entra token: %w", &azidentity.AuthenticationFailedError{})
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(Classify(noAnswer)))
}

// The client's own error for a port nothing listens on.
func TestClassifyConnectionRefused(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	c, err := NewClient("any-org", patAuth(t, "token"), ClientOptions{Endpoint: url, Sleep: (&sleeper{}).Sleep})
	require.NoError(t, err)
	_, err = c.ConnectionData(context.Background())
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(Classify(err)))
}
