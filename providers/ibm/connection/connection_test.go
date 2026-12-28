// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"
	"github.com/IBM/ibm-cos-sdk-go/aws/awserr"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/IBM-Cloud/power-go-client/power/client/p_cloud_p_vm_instances"
	"github.com/IBM/go-sdk-core/v5/core"
	"github.com/IBM/vpc-go-sdk/vpcv1"
	"github.com/go-openapi/runtime"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func TestFilterRegions(t *testing.T) {
	name := func(s string) *string { return &s }
	all := []vpcv1.Region{{Name: name("us-south")}, {Name: name("eu-de")}}

	got, err := filterRegions(all, nil)
	require.NoError(t, err)
	assert.Equal(t, all, got)

	got, err = filterRegions(all, []string{"eu-de"})
	require.NoError(t, err)
	assert.Equal(t, []vpcv1.Region{{Name: name("eu-de")}}, got)

	_, err = filterRegions(all, []string{"xx-nowhere"})
	assert.ErrorContains(t, err, `unknown IBM Cloud VPC region "xx-nowhere"`)
}

// The Power client's errors are go-swagger response types, a runtime.APIError
// for unmodeled statuses, and a plain "Rate Limited" error for 429; all must
// still yield their status.
func TestStatusCodePowerErrors(t *testing.T) {
	forbidden := fmt.Errorf("failed to Get all PVM Instances: %w", p_cloud_p_vm_instances.NewPcloudPvminstancesGetallForbidden())
	assert.Equal(t, http.StatusForbidden, StatusCode(forbidden))

	unmodeled := fmt.Errorf("wrapped: %w", runtime.NewAPIError("unknown", nil, http.StatusTeapot))
	assert.Equal(t, http.StatusTeapot, StatusCode(unmodeled))

	assert.Equal(t, http.StatusTooManyRequests, StatusCode(errors.New("error: Rate Limited. Please try again later")))
	assert.Equal(t, 0, StatusCode(errors.New("dial tcp: connection refused")))
	assert.Equal(t, 0, StatusCode(nil))
}

func TestStatusCodeCosErrors(t *testing.T) {
	denied := awserr.NewRequestFailure(awserr.New("AccessDenied", "Access Denied", nil), 403, "req-1")
	assert.Equal(t, 403, StatusCode(denied))
	assert.Equal(t, 0, StatusCode(awserr.New("RequestError", "send request failed", nil)), "a transport failure carries no status")
}

func TestDatabasesEndpoint(t *testing.T) {
	assert.Equal(t, "https://api.eu-de.databases.cloud.ibm.com/v5/ibm", DatabasesEndpoint("eu-de"))
}

func TestCosEndpoint(t *testing.T) {
	assert.Equal(t, "https://s3.us-south.cloud-object-storage.appdomain.cloud", CosEndpoint("us-south"))
	assert.Equal(t, "https://s3.ams03.cloud-object-storage.appdomain.cloud", CosEndpoint("ams03"))
}

func TestNewIbmConnectionCredentialSource(t *testing.T) {
	cliDir := t.TempDir()
	t.Setenv(EnvCLIConfigHome, cliDir)
	t.Setenv(APIKeyEnvVar, "")
	t.Setenv(LegacyAPIKeyEnvVar, "")
	tok := testJWT(t, map[string]any{
		"exp":     time.Now().Add(time.Hour).Unix(),
		"account": map[string]any{"bss": "acct-cli"},
	})

	// Synthetic: an inventory without credentials does not pick up this
	// host's CLI session; only ParseCLI reads it.
	writeCLIConfig(t, cliDir, map[string]any{"IAMToken": "Bearer " + tok})
	_, err := NewIbmConnection(1, &inventory.Asset{}, &inventory.Config{})
	assert.ErrorContains(t, err, "run `ibmcloud login`")

	// Synthetic: a bearer credential gives a bearer authenticator and the
	// token's account.
	bearerConf := &inventory.Config{Credentials: []*vault.Credential{{Type: vault.CredentialType_bearer, Secret: []byte(tok)}}}
	conn, err := NewIbmConnection(1, &inventory.Asset{}, bearerConf)
	require.NoError(t, err)
	bearer, ok := conn.auth.(*core.BearerTokenAuthenticator)
	require.True(t, ok, "auth is %T", conn.auth)
	assert.Equal(t, tok, bearer.BearerToken)
	assert.Equal(t, "acct-cli", conn.AccountID())
	require.NoError(t, conn.Verify())
	got, err := conn.accessToken()
	require.NoError(t, err)
	assert.Equal(t, tok, got)

	// Synthetic: a bearer credential from another issuer is refused.
	foreign := testJWT(t, map[string]any{"iss": "https://iam.evil.example/identity", "exp": time.Now().Add(time.Hour).Unix(), "account": map[string]any{"bss": "a"}})
	_, err = NewIbmConnection(1, &inventory.Asset{}, &inventory.Config{Credentials: []*vault.Credential{{Type: vault.CredentialType_bearer, Secret: []byte(foreign)}}})
	assert.ErrorContains(t, err, "not by IBM Cloud's IAM")

	// Synthetic: an API key wins over a bearer credential.
	t.Setenv(APIKeyEnvVar, "key")
	conn, err = NewIbmConnection(1, &inventory.Asset{}, bearerConf)
	require.NoError(t, err)
	_, ok = conn.auth.(*core.IamAuthenticator)
	assert.True(t, ok, "auth is %T", conn.auth)
	assert.Empty(t, conn.AccountID())
}

// Synthetic: the answers of the IAM token endpoint to an API key, through the
// SDK's own authenticator; no live account showed this.
func TestVerifyAPIKeyFailures(t *testing.T) {
	for status, tt := range map[int]struct {
		kind llx.ErrorKind
		msg  string
	}{
		http.StatusBadRequest:          {llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, "invalid IBM Cloud API key"},
		http.StatusUnauthorized:        {llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, "invalid IBM Cloud API key"},
		http.StatusServiceUnavailable:  {llx.ErrorKind_ERROR_KIND_UNAVAILABLE, "failed to verify"},
		http.StatusInternalServerError: {llx.ErrorKind_ERROR_KIND_UNSPECIFIED, "failed to verify"},
	} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"errorCode":"BXNIM0415E","errorMessage":"Provided API key could not be found."}`))
			}))
			t.Cleanup(srv.Close)
			auth, err := core.NewIamAuthenticatorBuilder().SetApiKey("key").SetURL(srv.URL).Build()
			require.NoError(t, err)

			err = (&IbmConnection{apiKey: "key", auth: auth}).Verify()
			assert.ErrorContains(t, err, tt.msg)
			assert.Equal(t, tt.kind, llx.KindOf(err))
		})
	}
}
