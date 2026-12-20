// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

const testRoleArn = "qcs::cam::uin/100000000001:roleName/mql-readonly"

// randomValue returns a fresh random string, so no credential-shaped literal
// lives in the source.
func randomValue(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return hex.EncodeToString(b)
}

// stsRequest is what the fake STS endpoint saw for one exchange.
type stsRequest struct {
	method  string
	action  string
	version string
	region  string
	auth    string
	params  map[string]any
}

// fakeSTS answers AssumeRoleWithWebIdentity. answer builds the Response
// object for the n-th call (starting at 1).
type fakeSTS struct {
	t      *testing.T
	srv    *httptest.Server
	mu     sync.Mutex
	seen   []stsRequest
	answer func(n int) string
}

func newFakeSTS(t *testing.T, answer func(n int) string) *fakeSTS {
	f := &fakeSTS{t: t, answer: answer}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		params := map[string]any{}
		require.NoError(t, json.Unmarshal(body, &params))
		f.mu.Lock()
		f.seen = append(f.seen, stsRequest{
			method:  r.Method,
			action:  r.Header.Get("X-TC-Action"),
			version: r.Header.Get("X-TC-Version"),
			region:  r.Header.Get("X-TC-Region"),
			auth:    r.Header.Get("Authorization"),
			params:  params,
		})
		n := len(f.seen)
		f.mu.Unlock()
		_, _ = io.WriteString(w, `{"Response":`+f.answer(n)+`}`)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeSTS) endpoint() string {
	return strings.TrimPrefix(f.srv.URL, "http://")
}

func (f *fakeSTS) requests() []stsRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]stsRequest(nil), f.seen...)
}

// credentialAnswer is a successful exchange, following the
// AssumeRoleWithWebIdentity reference
// (https://www.tencentcloud.com/document/api/1150/49454).
func credentialAnswer(secretID, secretKey, token string, expires time.Time) string {
	return `{"Credentials":{"Token":"` + token + `","TmpSecretId":"` + secretID + `","TmpSecretKey":"` + secretKey +
		`"},"ExpiredTime":` + strconv.FormatInt(expires.Unix(), 10) + `,"Expiration":"` +
		expires.UTC().Format(time.RFC3339) + `","RequestId":"r"}`
}

func errorAnswer(code string) string {
	return `{"Error":{"Code":"` + code + `","Message":"refused"},"RequestId":"r"}`
}

func writeTokenFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

func clearCredentialEnv(t *testing.T) {
	t.Helper()
	for _, e := range []string{EnvSecretID, EnvSecretKey, EnvSecurityToken, EnvRegion, EnvTkeProviderID, EnvTkeRoleArn, EnvTkeIdentityTokenFile} {
		t.Setenv(e, "")
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("TENCENTCLOUD_CREDENTIALS_FILE", "")
}

func TestOIDCConfigFrom(t *testing.T) {
	// Synthetic: flags, the TKE environment fallback and half a configuration; no target showed this.
	clearCredentialEnv(t)

	_, ok, err := oidcConfigFrom(nil)
	require.NoError(t, err)
	assert.False(t, ok, "nothing set means no workload identity federation")

	cfg, ok, err := oidcConfigFrom(map[string]string{
		OptionOIDCProviderID:    "github",
		OptionRoleArn:           testRoleArn,
		OptionIdentityTokenFile: "/run/token",
	})
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, oidcConfig{providerID: "github", roleArn: testRoleArn, tokenFile: "/run/token"}, cfg)

	t.Setenv(EnvTkeProviderID, "tke-idp")
	t.Setenv(EnvTkeRoleArn, testRoleArn)
	t.Setenv(EnvTkeIdentityTokenFile, "/var/run/secrets/tke/token")
	cfg, ok, err = oidcConfigFrom(map[string]string{OptionOIDCProviderID: "github"})
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "github", cfg.providerID, "a flag wins over the TKE variable")
	assert.Equal(t, "/var/run/secrets/tke/token", cfg.tokenFile)

	t.Setenv(EnvTkeProviderID, "")
	t.Setenv(EnvTkeRoleArn, "")
	_, ok, err = oidcConfigFrom(nil)
	require.Error(t, err, "a token file without a provider and role is an error, not a silent fallback")
	assert.False(t, ok)
	assert.Contains(t, err.Error(), "--"+OptionOIDCProviderID)
	assert.Contains(t, err.Error(), "--"+OptionRoleArn)
	assert.NotContains(t, err.Error(), "--"+OptionIdentityTokenFile)
}

func TestOIDCExchangeRequest(t *testing.T) {
	// Synthetic: request and answer shapes from the AssumeRoleWithWebIdentity
	// reference (https://www.tencentcloud.com/document/api/1150/49454); no
	// live exchange was made.
	clearCredentialEnv(t)
	secretID, secretKey, token := randomValue(t), randomValue(t), randomValue(t)
	sts := newFakeSTS(t, func(int) string {
		return credentialAnswer(secretID, secretKey, token, time.Now().Add(2*time.Hour))
	})
	identityToken := randomValue(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	writeTokenFile(t, tokenFile, "\n"+identityToken+"\n")

	conn, err := NewTencentcloudConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{
		OptionOIDCProviderID:    "github",
		OptionRoleArn:           testRoleArn,
		OptionIdentityTokenFile: tokenFile,
		OptionRegion:            "ap-singapore",
		optionEndpoint:          sts.endpoint(),
		optionInsecureHTTP:      "true",
	}})
	require.NoError(t, err)

	reqs := sts.requests()
	require.Len(t, reqs, 1, "the token is exchanged once at connect")
	req := reqs[0]
	assert.Equal(t, http.MethodPost, req.method, "POST keeps the identity token out of the URL")
	assert.Equal(t, "AssumeRoleWithWebIdentity", req.action)
	assert.Equal(t, "2018-08-13", req.version)
	assert.Equal(t, "ap-singapore", req.region)
	assert.Equal(t, "SKIP", req.auth, "the exchange is not signed")
	assert.Equal(t, "github", req.params["ProviderId"])
	assert.Equal(t, testRoleArn, req.params["RoleArn"])
	assert.Equal(t, identityToken, req.params["WebIdentityToken"], "the token is trimmed")
	assert.EqualValues(t, oidcDurationSeconds, req.params["DurationSeconds"])
	assert.True(t, strings.HasPrefix(req.params["RoleSessionName"].(string), "mql-"))

	id, key, tok := conn.Credential().GetCredential()
	assert.Equal(t, secretID, id)
	assert.Equal(t, secretKey, key)
	assert.Equal(t, token, tok)
}

func TestOIDCRefreshRereadsTokenFile(t *testing.T) {
	// Synthetic: a credential that reaches its refresh margin and a rotated token file; no target showed this.
	ids := []string{randomValue(t), randomValue(t)}
	start := time.Now()
	sts := newFakeSTS(t, func(n int) string {
		return credentialAnswer(ids[min(n, 2)-1], randomValue(t), randomValue(t), start.Add(2*time.Hour))
	})
	tokenFile := filepath.Join(t.TempDir(), "token")
	firstToken, secondToken := randomValue(t), randomValue(t)
	writeTokenFile(t, tokenFile, firstToken)

	cred, err := newOIDCCredential(oidcConfig{providerID: "github", roleArn: testRoleArn, tokenFile: tokenFile},
		DefaultRegion, sts.endpoint(), true, http.DefaultTransport)
	require.NoError(t, err)

	writeTokenFile(t, tokenFile, secondToken)
	cred.now = func() time.Time { return start.Add(time.Hour) }
	assert.Equal(t, ids[0], cred.GetSecretId(), "an hour before expiry the credential is reused")
	require.Len(t, sts.requests(), 1)

	cred.now = func() time.Time { return start.Add(2*time.Hour - oidcRefreshMargin + time.Second) }
	assert.Equal(t, ids[1], cred.GetSecretId(), "inside the refresh margin the token is exchanged again")
	reqs := sts.requests()
	require.Len(t, reqs, 2)
	assert.Equal(t, firstToken, reqs[0].params["WebIdentityToken"])
	assert.Equal(t, secondToken, reqs[1].params["WebIdentityToken"], "the rotated token file is read again")
}

func TestOIDCRefreshFailureKeepsCredential(t *testing.T) {
	// Synthetic: the renewal is refused; no target showed this.
	secretID := randomValue(t)
	start := time.Now()
	sts := newFakeSTS(t, func(n int) string {
		if n == 1 {
			return credentialAnswer(secretID, randomValue(t), randomValue(t), start.Add(2*time.Hour))
		}
		return errorAnswer("InvalidParameter.WebIdentityTokenError")
	})
	tokenFile := filepath.Join(t.TempDir(), "token")
	writeTokenFile(t, tokenFile, randomValue(t))
	cred, err := newOIDCCredential(oidcConfig{providerID: "github", roleArn: testRoleArn, tokenFile: tokenFile},
		DefaultRegion, sts.endpoint(), true, http.DefaultTransport)
	require.NoError(t, err)

	cred.now = func() time.Time { return start.Add(2 * time.Hour) }
	assert.Equal(t, secretID, cred.GetSecretId(), "a failed renewal keeps the old credential")
	assert.Len(t, sts.requests(), 2)
}

func TestOIDCExchangeErrors(t *testing.T) {
	// Synthetic: error codes from the AssumeRoleWithWebIdentity reference
	// (https://www.tencentcloud.com/document/api/1150/49454); no target showed these.
	tokenFile := filepath.Join(t.TempDir(), "token")
	writeTokenFile(t, tokenFile, randomValue(t))
	cfg := oidcConfig{providerID: "github", roleArn: testRoleArn, tokenFile: tokenFile}

	tests := []struct {
		code string
		kind llx.ErrorKind
	}{
		{"InvalidParameter.WebIdentityTokenError", llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{"AuthFailure.TokenFailure", llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{"UnauthorizedOperation", llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{"InternalError.GetRoleError", llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{"InvalidParameter.ParamError", llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	}
	for _, tt := range tests {
		t.Run(tt.code, func(t *testing.T) {
			sts := newFakeSTS(t, func(int) string { return errorAnswer(tt.code) })
			_, err := newOIDCCredential(cfg, DefaultRegion, sts.endpoint(), true, http.DefaultTransport)
			require.Error(t, err)
			assert.Equal(t, tt.kind, llx.KindOf(err))
			assert.Contains(t, err.Error(), tt.code, "the API's message is kept")
		})
	}

	t.Run("transport failure", func(t *testing.T) {
		sts := newFakeSTS(t, func(int) string { return "" })
		endpoint := sts.endpoint()
		sts.srv.Close()
		_, err := newOIDCCredential(cfg, DefaultRegion, endpoint, true, http.DefaultTransport)
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
	})

	t.Run("empty token file", func(t *testing.T) {
		sts := newFakeSTS(t, func(int) string { return errorAnswer("unexpected") })
		empty := filepath.Join(t.TempDir(), "token")
		writeTokenFile(t, empty, " \n")
		_, err := newOIDCCredential(oidcConfig{providerID: "github", roleArn: testRoleArn, tokenFile: empty},
			DefaultRegion, sts.endpoint(), true, http.DefaultTransport)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "empty")
		assert.Empty(t, sts.requests(), "an empty token is not sent")
	})

	t.Run("answer without a credential", func(t *testing.T) {
		sts := newFakeSTS(t, func(int) string { return `{"ExpiredTime":1,"RequestId":"r"}` })
		_, err := newOIDCCredential(cfg, DefaultRegion, sts.endpoint(), true, http.DefaultTransport)
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
	})
}

func TestOIDCExclusiveWithStaticKey(t *testing.T) {
	// Synthetic: a static key given together with workload identity flags; no target showed this.
	clearCredentialEnv(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	writeTokenFile(t, tokenFile, randomValue(t))
	oidcOpts := func() map[string]string {
		return map[string]string{
			OptionOIDCProviderID:    "github",
			OptionRoleArn:           testRoleArn,
			OptionIdentityTokenFile: tokenFile,
			optionEndpoint:          "127.0.0.1:1",
			optionInsecureHTTP:      "true",
		}
	}

	opts := oidcOpts()
	opts[OptionSecretID] = randomValue(t)
	_, err := NewTencentcloudConnection(1, &inventory.Asset{}, &inventory.Config{Options: opts})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot be combined")

	_, err = NewTencentcloudConnection(1, &inventory.Asset{}, &inventory.Config{
		Options:     oidcOpts(),
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", randomValue(t))},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot be combined")

	opts = oidcOpts()
	delete(opts, OptionRoleArn)
	_, err = NewTencentcloudConnection(1, &inventory.Asset{}, &inventory.Config{Options: opts})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--"+OptionRoleArn)
}

func TestOIDCFromTkeEnvironment(t *testing.T) {
	// Synthetic: a TKE pod with the workload identity variables and no other credential; no target showed this.
	clearCredentialEnv(t)
	secretID := randomValue(t)
	sts := newFakeSTS(t, func(int) string {
		return credentialAnswer(secretID, randomValue(t), randomValue(t), time.Now().Add(2*time.Hour))
	})
	tokenFile := filepath.Join(t.TempDir(), "token")
	writeTokenFile(t, tokenFile, randomValue(t))
	t.Setenv(EnvTkeProviderID, "tke-idp")
	t.Setenv(EnvTkeRoleArn, testRoleArn)
	t.Setenv(EnvTkeIdentityTokenFile, tokenFile)

	conn, err := NewTencentcloudConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{
		optionEndpoint:     sts.endpoint(),
		optionInsecureHTTP: "true",
	}})
	require.NoError(t, err)
	assert.Equal(t, secretID, conn.Credential().GetSecretId())
	require.Len(t, sts.requests(), 1)
	assert.Equal(t, "tke-idp", sts.requests()[0].params["ProviderId"])

	// A static key in the environment comes first.
	staticID := randomValue(t)
	t.Setenv(EnvSecretID, staticID)
	t.Setenv(EnvSecretKey, randomValue(t))
	conn, err = NewTencentcloudConnection(2, &inventory.Asset{}, &inventory.Config{Options: map[string]string{}})
	require.NoError(t, err)
	assert.Equal(t, staticID, conn.Credential().GetSecretId())
	assert.Len(t, sts.requests(), 1)
}
