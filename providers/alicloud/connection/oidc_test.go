// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

const (
	testOIDCProviderArn = "acs:ram::1234567890:oidc-provider/github"
	testRoleArn         = "acs:ram::1234567890:role/mondoo-scan"
)

// clearOIDCEnv unsets every variable the OIDC settings and the SDK read, so
// the machine running the tests cannot change the outcome.
func clearOIDCEnv(t *testing.T) {
	for _, e := range []string{envOIDCProviderArn, envOIDCTokenFile, envRoleArn, envRoleSessionName,
		"ALIBABA_CLOUD_OIDC_TOKEN", "ALIBABA_CLOUD_STS_REGION", envSTSEndpoint, "ALIBABA_CLOUD_VPC_ENDPOINT_ENABLED"} {
		t.Setenv(e, "")
		os.Unsetenv(e)
	}
}

// randomToken returns a JWT-shaped value made up at run time.
func randomToken(t *testing.T) string {
	part := func() string {
		b := make([]byte, 12)
		_, err := rand.Read(b)
		require.NoError(t, err)
		return hex.EncodeToString(b)
	}
	return part() + "." + part() + "." + part()
}

func writeTokenFile(t *testing.T, path, content string) {
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

// Synthetic: flag and environment combinations; no target showed these.
func TestOIDCSettingsFromOpts(t *testing.T) {
	t.Run("flags build the settings with the default session name", func(t *testing.T) {
		clearOIDCEnv(t)
		s, ok, err := oidcSettingsFromOpts(map[string]string{
			OptionOIDCProviderArn:   testOIDCProviderArn,
			OptionRoleArn:           testRoleArn,
			OptionIdentityTokenFile: "/run/token",
		}, false)
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, oidcSettings{
			providerArn: testOIDCProviderArn,
			roleArn:     testRoleArn,
			tokenFile:   "/run/token",
			sessionName: "mondoo",
		}, s)
	})

	t.Run("role session name flag wins over the environment", func(t *testing.T) {
		clearOIDCEnv(t)
		t.Setenv(envRoleSessionName, "from-env")
		s, ok, err := oidcSettingsFromOpts(map[string]string{
			OptionOIDCProviderArn:   testOIDCProviderArn,
			OptionRoleArn:           testRoleArn,
			OptionIdentityTokenFile: "/run/token",
			OptionRoleSessionName:   "from-flag",
		}, false)
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, "from-flag", s.sessionName)
	})

	t.Run("SDK environment variables alone request it", func(t *testing.T) {
		clearOIDCEnv(t)
		t.Setenv(envOIDCProviderArn, testOIDCProviderArn)
		t.Setenv(envRoleArn, testRoleArn)
		t.Setenv(envOIDCTokenFile, "/var/run/secrets/ack.alibabacloud.com/rrsa-tokens/token")
		t.Setenv(envRoleSessionName, "from-env")
		s, ok, err := oidcSettingsFromOpts(map[string]string{}, false)
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, testOIDCProviderArn, s.providerArn)
		assert.Equal(t, testRoleArn, s.roleArn)
		assert.Equal(t, "/var/run/secrets/ack.alibabacloud.com/rrsa-tokens/token", s.tokenFile)
		assert.Equal(t, "from-env", s.sessionName)
	})

	t.Run("environment variables yield to a static access key", func(t *testing.T) {
		clearOIDCEnv(t)
		t.Setenv(envOIDCProviderArn, testOIDCProviderArn)
		t.Setenv(envRoleArn, testRoleArn)
		t.Setenv(envOIDCTokenFile, "/run/token")
		_, ok, err := oidcSettingsFromOpts(map[string]string{}, true)
		require.NoError(t, err)
		assert.False(t, ok)
	})

	t.Run("flags with a static access key are an error", func(t *testing.T) {
		clearOIDCEnv(t)
		_, _, err := oidcSettingsFromOpts(map[string]string{
			OptionOIDCProviderArn:   testOIDCProviderArn,
			OptionRoleArn:           testRoleArn,
			OptionIdentityTokenFile: "/run/token",
		}, true)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "cannot be combined with an access key")
	})

	t.Run("missing role ARN and token file are named", func(t *testing.T) {
		clearOIDCEnv(t)
		_, _, err := oidcSettingsFromOpts(map[string]string{OptionOIDCProviderArn: testOIDCProviderArn}, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--role-arn")
		assert.Contains(t, err.Error(), "--identity-token-file")
		assert.NotContains(t, err.Error(), "--oidc-provider-arn")
	})

	t.Run("not requested without flags or environment", func(t *testing.T) {
		clearOIDCEnv(t)
		_, ok, err := oidcSettingsFromOpts(map[string]string{OptionRoleArn: testRoleArn}, false)
		require.NoError(t, err)
		assert.False(t, ok)
	})
}

// Synthetic: credential type selection; no target showed this.
func TestResolveCredentialOIDC(t *testing.T) {
	t.Run("OIDC flags build an oidc_role_arn credential", func(t *testing.T) {
		clearOIDCEnv(t)
		cred, err := resolveCredential(map[string]string{
			OptionOIDCProviderArn:   testOIDCProviderArn,
			OptionRoleArn:           testRoleArn,
			OptionIdentityTokenFile: "/run/token",
		}, "", "", "")
		require.NoError(t, err)
		assert.Equal(t, "oidc_role_arn", *cred.GetType())
	})

	t.Run("role ARN with an access key still assumes the role with the key", func(t *testing.T) {
		clearOIDCEnv(t)
		cred, err := resolveCredential(map[string]string{OptionRoleArn: testRoleArn}, "id", "secret", "")
		require.NoError(t, err)
		assert.Equal(t, "ram_role_arn", *cred.GetType())
	})

	t.Run("OIDC flags with an access key are refused", func(t *testing.T) {
		clearOIDCEnv(t)
		_, err := resolveCredential(map[string]string{
			OptionOIDCProviderArn:   testOIDCProviderArn,
			OptionRoleArn:           testRoleArn,
			OptionIdentityTokenFile: "/run/token",
		}, "id", "secret", "")
		require.Error(t, err)
	})
}

// fakeSTS answers AssumeRoleWithOIDC the way STS does and records every
// request it receives.
type fakeSTS struct {
	mu       sync.Mutex
	requests []*http.Request
	forms    []map[string]string
	// respond writes the response for the n-th request (0-based).
	respond func(w http.ResponseWriter, n int)
}

func (f *fakeSTS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	n := len(f.requests)
	f.requests = append(f.requests, r)
	form := map[string]string{}
	for k := range r.PostForm {
		form[k] = r.PostForm.Get(k)
	}
	f.forms = append(f.forms, form)
	f.mu.Unlock()
	f.respond(w, n)
}

func (f *fakeSTS) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

// stsCredentials writes a successful AssumeRoleWithOIDC response whose
// credentials carry the request index, so a test can tell exchanges apart.
func stsCredentials(expiration time.Time) func(w http.ResponseWriter, n int) {
	return func(w http.ResponseWriter, n int) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"RequestId":"r-%d","Credentials":{"AccessKeyId":"STS.id-%d","AccessKeySecret":"secret-%d","SecurityToken":"session-%d","Expiration":%q}}`,
			n, n, n, n, expiration.UTC().Format("2006-01-02T15:04:05Z"))
	}
}

// startFakeSTS serves f over TLS and makes the credentials-go HTTP client,
// which clones http.DefaultTransport, trust the test certificate.
func startFakeSTS(t *testing.T, f *fakeSTS) string {
	srv := httptest.NewTLSServer(f)
	orig := http.DefaultTransport
	http.DefaultTransport = srv.Client().Transport
	t.Cleanup(func() {
		http.DefaultTransport = orig
		srv.Close()
	})
	return strings.TrimPrefix(srv.URL, "https://")
}

func newTestProvider(t *testing.T, endpoint string) (*oidcCredentialsProvider, string) {
	tokenFile := filepath.Join(t.TempDir(), "token")
	p := newOIDCCredentialsProvider(oidcSettings{
		providerArn: testOIDCProviderArn,
		roleArn:     testRoleArn,
		tokenFile:   tokenFile,
		sessionName: "mondoo",
	})
	p.stsEndpoint = endpoint
	return p, tokenFile
}

// Synthetic: request shape from the AssumeRoleWithOIDC API reference; not run
// against a live account.
func TestOIDCExchangeRequest(t *testing.T) {
	clearOIDCEnv(t)
	f := &fakeSTS{respond: stsCredentials(time.Now().Add(time.Hour))}
	p, tokenFile := newTestProvider(t, startFakeSTS(t, f))

	token := randomToken(t)
	writeTokenFile(t, tokenFile, token+"\n")

	creds, err := p.GetCredentials()
	require.NoError(t, err)
	assert.Equal(t, "STS.id-0", creds.AccessKeyId)
	assert.Equal(t, "secret-0", creds.AccessKeySecret)
	assert.Equal(t, "session-0", creds.SecurityToken)

	require.Equal(t, 1, f.count())
	req := f.requests[0]
	assert.Equal(t, http.MethodPost, req.Method)
	q := req.URL.Query()
	assert.Equal(t, "AssumeRoleWithOIDC", q.Get("Action"))
	assert.Equal(t, "2015-04-01", q.Get("Version"))
	assert.Equal(t, "JSON", q.Get("Format"))
	// The exchange is anonymous: no access key or signature.
	assert.Empty(t, q.Get("AccessKeyId"))
	assert.Empty(t, q.Get("Signature"))

	form := f.forms[0]
	assert.Equal(t, testRoleArn, form["RoleArn"])
	assert.Equal(t, testOIDCProviderArn, form["OIDCProviderArn"])
	assert.Equal(t, token, form["OIDCToken"], "the token is sent trimmed")
	assert.Equal(t, "mondoo", form["RoleSessionName"])
	assert.Equal(t, "3600", form["DurationSeconds"])
}

// Synthetic: the ACK RRSA webhook injects ALIBABA_CLOUD_STS_ENDPOINT; not run
// against a cluster.
func TestOIDCExchangeEndpointFromEnv(t *testing.T) {
	clearOIDCEnv(t)
	f := &fakeSTS{respond: stsCredentials(time.Now().Add(time.Hour))}
	t.Setenv(envSTSEndpoint, startFakeSTS(t, f))

	tokenFile := filepath.Join(t.TempDir(), "token")
	writeTokenFile(t, tokenFile, randomToken(t))
	p := newOIDCCredentialsProvider(oidcSettings{
		providerArn: testOIDCProviderArn,
		roleArn:     testRoleArn,
		tokenFile:   tokenFile,
		sessionName: "mondoo",
	})
	_, err := p.GetCredentials()
	require.NoError(t, err)
	assert.Equal(t, 1, f.count())
}

// Synthetic: token rotation and STS expiry; not run against a live account.
func TestOIDCExchangeRefresh(t *testing.T) {
	t.Run("cached until the token file changes", func(t *testing.T) {
		clearOIDCEnv(t)
		f := &fakeSTS{respond: stsCredentials(time.Now().Add(time.Hour))}
		p, tokenFile := newTestProvider(t, startFakeSTS(t, f))

		writeTokenFile(t, tokenFile, randomToken(t))
		_, err := p.GetCredentials()
		require.NoError(t, err)
		creds, err := p.GetCredentials()
		require.NoError(t, err)
		assert.Equal(t, 1, f.count(), "unchanged token and fresh credentials reuse the exchange")
		assert.Equal(t, "STS.id-0", creds.AccessKeyId)

		rotated := randomToken(t)
		writeTokenFile(t, tokenFile, rotated)
		creds, err = p.GetCredentials()
		require.NoError(t, err)
		assert.Equal(t, 2, f.count(), "a rotated token is exchanged")
		assert.Equal(t, rotated, f.forms[1]["OIDCToken"])
		assert.Equal(t, "STS.id-1", creds.AccessKeyId)
	})

	t.Run("exchanged again when the credentials are about to expire", func(t *testing.T) {
		clearOIDCEnv(t)
		// credentials-go refreshes within 180 seconds of expiry.
		f := &fakeSTS{respond: stsCredentials(time.Now().Add(time.Minute))}
		p, tokenFile := newTestProvider(t, startFakeSTS(t, f))

		writeTokenFile(t, tokenFile, randomToken(t))
		_, err := p.GetCredentials()
		require.NoError(t, err)
		creds, err := p.GetCredentials()
		require.NoError(t, err)
		assert.Equal(t, 2, f.count())
		assert.Equal(t, "STS.id-1", creds.AccessKeyId)
	})
}

// Synthetic: error bodies follow the STS 2015-04-01 error code list
// (AuthenticationFail.OIDCToken.Expired 401, NoPermission.NotTrusted 403,
// EntityNotExist.Role 404); not run against a live account.
func TestOIDCExchangeErrors(t *testing.T) {
	stsError := func(status int, code, message string) func(w http.ResponseWriter, n int) {
		return func(w http.ResponseWriter, n int) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			fmt.Fprintf(w, `{"RequestId":"r-%d","HostId":"sts.aliyuncs.com","Code":%q,"Message":%q}`, n, code, message)
		}
	}

	cases := []struct {
		name    string
		respond func(w http.ResponseWriter, n int)
		want    error
	}{
		{"expired identity token", stsError(401, "AuthenticationFail.OIDCToken.Expired", "This JsonWebToken is expired."), llx.ErrUnauthenticated},
		{"audience mismatch", stsError(401, "AuthenticationFail.OIDCToken.AudienceNotMatch", "Invalid audience."), llx.ErrUnauthenticated},
		{"role does not trust the provider", stsError(403, "NoPermission.NotTrusted", "You are not authorized by the role."), llx.ErrForbidden},
		{"role missing stays unclassified", stsError(404, "EntityNotExist.Role", "The role not exists: x."), nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearOIDCEnv(t)
			f := &fakeSTS{respond: tc.respond}
			p, tokenFile := newTestProvider(t, startFakeSTS(t, f))
			token := randomToken(t)
			writeTokenFile(t, tokenFile, token)

			_, err := p.GetCredentials()
			require.Error(t, err)
			assert.Contains(t, err.Error(), testRoleArn)
			assert.NotContains(t, err.Error(), token, "the identity token never appears in an error")
			if tc.want == nil {
				assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
			} else {
				assert.True(t, errors.Is(err, tc.want), "got %v", err)
			}
		})
	}

	t.Run("transport error stays unclassified", func(t *testing.T) {
		clearOIDCEnv(t)
		srv := httptest.NewTLSServer(http.NotFoundHandler())
		endpoint := strings.TrimPrefix(srv.URL, "https://")
		srv.Close()
		p, tokenFile := newTestProvider(t, endpoint)
		writeTokenFile(t, tokenFile, randomToken(t))

		_, err := p.GetCredentials()
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
	})

	t.Run("empty and missing token files fail before any exchange", func(t *testing.T) {
		clearOIDCEnv(t)
		f := &fakeSTS{respond: stsCredentials(time.Now().Add(time.Hour))}
		p, tokenFile := newTestProvider(t, startFakeSTS(t, f))

		_, err := p.GetCredentials()
		require.Error(t, err)
		writeTokenFile(t, tokenFile, " \n")
		_, err = p.GetCredentials()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "is empty")
		assert.Equal(t, 0, f.count())
	})
}
