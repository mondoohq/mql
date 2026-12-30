// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-github/v94/github"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func TestGithubNoConnection(t *testing.T) {
	os.Setenv("GITHUB_TOKEN", "")
	_, err := NewGithubConnection(0, &inventory.Asset{})
	require.Error(t, err)
}

func TestGithubValidConnection_Private_Key(t *testing.T) {
	// Generate a new RSA private key
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048) // 2048-bit key size
	require.NoError(t, err)
	privateKeyDER := x509.MarshalPKCS1PrivateKey(privateKey)
	privateKeyPEM := &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: privateKeyDER,
	}
	pemData := pem.EncodeToMemory(privateKeyPEM)

	_, err = NewGithubConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{
			{
				Options: map[string]string{
					OPTION_APP_ID:              "123",
					OPTION_APP_INSTALLATION_ID: "890",
				},
				Credentials: []*vault.Credential{
					{
						Type:   vault.CredentialType_private_key,
						Secret: pemData,
					},
				},
			},
		},
	})
	require.NoError(t, err)
}

func TestGithubValidConnection_Password(t *testing.T) {
	_, err := NewGithubConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{
			{
				Credentials: []*vault.Credential{
					{
						Type:   vault.CredentialType_password,
						Secret: []byte("super_secret"),
					},
				},
			},
		},
	})
	require.NoError(t, err)
}

func TestGithubAppTokenFromEnterpriseHost(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pemData := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})

	paths := make(chan string, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths <- r.URL.Path
		if strings.HasSuffix(r.URL.Path, "/access_tokens") {
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte(`{"token":"t","expires_at":"2099-01-01T00:00:00Z"}`))
		}
	}))
	defer srv.Close()

	conn, err := NewGithubConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{
			{
				Options: map[string]string{
					OPTION_APP_ID:              "123",
					OPTION_APP_INSTALLATION_ID: "890",
					OPTION_ENTERPRISE_URL:      srv.URL,
				},
				Credentials: []*vault.Credential{{Type: vault.CredentialType_private_key, Secret: pemData}},
			},
		},
	})
	require.NoError(t, err)
	require.NoError(t, conn.Verify())
	require.Equal(t, "/api/v3/app/installations/890/access_tokens", <-paths)
}

func TestGithubRetryableTransportSetsRequestTimeout(t *testing.T) {
	hc := &http.Client{}
	newGithubRetryableTransport(hc)
	require.Equal(t, githubRequestTimeout, hc.Timeout)
}

func TestGithubRetryableTransportKeepsExistingTimeout(t *testing.T) {
	hc := &http.Client{Timeout: time.Second}
	newGithubRetryableTransport(hc)
	require.Equal(t, time.Second, hc.Timeout)
}

func TestGithubRetryableTransportDoesNotMutateDefaultClient(t *testing.T) {
	newGithubRetryableTransport(nil)
	require.Zero(t, http.DefaultClient.Timeout)
}

func TestGithubNeedsFix(t *testing.T) {
	t.Skip()
	p, err := NewGithubConnection(0, &inventory.Asset{})
	orgName := "mondoohq"
	client := p.Client()
	ctx := context.Background()
	org, _, err := client.Organizations.Get(ctx, orgName)
	require.NoError(t, err)
	require.NotNil(t, org)

	owners, _, err := client.Organizations.ListMembers(context.Background(), orgName, &github.ListMembersOptions{
		Role: "admin",
	})
	require.NoError(t, err)
	require.NotNil(t, owners)

	members, _, err := client.Organizations.ListMembers(context.Background(), orgName, nil)
	require.NoError(t, err)
	require.NotNil(t, members)

	// list public repositories for org "github"
	opt := &github.RepositoryListByOrgOptions{Type: "all"}
	repos, _, err := client.Repositories.ListByOrg(context.Background(), orgName, opt)
	require.NoError(t, err)
	require.NotNil(t, repos)

	apps, _, err := client.Organizations.ListInstallations(context.Background(), orgName, &github.ListOptions{})
	require.NoError(t, err)
	require.NotNil(t, apps)
}

// rateLimitedConnection returns a connection to a server that answers the
// first `limited` requests with 403 and the given headers, then succeeds.
func rateLimitedConnection(t *testing.T, limited int32, headers map[string]string) (*GithubConnection, *atomic.Int32) {
	t.Helper()
	requests := &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) <= limited {
			for k, v := range headers {
				w.Header().Set(k, v)
			}
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)

	conn, err := NewGithubConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{
			Options: map[string]string{OPTION_ENTERPRISE_URL: srv.URL, OPTION_TOKEN: "t"},
		}},
	})
	require.NoError(t, err)
	return conn, requests
}

func primaryLimitHeaders(reset time.Time) map[string]string {
	return map[string]string{
		"X-RateLimit-Remaining": "0",
		"X-RateLimit-Reset":     strconv.FormatInt(reset.Unix(), 10),
	}
}

func TestGithubVerifyFailsFastOnLongRateLimit(t *testing.T) {
	reset := time.Now().Add(45 * time.Minute)
	for name, tc := range map[string]struct {
		headers map[string]string
		kind    string
	}{
		"primary":   {primaryLimitHeaders(reset), "primary"},
		"secondary": {map[string]string{"Retry-After": "2700"}, "secondary"},
	} {
		t.Run(name, func(t *testing.T) {
			conn, requests := rateLimitedConnection(t, 100, tc.headers)

			result := make(chan error, 1)
			go func() { result <- conn.Verify() }()
			select {
			case err := <-result:
				require.ErrorContains(t, err, "GitHub API "+tc.kind+" rate limit exceeded, resets at "+reset.UTC().Format("2006-01-02T15:"))
			case <-time.After(5 * time.Second):
				t.Fatal("Verify waits for the rate limit instead of failing")
			}
			require.EqualValues(t, 1, requests.Load())
		})
	}
}

func TestGithubVerifyWaitsOutShortRateLimit(t *testing.T) {
	conn, requests := rateLimitedConnection(t, 1, map[string]string{"Retry-After": "1"})
	require.NoError(t, conn.Verify())
	require.EqualValues(t, 2, requests.Load())
}

func TestGithubRateLimitResetInThePastBacksOff(t *testing.T) {
	conn, requests := rateLimitedConnection(t, 2, primaryLimitHeaders(time.Now().Add(-time.Minute)))
	start := time.Now()
	require.NoError(t, conn.Verify())
	require.GreaterOrEqual(t, time.Since(start), 3*time.Second) // 1s, then 2s
	require.EqualValues(t, 3, requests.Load())
}

func TestGithubScanRequestWaitsForResetUntilCancelled(t *testing.T) {
	conn, requests := rateLimitedConnection(t, 100, primaryLimitHeaders(time.Now().Add(45*time.Minute)))
	ctx, cancel := context.WithTimeout(conn.Context(), 500*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, _, err := conn.Client().Meta.Zen(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.GreaterOrEqual(t, time.Since(start), 500*time.Millisecond)
	require.Less(t, time.Since(start), 5*time.Second)
	require.EqualValues(t, 1, requests.Load())
}

// Synthetic: the credentials go to the API host only, and a redirect reaches
// the caller of the transport instead of being followed below it.
func TestGithubTokenStaysOnAPIHost(t *testing.T) {
	foreign := make(chan string, 1)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		foreign <- r.Header.Get("Authorization")
	}))
	defer other.Close()

	api := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/access_tokens") {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"token":"installation","expires_at":"2099-01-01T00:00:00Z"}`))
			return
		}
		api <- r.Header.Get("Authorization")
		http.Redirect(w, r, other.URL+"/file", http.StatusFound)
	}))
	defer srv.Close()

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pemData := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})

	for name, tc := range map[string]struct {
		options map[string]string
		cred    *vault.Credential
		want    string
	}{
		"personal token": {
			options: map[string]string{OPTION_ENTERPRISE_URL: srv.URL},
			cred:    &vault.Credential{Type: vault.CredentialType_password, Secret: []byte("super_secret")},
			want:    "Bearer super_secret",
		},
		"app": {
			options: map[string]string{OPTION_ENTERPRISE_URL: srv.URL, OPTION_APP_ID: "123", OPTION_APP_INSTALLATION_ID: "890"},
			cred:    &vault.Credential{Type: vault.CredentialType_private_key, Secret: pemData},
			want:    "token installation",
		},
	} {
		t.Run(name, func(t *testing.T) {
			conn, err := NewGithubConnection(0, &inventory.Asset{
				Connections: []*inventory.Config{{Options: tc.options, Credentials: []*vault.Credential{tc.cred}}},
			})
			require.NoError(t, err)
			_, _, err = conn.Client().Meta.Zen(context.Background())
			require.NoError(t, err)
			require.Equal(t, tc.want, <-api)
			require.Empty(t, <-foreign, "the token must not follow a redirect to another host")
		})
	}

	req, err := http.NewRequest(http.MethodGet, srv.URL, nil)
	require.NoError(t, err)
	resp, err := newGithubRetryableTransport(nil).RoundTrip(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusFound, resp.StatusCode)
}
