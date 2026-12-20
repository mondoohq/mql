// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func testConfig(base string, options map[string]string) *inventory.Config {
	if options == nil {
		options = map[string]string{}
	}
	options[OPTION_USER] = "u"
	return &inventory.Config{
		Host:        base,
		Options:     options,
		Credentials: []*vault.Credential{{Type: vault.CredentialType_password, Secret: []byte("t")}},
	}
}

// Synthetic: a server that answers but is not a Jenkins controller.
func TestConnectRejectsNonJenkinsServer(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"not found": http.NotFound,
		// A success without the header is not Jenkins either, JSON or not.
		"some other JSON API": func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{}`)) },
		"a web page":          func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`<html></html>`)) },
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(handler)
			t.Cleanup(srv.Close)

			_, err := NewJenkinsConnection(1, &inventory.Asset{}, testConfig(srv.URL, nil))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "did not identify as Jenkins")
		})
	}
}

// Synthetic: what the first request records. quietingDown stays unset when
// the controller does not export it, instead of reading as false.
func TestConnectRecordsVersionModeAndQuietingDown(t *testing.T) {
	body := `{"mode":"EXCLUSIVE","quietingDown":true}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Jenkins", "2.999.1")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	conn, err := NewJenkinsConnection(1, &inventory.Asset{}, testConfig(srv.URL, nil))
	require.NoError(t, err)
	assert.Equal(t, "2.999.1", conn.Version())
	assert.Equal(t, "EXCLUSIVE", conn.Mode())
	require.NotNil(t, conn.QuietingDown())
	assert.True(t, *conn.QuietingDown())
	assert.Equal(t, PlatformID(srv.URL), conn.PlatformID())

	body = `{"mode":"NORMAL"}`
	conn, err = NewJenkinsConnection(1, &inventory.Asset{}, testConfig(srv.URL, nil))
	require.NoError(t, err)
	assert.Nil(t, conn.QuietingDown())
}

// Synthetic: a user the controller knows but that may not read it. The
// refusal names the permission, and its kind survives the wrap.
func TestConnectNamesThePermissionOfARefusedUser(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Jenkins", "2.580.3")
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(srv.Close)

	_, err := NewJenkinsConnection(1, &inventory.Asset{}, testConfig(srv.URL, nil))
	require.Error(t, err)
	require.ErrorIs(t, err, llx.ErrForbidden)
	var classified *llx.Error
	require.True(t, errors.As(err, &classified))
	assert.Equal(t, []string{"Overall/Read"}, classified.Permissions)
}

// Synthetic: the insecure option reaches the client from the options and from
// the connection's own insecure setting.
func TestConnectHonorsInsecure(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Jenkins", "2.580.3")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)

	_, err := NewJenkinsConnection(1, &inventory.Asset{}, testConfig(srv.URL, nil))
	require.Error(t, err)

	_, err = NewJenkinsConnection(1, &inventory.Asset{}, testConfig(srv.URL, map[string]string{OPTION_INSECURE: "true"}))
	require.NoError(t, err)

	conf := testConfig(srv.URL, nil)
	conf.Insecure = true
	_, err = NewJenkinsConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
}

// Synthetic: URLs with and without credentials, and ones that do not parse.
func TestSplitBaseURL(t *testing.T) {
	base, user, password, err := SplitBaseURL("https://admin:s3cret@jenkins.example.com/ci/")
	require.NoError(t, err)
	assert.Equal(t, "https://jenkins.example.com/ci", base)
	assert.Equal(t, "admin", user)
	assert.Equal(t, "s3cret", password)

	base, user, password, err = SplitBaseURL("https://jenkins.example.com")
	require.NoError(t, err)
	assert.Equal(t, "https://jenkins.example.com", base)
	assert.Empty(t, user)
	assert.Empty(t, password)

	for _, bad := range []string{"jenkins.example.com", "://admin:s3cret@", "https://"} {
		_, _, _, err = SplitBaseURL(bad)
		require.Error(t, err, bad)
		assert.NotContains(t, err.Error(), "s3cret", "the error must not quote the URL")
	}
}

func TestEnvValue(t *testing.T) {
	var buf bytes.Buffer
	orig := log.Logger
	log.Logger = zerolog.New(&buf)
	t.Cleanup(func() { log.Logger = orig })
	reset := func() {
		buf.Reset()
		deprecatedEnvWarnings[JENKINS_TOKEN_VAR] = &sync.Once{}
	}
	env := func(vars map[string]string) func(string) string {
		return func(name string) string { return vars[name] }
	}

	// Synthetic: environment combinations.
	reset()
	assert.Equal(t, "new", envValue(env(map[string]string{JENKINS_API_TOKEN_VAR: "new", JENKINS_TOKEN_VAR: "old"}), JENKINS_API_TOKEN_VAR, JENKINS_TOKEN_VAR))
	assert.Empty(t, buf.String(), "no warning when the jenkins-cli name supplies the value")

	reset()
	assert.Equal(t, "", envValue(env(nil), JENKINS_API_TOKEN_VAR, JENKINS_TOKEN_VAR))
	assert.Empty(t, buf.String())

	reset()
	old := env(map[string]string{JENKINS_TOKEN_VAR: "old"})
	assert.Equal(t, "old", envValue(old, JENKINS_API_TOKEN_VAR, JENKINS_TOKEN_VAR))
	assert.Equal(t, "old", envValue(old, JENKINS_API_TOKEN_VAR, JENKINS_TOKEN_VAR))
	assert.Equal(t, 1, strings.Count(buf.String(), "JENKINS_TOKEN is deprecated and will be removed in Mondoo 16, use JENKINS_API_TOKEN instead"), buf.String())
}

func TestNewJenkinsConnectionEnv(t *testing.T) {
	var gotUser, gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser, gotToken, _ = r.BasicAuth()
		w.Header().Set("X-Jenkins", "2.500")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"mode":"NORMAL","quietingDown":false}`))
	}))
	defer srv.Close()

	// Synthetic: jenkins-cli names win over the deprecated ones, the flag
	// wins over both.
	t.Setenv(JENKINS_URL_VAR, srv.URL)
	t.Setenv(JENKINS_USER_ID_VAR, "cli-user")
	t.Setenv(JENKINS_USER_VAR, "old-user")
	t.Setenv(JENKINS_API_TOKEN_VAR, "cli-token")
	t.Setenv(JENKINS_TOKEN_VAR, "old-token")
	_, err := NewJenkinsConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{}})
	require.NoError(t, err)
	assert.Equal(t, "cli-user", gotUser)
	assert.Equal(t, "cli-token", gotToken)

	t.Setenv(JENKINS_USER_ID_VAR, "")
	t.Setenv(JENKINS_API_TOKEN_VAR, "")
	_, err = NewJenkinsConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{}})
	require.NoError(t, err)
	assert.Equal(t, "old-user", gotUser)
	assert.Equal(t, "old-token", gotToken)

	_, err = NewJenkinsConnection(1, &inventory.Asset{}, &inventory.Config{
		Options:     map[string]string{OPTION_USER: "flag-user"},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("flag-user", "flag-token")},
	})
	require.NoError(t, err)
	assert.Equal(t, "flag-user", gotUser)
	assert.Equal(t, "flag-token", gotToken)
}
