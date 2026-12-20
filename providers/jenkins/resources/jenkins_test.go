// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/jenkins/connection"
)

// The fixtures in testdata/ are the provider's own requests to a real Jenkins
// 2.580.3 controller and the controller's answers, captured by a recording
// proxy while this provider ran each resource through mql:
//
//   - admin.json: a secured controller (local users, matrix authorization)
//     with freestyle and pipeline jobs, nested folders ("team-a/sub dir"),
//     credentials in the system store, a non-default domain and two folder
//     stores, an offline agent, a temporarily offline agent with a reason, and
//     an outdated plugin, read by an administrator.
//   - auditor.json: the same controller read by a user with only Overall/Read,
//     Job/Read and Computer/ExtendedRead.
//   - unsecured.json: a stock controller with security disabled and no
//     plugins.
//   - bad-token.json: the first request with a wrong API token.
//
// Those four carry no recording date. Two more were recorded on 2026-12-16
// against a second Jenkins 2.580.3 controller (local users, project-based
// matrix authorization, the folder, credentials and multibranch plugins):
//
//   - deep-admin.json: thirteen nested folders ("d1/d2/.../d13") with a job
//     and a credential in the last one, so the tree is deeper than one tree
//     query reaches; a multibranch project ("multi") with a credential in its
//     store; a folder ("locked") that does not inherit the global
//     permissions; read by an administrator.
//   - restricted-viewer.json: the same controller read by a user with
//     Overall/Read, Job/Read, Computer/ExtendedRead and Credentials/View
//     globally, and only Job/Read on "locked".
//
// Each entry is keyed by the exact request URI. A request the fixture does not
// hold fails the test: a changed tree query has to be recorded again against a
// controller rather than silently decoded from stale data. Non-JSON bodies
// (the HTML of 403 and 404 pages) are elided to a placeholder.

type recordedResponse struct {
	Status   int             `json:"status"`
	XJenkins string          `json:"xJenkins"`
	Body     json.RawMessage `json:"body"`
	Text     string          `json:"text"`
}

type recordedEntry struct {
	Request  string           `json:"request"`
	Response recordedResponse `json:"response"`
}

// replayServer serves a recorded fixture. It always sets X-Jenkins when the
// recording had it, as the probe requires.
func replayServer(t *testing.T, fixture string) *httptest.Server {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", fixture))
	require.NoError(t, err)
	var entries []recordedEntry
	require.NoError(t, json.Unmarshal(raw, &entries))
	byURI := make(map[string]recordedResponse, len(entries))
	for _, e := range entries {
		byURI[e.Request] = e.Response
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp, ok := byURI[r.URL.RequestURI()]
		if !ok {
			t.Errorf("request not in %s: %s", fixture, r.URL.RequestURI())
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if resp.XJenkins != "" {
			w.Header().Set("X-Jenkins", resp.XJenkins)
		}
		if resp.Body != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(resp.Status)
			_, _ = w.Write(resp.Body)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(resp.Status)
		_, _ = w.Write([]byte(resp.Text))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newRecordedConnection(t *testing.T, fixture string) (*connection.JenkinsConnection, error) {
	t.Helper()
	srv := replayServer(t, fixture)
	conf := &inventory.Config{
		Host:    srv.URL,
		Options: map[string]string{connection.OPTION_USER: "recorded"},
		Credentials: []*vault.Credential{{
			Type:   vault.CredentialType_password,
			Secret: []byte("recorded-token"),
		}},
	}
	return connection.NewJenkinsConnection(1, &inventory.Asset{}, conf)
}

func newRecordedRuntime(t *testing.T, fixture string) *plugin.Runtime {
	t.Helper()
	conn, err := newRecordedConnection(t, fixture)
	require.NoError(t, err)
	return plugin.NewRuntime(conn, nil, false, CreateResource, NewResource, GetData, SetData, nil)
}

func recordedRoot(t *testing.T, runtime *plugin.Runtime) *mqlJenkins {
	t.Helper()
	res, err := NewResource(runtime, "jenkins", map[string]*llx.RawData{})
	require.NoError(t, err)
	return res.(*mqlJenkins)
}

// Measured: Jenkins 2.580.3 in Docker, testdata/admin.json (the recording carries no date).
func TestRecordedAdmin_Root(t *testing.T) {
	root := recordedRoot(t, newRecordedRuntime(t, "admin.json"))

	assert.Equal(t, "2.580.3", root.GetVersion().Data)
	assert.Equal(t, "NORMAL", root.GetMode().Data)
	require.True(t, root.GetQuietingDown().IsSet())
	assert.False(t, root.GetQuietingDown().Data)
	assert.NotEmpty(t, root.GetUrl().Data)
}

// Measured: Jenkins 2.580.3 in Docker, testdata/unsecured.json (the recording carries no date).
func TestRecordedUnsecured(t *testing.T) {
	runtime := newRecordedRuntime(t, "unsecured.json")

	res, err := NewResource(runtime, "jenkins.security", map[string]*llx.RawData{})
	require.NoError(t, err)
	sec := res.(*mqlJenkinsSecurity)
	require.True(t, sec.GetSecurityEnabled().IsSet())
	assert.False(t, sec.GetSecurityEnabled().Data)

	root := recordedRoot(t, runtime)
	plugins := root.GetPlugins()
	require.NoError(t, plugins.Error)
	assert.Empty(t, plugins.Data)

	// No credentials plugin: /credentials is missing too, so the list is
	// empty rather than an error.
	creds := root.GetCredentials()
	require.NoError(t, creds.Error)
	assert.Empty(t, creds.Data)

	jobs := root.GetJobs()
	require.NoError(t, jobs.Error)
	assert.Empty(t, jobs.Data)
}

// Measured: Jenkins 2.580.3 in Docker, testdata/bad-token.json (the recording carries no date).
func TestRecordedBadToken(t *testing.T) {
	_, err := newRecordedConnection(t, "bad-token.json")
	require.Error(t, err)
	assert.ErrorIs(t, err, llx.ErrUnauthenticated)
	// Every later call on the connection fails the same way.
	var classified *llx.Error
	require.True(t, errors.As(err, &classified))
	assert.Equal(t, llx.ErrorScope_ERROR_SCOPE_ASSET, classified.Scope)
}
