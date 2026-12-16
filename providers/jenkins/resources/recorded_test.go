// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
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

func TestRecordedAdmin_Root(t *testing.T) {
	root := recordedRoot(t, newRecordedRuntime(t, "admin.json"))

	assert.Equal(t, "2.580.3", root.GetVersion().Data)
	assert.Equal(t, "NORMAL", root.GetMode().Data)
	require.True(t, root.GetQuietingDown().IsSet())
	assert.False(t, root.GetQuietingDown().Data)
	assert.NotEmpty(t, root.GetUrl().Data)
}

func TestRecordedAdmin_Security(t *testing.T) {
	runtime := newRecordedRuntime(t, "admin.json")
	res, err := NewResource(runtime, "jenkins.security", map[string]*llx.RawData{})
	require.NoError(t, err)
	sec := res.(*mqlJenkinsSecurity)

	assert.True(t, sec.GetSecurityEnabled().Data)
	assert.True(t, sec.GetCsrfProtectionEnabled().Data)
	assert.Equal(t, int64(50000), sec.GetSlaveAgentPort().Data)
}

func TestRecordedAdmin_Plugins(t *testing.T) {
	root := recordedRoot(t, newRecordedRuntime(t, "admin.json"))
	plugins := root.GetPlugins()
	require.NoError(t, plugins.Error)
	require.Len(t, plugins.Data, 31)

	byName := map[string]*mqlJenkinsPlugin{}
	for _, p := range plugins.Data {
		mp := p.(*mqlJenkinsPlugin)
		byName[mp.GetShortName().Data] = mp
	}

	// ansicolor was installed at 1.0.4 on purpose so one plugin is behind
	// its update center.
	ansicolor := byName["ansicolor"]
	require.NotNil(t, ansicolor)
	assert.Equal(t, "1.0.4", ansicolor.GetVersion().Data)
	assert.True(t, ansicolor.GetHasUpdate().Data)
	assert.True(t, ansicolor.GetEnabled().Data)
	assert.True(t, ansicolor.GetActive().Data)

	creds := byName["credentials"]
	require.NotNil(t, creds)
	assert.False(t, creds.GetHasUpdate().Data)
	assert.Equal(t, "Credentials Plugin", creds.GetLongName().Data)
	assert.NotEmpty(t, creds.GetRequiredCoreVersion().Data)
}

func recordedJobs(t *testing.T, root *mqlJenkins) map[string]*mqlJenkinsJob {
	t.Helper()
	jobs := root.GetJobs()
	require.NoError(t, jobs.Error)
	out := map[string]*mqlJenkinsJob{}
	for _, j := range jobs.Data {
		mj := j.(*mqlJenkinsJob)
		out[mj.GetFullName().Data] = mj
	}
	return out
}

func TestRecordedAdmin_Jobs(t *testing.T) {
	jobs := recordedJobs(t, recordedRoot(t, newRecordedRuntime(t, "admin.json")))

	names := make([]string, 0, len(jobs))
	for n := range jobs {
		names = append(names, n)
	}
	sort.Strings(names)
	assert.Equal(t, []string{
		"empty-folder", "hello", "legacy-job", "on-agent", "pipe",
		"team-a", "team-a/deploy-service", "team-a/sub dir", "team-a/sub dir/nested pipe",
	}, names)

	hello := jobs["hello"]
	assert.Equal(t, "hudson.model.FreeStyleProject", hello.GetClass().Data)
	assert.Equal(t, "Says hello", hello.GetDescription().Data)
	assert.True(t, hello.GetBuildable().Data)
	assert.False(t, hello.GetDisabled().Data)
	assert.Equal(t, int64(1), hello.GetLastBuildNumber().Data)
	assert.Equal(t, int64(1), hello.GetLastSuccessfulBuildNumber().Data)
	assert.Equal(t, int64(0), hello.GetLastFailedBuildNumber().Data)

	legacy := jobs["legacy-job"]
	assert.True(t, legacy.GetDisabled().Data)
	assert.False(t, legacy.GetBuildable().Data)

	// A folder exports neither buildable nor disabled: both stay null.
	folder := jobs["team-a/sub dir"]
	assert.Equal(t, "com.cloudbees.hudson.plugins.folder.Folder", folder.GetClass().Data)
	assert.True(t, folder.GetBuildable().IsNull())
	assert.True(t, folder.GetDisabled().IsNull())
	assert.Equal(t, "sub dir", folder.GetName().Data)

	nested := jobs["team-a/sub dir/nested pipe"]
	assert.Equal(t, "org.jenkinsci.plugins.workflow.job.WorkflowJob", nested.GetClass().Data)
	assert.Contains(t, nested.GetUrl().Data, "/job/team-a/job/sub%20dir/job/nested%20pipe/")
}

func TestRecordedAdmin_JobNode(t *testing.T) {
	jobs := recordedJobs(t, recordedRoot(t, newRecordedRuntime(t, "admin.json")))

	// The freestyle build ran on the controller: builtOn is "".
	node := jobs["hello"].GetNode()
	require.NoError(t, node.Error)
	require.NotNil(t, node.Data)
	assert.Equal(t, builtInNodeDisplayName, node.Data.GetName().Data)
	assert.True(t, node.Data.GetIsController().Data)

	// A pipeline build does not export builtOn: the node is unknown.
	pipe := jobs["pipe"].GetNode()
	require.NoError(t, pipe.Error)
	assert.True(t, pipe.IsNull())

	// A job that never built has no node.
	never := jobs["on-agent"].GetNode()
	require.NoError(t, never.Error)
	assert.True(t, never.IsNull())
}

// A build that ran on an agent removed since then has no node, and is not an
// error; any other failure to resolve the node is.
func TestRecordedAdmin_JobNodeRemoved(t *testing.T) {
	runtime := newRecordedRuntime(t, "admin.json")
	jobs := recordedJobs(t, recordedRoot(t, runtime))

	_, err := NewResource(runtime, "jenkins.node", map[string]*llx.RawData{"name": llx.StringData("gone-agent")})
	require.Error(t, err)
	assert.ErrorIs(t, err, errNodeNotFound)

	job := jobs["on-agent"]
	gone := "gone-agent"
	job.cacheHasLastBuild = true
	job.cacheBuiltOn = &gone
	node := job.GetNode()
	require.NoError(t, node.Error)
	assert.True(t, node.IsNull())
}

func TestRecordedAdmin_Nodes(t *testing.T) {
	root := recordedRoot(t, newRecordedRuntime(t, "admin.json"))
	nodes := root.GetNodes()
	require.NoError(t, nodes.Error)
	require.Len(t, nodes.Data, 3)

	byName := map[string]*mqlJenkinsNode{}
	for _, n := range nodes.Data {
		mn := n.(*mqlJenkinsNode)
		byName[mn.GetName().Data] = mn
	}

	ctrl := byName[builtInNodeDisplayName]
	require.NotNil(t, ctrl)
	assert.True(t, ctrl.GetIsController().Data)
	assert.False(t, ctrl.GetOffline().Data)
	assert.Equal(t, int64(2), ctrl.GetNumExecutors().Data)
	assert.Equal(t, []any{"built-in"}, ctrl.GetLabels().Data)

	// Taken offline on purpose, with a reason.
	agent2 := byName["build agent 2"]
	require.NotNil(t, agent2)
	assert.False(t, agent2.GetIsController().Data)
	assert.True(t, agent2.GetOffline().Data)
	assert.True(t, agent2.GetTemporarilyOffline().Data)
	assert.Equal(t, "maintenance window", agent2.GetOfflineCauseReason().Data)
	assert.Equal(t, []any{"build agent 2", "windows"}, agent2.GetLabels().Data)

	// Never connected: offline, but not temporarily offline.
	agent1 := byName["linux-agent-1"]
	require.NotNil(t, agent1)
	assert.True(t, agent1.GetOffline().Data)
	assert.False(t, agent1.GetTemporarilyOffline().Data)
	assert.Equal(t, int64(3), agent1.GetNumExecutors().Data)
	assert.Equal(t, "Primary Linux agent", agent1.GetDescription().Data)
	assert.Equal(t, []any{"linux-agent-1", "linux", "docker"}, agent1.GetLabels().Data)
}

func TestRecordedAdmin_Credentials(t *testing.T) {
	root := recordedRoot(t, newRecordedRuntime(t, "admin.json"))
	creds := root.GetCredentials()
	require.NoError(t, creds.Error)

	type cred struct{ id, typeName, description, domain, store string }
	got := []cred{}
	for _, c := range creds.Data {
		mc := c.(*mqlJenkinsCredential)
		got = append(got, cred{
			mc.GetId().Data, mc.GetTypeName().Data, mc.GetDescription().Data,
			mc.GetDomain().Data, mc.GetStore().Data,
		})
	}
	assert.Equal(t, []cred{
		{"deploy-user", "Username with password", "Deploy account", "_", "system"},
		{"slack-token", "Secret text", "Slack webhook token", "_", "system"},
		{"prod-ssh", "SSH Username with private key", "Prod SSH key", "prod-domain", "system"},
		{"team-a-api", "Secret text", "Team A API key", "_", "team-a"},
		{"staging-db", "Username with password", "Staging DB", "staging", "team-a/sub dir"},
	}, got)
}

func TestRecordedAuditor_PluginsForbidden(t *testing.T) {
	root := recordedRoot(t, newRecordedRuntime(t, "auditor.json"))
	plugins := root.GetPlugins()
	require.Error(t, plugins.Error)
	assert.Contains(t, plugins.Error.Error(), "403")
	assert.NotContains(t, plugins.Error.Error(), "invalid character")
}

func TestRecordedAuditor_CredentialsHidden(t *testing.T) {
	// Without Credentials/View, Jenkins answers 404 for the system store
	// while /credentials itself answers: that is a missing permission, not
	// a controller without credentials.
	root := recordedRoot(t, newRecordedRuntime(t, "auditor.json"))
	creds := root.GetCredentials()
	require.Error(t, creds.Error)
	assert.Contains(t, creds.Error.Error(), "Credentials/View")
}

func TestRecordedAuditor_JobsAndNodesReadable(t *testing.T) {
	root := recordedRoot(t, newRecordedRuntime(t, "auditor.json"))
	jobs := recordedJobs(t, root)
	assert.Len(t, jobs, 9)
	nodes := root.GetNodes()
	require.NoError(t, nodes.Error)
	assert.Len(t, nodes.Data, 3)
}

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

func TestRecordedBadToken(t *testing.T) {
	_, err := newRecordedConnection(t, "bad-token.json")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "401")
	assert.NotContains(t, err.Error(), "invalid character")
}

func TestConnectRejectsNonJenkinsServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)

	conf := &inventory.Config{
		Host:        srv.URL,
		Options:     map[string]string{connection.OPTION_USER: "u"},
		Credentials: []*vault.Credential{{Type: vault.CredentialType_password, Secret: []byte("t")}},
	}
	_, err := connection.NewJenkinsConnection(1, &inventory.Asset{}, conf)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "did not identify as Jenkins")
}

// A domain name becomes one escaped path segment, and the dot names that would
// leave the store are dropped.
func TestCredentialDomains(t *testing.T) {
	assert.Equal(t, []string{"_", "a/b", "my domain"}, credentialDomainNames([]string{"my domain", "..", "_", ".", "", "a/b"}))
	assert.Equal(t, "/credentials/store/system/domain/my%20domain", credentialDomainPath("/credentials/store/system", "my domain"))
	assert.Equal(t, "/credentials/store/system/domain/a%2Fb", credentialDomainPath("/credentials/store/system", "a/b"))
	assert.Equal(t, "/credentials/store/system/domain/_", credentialDomainPath("/credentials/store/system", "_"))
}
