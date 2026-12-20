// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Folder names reach the credentials store URL as path segments. Without
// per-segment escaping a space truncates the request and '#' or '%' corrupt
// it, so the store lookup 404s and the folder's credentials vanish silently.
// Synthetic: names with the characters that break a path; "team-a/sub dir" in testdata/admin.json
// is the measured case of a space.
func TestFolderJobPath(t *testing.T) {
	cases := map[string]string{
		"team-a":        "/job/team-a",
		"team-a/deploy": "/job/team-a/job/deploy",
		"team a/sub#1":  "/job/team%20a/job/sub%231",
		"100%/nightly":  "/job/100%25/job/nightly",
		"a/b/c":         "/job/a/job/b/job/c",
	}
	for in, want := range cases {
		if got := folderJobPath(in); got != want {
			t.Errorf("folderJobPath(%q) = %q, want %q", in, got, want)
		}
	}
}

// A domain name becomes one escaped path segment, and the dot names that would
// leave the store are dropped.
// Synthetic: domain names no target showed.
func TestCredentialDomains(t *testing.T) {
	assert.Equal(t, []string{"_", "a/b", "my domain"}, credentialDomainNames([]string{"my domain", "..", "_", ".", "", "a/b"}))
	assert.Equal(t, "/credentials/store/system/domain/my%20domain", credentialDomainPath("/credentials/store/system", "my domain"))
	assert.Equal(t, "/credentials/store/system/domain/a%2Fb", credentialDomainPath("/credentials/store/system", "a/b"))
	assert.Equal(t, "/credentials/store/system/domain/_", credentialDomainPath("/credentials/store/system", "_"))
}

// recordedCredential is the part of a jenkins.credential the tests compare.
type recordedCredential struct{ id, typeName, description, domain, store string }

func recordedCredentials(t *testing.T, root *mqlJenkins) ([]recordedCredential, map[string]*mqlJenkinsCredential) {
	t.Helper()
	creds := root.GetCredentials()
	require.NoError(t, creds.Error)
	list := []recordedCredential{}
	byID := map[string]*mqlJenkinsCredential{}
	for _, c := range creds.Data {
		mc := c.(*mqlJenkinsCredential)
		list = append(list, recordedCredential{
			mc.GetId().Data, mc.GetTypeName().Data, mc.GetDescription().Data,
			mc.GetDomain().Data, mc.GetStore().Data,
		})
		byID[mc.GetId().Data] = mc
	}
	return list, byID
}

// Measured: Jenkins 2.580.3 in Docker, testdata/admin.json (the recording carries no date).
func TestRecordedAdmin_Credentials(t *testing.T) {
	got, byID := recordedCredentials(t, recordedRoot(t, newRecordedRuntime(t, "admin.json")))
	require.Equal(t, []recordedCredential{
		{"deploy-user", "Username with password", "Deploy account", "_", "system"},
		{"slack-token", "Secret text", "Slack webhook token", "_", "system"},
		{"prod-ssh", "SSH Username with private key", "Prod SSH key", "prod-domain", "system"},
		{"team-a-api", "Secret text", "Team A API key", "_", "team-a"},
		{"staging-db", "Username with password", "Staging DB", "staging", "team-a/sub dir"},
	}, got)

	// A system store credential belongs to no folder.
	system := byID["deploy-user"].GetFolder()
	require.NoError(t, system.Error)
	assert.True(t, system.IsNull())

	// A folder store credential resolves to the folder, here a nested one
	// with a space in its name.
	folder := byID["staging-db"].GetFolder()
	require.NoError(t, folder.Error)
	require.NotNil(t, folder.Data)
	assert.Equal(t, "team-a/sub dir", folder.Data.GetFullName().Data)
	assert.Equal(t, "com.cloudbees.hudson.plugins.folder.Folder", folder.Data.GetClass().Data)
}

// Measured: Jenkins 2.580.3 in Docker, 2026-12-16, testdata/deep-admin.json.
// A multibranch project keeps a credential store as a folder does, and the
// store of a folder below the depth of one tree query is read as well.
func TestRecordedDeep_CredentialsOfEveryContainer(t *testing.T) {
	const last = "d1/d2/d3/d4/d5/d6/d7/d8/d9/d10/d11/d12/d13"
	got, byID := recordedCredentials(t, recordedRoot(t, newRecordedRuntime(t, "deep-admin.json")))
	require.Equal(t, []recordedCredential{
		{"sys-secret", "Secret text", "lab sys", "_", "system"},
		{"deep-secret", "Secret text", "lab deep-secret", "_", last},
		{"locked-secret", "Secret text", "lab locked-secret", "_", "locked"},
		{"multi-secret", "Secret text", "lab multi-secret", "_", "multi"},
		{"team-a-api", "Secret text", "lab team-a-api", "_", "team-a"},
	}, got)

	multi := byID["multi-secret"].GetFolder()
	require.NoError(t, multi.Error)
	require.NotNil(t, multi.Data)
	assert.Equal(t, "org.jenkinsci.plugins.workflow.multibranch.WorkflowMultiBranchProject", multi.Data.GetClass().Data)

	deep := byID["deep-secret"].GetFolder()
	require.NoError(t, deep.Error)
	require.NotNil(t, deep.Data)
	assert.Equal(t, last, deep.Data.GetFullName().Data)
}

// Measured: Jenkins 2.580.3 in Docker, testdata/auditor.json (the recording carries no date).
func TestRecordedAuditor_CredentialsHidden(t *testing.T) {
	// Without Credentials/View, Jenkins answers 404 for the system store
	// while /credentials itself answers: that is a missing permission, not
	// a controller without credentials.
	root := recordedRoot(t, newRecordedRuntime(t, "auditor.json"))
	creds := root.GetCredentials()
	requirePermissions(t, creds.Error, "Credentials/View")
	assert.Contains(t, creds.Error.Error(), "system credentials store")
}

// Measured: Jenkins 2.580.3 in Docker, 2026-12-16, testdata/restricted-viewer.json.
// The user holds Credentials/View globally, but the folder "locked" does not
// inherit it: Jenkins answers 404 for that folder's store. The list fails and
// names the folder, where a shorter list would report the store as empty.
func TestRecordedRestricted_FolderStoreHidden(t *testing.T) {
	root := recordedRoot(t, newRecordedRuntime(t, "restricted-viewer.json"))
	creds := root.GetCredentials()
	requirePermissions(t, creds.Error, "Credentials/View")
	assert.Contains(t, creds.Error.Error(), `"locked"`)
	assert.Empty(t, creds.Data)
}
