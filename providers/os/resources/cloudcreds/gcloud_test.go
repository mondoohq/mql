// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cloudcreds

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: testdata/gcloud, hand-written in the layouts of the four
// application default credential types.
func TestParseGcloudADC(t *testing.T) {
	for name, want := range map[string]Entry{
		"service_account.json":  {Kind: KindGcloudADC, Principal: "scanner@example-project.iam.gserviceaccount.com", Account: "example-project", HasSecret: true},
		"authorized_user.json":  {Kind: KindGcloudADC, Account: "example-project", HasSecret: true},
		"impersonated.json":     {Kind: KindGcloudADC, Principal: "deployer@example-project.iam.gserviceaccount.com", HasSecret: true},
		"external_account.json": {Kind: KindGcloudADC, Principal: "workload@example-project.iam.gserviceaccount.com"},
	} {
		e, err := ParseGcloudADC(readFixture(t, "gcloud/"+name))
		require.NoError(t, err, name)
		require.NotNil(t, e, name)
		requireNoSecret(t, *e)
		assert.Equal(t, want, *e, name)
	}
}

// Synthetic: the account a user credential names is the principal, and an
// external account that reads its token from a file names a secret.
func TestParseGcloudADCVariants(t *testing.T) {
	e, err := ParseGcloudADC(fx(`{"type": "authorized_user", "account": "alice@example.com", @json:refresh_token@}`))
	require.NoError(t, err)
	assert.Equal(t, Entry{Kind: KindGcloudADC, Principal: "alice@example.com", HasSecret: true}, *e)

	e, err = ParseGcloudADC([]byte(`{"type": "external_account", "credential_source": {"file": "/var/run/token"}}`))
	require.NoError(t, err)
	assert.True(t, e.HasSecret)

	// a value that is no email is no principal
	e, err = ParseGcloudADC(fx(`{"type": "service_account", "client_email": "@secret@", "account": "@secret@"}`))
	require.NoError(t, err)
	requireNoSecret(t, *e)
	assert.Equal(t, "", e.Principal)
}

// Synthetic: a file without a type is no credential file.
func TestParseGcloudADCMalformed(t *testing.T) {
	_, err := ParseGcloudADC([]byte(`{}`))
	assert.Error(t, err)
	_, err = ParseGcloudADC([]byte(`{"type": `))
	assert.Error(t, err)
}

// Synthetic: the service account of an impersonation URL.
func TestImpersonatedAccount(t *testing.T) {
	assert.Equal(t, "a@p.iam.gserviceaccount.com", impersonatedAccount("https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/a@p.iam.gserviceaccount.com:generateAccessToken"))
	assert.Equal(t, "", impersonatedAccount("https://example.com/"))
	assert.Equal(t, "", impersonatedAccount("https://example.com/serviceAccounts/noemail:generateAccessToken"))
}
