// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestBindingMembersInclude(t *testing.T) {
	const sa = "serviceAccount:ci@proj.iam.gserviceaccount.com"
	cases := []struct {
		name    string
		members []any
		want    bool
	}{
		{"exact", []any{"user:a@example.com", sa}, true},
		{"case-insensitive email", []any{"serviceAccount:CI@proj.iam.gserviceaccount.com"}, true},
		{"deleted principal", []any{"deleted:" + sa + "?uid=123456789"}, false},
		{"other service account", []any{"serviceAccount:other@proj.iam.gserviceaccount.com"}, false},
		{"same email as user", []any{"user:ci@proj.iam.gserviceaccount.com"}, false},
		{"prefix only", []any{sa + ".evil"}, false},
		{"empty", []any{}, false},
		{"nil", nil, false},
		{"non-string element", []any{42, sa}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := bindingMembersInclude(c.members, sa); got != c.want {
				t.Errorf("bindingMembersInclude(%v) = %v, want %v", c.members, got, c.want)
			}
		})
	}
}

func TestIsAdminRole(t *testing.T) {
	cases := map[string]bool{
		"roles/owner":                           true,
		"roles/editor":                          true,
		"roles/viewer":                          false,
		"roles/compute.admin":                   true,
		"roles/iam.serviceAccountAdmin":         true,
		"roles/resourcemanager.projectIamAdmin": true,
		"projects/p/roles/DeployAdmin":          true,
		"organizations/1/roles/ADMIN_ROLE":      true,
		"roles/storage.objectViewer":            false,
		"roles/iam.serviceAccountUser":          false,
		"projects/p/roles/deployer":             false,
		"":                                      false,
	}
	for role, want := range cases {
		if got := isAdminRole(role); got != want {
			t.Errorf("isAdminRole(%q) = %v, want %v", role, got, want)
		}
	}
}

func TestServiceAccountEmailMatches(t *testing.T) {
	const sa = "sa@p1.iam.gserviceaccount.com"
	const def = "123-compute@developer.gserviceaccount.com"
	// Synthetic: exact and case-insensitive matches.
	assert.True(t, serviceAccountEmailMatches(sa, sa, false, false))
	assert.True(t, serviceAccountEmailMatches("SA@p1.iam.gserviceaccount.com", sa, false, false))
	assert.False(t, serviceAccountEmailMatches("other@p1.iam.gserviceaccount.com", sa, false, false))
	// Synthetic: GKE's "default" matches only the default compute account.
	assert.True(t, serviceAccountEmailMatches("default", def, true, false))
	assert.False(t, serviceAccountEmailMatches("default", sa, false, false))
	// Synthetic: an unset value means the default account only where the
	// workload type says so.
	assert.True(t, serviceAccountEmailMatches("", def, true, true))
	assert.False(t, serviceAccountEmailMatches("", def, true, false))
	assert.False(t, serviceAccountEmailMatches("", sa, false, true))
	assert.False(t, serviceAccountEmailMatches(sa, "", false, false))
}

func TestIsDefaultComputeServiceAccount(t *testing.T) {
	assert.True(t, isDefaultComputeServiceAccount("123456789012-compute@developer.gserviceaccount.com"))
	// Synthetic: similar-looking names.
	assert.False(t, isDefaultComputeServiceAccount("sa-compute@developer.gserviceaccount.com"))
	assert.False(t, isDefaultComputeServiceAccount("123456789012-compute@p1.iam.gserviceaccount.com"))
	assert.False(t, isDefaultComputeServiceAccount("123456789012@cloudservices.gserviceaccount.com"))
	assert.False(t, isDefaultComputeServiceAccount(""))
}

// Measured: the Redis service agent form, from a Memorystore instance's
// persistenceIamIdentity, 2026-12-20 (number replaced). The other service
// agent forms follow Google's documented patterns; the false cases are
// synthetic: ordinary accounts and emails shaped like a service agent.
func TestIsGoogleServiceAgent(t *testing.T) {
	for email, want := range map[string]bool{
		"service-123456789012@cloud-redis.iam.gserviceaccount.com":            true,
		"service-123456789012@gcp-sa-aiplatform.iam.gserviceaccount.com":      true,
		"service-org-123456789012@gcp-sa-ktd-hpsa.iam.gserviceaccount.com":    true,
		"service-folder-123456789012@gcp-sa-ktd-hpsa.iam.gserviceaccount.com": true,
		"123456789012@cloudservices.gserviceaccount.com":                      true,
		"my-sa@my-project.iam.gserviceaccount.com":                            false,
		"service-account@my-project.iam.gserviceaccount.com":                  false,
		"123456789012-compute@developer.gserviceaccount.com":                  false,
		"service-123456789012@example.com":                                    false,
		"not-an-email":                                                        false,
	} {
		assert.Equal(t, want, isGoogleServiceAgent(email), email)
	}
}

func TestServiceAccountCanBeImpersonated(t *testing.T) {
	account := func(policy plugin.TValue[[]any]) *plugin.TValue[bool] {
		return (&mqlGcpProjectIamServiceServiceAccount{IamPolicy: policy}).GetCanBeImpersonated()
	}

	// Synthetic: a refused policy read.
	got := account(plugin.TValue[[]any]{State: plugin.StateIsSet | plugin.StateIsNull})
	require.NoError(t, got.Error)
	assert.True(t, got.IsNull())

	// An empty policy is an answer.
	got = account(plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet})
	require.NoError(t, got.Error)
	assert.False(t, got.IsNull())
	assert.False(t, got.Data)

	got = account(plugin.TValue[[]any]{State: plugin.StateIsSet, Data: []any{&mqlGcpResourcemanagerBinding{
		Role:    plugin.TValue[string]{Data: "roles/iam.serviceAccountTokenCreator", State: plugin.StateIsSet},
		Members: plugin.TValue[[]any]{Data: []any{"user:jane@example.com"}, State: plugin.StateIsSet},
	}}})
	require.NoError(t, got.Error)
	assert.True(t, got.Data)
}
