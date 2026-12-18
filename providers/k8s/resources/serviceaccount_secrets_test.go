// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestTokenSecretMatchesAccount(t *testing.T) {
	// Synthetic: annotation shapes as the tokens controller writes them.
	sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "ci", Namespace: "ns", UID: "u1"}}
	token := func(ns, name, uid string, typ corev1.SecretType) *corev1.Secret {
		ann := map[string]string{}
		if name != "" {
			ann[corev1.ServiceAccountNameKey] = name
		}
		if uid != "" {
			ann[corev1.ServiceAccountUIDKey] = uid
		}
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "t", Namespace: ns, Annotations: ann}, Type: typ}
	}
	tok := corev1.SecretTypeServiceAccountToken
	assert.True(t, tokenSecretMatchesAccount(token("ns", "ci", "u1", tok), sa), "name and uid match")
	assert.True(t, tokenSecretMatchesAccount(token("ns", "ci", "", tok), sa), "no uid annotation")
	assert.False(t, tokenSecretMatchesAccount(token("ns", "ci", "u2", tok), sa), "uid of an earlier account")
	assert.False(t, tokenSecretMatchesAccount(token("other", "ci", "", tok), sa), "other namespace")
	assert.False(t, tokenSecretMatchesAccount(token("ns", "build", "", tok), sa), "other account")
	assert.False(t, tokenSecretMatchesAccount(token("ns", "ci", "", corev1.SecretTypeOpaque), sa), "not a token")
	assert.False(t, tokenSecretMatchesAccount(token("ns", "", "", tok), sa), "no name annotation")
	assert.False(t, tokenSecretMatchesAccount(token("ns", "ci", "", tok), nil), "no account")
}

func serviceAccountSecretsCluster(t *testing.T) *mqlK8s {
	t.Helper()
	obj, err := NewResource(newManifestRuntime(t, "./testdata/serviceaccount-secrets.yaml"), "k8s", nil)
	require.NoError(t, err)
	return obj.(*mqlK8s)
}

func secretNames(t *testing.T, list []any) []string {
	t.Helper()
	out := []string{}
	for _, x := range list {
		out = append(out, x.(*mqlK8sSecret).Name.Data)
	}
	return out
}

// Synthetic: see testdata/serviceaccount-secrets.yaml.
func TestServiceAccountTokenSecrets(t *testing.T) {
	sas := serviceAccountSecretsCluster(t).GetServiceaccounts()
	require.NoError(t, sas.Error)
	got := map[string][]string{}
	for _, x := range sas.Data {
		sa := x.(*mqlK8sServiceaccount)
		tokens := sa.GetTokenSecrets()
		require.NoError(t, tokens.Error)
		got[sa.Namespace.Data+"/"+sa.Name.Data] = secretNames(t, tokens.Data)

		refs := sa.GetSecretRefs()
		require.NoError(t, refs.Error)
		if sa.Namespace.Data == "team-a" {
			// secretRefs keeps reading only the secrets list.
			assert.Equal(t, []string{"mountable"}, secretNames(t, refs.Data))
		}
	}
	// stale-token carries another uid, ghost-token names no existing account,
	// annotated-opaque is not a token, and mountable is listed but not a token.
	assert.ElementsMatch(t, []string{"ci-token", "no-uid-token"}, got["team-a/ci"])
	assert.Equal(t, []string{"ci-token"}, got["team-b/ci"])
}

// Synthetic: see testdata/serviceaccount-secrets.yaml.
func TestSecretServiceAccountEdges(t *testing.T) {
	secrets := serviceAccountSecretsCluster(t).GetSecrets()
	require.NoError(t, secrets.Error)
	account := map[string]string{}
	listedBy := map[string][]string{}
	unused := map[string]bool{}
	for _, x := range secrets.Data {
		s := x.(*mqlK8sSecret)
		key := s.Namespace.Data + "/" + s.Name.Data

		sa := s.GetServiceAccount()
		require.NoError(t, sa.Error, key)
		if sa.Data == nil {
			assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, sa.State, key)
		} else {
			account[key] = sa.Data.Namespace.Data + "/" + sa.Data.Name.Data
		}

		sas := s.GetServiceAccounts()
		require.NoError(t, sas.Error, key)
		for _, y := range sas.Data {
			a := y.(*mqlK8sServiceaccount)
			listedBy[key] = append(listedBy[key], a.Namespace.Data+"/"+a.Name.Data)
		}

		u := s.GetIsUnused()
		require.NoError(t, u.Error, key)
		unused[key] = u.Data
	}

	assert.Equal(t, map[string]string{
		"team-a/ci-token":     "team-a/ci",
		"team-a/no-uid-token": "team-a/ci",
		"team-b/ci-token":     "team-b/ci",
	}, account)
	assert.Equal(t, map[string][]string{
		"team-a/mountable": {"team-a/ci"},
		"team-a/regcred":   {"team-a/ci"},
	}, listedBy)
	assert.Equal(t, map[string]bool{
		"team-a/ci-token":         false, // token of an existing account, not in its secrets list
		"team-a/no-uid-token":     false,
		"team-a/stale-token":      true, // uid of an earlier account: the token no longer validates
		"team-a/ghost-token":      true, // names an account that does not exist
		"team-a/annotated-opaque": true, // the annotation only binds token Secrets
		"team-a/mountable":        false,
		"team-a/regcred":          false,
		"team-b/mountable":        true, // only team-a's account lists a Secret of this name
		"team-b/ci-token":         false,
	}, unused)
}
