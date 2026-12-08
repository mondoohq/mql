// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cloudcreds

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: testdata/kube/config, hand-written in the layout of
// `aws eks update-kubeconfig`, kind, and an older OIDC setup.
func TestParseKubeconfig(t *testing.T) {
	entries, err := ParseKubeconfig(readFixture(t, "kube/config"))
	require.NoError(t, err)
	requireNoSecret(t, entries...)
	require.Len(t, entries, 5)
	m := byKey(entries)

	eks := "arn:aws:eks:us-west-2:123456789012:cluster/prod"
	// an exec plugin that is handed no secret holds none; AWS_PROFILE is no
	// secret
	assert.Equal(t, Entry{
		Kind:      KindKubeconfig,
		Key:       "context/eks-prod",
		Name:      "eks-prod",
		Principal: eks,
		Server:    "https://ABCDEF0123456789.gr7.us-west-2.eks.amazonaws.com",
		RoleArn:   "arn:aws:iam::123456789012:role/eks-admin",
	}, m["context/eks-prod"])
	assert.True(t, m["context/kind-dev"].HasSecret)
	assert.Equal(t, "https://127.0.0.1:6443", m["context/kind-dev"].Server)
	assert.True(t, m["context/legacy"].HasSecret)
	assert.Equal(t, "legacy-admin", m["context/legacy"].Principal)
	// a token file is a secret in a file the user names
	assert.True(t, m["context/in-cluster"].HasSecret)
	// a user that no context names is listed under its own name
	assert.Equal(t, Entry{Kind: KindKubeconfig, Key: "user/unused", Name: "unused", Principal: "unused", HasSecret: true}, m["user/unused"])
}

func kubeUserYAML(user string) []byte {
	return fx("contexts:\n- name: c\n  context: {cluster: k, user: u}\nusers:\n- name: u\n  user:\n" + user)
}

// Synthetic: what counts as a secret of a kubeconfig user. One rule for
// paths: a file the user names holds the secret, so tokenFile and
// client-key both count.
func TestKubeconfigHasSecret(t *testing.T) {
	for user, want := range map[string]bool{
		"    @yaml:token@\n":                                                       true,
		"    tokenFile: /run/token\n":                                              true,
		"    client-key: /home/alice/.minikube/client.key\n":                       true,
		"    @yaml:client-key-data@\n":                                             true,
		"    @yaml:password@\n":                                                    true,
		"    client-certificate-data: abc\n":                                       false,
		"    auth-provider: {name: gcp, config: {@yaml:access-token@}}\n":          true,
		"    auth-provider: {name: oidc, config: {@yaml:client-secret@}}\n":        false,
		"    exec: {command: gke-gcloud-auth-plugin}\n":                            false,
		"    exec: {command: aws, args: [eks, get-token, --cluster-name, prod]}\n": false,
		"    exec: {command: x, env: [{name: AWS_PROFILE, value: prod}]}\n":        false,
		"    exec: {command: x, env: [{name: AWS_ACCESS_KEY_ID, value: AKIA}]}\n":  false,
		"    exec: {command: x, env: [{name: API_TOKEN, value: @secret@}]}\n":      true,
		"    exec: {command: x, env: [{name: AZURE_CLIENT_SECRET, value: v}]}\n":   true,
		"    exec: {command: x, env: [{name: AWS_SECRET_ACCESS_KEY, value: v}]}\n": true,
		"    exec: {command: x, env: [{name: API_TOKEN, value: \"\"}]}\n":          false,
		"    exec: {command: x, args: [--token, @secret@]}\n":                      true,
		"    exec: {command: x, args: [\"--oidc-client-secret=@secret@\"]}\n":      true,
		"    exec: {command: x, args: [--token-cache-dir, /home/alice/.kube/c]}\n": false,
		"    exec: {command: x, args: [--token, --insecure]}\n":                    false,
	} {
		entries, err := ParseKubeconfig(kubeUserYAML(user))
		require.NoError(t, err, user)
		require.Len(t, entries, 1, user)
		requireNoSecret(t, entries...)
		assert.Equal(t, want, entries[0].HasSecret, user)
	}
}

// Synthetic: the role of an exec plugin, in the argument forms of
// `aws eks get-token` and `aws-iam-authenticator token`. A value that is no
// role ARN is not kept.
func TestKubeconfigRoleArn(t *testing.T) {
	arn := "arn:aws:iam::123456789012:role/eks-admin"
	for args, want := range map[string]string{
		"[eks, get-token, --role-arn, '" + arn + "']": arn,
		"[eks, get-token, '--role-arn=" + arn + "']":  arn,
		"[token, -i, prod, -r, '" + arn + "']":        arn,
		"[token, -i, prod, --role, '" + arn + "']":    arn,
		"[eks, get-token, --role-arn, @secret@]":      "",
		"[eks, get-token, --role-arn]":                "",
		"[eks, get-token]":                            "",
	} {
		entries, err := ParseKubeconfig(kubeUserYAML("    exec: {command: aws, args: " + args + "}\n"))
		require.NoError(t, err, args)
		requireNoSecret(t, entries...)
		assert.Equal(t, want, entries[0].RoleArn, args)
	}
}

// Synthetic: user information in a cluster URL is not kept, and a context
// or user name that is too long to be one is dropped, the entry keeping
// its place in the file.
func TestParseKubeconfigNoSecretInIdentifiers(t *testing.T) {
	long := secretSentinel + "0" + strings.Repeat("x", 200)
	entries, err := ParseKubeconfig(fx("clusters:\n- name: k\n  cluster: {server: 'https://admin:@secret@@k.example.com:6443/?t=@secret@'}\n" +
		"contexts:\n- name: c\n  context: {cluster: k, user: " + long + "}\n- name: " + long + "\n  context: {cluster: k, user: u}\n" +
		"users:\n- name: " + long + "\n  user: {@yaml:token@}\n"))
	require.NoError(t, err)
	requireNoSecret(t, entries...)
	require.Len(t, entries, 2)
	assert.Equal(t, Entry{Kind: KindKubeconfig, Key: "context/c", Name: "c", Server: "https://k.example.com:6443/", HasSecret: true}, entries[0])
	assert.Equal(t, Entry{Kind: KindKubeconfig, Key: "context/#1", Principal: "u", Server: "https://k.example.com:6443/"}, entries[1])
}

// Synthetic: a context without a matching user or cluster, and a repeated
// context name.
func TestParseKubeconfigDangling(t *testing.T) {
	entries, err := ParseKubeconfig([]byte("contexts:\n- name: a\n  context: {cluster: gone, user: gone}\n- name: a\n  context: {cluster: gone, user: gone}\n"))
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, Entry{Kind: KindKubeconfig, Key: "context/a", Name: "a", Principal: "gone"}, entries[0])

	entries, err = ParseKubeconfig([]byte("{}"))
	require.NoError(t, err)
	assert.Empty(t, entries)
}
