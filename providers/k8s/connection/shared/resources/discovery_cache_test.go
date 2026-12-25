// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"k8s.io/client-go/rest"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

func eksConfig(cluster string) *rest.Config {
	return &rest.Config{
		Host: "https://ABC.gr7.eu-central-1.eks.amazonaws.com",
		ExecProvider: &clientcmdapi.ExecConfig{
			Command: "aws",
			Args:    []string{"eks", "get-token", "--cluster-name", cluster},
			Env:     []clientcmdapi.ExecEnvVar{{Name: "AWS_PROFILE", Value: "audit"}},
		},
	}
}

func TestCredentialKey(t *testing.T) {
	admin := &rest.Config{Host: "https://10.0.0.1:6443", BearerToken: "admin-token"}
	reader := &rest.Config{Host: "https://10.0.0.1:6443", BearerToken: "reader-token"}

	t.Run("equal configs share a key", func(t *testing.T) {
		assert.Equal(t, CredentialKey(eksConfig("prod")), CredentialKey(eksConfig("prod")))
	})
	t.Run("two identities on one server do not", func(t *testing.T) {
		assert.NotEqual(t, CredentialKey(admin), CredentialKey(reader))
	})
	t.Run("credential plugin arguments name the identity", func(t *testing.T) {
		assert.NotEqual(t, CredentialKey(eksConfig("prod")), CredentialKey(eksConfig("staging")))
		other := eksConfig("prod")
		other.ExecProvider.Env[0].Value = "admin"
		assert.NotEqual(t, CredentialKey(eksConfig("prod")), CredentialKey(other))
	})
	t.Run("client certificates and impersonation", func(t *testing.T) {
		a := &rest.Config{Host: "https://h", TLSClientConfig: rest.TLSClientConfig{CertData: []byte("cert-a")}}
		b := &rest.Config{Host: "https://h", TLSClientConfig: rest.TLSClientConfig{CertData: []byte("cert-b")}}
		assert.NotEqual(t, CredentialKey(a), CredentialKey(b))
		keyA := &rest.Config{Host: "https://h", TLSClientConfig: rest.TLSClientConfig{CertData: []byte("cert"), KeyData: []byte("key-a")}}
		keyB := &rest.Config{Host: "https://h", TLSClientConfig: rest.TLSClientConfig{CertData: []byte("cert"), KeyData: []byte("key-b")}}
		assert.NotEqual(t, CredentialKey(keyA), CredentialKey(keyB), "the private key alone differs")
		imp := &rest.Config{Host: "https://h", TLSClientConfig: a.TLSClientConfig, Impersonate: rest.ImpersonationConfig{UserName: "jane"}}
		assert.NotEqual(t, CredentialKey(a), CredentialKey(imp))
	})
	t.Run("one URL serving several clusters by SNI", func(t *testing.T) {
		a := &rest.Config{Host: "https://proxy", BearerToken: "t", TLSClientConfig: rest.TLSClientConfig{ServerName: "cluster-a"}}
		b := &rest.Config{Host: "https://proxy", BearerToken: "t", TLSClientConfig: rest.TLSClientConfig{ServerName: "cluster-b"}}
		assert.NotEqual(t, CredentialKey(a), CredentialKey(b))
	})
	// Synthetic: contexts for one server that differ only in how it is trusted.
	t.Run("how the server is trusted", func(t *testing.T) {
		with := func(tls rest.TLSClientConfig) string {
			return CredentialKey(&rest.Config{Host: "https://h", BearerToken: "t", TLSClientConfig: tls})
		}
		verified := with(rest.TLSClientConfig{})
		assert.NotEqual(t, verified, with(rest.TLSClientConfig{Insecure: true}))
		assert.NotEqual(t, with(rest.TLSClientConfig{CAData: []byte("ca-a")}), with(rest.TLSClientConfig{CAData: []byte("ca-b")}))
		assert.NotEqual(t, with(rest.TLSClientConfig{CAFile: "/a.crt"}), with(rest.TLSClientConfig{CAFile: "/b.crt"}))
	})
	t.Run("options outside the config", func(t *testing.T) {
		assert.NotEqual(t, CredentialKey(admin, "kubelogin=true"), CredentialKey(admin, "kubelogin=false"))
	})
	t.Run("secrets are not kept in the key", func(t *testing.T) {
		key := CredentialKey(admin)
		assert.True(t, strings.HasPrefix(key, "https://10.0.0.1:6443|"))
		assert.NotContains(t, key, "admin-token")
	})
}
