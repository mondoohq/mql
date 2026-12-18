// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/oracle/oci-go-sdk/v65/loadbalancer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// TestLbListenerPredefinedSuiteOnlyByName pins why sslCipherSuiteName is not
// deprecated: for a listener on an OCI-predefined suite, the name is the only
// field that carries anything. sslCipherSuite resolves against the load
// balancer's own collection, which never contains the predefined suites.
func TestLbListenerPredefinedSuiteOnlyByName(t *testing.T) {
	ssl := lbSslFieldsFrom(&loadbalancer.SslConfiguration{
		CipherSuiteName: new("oci-modern-ssl-cipher-suite-v1"),
		Protocols:       []string{"TLSv1.2"},
	})
	assert.Equal(t, "oci-modern-ssl-cipher-suite-v1", ssl.cipherSuiteName)

	var field plugin.TValue[*mqlOciLoadBalancerSslCipherSuite]
	suite, err := resolveLbCipherSuite(testRuntime(), testLbId, ssl.cipherSuiteName, testCipherSuites(), &field)
	require.NoError(t, err)
	assert.Nil(t, suite)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, field.State)
}

func TestBackendSetsByName(t *testing.T) {
	mk := func(name string) *mqlOciLoadBalancerBackendSet {
		return &mqlOciLoadBalancerBackendSet{Name: plugin.TValue[string]{Data: name, State: plugin.StateIsSet}}
	}
	web, api, admin := mk("web"), mk("api"), mk("admin")
	all := []any{web, api, admin}

	// Synthetic: icmpBackendSetNames order wins over backendSets order; no target showed this.
	assert.Equal(t, []any{admin, web}, backendSetsByName(all, []string{"admin", "web"}))
	// Synthetic: a name the load balancer no longer has is skipped, not an error; no target showed this.
	assert.Equal(t, []any{api}, backendSetsByName(all, []string{"gone", "api"}))
	// Synthetic: VIP mode carries no names; no target showed this.
	assert.Empty(t, backendSetsByName(all, nil))
}
