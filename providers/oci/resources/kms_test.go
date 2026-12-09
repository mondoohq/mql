// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/keymanagement"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// TestOciListVaultKeysAsksTheGivenCompartment pins the request that lists a
// vault's keys. ListKeys answers only for the compartment it is given, so a
// key created outside its vault's compartment is found only when that
// compartment is asked.
func TestOciListVaultKeysAsksTheGivenCompartment(t *testing.T) {
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.RawQuery)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"id": "ocid1.key..k1", "displayName": "key",
			"compartmentId": "ocid1.compartment..app", "vaultId": "ocid1.vault..v1",
			"protectionMode": "HSM", "lifecycleState": "ENABLED"}]`))
	}))
	t.Cleanup(srv.Close)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	provider := common.NewRawConfigurationProvider("ocid1.tenancy..t", "ocid1.user..u", "us-ashburn-1",
		"aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99", string(keyPEM), nil)
	client, err := keymanagement.NewKmsManagementClientWithConfigurationProvider(provider, srv.URL)
	require.NoError(t, err)

	keys, err := ociListVaultKeys(context.Background(), &client, "ocid1.compartment..app")
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, "ocid1.compartment..app", *keys[0].CompartmentId)
	assert.Equal(t, "ocid1.vault..v1", *keys[0].VaultId)
	require.Len(t, queries, 1)
	assert.Contains(t, queries[0], "compartmentId=ocid1.compartment..app")
}

func TestResolveOciKmsKeyVersion(t *testing.T) {
	v1 := &mqlOciKmsKeyVersion{Id: plugin.TValue[string]{Data: "ocid1.keyversion..v1", State: plugin.StateIsSet}}
	v2 := &mqlOciKmsKeyVersion{Id: plugin.TValue[string]{Data: "ocid1.keyversion..v2", State: plugin.StateIsSet}}
	key := &mqlOciKmsKey{KeyVersions: plugin.TValue[[]any]{Data: []any{v1, v2}, State: plugin.StateIsSet}}
	keyField := plugin.TValue[*mqlOciKmsKey]{Data: key, State: plugin.StateIsSet}

	t.Run("version listed by the key", func(t *testing.T) {
		var field plugin.TValue[*mqlOciKmsKeyVersion]
		got, err := resolveOciKmsKeyVersion(keyField, "ocid1.keyversion..v2", &field)
		require.NoError(t, err)
		assert.Same(t, v2, got)
	})

	t.Run("version the key does not list is null", func(t *testing.T) {
		var field plugin.TValue[*mqlOciKmsKeyVersion]
		got, err := resolveOciKmsKeyVersion(keyField, "ocid1.keyversion..gone", &field)
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, field.State)
	})

	t.Run("no version id is null", func(t *testing.T) {
		var field plugin.TValue[*mqlOciKmsKeyVersion]
		got, err := resolveOciKmsKeyVersion(keyField, "", &field)
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, field.State)
	})

	t.Run("no key is null", func(t *testing.T) {
		var field plugin.TValue[*mqlOciKmsKeyVersion]
		got, err := resolveOciKmsKeyVersion(plugin.TValue[*mqlOciKmsKey]{State: plugin.StateIsSet | plugin.StateIsNull}, "ocid1.keyversion..v1", &field)
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, field.State)
	})

	t.Run("a key that failed to resolve is an error", func(t *testing.T) {
		var field plugin.TValue[*mqlOciKmsKeyVersion]
		_, err := resolveOciKmsKeyVersion(plugin.TValue[*mqlOciKmsKey]{Error: assert.AnError, State: plugin.StateIsSet}, "ocid1.keyversion..v1", &field)
		assert.ErrorIs(t, err, assert.AnError)
	})
}

func TestOciKmsKeyVersionKey(t *testing.T) {
	t.Run("returns the key that listed the version", func(t *testing.T) {
		parent := &mqlOciKmsKey{}
		v := &mqlOciKmsKeyVersion{}
		v.parentKey = parent
		got, err := v.key()
		require.NoError(t, err)
		assert.Same(t, parent, got)
	})

	t.Run("no parent and no key id is null", func(t *testing.T) {
		v := &mqlOciKmsKeyVersion{}
		got, err := v.key()
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, v.Key.State)
	})
}
