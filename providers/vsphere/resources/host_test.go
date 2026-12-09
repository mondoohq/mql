// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vmware/govmomi/find"
	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/simulator"
	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/vsphere/resources/resourceclient"
)

// Synthetic (vcsim): the simulator host has no TPM, no TXT setting and no
// crypto state. Reading it with resourceclient.HostInfo, the call discovery
// makes, shows the capability is fetched (tpmSupported answers false, not
// null) while the values the simulator leaves unset stay null.
func TestHostTrustFrom_Simulator(t *testing.T) {
	simulator.Test(func(ctx context.Context, c *vim25.Client) {
		finder := find.NewFinder(c, true)
		dc, err := finder.DefaultDatacenter(ctx)
		require.NoError(t, err)
		finder.SetDatacenter(dc)
		hosts, err := finder.HostSystemList(ctx, "*")
		require.NoError(t, err)
		require.NotEmpty(t, hosts)

		info, err := resourceclient.HostInfo(ctx, hosts[0])
		require.NoError(t, err)
		got := hostTrustFrom(info)
		require.NotNil(t, got.tpmSupported)
		assert.False(t, *got.tpmSupported)
		require.NotNil(t, got.tpmVersion)
		assert.Equal(t, "", *got.tpmVersion)
		assert.Nil(t, got.txtEnabled)
		assert.Nil(t, got.cryptoState)

		keyId, providerId := hostCryptoKeyIds(info)
		assert.Equal(t, "", keyId)
		assert.Equal(t, "", providerId)
	})
}

// Synthetic: host states built by hand; no vSphere target was available.
func TestHostTrustFrom(t *testing.T) {
	t.Run("no host leaves every value null", func(t *testing.T) {
		got := hostTrustFrom(nil)
		assert.Nil(t, got.tpmSupported)
		assert.Nil(t, got.tpmVersion)
		assert.Nil(t, got.txtEnabled)
		assert.Nil(t, got.cryptoState)
	})

	t.Run("no capability leaves TPM and TXT null", func(t *testing.T) {
		got := hostTrustFrom(&mo.HostSystem{
			Runtime: types.HostRuntimeInfo{CryptoState: string(types.HostCryptoStateIncapable)},
		})
		assert.Nil(t, got.tpmSupported)
		assert.Nil(t, got.tpmVersion)
		assert.Nil(t, got.txtEnabled)
		require.NotNil(t, got.cryptoState)
		assert.Equal(t, "incapable", *got.cryptoState)
	})

	t.Run("TPM 2.0 with TXT in a safe crypto state", func(t *testing.T) {
		got := hostTrustFrom(&mo.HostSystem{
			Capability: &types.HostCapability{
				TpmSupported: true,
				TpmVersion:   "2.0",
				TxtEnabled:   types.NewBool(true),
			},
			Runtime: types.HostRuntimeInfo{CryptoState: string(types.HostCryptoStateSafe)},
		})
		require.NotNil(t, got.tpmSupported)
		assert.True(t, *got.tpmSupported)
		require.NotNil(t, got.tpmVersion)
		assert.Equal(t, "2.0", *got.tpmVersion)
		require.NotNil(t, got.txtEnabled)
		assert.True(t, *got.txtEnabled)
		require.NotNil(t, got.cryptoState)
		assert.Equal(t, "safe", *got.cryptoState)
	})

	t.Run("TXT reported disabled", func(t *testing.T) {
		got := hostTrustFrom(&mo.HostSystem{
			Capability: &types.HostCapability{TxtEnabled: types.NewBool(false)},
		})
		require.NotNil(t, got.txtEnabled)
		assert.False(t, *got.txtEnabled)
	})
}

// Synthetic: host keys built by hand; no vSphere target was available.
func TestHostCryptoKeyIds(t *testing.T) {
	keyId, providerId := hostCryptoKeyIds(nil)
	assert.Equal(t, "", keyId)
	assert.Equal(t, "", providerId)

	keyId, providerId = hostCryptoKeyIds(&mo.HostSystem{
		Runtime: types.HostRuntimeInfo{CryptoKeyId: &types.CryptoKeyId{
			KeyId:      "4a1f9e5c-0000-4000-8000-000000000001",
			ProviderId: &types.KeyProviderId{Id: "kms-cluster-a"},
		}},
	})
	assert.Equal(t, "4a1f9e5c-0000-4000-8000-000000000001", keyId)
	assert.Equal(t, "kms-cluster-a", providerId)

	keyId, providerId = hostCryptoKeyIds(&mo.HostSystem{
		Runtime: types.HostRuntimeInfo{CryptoKeyId: &types.CryptoKeyId{KeyId: "k1"}},
	})
	assert.Equal(t, "k1", keyId)
	assert.Equal(t, "", providerId)
}

func TestHostCertificateArgs(t *testing.T) {
	// Synthetic: a certificate whose validity dates are reported.
	t.Run("dates reported", func(t *testing.T) {
		notBefore := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
		notAfter := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
		info := &object.HostCertificateInfo{}
		info.Kind = "x509"
		info.Subject = "CN=esx1"
		info.NotBefore = &notBefore
		info.NotAfter = &notAfter

		args := hostCertificateArgs("dc/host/esx1", info)
		assert.Equal(t, "cert/dc/host/esx1/x509", args["__id"].Value)
		assert.Equal(t, "CN=esx1", args["subject"].Value)
		assert.Equal(t, &notBefore, args["notBefore"].Value)
		assert.Equal(t, &notAfter, args["notAfter"].Value)
	})

	// Synthetic: the host reports no validity dates; no target showed this.
	// The dates must be null, not year 1, so an expiry check does not read
	// the certificate as expired.
	t.Run("dates absent", func(t *testing.T) {
		args := hostCertificateArgs("dc/host/esx1", &object.HostCertificateInfo{})
		assert.Equal(t, "cert/dc/host/esx1", args["__id"].Value)
		assert.Equal(t, llx.NilData, args["notBefore"])
		assert.Equal(t, llx.NilData, args["notAfter"])
	})
}
