// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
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
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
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

		certPEM := "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"

		args := hostCertificateArgs("dc/host/esx1", info, &certPEM)
		assert.Equal(t, "cert/dc/host/esx1/x509", args["__id"].Value)
		assert.Equal(t, certPEM, args["pem"].Value)
		assert.Equal(t, "CN=esx1", args["subject"].Value)
		assert.Equal(t, &notBefore, args["notBefore"].Value)
		assert.Equal(t, &notAfter, args["notAfter"].Value)
	})

	// Synthetic: the host reports no validity dates; no target showed this.
	// The dates must be null, not year 1, so an expiry check does not read
	// the certificate as expired.
	t.Run("dates absent", func(t *testing.T) {
		args := hostCertificateArgs("dc/host/esx1", &object.HostCertificateInfo{}, nil)
		assert.Equal(t, "cert/dc/host/esx1", args["__id"].Value)
		assert.Equal(t, llx.NilData, args["pem"], "absent pem must be null, not empty")
		assert.Equal(t, llx.NilData, args["notBefore"])
		assert.Equal(t, llx.NilData, args["notAfter"])
	})
}

// Synthetic (vcsim, govmomi v0.56.2 simulator, not a real ESXi host): the
// simulator host serves govmomi's built-in test certificate. openssl reads it
// as RSA 2048, sha256WithRSAEncryption, serial AE9DFC9A462FBE4FDB039261CE966A51.
// Reading the host with resourceclient.HostInfo, the call discovery makes,
// must yield that certificate's PEM from config.certificate.
func TestHostCertificatePEM_Simulator(t *testing.T) {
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
		got := hostCertificatePEM(info)
		require.NotNil(t, got)

		block, _ := pem.Decode([]byte(*got))
		require.NotNil(t, block)
		assert.Equal(t, "CERTIFICATE", block.Type)
		cert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		assert.Equal(t, "ae9dfc9a462fbe4fdb039261ce966a51", cert.SerialNumber.Text(16))
		assert.Equal(t, x509.SHA256WithRSA, cert.SignatureAlgorithm)
		pub, ok := cert.PublicKey.(*rsa.PublicKey)
		require.True(t, ok)
		assert.Equal(t, 2048, pub.N.BitLen())
	})
}

// Synthetic: hosts without a configuration or with an empty certificate;
// no target showed this. Both must be null, not an empty PEM.
func TestHostCertificatePEM_Absent(t *testing.T) {
	assert.Nil(t, hostCertificatePEM(nil))
	assert.Nil(t, hostCertificatePEM(&mo.HostSystem{}))
	assert.Nil(t, hostCertificatePEM(&mo.HostSystem{Config: &types.HostConfigInfo{}}))
	assert.Nil(t, hostCertificatePEM(&mo.HostSystem{Config: &types.HostConfigInfo{Certificate: []byte(" \n")}}))
}

// Synthetic: a certificate without a pem value has nothing to parse, which
// must read as null rather than as an error or a blank certificate.
func TestHostCertificateX509CertificateNullWithoutPem(t *testing.T) {
	cases := []plugin.TValue[string]{
		{State: plugin.StateIsSet | plugin.StateIsNull},
		{Data: "", State: plugin.StateIsSet},
		{Data: " \n", State: plugin.StateIsSet},
	}
	for _, pemValue := range cases {
		r := &mqlVsphereHostCertificate{}
		r.Pem = pemValue
		res, err := r.x509Certificate()
		require.NoError(t, err)
		assert.Nil(t, res)
		assert.True(t, r.X509Certificate.IsNull())
	}
}

// Synthetic: hosts before vSphere 8.0.3 do not report UEFI Secure Boot, and a
// host without a firewall configuration has no default policy.
func TestHostHardeningArgsUnreported(t *testing.T) {
	_, incoming, outgoing, secureBoot := hostHardeningArgs(&mo.HostSystem{
		Config:     &types.HostConfigInfo{},
		Capability: &types.HostCapability{},
	})
	assert.Nil(t, incoming)
	assert.Nil(t, outgoing)
	assert.Nil(t, secureBoot)
}

// Synthetic: two keys of the same edition carry the same name.
func TestLicenseResourceId(t *testing.T) {
	a := licenseResourceId("AAAAA-00000-00000-00000-00001", "vSphere 8 Enterprise Plus")
	b := licenseResourceId("AAAAA-00000-00000-00000-00002", "vSphere 8 Enterprise Plus")
	assert.NotEqual(t, a, b)
	assert.NotContains(t, a, "AAAAA")
}

// Synthetic (vcsim): a simulator host read with resourceclient.HostInfo, the
// call discovery makes, before and after one of its machines becomes a template.
func TestHostVmCount_Simulator(t *testing.T) {
	simulator.Test(func(ctx context.Context, c *vim25.Client) {
		finder := find.NewFinder(c, true)
		dc, err := finder.DefaultDatacenter(ctx)
		require.NoError(t, err)
		finder.SetDatacenter(dc)
		vms, err := finder.VirtualMachineList(ctx, "*")
		require.NoError(t, err)
		require.NotEmpty(t, vms)
		host, err := vms[0].HostSystem(ctx)
		require.NoError(t, err)

		count := func() int64 {
			info, err := resourceclient.HostInfo(ctx, host)
			require.NoError(t, err)
			h := &mqlVsphereHost{}
			h.setHost(info)
			n, err := h.vmCount()
			require.NoError(t, err)
			return n
		}
		before := count()
		require.Positive(t, before)

		task, err := vms[0].PowerOff(ctx)
		require.NoError(t, err)
		require.NoError(t, task.Wait(ctx))
		require.NoError(t, vms[0].MarkAsTemplate(ctx))
		assert.Equal(t, before, count(), "a template stays registered on its host")
	})
}

// Synthetic: a host with no virtual machines counts zero.
func TestHostVmCountEmpty(t *testing.T) {
	h := &mqlVsphereHost{}
	h.setHost(&mo.HostSystem{})
	n, err := h.vmCount()
	require.NoError(t, err)
	assert.Zero(t, n)
}
