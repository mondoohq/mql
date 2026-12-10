// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The cases in this file are measured: the answers in testdata were captured
// from a Vault 2.0.0 dev server on 2026-11-30, and each expected value is
// what that server was configured with (testdata/README.md), not what this
// code returned.

func TestHealth(t *testing.T) {
	health, err := newFixtureClient(t).Health(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "2.0.0", health.Version)
	assert.True(t, health.Initialized)
	assert.False(t, health.Sealed)
	assert.False(t, health.Standby)
	assert.False(t, health.Enterprise)
	assert.Equal(t, "vault-cluster-774289be", health.ClusterName)
	assert.Regexp(t, `^e59db444-[0-9a-f-]{27}$`, health.ClusterID)
	assert.Equal(t, "disabled", health.ReplicationDRMode)
}

func TestSealStatus(t *testing.T) {
	seal, err := newFixtureClient(t).SealStatus(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "shamir", seal.Type)
	assert.Equal(t, int64(1), seal.Threshold)
	assert.Equal(t, int64(1), seal.Shares)
	assert.Equal(t, "inmem", seal.StorageType)
	assert.False(t, seal.RecoverySeal)
	assert.Equal(t, "2026-04-13T18:49:01Z", seal.BuildDate)
}

func TestSecretsEngines(t *testing.T) {
	mounts, err := newFixtureClient(t).SecretsEngines(context.Background())
	require.NoError(t, err)

	paths := make([]string, 0, len(mounts))
	byPath := map[string]Mount{}
	for _, m := range mounts {
		paths = append(paths, m.Path)
		byPath[m.Path] = m
	}
	// Vault answers with an object, so the order is the provider's: sorted.
	assert.Equal(t, []string{"agent-registry/", "cubbyhole/", "identity/", "pki/", "pki_empty/", "pki_int/", "secret/", "sys/"}, paths)

	pkiInt := byPath["pki_int/"]
	assert.Equal(t, "pki", pkiInt.Type)
	assert.Equal(t, "Example issuing CA", pkiInt.Description)
	assert.Equal(t, Seconds(43800*3600), pkiInt.Config.MaxLeaseTTL)
	assert.Equal(t, Seconds(0), pkiInt.Config.DefaultLeaseTTL)
	assert.NotEmpty(t, pkiInt.Accessor)

	assert.Equal(t, "kv", byPath["secret/"].Type)
	assert.Equal(t, map[string]string{"version": "2"}, byPath["secret/"].Options)
	assert.True(t, byPath["cubbyhole/"].Local)
	assert.Nil(t, byPath["pki/"].Options, "a mount without options answers null")
}

func TestAuthMethods(t *testing.T) {
	methods, err := newFixtureClient(t).AuthMethods(context.Background())
	require.NoError(t, err)
	require.Len(t, methods, 3)
	assert.Equal(t, "approle/", methods[0].Path)
	assert.Equal(t, "approle", methods[0].Type)
	assert.Equal(t, Seconds(3600), methods[0].Config.DefaultLeaseTTL)
	assert.Equal(t, Seconds(4*3600), methods[0].Config.MaxLeaseTTL)
	assert.Equal(t, "default-service", methods[0].Config.TokenType)
	assert.Equal(t, "token/", methods[1].Path)
	assert.Equal(t, "userpass/", methods[2].Path)
	assert.Equal(t, "operators", methods[2].Description)
}

func TestAuditDevices(t *testing.T) {
	devices, err := newFixtureClient(t).AuditDevices(context.Background())
	require.NoError(t, err)
	require.Len(t, devices, 1)
	assert.Equal(t, "file/", devices[0].Path)
	assert.Equal(t, "file", devices[0].Type)
	assert.Equal(t, "/run/vault-fixture/audit.log", devices[0].Options["file_path"])
}

func TestPolicies(t *testing.T) {
	client := newFixtureClient(t)
	names, err := client.PolicyNames(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []string{"default", "mql-read", "root"}, names)

	rules, err := client.PolicyRules(context.Background(), "mql-read")
	require.NoError(t, err)
	assert.Contains(t, rules, `path "sys/audit"`)
	assert.Contains(t, rules, `capabilities = ["read", "sudo"]`)
}

func TestPKIConfig(t *testing.T) {
	client := newFixtureClient(t)
	ctx := context.Background()

	crl, err := client.PKICRLConfig(ctx, "pki_int/")
	require.NoError(t, err)
	assert.Equal(t, Seconds(24*3600), crl.Expiry, `Vault answers "24h"`)
	assert.Equal(t, Seconds(3600), crl.OCSPExpiry)
	assert.True(t, crl.AutoRebuild)
	assert.True(t, crl.EnableDelta)
	assert.False(t, crl.Disable)
	assert.False(t, crl.OCSPDisable)

	// The root mount keeps the defaults of the server.
	rootCRL, err := client.PKICRLConfig(ctx, "pki/")
	require.NoError(t, err)
	assert.Equal(t, Seconds(72*3600), rootCRL.Expiry)
	assert.False(t, rootCRL.AutoRebuild)

	urls, err := client.PKIURLs(ctx, "pki/")
	require.NoError(t, err)
	assert.Equal(t, []string{"http://vault.example.com:8200/v1/pki/ca"}, urls.IssuingCertificates)
	assert.Equal(t, []string{"http://vault.example.com:8200/v1/pki/crl"}, urls.CRLDistributionPoints)
	assert.Equal(t, []string{"http://vault.example.com:8200/v1/pki/ocsp"}, urls.OCSPServers)

	tidy, err := client.PKIAutoTidy(ctx, "pki_int/")
	require.NoError(t, err)
	assert.True(t, tidy.Enabled)
	assert.Equal(t, Seconds(6*3600), tidy.IntervalDuration)
	assert.True(t, tidy.TidyCertStore)
	assert.True(t, tidy.TidyRevokedCerts)

	rootTidy, err := client.PKIAutoTidy(ctx, "pki/")
	require.NoError(t, err)
	assert.False(t, rootTidy.Enabled)
}

func TestPKIIssuers(t *testing.T) {
	client := newFixtureClient(t)
	ctx := context.Background()

	ids, err := client.PKIIssuerIDs(ctx, "pki_int/")
	require.NoError(t, err)
	require.Len(t, ids, 2)

	conf, err := client.PKIIssuersConfig(ctx, "pki_int/")
	require.NoError(t, err)
	assert.Contains(t, ids, conf.Default)

	issuing, err := client.PKIIssuer(ctx, "pki_int/", conf.Default)
	require.NoError(t, err)
	assert.Equal(t, "issuing", issuing.Name)
	assert.NotEmpty(t, issuing.KeyID)
	assert.Equal(t, "crl-signing,issuing-certificates,ocsp-signing,read-only", issuing.Usage)
	assert.Equal(t, "err", issuing.LeafNotAfterBehavior)
	assert.False(t, issuing.Revoked)
	assert.Contains(t, issuing.Certificate, "BEGIN CERTIFICATE")
	assert.Len(t, issuing.CAChain, 2, "the chain is the issuing CA and its root")

	// The root certificate came into pki_int/ with the signed intermediate.
	// The mount has its certificate but not its key, and it has no name.
	var importedID string
	for _, id := range ids {
		if id != conf.Default {
			importedID = id
		}
	}
	imported, err := client.PKIIssuer(ctx, "pki_int/", importedID)
	require.NoError(t, err)
	assert.Empty(t, imported.Name)
	assert.Empty(t, imported.KeyID)
}

func TestPKIRoles(t *testing.T) {
	client := newFixtureClient(t)
	ctx := context.Background()

	names, err := client.PKIRoleNames(ctx, "pki_int/")
	require.NoError(t, err)
	assert.Equal(t, []string{"anything", "ephemeral", "legacy", "web"}, names)

	web, err := client.PKIRole(ctx, "pki_int/", "web")
	require.NoError(t, err)
	assert.Equal(t, "web", web.Name)
	assert.Equal(t, "ec", web.KeyType)
	assert.Equal(t, int64(256), web.KeyBits)
	assert.Equal(t, Seconds(720*3600), web.MaxTTL)
	assert.Equal(t, Seconds(168*3600), web.TTL)
	assert.Equal(t, []string{"example.com"}, web.AllowedDomains)
	assert.True(t, web.AllowSubdomains)
	assert.False(t, web.AllowAnyName)
	require.NotNil(t, web.AllowWildcardCertificates)
	assert.False(t, *web.AllowWildcardCertificates)
	assert.True(t, web.ServerFlag)
	assert.False(t, web.ClientFlag)
	assert.Equal(t, "issuing", web.IssuerRef)
	assert.False(t, web.NoStore)

	anything, err := client.PKIRole(ctx, "pki_int/", "anything")
	require.NoError(t, err)
	assert.Equal(t, "any", anything.KeyType)
	assert.True(t, anything.AllowAnyName)
	assert.False(t, anything.EnforceHostnames)
	assert.Equal(t, Seconds(43800*3600), anything.MaxTTL)
	assert.Equal(t, "default", anything.IssuerRef, "a role written without an issuer names the default one")

	ephemeral, err := client.PKIRole(ctx, "pki_int/", "ephemeral")
	require.NoError(t, err)
	assert.True(t, ephemeral.NoStore)
}

func TestPKICertificates(t *testing.T) {
	client := newFixtureClient(t)
	ctx := context.Background()

	serials, err := client.PKICertificateSerials(ctx, "pki_int/")
	require.NoError(t, err)
	// Four stored certificates. The one issued under the role "ephemeral"
	// is not among them, that role does not store what it issues.
	assert.Len(t, serials, 4)

	const revokedSerial = "21:3b:12:7d:05:43:ff:1b:64:bf:0f:9a:4d:ab:20:9d:ba:5c:8a:04"
	revoked, err := client.PKICertificate(ctx, "pki_int/", revokedSerial)
	require.NoError(t, err)
	assert.Equal(t, revokedSerial, revoked.SerialNumber)
	assert.Equal(t, int64(1796075703), revoked.RevocationTime)
	assert.Equal(t, "2026-11-30T21:55:03.568219454Z", revoked.RevocationTimeRFC3339)
	assert.NotEmpty(t, revoked.IssuerID, "Vault records the issuer with a revoked certificate")

	valid, err := client.PKICertificate(ctx, "pki_int/", "0f:f8:78:31:34:7c:b9:35:f8:52:e4:31:1f:3d:da:87:9e:79:c5:e1")
	require.NoError(t, err)
	assert.Zero(t, valid.RevocationTime)
	assert.Empty(t, valid.RevocationTimeRFC3339)
	assert.Empty(t, valid.IssuerID, "and does not for one that is not revoked")
	assert.Contains(t, valid.Certificate, "BEGIN CERTIFICATE")
}

// A PKI mount without CA, roles or certificates answers every list with 404.
func TestEmptyPKIMount(t *testing.T) {
	client := newFixtureClient(t)
	ctx := context.Background()

	ids, err := client.PKIIssuerIDs(ctx, "pki_empty/")
	require.NoError(t, err)
	assert.Empty(t, ids)

	roles, err := client.PKIRoleNames(ctx, "pki_empty/")
	require.NoError(t, err)
	assert.Empty(t, roles)

	serials, err := client.PKICertificateSerials(ctx, "pki_empty/")
	require.NoError(t, err)
	assert.Empty(t, serials)

	conf, err := client.PKIIssuersConfig(ctx, "pki_empty/")
	require.NoError(t, err)
	assert.Empty(t, conf.Default)
}

// Synthetic: a mount path is never empty in sys/mounts. If one were, the
// request must not go to a path at the root of the API.
func TestMountPath(t *testing.T) {
	for _, mount := range []string{"pki/", "pki", "/pki/"} {
		path, err := mountPath(mount, "config/crl")
		require.NoError(t, err, mount)
		assert.Equal(t, "pki/config/crl", path, mount)
	}
	path, err := mountPath("team/pki/", "certs")
	require.NoError(t, err)
	assert.Equal(t, "team/pki/certs", path)

	for _, mount := range []string{"", "/", "//"} {
		_, err := mountPath(mount, "config/crl")
		assert.Error(t, err, "%q", mount)
	}
}

// Synthetic: with an empty mount no request reaches the server.
func TestEmptyMountSendsNoRequest(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(`{"data":{"keys":["a"]}}`))
	}))
	defer srv.Close()
	client, err := NewClient(ClientOptions{Address: srv.URL, Token: "t"})
	require.NoError(t, err)
	ctx := context.Background()

	_, err = client.PKICertificateSerials(ctx, "")
	assert.Error(t, err)
	_, err = client.PKICRLConfig(ctx, "/")
	assert.Error(t, err)
	_, err = client.PKIRole(ctx, "", "web")
	assert.Error(t, err)
	assert.Zero(t, requests.Load())
}

// Measured: the keys of pki_pq/ on Vault 2.2.2 in dev mode, 2026-12-09:
// mlroot (ML-DSA-65, default, signs issuer mlroot), ecroot (EC P-256, signs
// issuer ecroot) and spare (RSA 2048, no issuer).
func TestPKIKeys(t *testing.T) {
	client := newFixtureClient(t)
	ctx := context.Background()

	list, err := client.PKIKeys(ctx, "pki_pq/")
	require.NoError(t, err)
	assert.Equal(t, []string{
		"0534f2b4-ec74-7f79-0623-00b6db0e587c",
		"214fdebd-4f38-ffb1-51de-9e54d7417247",
		"6a9ba14f-f25e-01fc-6d07-24125e29d4ee",
	}, list.Keys)
	assert.True(t, list.KeyInfo["6a9ba14f-f25e-01fc-6d07-24125e29d4ee"].IsDefault)
	assert.False(t, list.KeyInfo["214fdebd-4f38-ffb1-51de-9e54d7417247"].IsDefault)

	ml, err := client.PKIKey(ctx, "pki_pq/", "6a9ba14f-f25e-01fc-6d07-24125e29d4ee")
	require.NoError(t, err)
	assert.Equal(t, "mlroot", ml.Name)
	assert.Equal(t, "ml-dsa", ml.Type)
	assert.Equal(t, "ml-dsa-65", ml.ParameterSet)
	assert.Equal(t, "47:73:3f:cb:0a:31:7d:64:34:66:66:9e:e1:03:f7:1c:22:ab:2a:d0", ml.SubjectKeyID)

	spare, err := client.PKIKey(ctx, "pki_pq/", "0534f2b4-ec74-7f79-0623-00b6db0e587c")
	require.NoError(t, err)
	assert.Equal(t, "spare", spare.Name)
	assert.Equal(t, "rsa", spare.Type)
	assert.Equal(t, "ml-dsa-44", spare.ParameterSet, "the server sends a parameter set for an RSA key too")

	issuer, err := client.PKIIssuer(ctx, "pki_pq/", "13d0b559-6950-b3b2-a779-59aac6596b50")
	require.NoError(t, err)
	assert.Equal(t, "ecroot", issuer.Name)
	assert.Equal(t, "214fdebd-4f38-ffb1-51de-9e54d7417247", issuer.KeyID)

	assert.Empty(t, ml.ManagedKeyName, "Vault stores the key itself")
}

// Synthetic: a key held through a managed key (Vault Enterprise), in the
// shape pathGetKeyHandler of builtin/logical/pki/path_fetch_keys.go answers.
// key_type is the type of the managed key; no target showed this.
func TestPKIManagedKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/pki_hsm/key/k1", r.URL.Path)
		_, _ = w.Write([]byte(`{"data":{"key_id":"k1","key_name":"hsm-root","key_type":"ec",` +
			`"managed_key_id":"2c7f0a66-1d5e-4b7a-9a43-3f1d1e2b9c10","managed_key_name":"pkcs11-root",` +
			`"subject_key_id":"01:02"}}`))
	}))
	defer srv.Close()
	client, err := NewClient(ClientOptions{Address: srv.URL, Token: "t"})
	require.NoError(t, err)

	key, err := client.PKIKey(context.Background(), "pki_hsm/", "k1")
	require.NoError(t, err)
	assert.Equal(t, "pkcs11-root", key.ManagedKeyName)
	assert.Equal(t, "ec", key.Type)
}

// Measured: a PKI engine without keys answers the list with 404, Vault 2.2.2
// in dev mode, 2026-12-09.
func TestPKIKeysEmpty(t *testing.T) {
	list, err := newFixtureClient(t).PKIKeys(context.Background(), "pki_empty/")
	require.NoError(t, err)
	assert.Empty(t, list.Keys)
}

// Measured: the roles of pki_pq/ on Vault 2.2.2 in dev mode, 2026-12-09.
func TestPKIRoleParameterSet(t *testing.T) {
	client := newFixtureClient(t)
	ctx := context.Background()
	for name, want := range map[string]string{
		"pq":        "ml-dsa-87", // written with parameter_set=ml-dsa-87
		"pqdefault": "ml-dsa-44", // written without a parameter set
		"legacy":    "",          // key_type=rsa
	} {
		role, err := client.PKIRole(ctx, "pki_pq/", name)
		require.NoError(t, err)
		assert.Equal(t, want, role.ParameterSet, name)
	}
}
