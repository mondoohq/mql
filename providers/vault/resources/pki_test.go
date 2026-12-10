// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/vault/connection"
)

// fixture decodes the "data" object of an answer captured from a Vault 2.0.0
// dev server on 2026-11-30 (../connection/testdata/README.md).
func fixture[T any](t *testing.T, name string) *T {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "connection", "testdata", name))
	require.NoError(t, err)
	var env struct {
		Data T `json:"data"`
	}
	require.NoError(t, json.Unmarshal(raw, &env))
	return &env.Data
}

func TestSigningIssuerID(t *testing.T) {
	issuing := fixture[connection.PKIIssuer](t, "pki_int-issuer-issuing.json")
	importedRoot := fixture[connection.PKIIssuer](t, "pki_int-issuer-imported-root.json")
	root := fixture[connection.PKIIssuer](t, "pki-issuer-root.json")
	require.NotEqual(t, issuing.ID, importedRoot.ID)

	// The issuers of pki_int/ as the server lists them: the imported root
	// first, then the issuing CA.
	pkiInt := []issuerCandidate{
		{id: importedRoot.ID, pem: importedRoot.Certificate},
		{id: issuing.ID, pem: issuing.Certificate},
	}

	t.Run("leaf signed by the issuing CA", func(t *testing.T) {
		// Measured: www.example.com, issued under the role "web".
		leaf := fixture[connection.PKICertificate](t, "pki_int-cert-1.json")
		require.Empty(t, leaf.IssuerID, "the server records no issuer for this one")
		assert.Equal(t, issuing.ID, signingIssuerID(leaf, pkiInt))
	})

	t.Run("issuer recorded by the server", func(t *testing.T) {
		// Measured: old.example.com, revoked. Vault answers its issuer_id.
		revoked := fixture[connection.PKICertificate](t, "pki_int-cert-2.json")
		assert.Equal(t, issuing.ID, signingIssuerID(revoked, pkiInt))
		assert.Equal(t, issuing.ID, signingIssuerID(revoked, nil), "the recorded id needs no candidates")
	})

	t.Run("certificates stored by the root mount", func(t *testing.T) {
		// Measured: pki/ stores the issuing CA certificate it signed and
		// its own root certificate. Both are signed by the root.
		stored := fixture[connection.PKICertificate](t, "pki-cert-1.json")
		assert.Equal(t, root.ID, signingIssuerID(stored, []issuerCandidate{{id: root.ID, pem: root.Certificate}}))
		// A self-signed root is its own issuer.
		self := &connection.PKICertificate{Certificate: root.Certificate}
		assert.Equal(t, root.ID, signingIssuerID(self, []issuerCandidate{{id: root.ID, pem: root.Certificate}}))
	})

	t.Run("no issuer of the mount signed it", func(t *testing.T) {
		// Measured certificates, synthetic pairing: a leaf of pki_int/
		// held against the issuers of pki/ only.
		leaf := fixture[connection.PKICertificate](t, "pki_int-cert-1.json")
		assert.Empty(t, signingIssuerID(leaf, []issuerCandidate{{id: root.ID, pem: root.Certificate}}))
		assert.Empty(t, signingIssuerID(leaf, nil))
	})

	// Synthetic: unreadable input; no target showed this.
	t.Run("unreadable certificates", func(t *testing.T) {
		leaf := fixture[connection.PKICertificate](t, "pki_int-cert-1.json")
		assert.Empty(t, signingIssuerID(&connection.PKICertificate{Certificate: "not pem"}, pkiInt))
		assert.Empty(t, signingIssuerID(&connection.PKICertificate{}, pkiInt))
		assert.Equal(t, issuing.ID, signingIssuerID(leaf, append([]issuerCandidate{{id: "broken", pem: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"}}, pkiInt...)),
			"a candidate that does not parse is skipped")
	})
}

func TestParseCertificate(t *testing.T) {
	// Measured: the issuing CA of the fixture server, an EC P-384 key.
	issuing := fixture[connection.PKIIssuer](t, "pki_int-issuer-issuing.json")
	cert := parseCertificate(issuing.Certificate)
	require.NotNil(t, cert)
	assert.Equal(t, "Example Issuing CA", cert.Subject.CommonName)
	assert.Equal(t, "Example Root CA", cert.Issuer.CommonName)
	assert.True(t, cert.IsCA)

	// Synthetic: a block of another type before the certificate is skipped.
	withKeyBlock := "-----BEGIN EC PARAMETERS-----\nBgUrgQQAIg==\n-----END EC PARAMETERS-----\n" + issuing.Certificate
	skipped := parseCertificate(withKeyBlock)
	require.NotNil(t, skipped)
	assert.Equal(t, "Example Issuing CA", skipped.Subject.CommonName)

	assert.Nil(t, parseCertificate(""))
	assert.Nil(t, parseCertificate("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"))
}

func TestCertificateRevocation(t *testing.T) {
	// Measured: old.example.com was revoked right after it was issued.
	revoked := fixture[connection.PKICertificate](t, "pki_int-cert-2.json")
	assert.True(t, certificateRevoked(revoked))
	at := certificateRevokedAt(revoked)
	require.NotNil(t, at)
	assert.Equal(t, time.Date(2026, 11, 30, 21, 55, 3, 568219454, time.UTC), at.UTC())

	// Measured: www.example.com was never revoked. Vault answers 0 and "".
	valid := fixture[connection.PKICertificate](t, "pki_int-cert-1.json")
	assert.False(t, certificateRevoked(valid))
	assert.Nil(t, certificateRevokedAt(valid), "not revoked is null, not 1970")

	// Synthetic: an answer with the Unix time only, as older servers give.
	unixOnly := &connection.PKICertificate{RevocationTime: 1796075703}
	assert.True(t, certificateRevoked(unixOnly))
	at = certificateRevokedAt(unixOnly)
	require.NotNil(t, at)
	assert.Equal(t, time.Date(2026, 11, 30, 21, 55, 3, 0, time.UTC), *at)
}

func TestRoleAllowsWildcards(t *testing.T) {
	// Measured: role "web" was written with allow_wildcard_certificates=false,
	// role "legacy" without the setting.
	assert.False(t, roleAllowsWildcards(fixture[connection.PKIRole](t, "pki_int-role-web.json")))
	assert.True(t, roleAllowsWildcards(fixture[connection.PKIRole](t, "pki_int-role-legacy.json")))
	// Synthetic: an answer without the field, as from a server that predates it.
	assert.True(t, roleAllowsWildcards(&connection.PKIRole{}))
}

func TestSplitUsage(t *testing.T) {
	// Measured: usage of an issuer on Vault 2.0.0.
	assert.Equal(t, []string{"crl-signing", "issuing-certificates", "ocsp-signing", "read-only"},
		splitUsage(fixture[connection.PKIIssuer](t, "pki_int-issuer-issuing.json").Usage))
	// Synthetic: spacing and an empty value.
	assert.Equal(t, []string{"read-only", "crl-signing"}, splitUsage(" read-only , crl-signing,"))
	assert.Empty(t, splitUsage(""))
}

// Synthetic: ids must stay apart for mounts whose names share a prefix, and
// must not depend on the trailing slash of the mount path.
func TestPkiID(t *testing.T) {
	assert.Equal(t, "vault.pki/pki", pkiID("pki/"))
	assert.Equal(t, pkiID("pki/"), pkiID("pki"), "with and without the trailing slash")
	assert.Equal(t, "vault.pki/pki/issuer/abc", pkiID("pki/", "issuer", "abc"))
	assert.Equal(t, "vault.pki/pki/roles/web", pkiID("pki", "roles", "web"))
	assert.Equal(t, "vault.pki/team/pki/cert/0f:f8", pkiID("team/pki/", "cert", "0f:f8"), "a mount path may have several segments")

	// Without a separator "pki" + "issuer/x" and "pkiissuer" + "/x" would meet.
	assert.NotEqual(t, pkiID("pki", "issuer", "x"), pkiID("pkiissuer", "x"))
	assert.NotEqual(t, pkiID("pki", "roles", "a"), pkiID("pki2", "roles", "a"))
	assert.NotEqual(t, pkiID("pki", "issuer", "a"), pkiID("pki", "roles", "a"), "an issuer and a role of one name")
}

// Synthetic: an issuer, role or certificate built outside the lists of its
// engine (vault.pki.issuer(...) in a query) has no mount and no API record.
// Before the inits, the issuer's certificate and caChain dereferenced nil.
func TestPkiSubResourcesNotStandalone(t *testing.T) {
	for name, init := range map[string]func() error{
		"vault.pki.issuer": func() error {
			_, _, err := initVaultPkiIssuer(nil, nil)
			return err
		},
		"vault.pki.role": func() error {
			_, _, err := initVaultPkiRole(nil, nil)
			return err
		},
		"vault.pki.certificate": func() error {
			_, _, err := initVaultPkiCertificate(nil, nil)
			return err
		},
		"vault.pki.key": func() error {
			_, _, err := initVaultPkiKey(nil, nil)
			return err
		},
	} {
		assert.ErrorContains(t, init(), name+" cannot be created on its own")
	}

	issuer := &mqlVaultPkiIssuer{}
	_, err := issuer.certificate()
	assert.ErrorContains(t, err, "vault.pki.issuer cannot be created on its own")
	_, err = issuer.caChain()
	assert.ErrorContains(t, err, "vault.pki.issuer cannot be created on its own")
	_, err = issuer.key()
	assert.ErrorContains(t, err, "vault.pki.issuer cannot be created on its own")
}

// Synthetic: the batch read of certificate records. Every serial is fetched
// once, no more than the bound run at a time, and a failure stays with its
// serial.
func TestFetchAll(t *testing.T) {
	serials := make([]string, 50)
	for i := range serials {
		serials[i] = fmt.Sprintf("%02x", i)
	}

	var inFlight, peak, calls atomic.Int64
	res := fetchAll(serials, 4, func(serial string) (*connection.PKICertificate, error) {
		calls.Add(1)
		n := inFlight.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(time.Millisecond)
		inFlight.Add(-1)
		if serial == "07" {
			return nil, errors.New("503 Vault is sealed")
		}
		return &connection.PKICertificate{SerialNumber: serial}, nil
	})

	assert.Equal(t, int64(len(serials)), calls.Load(), "each serial is fetched once")
	assert.LessOrEqual(t, peak.Load(), int64(4), "no more than the bound run at a time")
	assert.Greater(t, peak.Load(), int64(1), "requests run in parallel")
	require.Len(t, res, len(serials))
	assert.EqualError(t, res["07"].err, "503 Vault is sealed")
	assert.Nil(t, res["07"].rec)
	assert.Equal(t, "08", res["08"].rec.SerialNumber)
	assert.NoError(t, res["08"].err)

	assert.Empty(t, fetchAll(nil, 4, func(string) (*connection.PKICertificate, error) {
		t.Fatal("no serial, no request")
		return nil, nil
	}))
}

// Measured: keys and roles of pki_pq/ on Vault 2.2.2, 2026-12-09. The server
// sends ml-dsa-44 as the parameter set of its RSA and EC keys.
func TestMlDsaParameterSet(t *testing.T) {
	assert.Equal(t, "ml-dsa-65", mlDsaParameterSet("ml-dsa", "ml-dsa-65"))
	assert.Equal(t, "", mlDsaParameterSet("rsa", "ml-dsa-44"))
	assert.Equal(t, "", mlDsaParameterSet("ec", "ml-dsa-44"))
	assert.Equal(t, "", mlDsaParameterSet("rsa", ""))
}

func TestManagedKeyName(t *testing.T) {
	// Measured: Vault 2.2.2 sends no managed_key_name for a key it stores.
	assert.Equal(t, llx.NilData, managedKeyName(&connection.PKIKey{Type: "ec"}))
	// Synthetic: a key held in an HSM through a managed key; no target showed this.
	got := managedKeyName(&connection.PKIKey{Type: "ec", ManagedKeyName: "pkcs11-root"})
	assert.Equal(t, "pkcs11-root", got.Value)
}
