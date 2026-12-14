// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	authn "github.com/nutanix/ntnx-api-golang-clients/iam-go-client/v4/models/iam/v4/authn"
	authz "github.com/nutanix/ntnx-api-golang-clients/iam-go-client/v4/models/iam/v4/authz"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUrlUsesLdaps(t *testing.T) {
	tests := []struct {
		name string
		url  string
		want bool
	}{
		{name: "ldaps lowercase", url: "ldaps://dc.example.com:636", want: true},
		{name: "ldaps uppercase", url: "LDAPS://dc.example.com:636", want: true},
		{name: "ldaps mixed case", url: "LdApS://dc.example.com:636", want: true},
		{name: "ldap insecure", url: "ldap://dc.example.com:389", want: false},
		{name: "empty", url: "", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := urlUsesLdaps(tt.url); got != tt.want {
				t.Errorf("urlUsesLdaps(%q) = %v, want %v", tt.url, got, tt.want)
			}
		})
	}
}

// testCertDER returns a freshly generated self-signed certificate.
func testCertDER(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "idp.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return der
}

// wrapLines splits s into lines of n characters, as SAML metadata often does.
func wrapLines(s string, n int) string {
	var b strings.Builder
	for len(s) > n {
		b.WriteString(s[:n])
		b.WriteString("\n")
		s = s[n:]
	}
	b.WriteString(s)
	return b.String()
}

func TestIdpCertificatePEM(t *testing.T) {
	der := testCertDER(t)
	b64 := base64.StdEncoding.EncodeToString(der)
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	tests := []struct {
		name string
		raw  string
	}{
		// Synthetic: bare base64 DER as in a SAML X509Certificate element; no target showed this.
		{name: "bare base64", raw: b64},
		// Synthetic: base64 wrapped across indented lines; no target showed this.
		{name: "wrapped base64", raw: "\n    " + strings.ReplaceAll(wrapLines(b64, 64), "\n", "\n    ") + "\n"},
		// Synthetic: certificate already in PEM form; no target showed this.
		{name: "pem", raw: pemText},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := idpCertificatePEM(tt.raw)
			require.NoError(t, err)
			block, rest := pem.Decode([]byte(got))
			require.NotNil(t, block)
			assert.Equal(t, "CERTIFICATE", block.Type)
			assert.Equal(t, der, block.Bytes)
			assert.Empty(t, strings.TrimSpace(string(rest)))
		})
	}

	t.Run("empty is absent", func(t *testing.T) {
		// Synthetic: metadata without a certificate; no target showed this.
		got, err := idpCertificatePEM("  \n ")
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("garbage is an error", func(t *testing.T) {
		// Synthetic: value that is neither PEM nor base64; no target showed this.
		_, err := idpCertificatePEM("not a certificate!")
		assert.Error(t, err)
	})
}

func TestSamlIdentityProviderMetadataDecode(t *testing.T) {
	// Synthetic: list item shaped after the v4.0 IAM schema; no target showed this.
	body := `{"extId":"idp-1","name":"corp-sso","idpMetadata":{"entityId":"https://idp.example.com","loginUrl":"https://idp.example.com/sso","certificate":"MIIBcert"}}`
	idp := authn.SamlIdentityProvider{}
	require.NoError(t, json.Unmarshal([]byte(body), &idp))
	require.NotNil(t, idp.IdpMetadata)
	require.NotNil(t, idp.IdpMetadata.Certificate)
	assert.Equal(t, "MIIBcert", *idp.IdpMetadata.Certificate)
}

// Synthetic: the v4 API marks these flags optional; no target showed a user
// or role without them. An absent flag reads as null, not false.
func TestNewMqlUserAndRoleAbsentFlagsAreNull(t *testing.T) {
	runtime := newTestRuntime()
	user, err := newMqlUser(runtime, &authn.User{ExtId: new("user-flags-absent")})
	require.NoError(t, err)
	assertNullState(t, "iam.user.isForceResetPasswordEnabled", user.IsForceResetPasswordEnabled.State)

	role, err := newMqlRole(runtime, &authz.Role{ExtId: new("role-flags-absent")})
	require.NoError(t, err)
	assertNullState(t, "iam.role.isSystemDefined", role.IsSystemDefined.State)
}

// Synthetic: reported flags pass through, including an explicit false.
func TestNewMqlUserAndRoleFlagValues(t *testing.T) {
	runtime := newTestRuntime()
	user, err := newMqlUser(runtime, &authn.User{ExtId: new("user-flags-set"), IsForceResetPasswordEnabled: new(true)})
	require.NoError(t, err)
	assertBoolValue(t, "iam.user.isForceResetPasswordEnabled", user.IsForceResetPasswordEnabled, true)

	role, err := newMqlRole(runtime, &authz.Role{ExtId: new("role-flags-set"), IsSystemDefined: new(false)})
	require.NoError(t, err)
	assertBoolValue(t, "iam.role.isSystemDefined", role.IsSystemDefined, false)
}
