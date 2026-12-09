// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/proxmox/connection"
)

// TestDaysBetween pins the rounding direction of the shared helper
// behind mqlProxmoxCertificate.daysUntilExpiry. The test calls the
// production helper directly so a drift in the formula is caught
// here rather than going unnoticed.
func TestDaysBetween(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name string
		to   time.Time
		want int64
	}{
		{"exactly-30-days", now.Add(30 * 24 * time.Hour), 30},
		{"29-days-23-hours", now.Add(29*24*time.Hour + 23*time.Hour), 29},
		{"29-days-25-hours", now.Add(29*24*time.Hour + 25*time.Hour), 30},
		{"5-hours-from-expiry-rounds-to-zero", now.Add(5 * time.Hour), 0},
		{"already-expired", now.Add(-72 * time.Hour), -3},
		{"expired-by-an-hour", now.Add(-1 * time.Hour), 0},
		{"expired-by-25-hours", now.Add(-25 * time.Hour), -1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := daysBetween(now, tt.to)
			if got != tt.want {
				t.Errorf("daysBetween(now, %v) = %d, want %d", tt.to, got, tt.want)
			}
		})
	}
}

// TestCertificateArgs decodes /nodes/{node}/certificates/info entries and
// checks the fields built from them. The key set follows
// PVE::Certificate::get_certificate_info in pve-common: notbefore/notafter
// are left out when the validity date does not parse, and
// public-key-type/public-key-bits when the public key cannot be loaded.
func TestCertificateArgs(t *testing.T) {
	t.Run("complete entry", func(t *testing.T) {
		// Synthetic: values shaped like the default pve-ssl.pem entry
		// (OpenSSL short name for an RSA key is rsaEncryption).
		raw := `{"filename":"pve-ssl.pem","fingerprint":"AB:CD","issuer":"/CN=Proxmox Virtual Environment",
			"notbefore":1700000000,"notafter":1800000000,"public-key-bits":2048,
			"public-key-type":"rsaEncryption","san":["127.0.0.1","pve1"],"subject":"/CN=pve1",
			"pem":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"}`
		var c connection.CertInfo
		require.NoError(t, json.Unmarshal([]byte(raw), &c))
		args := certificateArgs("pve1", c)

		assert.Equal(t, "proxmox.certificate/pve1/AB:CD", args["__id"].Value)
		assert.Equal(t, time.Unix(1800000000, 0).UTC(), *args["notAfter"].Value.(*time.Time))
		assert.Equal(t, time.Unix(1700000000, 0).UTC(), *args["notBefore"].Value.(*time.Time))
		assert.Equal(t, int64(2048), args["publicKeyBits"].Value)
		assert.Equal(t, "rsaEncryption", args["publicKeyType"].Value)
		assert.Equal(t, []any{"127.0.0.1", "pve1"}, args["san"].Value)
		assert.Equal(t, "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", args["pem"].Value)
	})

	t.Run("dates and key left out", func(t *testing.T) {
		// Synthetic: PVE could not parse the validity dates or load the
		// key; no target showed this.
		raw := `{"filename":"pveproxy-ssl.pem","fingerprint":"EF:01","san":[],"subject":"/CN=pve1"}`
		var c connection.CertInfo
		require.NoError(t, json.Unmarshal([]byte(raw), &c))
		args := certificateArgs("pve1", c)

		assert.Nil(t, args["notAfter"].Value, "absent notafter must be null, not 1970")
		assert.Nil(t, args["notBefore"].Value)
		assert.Nil(t, args["publicKeyBits"].Value, "absent key size must be null, not 0")
		assert.Nil(t, args["publicKeyType"].Value)
		assert.Equal(t, "", args["pem"].Value, "absent pem must read as empty")
	})
}

func TestCertificateDaysUntilExpiryNullWithoutNotAfter(t *testing.T) {
	// Synthetic: no notAfter means the expiry is unknown, not "expires today".
	r := &mqlProxmoxCertificate{}
	r.NotAfter.State = plugin.StateIsSet | plugin.StateIsNull
	_, err := r.daysUntilExpiry()
	require.NoError(t, err)
	assert.True(t, r.DaysUntilExpiry.IsNull())
}

func TestCertificateX509CertificateNullWithoutPem(t *testing.T) {
	// Synthetic: an entry without a pem value has no certificate to parse,
	// which must read as null rather than as an error or a blank certificate.
	for _, pemValue := range []string{"", " \n"} {
		r := &mqlProxmoxCertificate{}
		r.Pem = plugin.TValue[string]{Data: pemValue, State: plugin.StateIsSet}
		res, err := r.x509Certificate()
		require.NoError(t, err)
		assert.Nil(t, res)
		assert.True(t, r.X509Certificate.IsNull())
	}
}
