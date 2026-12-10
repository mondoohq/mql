// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

// Synthetic: a two-certificate chain built in the test; the bundle must keep
// both, leaf first, and skip a nil entry.
func TestCertificatesPEM(t *testing.T) {
	newCert := func(cn string) *x509.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	leaf, ca := newCert("sql.example.com"), newCert("Example CA")

	bundle := certificatesPEM([]*x509.Certificate{leaf, nil, ca})
	var got []string
	rest := []byte(bundle)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, cert.Subject.CommonName)
	}
	if len(got) != 2 || got[0] != "sql.example.com" || got[1] != "Example CA" {
		t.Errorf("bundle subjects = %v, want leaf then CA", got)
	}

	if certificatesPEM(nil) != "" {
		t.Error("an empty chain must give an empty bundle")
	}
}

func TestParseEncryptOption(t *testing.T) {
	tests := []struct {
		name      string
		in        sql.NullString
		want, okv bool
	}{
		// Measured: SQL Server 2022 on Linux (Docker), 2026-12-09, encrypt_option
		// of the scan session with forceencryption = 1.
		{"encrypted", sql.NullString{String: "TRUE", Valid: true}, true, true},
		// Measured: same target and date, forceencryption = 0 and the scan
		// connecting with --encrypt optional (login-only encryption).
		{"not encrypted", sql.NullString{String: "FALSE", Valid: true}, false, true},
		// Synthetic: no row value.
		{"null", sql.NullString{}, false, false},
		// Synthetic: an unknown spelling must not read as false.
		{"unknown", sql.NullString{String: "MAYBE", Valid: true}, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := parseEncryptOption(tt.in)
			if got != tt.want || ok != tt.okv {
				t.Errorf("parseEncryptOption(%+v) = %v, %v; want %v, %v", tt.in, got, ok, tt.want, tt.okv)
			}
		})
	}
}

func TestNormalizeThumbprint(t *testing.T) {
	tests := []struct{ in, want string }{
		// Synthetic: the registry holds the thumbprint in lower case.
		{"588e9df3d6c219c9410415da45425e5276eefcad", "588E9DF3D6C219C9410415DA45425E5276EEFCAD"},
		// Synthetic: a thumbprint pasted from the certificate dialog, with
		// spaces and the leading left-to-right mark it copies.
		{"\u200e58 8e 9d f3 d6 c2 19 c9 41 04 15 da 45 42 5e 52 76 ee fc ad", "588E9DF3D6C219C9410415DA45425E5276EEFCAD"},
		// Synthetic: colon-separated, as openssl prints it.
		{"58:8E:9D:F3", "588E9DF3"},
		// Synthetic: no certificate configured.
		{"", ""},
		{"   ", ""},
	}
	for _, tt := range tests {
		if got := normalizeThumbprint(tt.in); got != tt.want {
			t.Errorf("normalizeThumbprint(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
