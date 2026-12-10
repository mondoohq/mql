// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/pem"
	"os"
	"strings"
	"testing"
)

// Measured: SQL Server 2022 RTM-CU28-GDR (16.0.4335.5) on Linux (Docker),
// 2026-12-10. CERTENCODED of a certificate made with CREATE CERTIFICATE
// SigningCert WITH SUBJECT = 'Module signing certificate'; sys.certificates
// reported key_length 3072 and the thumbprint below, and openssl read the
// DER as sha256WithRSAEncryption.
const measuredSigningThumbprint = "4684345BFC1961247D8A3EB8B726981D2B5D079E"

func TestCertificatePEMFromDER(t *testing.T) {
	der, err := os.ReadFile("testdata/sqlserver2022-module-signing.der")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("measured certificate", func(t *testing.T) {
		got, err := certificatePEMFromDER(der)
		if err != nil {
			t.Fatal(err)
		}
		block, rest := pem.Decode([]byte(got))
		if block == nil || block.Type != "CERTIFICATE" {
			t.Fatalf("not a PEM certificate: %q", got)
		}
		if len(strings.TrimSpace(string(rest))) != 0 {
			t.Errorf("trailing data after the certificate: %q", rest)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if cert.Subject.CommonName != "Module signing certificate" {
			t.Errorf("subject = %q", cert.Subject.CommonName)
		}
		if cert.SignatureAlgorithm != x509.SHA256WithRSA {
			t.Errorf("signature algorithm = %v, want SHA256-RSA", cert.SignatureAlgorithm)
		}
		pub, ok := cert.PublicKey.(*rsa.PublicKey)
		if !ok || pub.N.BitLen() != 3072 {
			t.Errorf("public key is not RSA 3072: %T", cert.PublicKey)
		}
	})

	// Synthetic: no target returned an empty CERTENCODED; a NULL scans as no
	// bytes and must read as no certificate, not as an error.
	t.Run("no certificate", func(t *testing.T) {
		got, err := certificatePEMFromDER(nil)
		if err != nil || got != "" {
			t.Errorf("certificatePEMFromDER(nil) = %q, %v; want empty, nil", got, err)
		}
	})

	// Synthetic: truncated DER; no target showed this.
	t.Run("malformed", func(t *testing.T) {
		if _, err := certificatePEMFromDER(der[:len(der)/2]); err == nil {
			t.Error("truncated DER must be an error")
		}
	})
}

func TestThumbprintHex(t *testing.T) {
	der, err := os.ReadFile("testdata/sqlserver2022-module-signing.der")
	if err != nil {
		t.Fatal(err)
	}
	// sys.certificates.thumbprint is the SHA-1 of the DER; the measured value
	// must come back in the form certificateThumbprint uses.
	sum := sha1.Sum(der)
	if got := thumbprintHex(sum[:]); got != measuredSigningThumbprint {
		t.Errorf("thumbprintHex = %q, want %q", got, measuredSigningThumbprint)
	}
	if got := thumbprintHex(nil); got != "" {
		t.Errorf("thumbprintHex(nil) = %q, want empty", got)
	}
}

// Synthetic: the query text has no target behind it; the check is that the
// pre-2016 variant drops key_length and that the database name is bracketed.
func TestCertificatesQuery(t *testing.T) {
	q := certificatesQuery("odd]name", true)
	if !strings.HasPrefix(q, "EXEC [odd]]name].sys.sp_executesql N'") {
		t.Errorf("database not quoted: %q", q)
	}
	if !strings.Contains(q, "key_length") {
		t.Error("key_length missing from the SQL Server 2016+ query")
	}
	if strings.Contains(certificatesQuery("master", false), "key_length") {
		t.Error("key_length present in the pre-2016 query")
	}
}
