// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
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
	leaf, ca := newCert("node.yb1"), newCert("Root CA for YugabyteDB")

	bundle := certificatesPEM([]*x509.Certificate{leaf, nil, ca})
	var got []string
	rest := []byte(bundle)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			t.Errorf("block type = %q, want CERTIFICATE", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, cert.Subject.CommonName)
	}
	if len(got) != 2 || got[0] != "node.yb1" || got[1] != "Root CA for YugabyteDB" {
		t.Errorf("bundle subjects = %v, want leaf then CA", got)
	}

	if certificatesPEM(nil) != "" {
		t.Error("an empty chain must give an empty bundle")
	}
}
