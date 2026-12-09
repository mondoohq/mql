// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/network/resources/certificates"
)

// certificateList parses the certificates of a PEM bundle into
// network.certificate resources. Blocks that are not certificates, or that do
// not parse, are skipped so one bad block does not hide the others. The list
// is empty when no block parses.
func certificateList(runtime *plugin.Runtime, raw []byte) ([]any, error) {
	return certificateResources(runtime, parsePEMCertificates(raw))
}

// certificateResources turns parsed certificates into network.certificate
// resources, in order.
func certificateResources(runtime *plugin.Runtime, certs []*x509.Certificate) ([]any, error) {
	if len(certs) == 0 {
		return []any{}, nil
	}

	var buf bytes.Buffer
	for _, cert := range certs {
		if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}); err != nil {
			return nil, err
		}
	}

	c, err := runtime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(buf.String()),
	})
	if err != nil {
		return nil, err
	}
	list, err := runtime.GetSharedData("certificates", c.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	return list.Value.([]any), nil
}

// certificateRequestKey describes the key and signature of a PKCS #10
// certificate signing request.
type certificateRequestKey struct {
	publicKey          certificates.PublicKeyInfo
	signatureAlgorithm string
}

// parseCertificateRequestKey reads the first CERTIFICATE REQUEST block of a
// PEM document. ok is false when there is no such block or it does not parse.
func parseCertificateRequestKey(raw []byte) (certificateRequestKey, bool) {
	rest := raw
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return certificateRequestKey{}, false
		}
		// "NEW CERTIFICATE REQUEST" is the label older tools write.
		if block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST" {
			continue
		}
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			return certificateRequestKey{}, false
		}
		return certificateRequestKey{
			publicKey:          certificates.PublicKey(csr.PublicKeyAlgorithm, csr.PublicKey, csr.RawSubjectPublicKeyInfo),
			signatureAlgorithm: certificates.SignatureAlgorithm(csr.SignatureAlgorithm, csr.Raw),
		}, true
	}
}
