// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// mqlRedfishCertificateInternal holds the encoded certificate body that the
// controller returned, which the parsed certificate fields decode.
type mqlRedfishCertificateInternal struct {
	certificateString string
}

// oidPKCS7SignedData is the PKCS #7 content type of a SignedData structure.
var oidPKCS7SignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}

// pkcs7ContentInfo is the outer PKCS #7 ContentInfo (RFC 2315 section 7).
type pkcs7ContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

// pkcs7SignedData is the PKCS #7 SignedData (RFC 2315 section 9.1). Only the
// certificates are read; a certs-only bundle carries no signers.
type pkcs7SignedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	ContentInfo      asn1.RawValue
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos      asn1.RawValue
}

// pkcs7CertificateBlocks returns the DER encoding of every certificate in a
// PKCS #7 SignedData bundle, without parsing them, so that one certificate the
// X.509 parser rejects does not hide the others.
func pkcs7CertificateBlocks(der []byte) ([][]byte, error) {
	var ci pkcs7ContentInfo
	rest, err := asn1.Unmarshal(der, &ci)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS #7 content info: %w", err)
	}
	if len(rest) != 0 || !ci.ContentType.Equal(oidPKCS7SignedData) {
		return nil, errors.New("PKCS #7 data is not a signed data bundle")
	}
	var sd pkcs7SignedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil, fmt.Errorf("parse PKCS #7 signed data: %w", err)
	}

	res := [][]byte{}
	data := sd.Certificates.Bytes
	for len(data) > 0 {
		var cert asn1.RawValue
		data, err = asn1.Unmarshal(data, &cert)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS #7 certificates: %w", err)
		}
		res = append(res, cert.FullBytes)
	}
	return res, nil
}

// certificateBundlePEM turns the CertificateString of a Redfish certificate
// into a bundle of PEM CERTIFICATE blocks. Redfish encodes it as PEM, a PEM
// chain, or a PEM-encoded PKCS #7 bundle; the certificates of a PKCS7 block
// are unpacked in place. Blocks of any other type are ignored. An empty input
// yields "".
func certificateBundlePEM(certificateString string) (string, error) {
	data := []byte(strings.TrimSpace(certificateString))
	if len(data) == 0 {
		return "", nil
	}

	var out strings.Builder
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		switch block.Type {
		case "CERTIFICATE":
			if err := pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes}); err != nil {
				return "", err
			}
		case "PKCS7":
			certs, err := pkcs7CertificateBlocks(block.Bytes)
			if err != nil {
				return "", err
			}
			for _, der := range certs {
				if err := pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
					return "", err
				}
			}
		}
	}
	if out.Len() == 0 {
		return "", errors.New("certificate string holds no PEM certificate")
	}
	return out.String(), nil
}

// parsedCertificates decodes the certificate body into certificate resources
// of the network provider. A body that holds no certificate is reported as
// malformed rather than as an empty list, which would read as "no
// certificate". Certificates the X.509 parser rejects are skipped by the
// network provider, which logs how many it skipped.
func (r *mqlRedfishCertificate) parsedCertificates() ([]any, error) {
	bundle, err := certificateBundlePEM(r.certificateString)
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("redfish certificate %s: %w", r.__id, err))
	}
	if bundle == "" {
		return nil, nil
	}
	certs, err := r.MqlRuntime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(bundle),
	})
	if err != nil {
		return nil, err
	}
	list, err := r.MqlRuntime.GetSharedData("certificates", certs.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	items, ok := list.Value.([]any)
	if !ok {
		return nil, errors.New("unexpected certificate list type")
	}
	return items, nil
}

func (r *mqlRedfishCertificate) certificate() (plugin.Resource, error) {
	items, err := r.parsedCertificates()
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		r.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, ok := items[0].(plugin.Resource)
	if !ok {
		return nil, errors.New("unexpected certificate data type")
	}
	return res, nil
}

func (r *mqlRedfishCertificate) certificateChain() ([]any, error) {
	items, err := r.parsedCertificates()
	if err != nil {
		return nil, err
	}
	if items == nil {
		return []any{}, nil
	}
	return items, nil
}
