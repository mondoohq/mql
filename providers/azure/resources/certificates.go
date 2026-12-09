// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// oidSignedData is the PKCS #7 content type of a SignedData structure.
var oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}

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

// certificatesFromPKCS7 returns the DER certificates of a PKCS #7 SignedData
// bundle. ok is false when der is not a SignedData structure.
func certificatesFromPKCS7(der []byte) (certs []*x509.Certificate, ok bool, err error) {
	var ci pkcs7ContentInfo
	rest, err := asn1.Unmarshal(der, &ci)
	if err != nil || len(rest) != 0 || !ci.ContentType.Equal(oidSignedData) {
		return nil, false, nil
	}
	var sd pkcs7SignedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil, true, fmt.Errorf("parse PKCS #7 signed data: %w", err)
	}
	if len(sd.Certificates.Bytes) == 0 {
		return []*x509.Certificate{}, true, nil
	}
	certs, err = x509.ParseCertificates(sd.Certificates.Bytes)
	if err != nil {
		return nil, true, fmt.Errorf("parse PKCS #7 certificates: %w", err)
	}
	return certs, true, nil
}

// certificatesFromDER reads a DER blob that is either a PKCS #7 bundle or one
// or more concatenated X.509 certificates.
func certificatesFromDER(der []byte) ([]*x509.Certificate, error) {
	certs, ok, err := certificatesFromPKCS7(der)
	if ok {
		return certs, err
	}
	certs, err = x509.ParseCertificates(der)
	if err != nil {
		return nil, fmt.Errorf("data is neither a PKCS #7 bundle nor an X.509 certificate: %w", err)
	}
	return certs, nil
}

// certificatesFromPEM reads every CERTIFICATE and PKCS7 block of a PEM text.
func certificatesFromPEM(data []byte) ([]*x509.Certificate, error) {
	res := []*x509.Certificate{}
	found := false
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		switch block.Type {
		case "CERTIFICATE", "PKCS7":
			found = true
			certs, err := certificatesFromDER(block.Bytes)
			if err != nil {
				return nil, err
			}
			res = append(res, certs...)
		}
	}
	if !found {
		return nil, errors.New("PEM data holds no certificate")
	}
	return res, nil
}

// decodeAzureCertificateData decodes the public certificate data Azure returns
// for gateway certificates into PEM. Azure returns base64 text whose payload is
// a DER PKCS #7 bundle (application gateway SSL certificates), a DER
// certificate (uploaded .cer files), or PEM text (certificates uploaded as
// PEM). Raw PEM text is accepted as well. An empty input yields "".
func decodeAzureCertificateData(data string) (string, error) {
	data = strings.TrimSpace(data)
	if data == "" {
		return "", nil
	}

	var certs []*x509.Certificate
	var err error
	if strings.HasPrefix(data, "-----BEGIN") {
		certs, err = certificatesFromPEM([]byte(data))
	} else {
		raw, decErr := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(data), ""))
		if decErr != nil {
			return "", fmt.Errorf("certificate data is not base64: %w", decErr)
		}
		if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("-----BEGIN")) {
			certs, err = certificatesFromPEM(raw)
		} else {
			certs, err = certificatesFromDER(raw)
		}
	}
	if err != nil {
		return "", err
	}

	var out strings.Builder
	for _, c := range certs {
		if err := pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}); err != nil {
			return "", err
		}
	}
	return out.String(), nil
}

// azureCertificateResources decodes Azure certificate data into the
// certificate resources of the network provider. Data that does not decode is
// reported as malformed rather than as an empty list, which would read as "no
// certificate".
func azureCertificateResources(runtime *plugin.Runtime, data string) ([]any, error) {
	pemData, err := decodeAzureCertificateData(data)
	if err != nil {
		return nil, llx.MalformedData(err)
	}
	if pemData == "" {
		return []any{}, nil
	}
	certs, err := runtime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(pemData),
	})
	if err != nil {
		return nil, err
	}
	list, err := runtime.GetSharedData("certificates", certs.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	items, ok := list.Value.([]any)
	if !ok {
		return []any{}, nil
	}
	return items, nil
}

// azureCertificateResource decodes Azure certificate data that holds a single
// certificate into a certificate resource of the network provider. Empty data
// sets field to null. When the data holds a chain, the first certificate,
// which Azure returns as the leaf, is the one reported.
func azureCertificateResource(runtime *plugin.Runtime, data string, field *plugin.TValue[plugin.Resource]) (plugin.Resource, error) {
	items, err := azureCertificateResources(runtime, data)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, ok := items[0].(plugin.Resource)
	if !ok {
		return nil, errors.New("unexpected certificate data type")
	}
	return res, nil
}
