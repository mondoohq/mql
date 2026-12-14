// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

const pemBeginMarker = "-----BEGIN"

// certificatePEM turns certificate data in any encoding an AWS API returns
// into a PEM bundle: PEM text (most APIs), base64 of PEM text (the EKS
// certificate authority data), or base64 of a DER certificate (Cognito, the
// X509Certificate elements of SAML metadata). Whitespace inside base64 data is
// ignored. Returns an empty string for empty data.
func certificatePEM(data string) (string, error) {
	data = strings.TrimSpace(data)
	if data == "" {
		return "", nil
	}
	if strings.Contains(data, pemBeginMarker) {
		return data, nil
	}
	compact := strings.Join(strings.Fields(data), "")
	raw, err := base64.StdEncoding.DecodeString(compact)
	if err != nil {
		return "", fmt.Errorf("certificate data is neither PEM nor base64: %w", err)
	}
	if strings.Contains(string(raw), pemBeginMarker) {
		return strings.TrimSpace(string(raw)), nil
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})), nil
}

// encodedCertificates parses certificate data (see certificatePEM) into
// network.certificate resources. Blocks that do not parse are skipped by the
// network provider, which fails only when no block parses.
func encodedCertificates(runtime *plugin.Runtime, data string) ([]any, error) {
	bundle, err := certificatePEM(data)
	if err != nil {
		return nil, llx.MalformedData(err)
	}
	if bundle == "" {
		return []any{}, nil
	}
	return pemCertificates(runtime, bundle)
}

// encodedCertificate parses certificate data into a single network.certificate
// resource, the first certificate of the data. It returns nil for empty data,
// and the caller sets the field's null state.
func encodedCertificate(runtime *plugin.Runtime, data string) (plugin.Resource, error) {
	certs, err := encodedCertificates(runtime, data)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, nil
	}
	res, ok := certs[0].(plugin.Resource)
	if !ok {
		return nil, errors.New("unexpected certificate data type")
	}
	return res, nil
}
