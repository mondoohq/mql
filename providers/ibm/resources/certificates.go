// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// parsedCertificate parses the first certificate of a PEM bundle into a
// network.certificate through the network provider. It is null when the
// bundle is empty or holds no certificate Go can parse; a bundle that is not
// PEM at all fails the field with the parser's error.
func parsedCertificate(runtime *plugin.Runtime, pemData string, field *plugin.TValue[plugin.Resource]) (plugin.Resource, error) {
	if strings.TrimSpace(pemData) == "" {
		nullResource(field)
		return nil, nil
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
	if !ok || len(items) == 0 {
		nullResource(field)
		return nil, nil
	}
	res, ok := items[0].(plugin.Resource)
	if !ok {
		return nil, errors.New("unexpected certificate data type")
	}
	return res, nil
}

// certificatePEMFromBase64 decodes a base64 certificate as IBM Cloud
// Databases returns it: the base64 of a PEM document, or of a DER
// certificate, which is wrapped in PEM. Anything that does not decode is
// returned empty.
func certificatePEMFromBase64(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return ""
	}
	if strings.Contains(string(raw), "-----BEGIN") {
		return string(raw)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}))
}
