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

// derToPEM encodes DER certificates as one PEM bundle, in the given order.
func derToPEM(ders ...[]byte) string {
	var b strings.Builder
	for _, der := range ders {
		if len(der) == 0 {
			continue
		}
		b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	return b.String()
}

// certificatePEM returns a certificate value as PEM. Values that already carry
// a PEM header are returned unchanged; a bare base64 DER body, which some
// identity providers hand out without the armor lines, is wrapped. Anything
// else is returned unchanged so that the certificate parser reports it.
func certificatePEM(value string) string {
	v := strings.TrimSpace(value)
	if v == "" || strings.Contains(v, "-----BEGIN") {
		return v
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(v), ""))
	if err != nil {
		return v
	}
	return derToPEM(der)
}

// networkCertificates parses a PEM bundle into network.certificate resources
// through the network provider. A bundle in which no certificate parses is an
// error; certificates that fail next to readable ones are skipped by the parser.
func networkCertificates(runtime *plugin.Runtime, pemData string) ([]any, error) {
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
		return nil, errors.New("unexpected certificate list data type")
	}
	return items, nil
}

// firstNetworkCertificate parses a PEM value and returns its first certificate,
// the leaf in a chain. An empty value is null.
func firstNetworkCertificate(runtime *plugin.Runtime, pemData string, field *plugin.TValue[plugin.Resource]) (plugin.Resource, error) {
	if strings.TrimSpace(pemData) == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	items, err := networkCertificates(runtime, pemData)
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
