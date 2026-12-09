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

// certificatePEM turns certificate data, as Keycloak stores it, into a PEM
// bundle the network provider's certificate parser reads. Keycloak keeps a
// certificate as a bare base64 DER body, and a SAML identity provider keeps
// several of them in one value separated by commas, which no base64 or PEM
// text contains. Each entry is wrapped in a PEM block; an entry that is
// already PEM passes through. Empty data yields an empty bundle.
func certificatePEM(data string) (string, error) {
	var b strings.Builder
	for i, entry := range strings.Split(data, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "-----BEGIN") {
			b.WriteString(entry)
			b.WriteString("\n")
			continue
		}
		der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(entry), ""))
		if err != nil {
			return "", fmt.Errorf("certificate %d is neither PEM nor base64: %w", i+1, err)
		}
		b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	return b.String(), nil
}

// certificateResources parses certificate data into network.certificate
// resources. Data that is neither PEM nor base64 is reported as malformed,
// not as an empty list, which would read as "no certificate". Empty data
// yields an empty list.
func certificateResources(runtime *plugin.Runtime, data string) ([]any, error) {
	bundle, err := certificatePEM(data)
	if err != nil {
		return nil, llx.MalformedData(err)
	}
	if bundle == "" {
		return []any{}, nil
	}
	certs, err := runtime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(bundle),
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
		return nil, errors.New("unexpected certificate list type")
	}
	return items, nil
}

// singleCertificate parses certificate data that holds one certificate into
// the given field. A field whose data holds none is marked null.
func singleCertificate(runtime *plugin.Runtime, field *plugin.TValue[plugin.Resource], data string) (plugin.Resource, error) {
	certs, err := certificateResources(runtime, data)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		setNullResource(field)
		return nil, nil
	}
	cert, ok := certs[0].(plugin.Resource)
	if !ok {
		return nil, errors.New("unexpected certificate resource type")
	}
	return cert, nil
}
