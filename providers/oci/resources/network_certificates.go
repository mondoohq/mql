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

// ociCertificatePEM normalizes one certificate as OCI returns it into PEM.
//
// The Certificates and API Gateway services return PEM. Identity domains
// return the bare base64 DER (no armor, sometimes wrapped across lines), which
// is re-armored here. The second return value is false when the value is empty
// or is neither form.
func ociCertificatePEM(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	if strings.Contains(raw, "-----BEGIN") {
		return raw, true
	}
	compact := strings.Join(strings.Fields(raw), "")
	der, err := base64.StdEncoding.DecodeString(compact)
	if err != nil {
		der, err = base64.RawStdEncoding.DecodeString(compact)
		if err != nil {
			return "", false
		}
	}
	if len(der) == 0 {
		return "", false
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), true
}

// ociCertificateBundle joins the PEM blocks of several certificates into one
// bundle. Values that are empty or cannot be read as a certificate are left
// out so one bad entry does not hide the others; the shared certificates
// resource then skips any block it cannot parse. A certificate repeated across
// the values is kept once: the chain OCI returns for a root CA holds the root
// itself again.
func ociCertificateBundle(raws ...string) string {
	parts := make([]string, 0, len(raws))
	seen := map[string]struct{}{}
	for _, raw := range raws {
		p, ok := ociCertificatePEM(raw)
		if !ok {
			continue
		}
		rest := []byte(p)
		decoded := false
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			decoded = true
			if _, dup := seen[string(block.Bytes)]; dup {
				continue
			}
			seen[string(block.Bytes)] = struct{}{}
			parts = append(parts, strings.TrimSpace(string(pem.EncodeToMemory(block))))
		}
		if !decoded {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, "\n")
}

// ociNetworkCertificates parses a PEM bundle into network.certificate
// resources through the network provider's shared certificates resource.
func ociNetworkCertificates(runtime *plugin.Runtime, bundle string) ([]any, error) {
	if strings.TrimSpace(bundle) == "" {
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
		return []any{}, nil
	}
	return items, nil
}

// ociNetworkCertificate parses a single certificate into a network.certificate.
//
// An empty value marks the field null. A value that is set but holds no
// readable certificate is reported as malformed data rather than a null, so a
// check on the certificate does not pass on a value nobody could read.
func ociNetworkCertificate(runtime *plugin.Runtime, raw string, what string, field *plugin.TValue[plugin.Resource]) (plugin.Resource, error) {
	if strings.TrimSpace(raw) == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	p, ok := ociCertificatePEM(raw)
	if !ok {
		return nil, llx.MalformedData(fmt.Errorf("%s is not a PEM or base64 DER certificate", what))
	}
	items, err := ociNetworkCertificates(runtime, p)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, llx.MalformedData(fmt.Errorf("%s holds no parseable certificate", what))
	}
	res, ok := items[0].(plugin.Resource)
	if !ok {
		return nil, errors.New("unexpected certificate data type")
	}
	return res, nil
}

// ociStateHasContent reports whether a certificate in the given lifecycle
// state has content to read. A certificate still being created, one whose
// creation failed, and a deleted one have none, and asking for it fails.
func ociStateHasContent(state string) bool {
	switch state {
	case "CREATING", "FAILED", "DELETED":
		return false
	}
	return true
}
