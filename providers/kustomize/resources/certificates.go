// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func (r *mqlKustomizeResource) certificates() ([]any, error) {
	raw, ok := manifestKeyBytes(r.Manifest.Data, "tls.crt", false)
	if !ok {
		return []any{}, nil
	}
	return certificateResources(r.MqlRuntime, parsePEMCertificates(raw, r.Kind.Data, r.Name.Data, "tls.crt"))
}

func (r *mqlKustomizeResource) caCertificates() ([]any, error) {
	raw, ok := manifestKeyBytes(r.Manifest.Data, "ca.crt", true)
	if !ok {
		return []any{}, nil
	}
	return certificateResources(r.MqlRuntime, parsePEMCertificates(raw, r.Kind.Data, r.Name.Data, "ca.crt"))
}

// manifestKeyBytes returns the value of key in a rendered v1 Secret, read from
// data (base64) or stringData. With configMaps set, a v1 ConfigMap is read as
// well, from data (plain text) or binaryData (base64). Any other object, an
// absent key, or a value that is not a string or not valid base64 reports
// false.
func manifestKeyBytes(manifest any, key string, configMaps bool) ([]byte, bool) {
	obj, ok := manifest.(map[string]any)
	if !ok {
		return nil, false
	}
	if apiVersion, _ := obj["apiVersion"].(string); apiVersion != "v1" {
		return nil, false
	}

	var plainField, base64Field string
	switch kind, _ := obj["kind"].(string); kind {
	case "Secret":
		plainField, base64Field = "stringData", "data"
	case "ConfigMap":
		if !configMaps {
			return nil, false
		}
		plainField, base64Field = "data", "binaryData"
	default:
		return nil, false
	}

	// Kubernetes merges stringData over data when it stores a Secret, so the
	// plain value wins when both carry the key.
	if m, ok := obj[plainField].(map[string]any); ok {
		if v, ok := m[key].(string); ok {
			return []byte(v), true
		}
	}
	if m, ok := obj[base64Field].(map[string]any); ok {
		if v, ok := m[key].(string); ok {
			decoded, err := base64.StdEncoding.DecodeString(v)
			if err != nil {
				log.Warn().Err(err).Str("key", key).Msg("kustomize: value is not valid base64")
				return nil, false
			}
			return decoded, true
		}
	}
	return nil, false
}

// parsePEMCertificates returns the certificates in a PEM bundle. Blocks that
// are not certificates, or that fail to parse, are skipped so one bad block
// does not hide the rest.
func parsePEMCertificates(raw []byte, kind, name, key string) []*x509.Certificate {
	var certs []*x509.Certificate
	skipped := 0
	rest := raw
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			skipped++
			continue
		}
		certs = append(certs, cert)
	}
	if skipped > 0 {
		log.Warn().Int("skipped", skipped).Int("parsed", len(certs)).
			Str("kind", kind).Str("name", name).Str("key", key).
			Msg("kustomize: skipped certificates that could not be parsed")
	}
	return certs
}

// certificateResources turns parsed certificates into network.certificate
// resources through the network provider's certificates resource.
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
	items, ok := list.Value.([]any)
	if !ok {
		return nil, errors.New("unexpected certificate list type")
	}
	return items, nil
}
