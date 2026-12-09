// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// certificateReadError decides what a failure to read a configured certificate
// file reports. A missing file is an absence and reports nothing. Any other
// failure means the server's certificate exists but the scan could not read
// it, typically a non-root scan of a key-and-certificate PEM the server's own
// account owns, and an empty list would pass an expiry or key-size check on a
// certificate nobody looked at. That is a refusal (ADR 046), returned only
// with structured errors on, since v13 returned an empty list here.
func certificateReadError(err error) error {
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if !plugin.StructuredErrors() {
		return nil
	}
	if errors.Is(err, fs.ErrPermission) {
		return llx.Forbidden(err)
	}
	return err
}

// readCertificateFile reads a certificate file through the runtime's file
// resource. A file that does not exist reads as empty; any other failure is
// what certificateReadError makes of it.
func readCertificateFile(runtime *plugin.Runtime, path string) (string, error) {
	f, err := CreateResource(runtime, "file", map[string]*llx.RawData{
		"path": llx.StringData(path),
	})
	if err != nil {
		return "", nil
	}
	content := f.(*mqlFile).GetContent()
	if content.Error != nil {
		return "", certificateReadError(content.Error)
	}
	return content.Data, nil
}

// certificatesFromPEM parses the certificates of a PEM bundle into
// []network.certificate, in the order the bundle holds them. Only the
// certificates are parsed; a private key in the bundle is skipped. Empty
// content holds no certificate. A bundle that cannot be parsed, or a runtime
// without the network.certificate resources, is an error: an empty list
// would pass every check on a certificate nobody read.
func certificatesFromPEM(runtime *plugin.Runtime, content string) ([]any, error) {
	if content == "" {
		return []any{}, nil
	}
	c, err := runtime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(content),
	})
	if err != nil {
		return nil, err
	}
	list, err := runtime.GetSharedData("certificates", c.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	if list == nil || list.Value == nil {
		return []any{}, nil
	}
	v, ok := list.Value.([]any)
	if !ok {
		return nil, fmt.Errorf("certificates.list returned %T, expected a list", list.Value)
	}
	return v, nil
}

// certificatesFromFiles parses the certificates of each file in order into
// one []network.certificate. A file that does not exist contributes nothing,
// and neither does a PEM file holding only a private key, which servers such
// as Postfix list beside their certificate files. Any other failure is what
// readCertificateFile and certificatesFromPEM make of it.
func certificatesFromFiles(runtime *plugin.Runtime, files []string) ([]any, error) {
	res := []any{}
	for _, f := range files {
		content, err := readCertificateFile(runtime, f)
		if err != nil {
			return nil, err
		}
		if pemHoldsOnlyKeys(content) {
			continue
		}
		certs, err := certificatesFromPEM(runtime, content)
		if err != nil {
			return nil, err
		}
		res = append(res, certs...)
	}
	return res, nil
}

// pemHoldsOnlyKeys reports whether content is PEM whose blocks are all
// private keys. Content that is not PEM, or that holds any other block, is
// left to the certificate parser to judge.
func pemHoldsOnlyKeys(content string) bool {
	rest := []byte(content)
	found := false
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if !strings.HasSuffix(block.Type, "PRIVATE KEY") {
			return false
		}
		found = true
	}
	return found
}
