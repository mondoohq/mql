// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// certificatePem turns a configured certificate into PEM. DESCRIBE SECURITY
// INTEGRATION returns SAML2_X509_CERT and SAML2_SNOWFLAKE_X509_CERT as the
// base64 body of a PEM block without its BEGIN and END lines; a value set with
// the armor still on, or wrapped across lines, is accepted too. A PEM value passes
// through unchanged. Anything else is read as base64 DER and wrapped; ok is
// false when it is not base64 at all.
func certificatePem(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", true
	}
	if strings.Contains(value, "-----BEGIN") {
		return value, true
	}
	body := strings.Join(strings.Fields(value), "")
	der, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		der, err = base64.RawStdEncoding.DecodeString(body)
	}
	if err != nil || len(der) == 0 {
		return "", false
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), true
}

// firstCertificate parses a configured certificate into the certificate
// resource of the network provider. It returns nil when the value is empty or
// holds no certificate that parses; the network provider leaves out blocks it
// cannot parse, and a value that is not base64 is logged and left out the same
// way, so a damaged value reads as no certificate rather than failing the scan.
func firstCertificate(runtime *plugin.Runtime, value string) (plugin.Resource, error) {
	pemData, ok := certificatePem(value)
	if !ok {
		log.Warn().Msg("snowflake> configured certificate is neither PEM nor base64, skipping it")
		return nil, nil
	}
	if pemData == "" {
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
	items, _ := list.Value.([]any)
	if len(items) == 0 {
		return nil, nil
	}
	res, ok := items[0].(plugin.Resource)
	if !ok {
		return nil, errors.New("unexpected certificate data type")
	}
	return res, nil
}
