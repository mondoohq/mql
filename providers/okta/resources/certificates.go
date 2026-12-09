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

// x5cToPem turns an x5c certificate chain (RFC 7517 section 4.7: base64, not
// base64url, DER, leaf first) into a PEM bundle in the same order. Entries
// that are not base64 are skipped and counted, so one damaged entry does not
// hide the rest of the chain. Entries that decode but are not a certificate
// pass through; the certificate parser skips those the same way.
func x5cToPem(x5c []string) (string, int) {
	var b strings.Builder
	skipped := 0
	for _, entry := range x5c {
		entry = strings.Join(strings.Fields(entry), "")
		if entry == "" {
			continue
		}
		der, err := base64.StdEncoding.DecodeString(entry)
		if err != nil {
			der, err = base64.RawStdEncoding.DecodeString(entry)
		}
		if err != nil || len(der) == 0 {
			skipped++
			continue
		}
		b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	return b.String(), skipped
}

// oktaStringList reads a []string out of a field value that holds []any, as
// list fields of type []string do.
func oktaStringList(values []any) []string {
	res := make([]string, 0, len(values))
	for _, v := range values {
		if s, ok := v.(string); ok {
			res = append(res, s)
		}
	}
	return res
}

// oktaCertificates parses an x5c chain into the certificate resources of the
// network provider, leaf first. Entries that do not parse are left out and
// logged, which is what the network provider does for a PEM bundle.
func oktaCertificates(runtime *plugin.Runtime, x5c []string) ([]any, error) {
	pemData, skipped := x5cToPem(x5c)
	if skipped > 0 {
		log.Warn().Int("skipped", skipped).Msg("okta> skipped x5c entries that are not base64")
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

// oktaFirstCertificate is oktaCertificates for a field that holds one
// certificate. It returns nil when the chain holds none that parse.
func oktaFirstCertificate(runtime *plugin.Runtime, x5c []string) (plugin.Resource, error) {
	certs, err := oktaCertificates(runtime, x5c)
	if err != nil || len(certs) == 0 {
		return nil, err
	}
	res, ok := certs[0].(plugin.Resource)
	if !ok {
		return nil, errors.New("unexpected certificate data type")
	}
	return res, nil
}

func (o *mqlOktaApplicationKey) certificates() ([]any, error) {
	if o.X5c.Error != nil {
		return nil, o.X5c.Error
	}
	return oktaCertificates(o.MqlRuntime, oktaStringList(o.X5c.Data))
}

func (o *mqlOktaIdentityProviderKey) certificates() ([]any, error) {
	if o.X5c.Error != nil {
		return nil, o.X5c.Error
	}
	return oktaCertificates(o.MqlRuntime, oktaStringList(o.X5c.Data))
}

func (o *mqlOktaAuthorizationServerKey) certificates() ([]any, error) {
	if o.X5c.Error != nil {
		return nil, o.X5c.Error
	}
	return oktaCertificates(o.MqlRuntime, oktaStringList(o.X5c.Data))
}
