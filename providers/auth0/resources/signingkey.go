// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"strings"
	"time"

	"github.com/auth0/go-auth0/v3/management"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// mqlAuth0SigningKeyInternal keeps the key's PEM certificate so the
// certificate accessor can parse it on demand.
type mqlAuth0SigningKeyInternal struct {
	certPem string
}

// signingKeys lists the tenant's application signing keys. Only the public
// certificate is kept; the API returns no private key material.
func (a *mqlAuth0) signingKeys() ([]any, error) {
	keys, err := a.conn().Client().Keys.Signing.List(context.Background())
	if err != nil {
		return nil, classifyAuth0Error(err, "read:signing_keys")
	}

	all := make([]any, 0, len(keys))
	for _, k := range keys {
		if k == nil || k.Kid == "" {
			continue
		}
		r, err := CreateResource(a.MqlRuntime, "auth0.signingKey", signingKeyArgs(k))
		if err != nil {
			return nil, err
		}
		r.(*mqlAuth0SigningKey).certPem = signingKeyCertPem(k.Cert)
		all = append(all, r)
	}
	return all, nil
}

// signingKeyArgs maps one signing key from the Management API onto the
// resource's fields. Absent flags and dates stay null.
func signingKeyArgs(k *management.SigningKeys) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":         llx.StringData("auth0.signingKey/" + k.Kid),
		"kid":          llx.StringData(k.Kid),
		"current":      llx.BoolDataPtr(k.Current),
		"next":         llx.BoolDataPtr(k.Next),
		"previous":     llx.BoolDataPtr(k.Previous),
		"revoked":      llx.BoolDataPtr(k.Revoked),
		"currentSince": llx.TimeDataPtr(signingKeyDate(k.CurrentSince)),
		"currentUntil": llx.TimeDataPtr(signingKeyDate(k.CurrentUntil)),
		"revokedAt":    llx.TimeDataPtr(signingKeyDate(k.RevokedAt)),
		"fingerprint":  llx.StringData(k.Fingerprint),
		"thumbprint":   llx.StringData(k.Thumbprint),
	}
}

// signingKeyDate reads a signing key timestamp. The API documents an ISO 8601
// string; the SDK also accepts an object, which carries no date this code can
// read, so that and an absent or unparsable value are nil.
func signingKeyDate(d *management.SigningKeysDate) *time.Time {
	if d == nil || d.String == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, d.String)
	if err != nil {
		log.Debug().Err(err).Str("value", d.String).Msg("auth0> unparsable signing key date")
		return nil
	}
	return &t
}

// signingKeyCertPem keeps only the CERTIFICATE blocks of the cert value, so
// nothing but public certificates reaches the certificate parser. A value
// with no PEM block at all is returned as is, so that a damaged certificate
// fails to parse instead of reading as none.
func signingKeyCertPem(cert string) string {
	rest := []byte(cert)
	var out bytes.Buffer
	found := false
	for {
		block, r := pem.Decode(rest)
		if block == nil {
			break
		}
		found = true
		rest = r
		if block.Type == "CERTIFICATE" {
			_ = pem.Encode(&out, block)
		}
	}
	if !found {
		return strings.TrimSpace(cert)
	}
	return out.String()
}

// certificate parses the key's PEM certificate into the network provider's
// certificate resource. An empty value is null; a value that holds no
// certificate that parses fails with the network provider's parse error.
func (k *mqlAuth0SigningKey) certificate() (plugin.Resource, error) {
	if strings.TrimSpace(k.certPem) == "" {
		k.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	certs, err := k.MqlRuntime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(k.certPem),
	})
	if err != nil {
		return nil, err
	}
	list, err := k.MqlRuntime.GetSharedData("certificates", certs.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	items, _ := list.Value.([]any)
	if len(items) == 0 {
		k.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, ok := items[0].(plugin.Resource)
	if !ok {
		return nil, errors.New("unexpected certificate data type")
	}
	return res, nil
}
