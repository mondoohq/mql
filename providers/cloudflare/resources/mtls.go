// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1
package resources

import (
	"errors"
	"fmt"

	"github.com/cloudflare/cloudflare-go/v7/mtls_certificates"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/cloudflare/connection"
)

type mqlCloudflareMtlsCertificateInternal struct {
	cachePem string
}

func (c *mqlCloudflareMtlsCertificate) id() (string, error) {
	if c.Id.Error != nil {
		return "", c.Id.Error
	}
	return c.Id.Data, nil
}

func (c *mqlCloudflareZone) mtlsCertificates() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	acc := c.GetAccount()
	if acc.Error != nil {
		return nil, acc.Error
	}
	if acc.Data == nil {
		return nil, errors.New("cloudflare zone has no associated account")
	}
	accountID := acc.Data.GetId().Data

	// The endpoint pages its results (50 per page by default), but
	// cloudflare-go lists it as a single page, so the pages are walked here.
	recs, err := cfGetPaged[mtls_certificates.MTLSCertificate](conn, fmt.Sprintf("accounts/%s/mtls_certificates", accountID))
	if err != nil {
		return nil, err
	}

	result := make([]any, 0, len(recs))
	for _, rec := range recs {
		res, err := NewResource(c.MqlRuntime, "cloudflare.mtlsCertificate", map[string]*llx.RawData{
			"id":           llx.StringData(rec.ID),
			"name":         llx.StringData(rec.Name),
			"issuer":       llx.StringData(rec.Issuer),
			"signature":    llx.StringData(rec.Signature),
			"serialNumber": llx.StringData(rec.SerialNumber),
			"ca":           llx.BoolData(rec.CA),
			"uploadedOn":   timeOrNil(rec.UploadedOn),
			"expiresAt":    timeOrNil(rec.ExpiresOn),
			"type":         llx.StringData(string(rec.Type)),
			// The API response for an mTLS certificate carries no last-updated
			// timestamp, so this field is always null.
			"updatedAt": llx.NilData,
		})
		if err != nil {
			return nil, err
		}
		res.(*mqlCloudflareMtlsCertificate).cachePem = rec.Certificates
		result = append(result, res)
	}

	return result, nil
}

func (c *mqlCloudflareMtlsCertificate) certificates() ([]any, error) {
	return certificateResources(c.MqlRuntime, c.cachePem)
}
