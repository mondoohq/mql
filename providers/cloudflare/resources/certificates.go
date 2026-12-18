// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1
package resources

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	cloudflare "github.com/cloudflare/cloudflare-go/v7"
	"github.com/cloudflare/cloudflare-go/v7/custom_certificates"
	"github.com/cloudflare/cloudflare-go/v7/origin_ca_certificates"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/cloudflare/connection"
	"go.mondoo.com/mql/types"
)

func (c *mqlCloudflareZoneCustomCertificate) id() (string, error) {
	if c.Id.Error != nil {
		return "", c.Id.Error
	}
	return c.Id.Data, nil
}

func (c *mqlCloudflareZoneCertificatePack) id() (string, error) {
	if c.Id.Error != nil {
		return "", c.Id.Error
	}
	return c.Id.Data, nil
}

func (c *mqlCloudflareZone) customCertificates() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	var result []any
	iter := conn.Cf.CustomCertificates.ListAutoPaging(context.Background(), custom_certificates.CustomCertificateListParams{
		ZoneID: cloudflare.F(c.Id.Data),
	})
	for iter.Next() {
		cert := iter.Current()

		res, err := NewResource(c.MqlRuntime, "cloudflare.zone.customCertificate", map[string]*llx.RawData{
			"id":           llx.StringData(cert.ID),
			"hosts":        llx.ArrayData(convert.SliceAnyToInterface(cert.Hosts), types.String),
			"issuer":       llx.StringData(cert.Issuer),
			"signature":    llx.StringData(cert.Signature),
			"status":       llx.StringData(string(cert.Status)),
			"bundleMethod": llx.StringData(string(cert.BundleMethod)),
			"expiresAt":    timeOrNil(cert.ExpiresOn),
			"uploadedAt":   timeOrNil(cert.UploadedOn),
			"modifiedAt":   timeOrNil(cert.ModifiedOn),
			"priority":     llx.IntData(int64(cert.Priority)),
		})
		if err != nil {
			return nil, err
		}

		result = append(result, res)
	}
	if err := iter.Err(); err != nil {
		return degradedList(err)
	}

	return result, nil
}

// certificatePack mirrors a zone SSL certificate-pack list entry. We read the
// endpoint via the client's generic Get with `status=all` so pending/expired
// packs are included (matching the v0 behavior); the cloudflare-go typed
// list does not expose that filter.
type certificatePack struct {
	ID                   string   `json:"id"`
	Type                 string   `json:"type"`
	Hosts                []string `json:"hosts"`
	Status               string   `json:"status"`
	ValidationMethod     string   `json:"validation_method"`
	ValidityDays         int64    `json:"validity_days"`
	CertificateAuthority string   `json:"certificate_authority"`
	// PrimaryCertificate and the certificate ids are kept raw so an id sent
	// as a number cannot fail the decoding of the whole page.
	PrimaryCertificate json.RawMessage `json:"primary_certificate"`
	Certificates       []struct {
		ID        json.RawMessage `json:"id"`
		ExpiresOn *time.Time      `json:"expires_on"`
		Signature string          `json:"signature"`
	} `json:"certificates"`
	ValidationErrors []struct {
		Message string `json:"message"`
	} `json:"validation_errors"`
}

// rawID renders a raw JSON id, string or number, as a string. An absent or
// null id is empty.
func rawID(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	return string(raw)
}

// primaryExpiresOn returns the expiry of the pack's primary certificate, or
// null when the pack names no primary certificate or it is not among the
// pack's certificates.
func (p certificatePack) primaryExpiresOn() *llx.RawData {
	primary := rawID(p.PrimaryCertificate)
	if primary == "" {
		return llx.NilData
	}
	for i := range p.Certificates {
		if rawID(p.Certificates[i].ID) == primary {
			return llx.TimeDataPtr(p.Certificates[i].ExpiresOn)
		}
	}
	return llx.NilData
}

// signatures lists the signature algorithm of each of the pack's
// certificates, in the order the API returns them. Certificates without one
// are left out.
func (p certificatePack) signatures() []any {
	out := make([]any, 0, len(p.Certificates))
	for i := range p.Certificates {
		if sig := p.Certificates[i].Signature; sig != "" {
			out = append(out, sig)
		}
	}
	return out
}

// validationErrorMessages lists the pack's domain validation error messages.
func (p certificatePack) validationErrorMessages() []any {
	out := make([]any, 0, len(p.ValidationErrors))
	for _, e := range p.ValidationErrors {
		if e.Message != "" {
			out = append(out, e.Message)
		}
	}
	return out
}

func (c *mqlCloudflareZone) certificatePacks() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	packs, err := cfGetPaged[certificatePack](conn, fmt.Sprintf("zones/%s/ssl/certificate_packs?status=all", c.Id.Data))
	if err != nil {
		return degradedList(err)
	}

	var result []any
	for i := range packs {
		pack := packs[i]

		res, err := NewResource(c.MqlRuntime, "cloudflare.zone.certificatePack", map[string]*llx.RawData{
			"id":                   llx.StringData(pack.ID),
			"type":                 llx.StringData(pack.Type),
			"hosts":                llx.ArrayData(convert.SliceAnyToInterface(pack.Hosts), types.String),
			"status":               llx.StringData(pack.Status),
			"validationMethod":     llx.StringData(pack.ValidationMethod),
			"validityDays":         llx.IntData(pack.ValidityDays),
			"certificateAuthority": llx.StringData(pack.CertificateAuthority),
			"expiresOn":            pack.primaryExpiresOn(),
			"validationErrors":     llx.ArrayData(pack.validationErrorMessages(), types.String),
			"signatures":           llx.ArrayData(pack.signatures(), types.String),
		})
		if err != nil {
			return nil, err
		}

		result = append(result, res)
	}

	return result, nil
}

func (c *mqlCloudflareZoneOriginCACertificate) id() (string, error) {
	if c.Id.Error != nil {
		return "", c.Id.Error
	}
	return c.Id.Data, nil
}

func (c *mqlCloudflareZone) originCACertificates() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	var result []any
	iter := conn.Cf.OriginCACertificates.ListAutoPaging(context.TODO(), origin_ca_certificates.OriginCACertificateListParams{
		ZoneID: cloudflare.F(c.Id.Data),
	})
	for iter.Next() {
		cert := iter.Current()

		res, err := NewResource(c.MqlRuntime, "cloudflare.zone.originCACertificate", map[string]*llx.RawData{
			"id":              llx.StringData(cert.ID),
			"hostnames":       llx.ArrayData(convert.SliceAnyToInterface(cert.Hostnames), types.String),
			"requestType":     llx.StringData(string(cert.RequestType)),
			"requestValidity": llx.IntData(int64(cert.RequestedValidity)),
			"expiresAt":       timeOrNil(parseRFC3339(cert.ExpiresOn)),
			"revokedAt":       timeOrNil(cert.RevokedAt),
		})
		if err != nil {
			return nil, err
		}
		res.(*mqlCloudflareZoneOriginCACertificate).cachePem = cert.Certificate

		result = append(result, res)
	}
	if err := iter.Err(); err != nil {
		return nil, err
	}

	return result, nil
}

// certificatePEM turns certificate data, as a Cloudflare endpoint returns it,
// into a PEM bundle the network provider's certificate parser reads. PEM data
// passes through. A bare base64 DER body, which is how SAML identity provider
// metadata carries a signing certificate, is wrapped in a PEM block. Empty
// data yields an empty bundle.
func certificatePEM(data string) (string, error) {
	data = strings.TrimSpace(data)
	if data == "" {
		return "", nil
	}
	if strings.Contains(data, "-----BEGIN") {
		return data + "\n", nil
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(data), ""))
	if err != nil {
		return "", fmt.Errorf("certificate data is neither PEM nor base64: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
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

// firstCertificate parses certificate data that holds one certificate and
// returns it. It returns nil when the data holds none; the caller marks its
// field null.
func firstCertificate(runtime *plugin.Runtime, data string) (plugin.Resource, error) {
	certs, err := certificateResources(runtime, data)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, nil
	}
	cert, ok := certs[0].(plugin.Resource)
	if !ok {
		return nil, errors.New("unexpected certificate resource type")
	}
	return cert, nil
}

type mqlCloudflareZoneOriginCACertificateInternal struct {
	cachePem string
}

func (c *mqlCloudflareZoneOriginCACertificate) certificate() (plugin.Resource, error) {
	cert, err := firstCertificate(c.MqlRuntime, c.cachePem)
	if err != nil {
		return nil, err
	}
	if cert == nil {
		c.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return cert, nil
}

// customTrustStore mirrors a certificate in a zone's custom origin trust
// store, decoded via the client's generic Get.
type customTrustStore struct {
	ID          string     `json:"id"`
	Certificate string     `json:"certificate"`
	Issuer      string     `json:"issuer"`
	Signature   string     `json:"signature"`
	Status      string     `json:"status"`
	ExpiresOn   *time.Time `json:"expires_on"`
	UploadedOn  *time.Time `json:"uploaded_on"`
	UpdatedAt   *time.Time `json:"updated_at"`
}

type mqlCloudflareZoneCustomTrustStoreInternal struct {
	cachePem string
}

func (c *mqlCloudflareZone) customTrustStores() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	// The custom origin trust store is part of Advanced Certificate Manager,
	// so a zone without it answers 403.
	recs, err := cfGetPaged[customTrustStore](conn, fmt.Sprintf("zones/%s/acm/custom_trust_store", c.Id.Data))
	if err != nil {
		return degradedList(err)
	}

	result := make([]any, 0, len(recs))
	for i := range recs {
		rec := recs[i]
		res, err := CreateResource(c.MqlRuntime, ResourceCloudflareZoneCustomTrustStore, map[string]*llx.RawData{
			"__id":       llx.StringData("cloudflare.zone.customTrustStore@" + c.Id.Data + "/" + rec.ID),
			"id":         llx.StringData(rec.ID),
			"issuer":     llx.StringData(rec.Issuer),
			"signature":  llx.StringData(rec.Signature),
			"status":     llx.StringData(rec.Status),
			"uploadedOn": llx.TimeDataPtr(rec.UploadedOn),
			"updatedAt":  llx.TimeDataPtr(rec.UpdatedAt),
			"expiresOn":  llx.TimeDataPtr(rec.ExpiresOn),
		})
		if err != nil {
			return nil, err
		}
		res.(*mqlCloudflareZoneCustomTrustStore).cachePem = rec.Certificate
		result = append(result, res)
	}
	return result, nil
}

func (c *mqlCloudflareZoneCustomTrustStore) certificate() (plugin.Resource, error) {
	cert, err := firstCertificate(c.MqlRuntime, c.cachePem)
	if err != nil {
		return nil, err
	}
	if cert == nil {
		c.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return cert, nil
}
