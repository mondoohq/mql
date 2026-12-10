// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"
	"time"

	"github.com/IBM/networking-go-sdk/sslcertificateapiv1"
	"github.com/IBM/networking-go-sdk/zonessettingsv1"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// ---- TLS, HSTS, and DNSSEC settings ----

func (r *mqlIbmCisZone) ciphers() ([]any, error) {
	svc, err := r.settings()
	if err != nil {
		return nil, err
	}
	v, err := cisCiphers(svc)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(v))
	for _, c := range v {
		out = append(out, c)
	}
	return out, nil
}

func (r *mqlIbmCisZone) opportunisticEncryption() (string, error) {
	svc, err := r.settings()
	if err != nil {
		return "", err
	}
	v, err := cisOpportunisticEncryption(svc)
	return setting(&r.OpportunisticEncryption, v, err)
}

func (r *mqlIbmCisZone) automaticHttpsRewrites() (string, error) {
	svc, err := r.settings()
	if err != nil {
		return "", err
	}
	v, err := cisAutomaticHttpsRewrites(svc)
	return setting(&r.AutomaticHttpsRewrites, v, err)
}

func (r *mqlIbmCisZone) authenticatedOriginPulls() (string, error) {
	svc, err := r.settings()
	if err != nil {
		return "", err
	}
	v, err := cisTlsClientAuth(svc)
	return setting(&r.AuthenticatedOriginPulls, v, err)
}

type cisDnssecSetting = zonessettingsv1.ZonesDnssecRespResult

// dnssec reads the zone's DNSSEC setting once for all its fields; nil when
// the API answers without one.
func (r *mqlIbmCisZone) dnssec() (*cisDnssecSetting, error) {
	v, err := conn(r.MqlRuntime).Memo("cis/dnssec/"+r.cacheInstanceCRN+"/"+r.Id.Data, func() (any, error) {
		svc, err := r.settings()
		if err != nil {
			return nil, err
		}
		return cisDnssec(svc)
	})
	if err != nil {
		return nil, err
	}
	return v.(*cisDnssecSetting), nil
}

// dnssecValue reads one value of a DNSSEC setting; false when there is no
// setting or the API does not return the value.
func dnssecValue[T any](d *cisDnssecSetting, get func(*cisDnssecSetting) *T) (T, bool) {
	var zero T
	if d == nil {
		return zero, false
	}
	v := get(d)
	if v == nil {
		return zero, false
	}
	return *v, true
}

// dnssecString reads one string of the DNSSEC setting; null when the API
// does not return it or returns it empty.
func (r *mqlIbmCisZone) dnssecString(field *plugin.TValue[string], get func(*cisDnssecSetting) *string) (string, error) {
	d, err := r.dnssec()
	if err != nil {
		return "", err
	}
	v, ok := dnssecValue(d, get)
	if !ok || v == "" {
		nullResource(field)
		return "", nil
	}
	return v, nil
}

// dnssecInt reads one number of the DNSSEC setting; null when the API does
// not return it.
func (r *mqlIbmCisZone) dnssecInt(field *plugin.TValue[int64], get func(*cisDnssecSetting) *int64) (int64, error) {
	d, err := r.dnssec()
	if err != nil {
		return 0, err
	}
	v, ok := dnssecValue(d, get)
	if !ok {
		nullResource(field)
		return 0, nil
	}
	return v, nil
}

func (r *mqlIbmCisZone) dnssecStatus() (string, error) {
	return r.dnssecString(&r.DnssecStatus, func(d *cisDnssecSetting) *string { return d.Status })
}

func (r *mqlIbmCisZone) dnssecAlgorithm() (string, error) {
	return r.dnssecString(&r.DnssecAlgorithm, func(d *cisDnssecSetting) *string { return d.Algorithm })
}

func (r *mqlIbmCisZone) dnssecKeyType() (string, error) {
	return r.dnssecString(&r.DnssecKeyType, func(d *cisDnssecSetting) *string { return d.KeyType })
}

func (r *mqlIbmCisZone) dnssecDigestType() (string, error) {
	return r.dnssecString(&r.DnssecDigestType, func(d *cisDnssecSetting) *string { return d.DigestType })
}

func (r *mqlIbmCisZone) dnssecDigestAlgorithm() (string, error) {
	return r.dnssecString(&r.DnssecDigestAlgorithm, func(d *cisDnssecSetting) *string { return d.DigestAlgorithm })
}

func (r *mqlIbmCisZone) dnssecDs() (string, error) {
	return r.dnssecString(&r.DnssecDs, func(d *cisDnssecSetting) *string { return d.Ds })
}

func (r *mqlIbmCisZone) dnssecPublicKey() (string, error) {
	return r.dnssecString(&r.DnssecPublicKey, func(d *cisDnssecSetting) *string { return d.PublicKey })
}

func (r *mqlIbmCisZone) dnssecFlags() (int64, error) {
	return r.dnssecInt(&r.DnssecFlags, func(d *cisDnssecSetting) *int64 { return d.Flags })
}

func (r *mqlIbmCisZone) dnssecKeyTag() (int64, error) {
	return r.dnssecInt(&r.DnssecKeyTag, func(d *cisDnssecSetting) *int64 { return d.KeyTag })
}

type cisHstsSetting = zonessettingsv1.SecurityHeaderRespResultValueStrictTransportSecurity

// hsts reads the zone's HSTS setting once for all its fields; nil when the
// API answers without one.
func (r *mqlIbmCisZone) hsts() (*cisHstsSetting, error) {
	v, err := conn(r.MqlRuntime).Memo("cis/hsts/"+r.cacheInstanceCRN+"/"+r.Id.Data, func() (any, error) {
		svc, err := r.settings()
		if err != nil {
			return nil, err
		}
		return cisHsts(svc)
	})
	if err != nil {
		return nil, err
	}
	return v.(*cisHstsSetting), nil
}

// hstsBool reads one boolean of the HSTS setting; null when the API does not
// return it.
func (r *mqlIbmCisZone) hstsBool(field *plugin.TValue[bool], get func(*cisHstsSetting) *bool) (bool, error) {
	h, err := r.hsts()
	if err != nil {
		return false, err
	}
	if h == nil || get(h) == nil {
		nullResource(field)
		return false, nil
	}
	return *get(h), nil
}

func (r *mqlIbmCisZone) hstsEnabled() (bool, error) {
	return r.hstsBool(&r.HstsEnabled, func(h *cisHstsSetting) *bool { return h.Enabled })
}

func (r *mqlIbmCisZone) hstsIncludeSubdomains() (bool, error) {
	return r.hstsBool(&r.HstsIncludeSubdomains, func(h *cisHstsSetting) *bool { return h.IncludeSubdomains })
}

func (r *mqlIbmCisZone) hstsPreload() (bool, error) {
	return r.hstsBool(&r.HstsPreload, func(h *cisHstsSetting) *bool { return h.Preload })
}

func (r *mqlIbmCisZone) hstsNosniff() (bool, error) {
	return r.hstsBool(&r.HstsNosniff, func(h *cisHstsSetting) *bool { return h.Nosniff })
}

func (r *mqlIbmCisZone) hstsMaxAge() (int64, error) {
	h, err := r.hsts()
	if err != nil {
		return 0, err
	}
	if h == nil || h.MaxAge == nil {
		nullResource(&r.HstsMaxAge)
		return 0, nil
	}
	return *h.MaxAge, nil
}

func cisCiphers(svc *zonessettingsv1.ZonesSettingsV1) ([]string, error) {
	res, resp, err := svc.GetCiphers(&zonessettingsv1.GetCiphersOptions{})
	if err != nil {
		return nil, classifyError(withStatus(err, resp), "internet-svcs.security.read")
	}
	if res.Result == nil {
		return []string{}, nil
	}
	return res.Result.Value, nil
}

func cisOpportunisticEncryption(svc *zonessettingsv1.ZonesSettingsV1) (string, error) {
	res, resp, err := svc.GetOpportunisticEncryption(&zonessettingsv1.GetOpportunisticEncryptionOptions{})
	if err != nil {
		return "", classifyError(withStatus(err, resp), "internet-svcs.security.read")
	}
	if res.Result == nil {
		return "", nil
	}
	return derefStr(res.Result.Value), nil
}

func cisAutomaticHttpsRewrites(svc *zonessettingsv1.ZonesSettingsV1) (string, error) {
	res, resp, err := svc.GetAutomaticHttpsRewrites(&zonessettingsv1.GetAutomaticHttpsRewritesOptions{})
	if err != nil {
		return "", classifyError(withStatus(err, resp), "internet-svcs.security.read")
	}
	if res.Result == nil {
		return "", nil
	}
	return derefStr(res.Result.Value), nil
}

func cisTlsClientAuth(svc *zonessettingsv1.ZonesSettingsV1) (string, error) {
	res, resp, err := svc.GetTlsClientAuth(&zonessettingsv1.GetTlsClientAuthOptions{})
	if err != nil {
		return "", classifyError(withStatus(err, resp), "internet-svcs.security.read")
	}
	if res.Result == nil {
		return "", nil
	}
	return derefStr(res.Result.Value), nil
}

func cisDnssec(svc *zonessettingsv1.ZonesSettingsV1) (*cisDnssecSetting, error) {
	res, resp, err := svc.GetZoneDnssec(&zonessettingsv1.GetZoneDnssecOptions{})
	if err != nil {
		return nil, classifyError(withStatus(err, resp), "internet-svcs.security.read")
	}
	return res.Result, nil
}

func cisHsts(svc *zonessettingsv1.ZonesSettingsV1) (*cisHstsSetting, error) {
	res, resp, err := svc.GetSecurityHeader(&zonessettingsv1.GetSecurityHeaderOptions{})
	if err != nil {
		return nil, classifyError(withStatus(err, resp), "internet-svcs.security.read")
	}
	if res.Result == nil || res.Result.Value == nil {
		return nil, nil
	}
	return res.Result.Value.StrictTransportSecurity, nil
}

// ---- certificates ----

// cisCertPageSize is the page size for certificate listings.
const cisCertPageSize = int64(50)

// The SDK lists certificates without paging, and models an edge certificate
// pack's primary_certificate as an object where the API returns an ID, so
// the listings are read through their JSON form.

type cisCertPage[T any] struct {
	Result     []T `json:"result"`
	ResultInfo *struct {
		TotalCount *int64 `json:"total_count"`
	} `json:"result_info"`
}

type cisEdgeCertificate struct {
	ID        string   `json:"id"`
	Hosts     []string `json:"hosts"`
	Status    string   `json:"status"`
	Issuer    string   `json:"issuer"`
	Signature string   `json:"signature"`
	ExpiresOn string   `json:"expires_on"`
}

type cisCertificatePack struct {
	ID           string               `json:"id"`
	Type         string               `json:"type"`
	Hosts        []string             `json:"hosts"`
	Status       string               `json:"status"`
	Certificates []cisEdgeCertificate `json:"certificates"`
}

type cisOriginCertificate struct {
	ID          string   `json:"id"`
	Certificate string   `json:"certificate"`
	Hostnames   []string `json:"hostnames"`
	ExpiresOn   string   `json:"expires_on"`
	RequestType string   `json:"request_type"`
}

// cisOriginPullCertificate is a client certificate the edge presents to
// origin servers for zone-wide authenticated origin pulls.
type cisOriginPullCertificate struct {
	ID          string `json:"id"`
	Certificate string `json:"certificate"`
	Issuer      string `json:"issuer"`
	Signature   string `json:"signature"`
	Status      string `json:"status"`
	ExpiresOn   string `json:"expires_on"`
}

// cisCertificate is one ibm.cis.certificate.
type cisCertificate struct {
	ID        string
	Kind      string
	Type      string
	PackID    string
	Hosts     []string
	Status    string
	Issuer    string
	Signature string
	ExpiresOn string
	PEM       string
}

// listCisPages reads every page of a CIS certificate listing.
func listCisPages[T any](svc *sslcertificateapiv1.SslCertificateApiV1, path string, permission string) ([]T, error) {
	params := map[string]string{"crn": derefStr(svc.Crn), "zone_identifier": derefStr(svc.ZoneIdentifier)}
	var all []T
	for page := int64(1); ; page++ {
		var res cisCertPage[T]
		err := getJSONQuery(svc.Service, path, params, map[string]string{
			"page":     strconv.FormatInt(page, 10),
			"per_page": strconv.FormatInt(cisCertPageSize, 10),
		}, &res)
		if err != nil {
			return nil, classifyError(err, permission)
		}
		all = append(all, res.Result...)
		var total *int64
		if res.ResultInfo != nil {
			total = res.ResultInfo.TotalCount
		}
		if !morePages(total, len(res.Result), len(all), cisCertPageSize) {
			return all, nil
		}
	}
}

// edgeCertificates lists each certificate of each pack, and a pack without
// certificates once.
func edgeCertificates(packs []cisCertificatePack) []cisCertificate {
	var out []cisCertificate
	for _, p := range packs {
		if len(p.Certificates) == 0 {
			out = append(out, cisCertificate{ID: p.ID, Kind: "edge", Type: p.Type, PackID: p.ID, Hosts: p.Hosts, Status: p.Status})
			continue
		}
		for _, c := range p.Certificates {
			hosts := c.Hosts
			if len(hosts) == 0 {
				hosts = p.Hosts
			}
			out = append(out, cisCertificate{
				ID: c.ID, Kind: "edge", Type: p.Type, PackID: p.ID, Hosts: hosts,
				Status: c.Status, Issuer: c.Issuer, Signature: c.Signature, ExpiresOn: c.ExpiresOn,
			})
		}
	}
	return out
}

func customCertificates(certs []cisEdgeCertificate) []cisCertificate {
	out := make([]cisCertificate, 0, len(certs))
	for _, c := range certs {
		out = append(out, cisCertificate{
			ID: c.ID, Kind: "custom", Hosts: c.Hosts, Status: c.Status,
			Issuer: c.Issuer, Signature: c.Signature, ExpiresOn: c.ExpiresOn,
		})
	}
	return out
}

func originCertificates(certs []cisOriginCertificate) []cisCertificate {
	out := make([]cisCertificate, 0, len(certs))
	for _, c := range certs {
		out = append(out, cisCertificate{
			ID: c.ID, Kind: "origin", Type: c.RequestType, Hosts: c.Hostnames,
			ExpiresOn: c.ExpiresOn, PEM: c.Certificate,
		})
	}
	return out
}

func originPullCertificates(certs []cisOriginPullCertificate) []cisCertificate {
	out := make([]cisCertificate, 0, len(certs))
	for _, c := range certs {
		out = append(out, cisCertificate{
			ID: c.ID, Kind: "originPull", Status: c.Status, Issuer: c.Issuer,
			Signature: c.Signature, ExpiresOn: c.ExpiresOn, PEM: c.Certificate,
		})
	}
	return out
}

// listCisOriginPullCertificates reads the zone-wide authenticated origin pull
// certificates. The API returns them in one response, without paging.
func listCisOriginPullCertificates(svc *sslcertificateapiv1.SslCertificateApiV1) ([]cisCertificate, error) {
	params := map[string]string{"crn": derefStr(svc.Crn), "zone_identifier": derefStr(svc.ZoneIdentifier)}
	var res cisCertPage[cisOriginPullCertificate]
	if err := getJSONQuery(svc.Service, "/v1/{crn}/zones/{zone_identifier}/origin_tls_client_auth", params, nil, &res); err != nil {
		return nil, classifyError(err, "internet-svcs.security.read")
	}
	return originPullCertificates(res.Result), nil
}

// listCisCertificates reads the edge, custom, and origin certificates of a
// zone.
func listCisCertificates(svc *sslcertificateapiv1.SslCertificateApiV1) ([]cisCertificate, error) {
	packs, err := listCisPages[cisCertificatePack](svc, "/v1/{crn}/zones/{zone_identifier}/ssl/certificate_packs", "internet-svcs.security.read")
	if err != nil {
		return nil, err
	}
	custom, err := listCisPages[cisEdgeCertificate](svc, "/v1/{crn}/zones/{zone_identifier}/custom_certificates", "internet-svcs.security.read")
	if err != nil {
		return nil, err
	}
	origin, err := listCisPages[cisOriginCertificate](svc, "/v1/{crn}/zones/{zone_identifier}/origin_certificates", "internet-svcs.security.read")
	if err != nil {
		return nil, err
	}
	out := edgeCertificates(packs)
	out = append(out, customCertificates(custom)...)
	return append(out, originCertificates(origin)...), nil
}

// cisTimeData parses a certificate timestamp: RFC 3339, or Go's default time
// format, which origin certificates may carry. Anything else is null.
func cisTimeData(s string) *llx.RawData {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999 -0700 MST"} {
		if t, err := time.Parse(layout, s); err == nil {
			return llx.TimeData(t)
		}
	}
	return llx.NilData
}

func cisCertificateArgs(crn, zoneID string, c cisCertificate) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":      llx.StringData("ibm.cis.certificate/" + crn + "/" + zoneID + "/" + c.Kind + "/" + c.ID),
		"id":        llx.StringData(c.ID),
		"kind":      llx.StringData(c.Kind),
		"type":      llx.StringData(c.Type),
		"packId":    llx.StringData(c.PackID),
		"hosts":     stringsData(c.Hosts),
		"status":    llx.StringData(c.Status),
		"issuer":    llx.StringData(c.Issuer),
		"signature": llx.StringData(c.Signature),
		"expiresOn": cisTimeData(c.ExpiresOn),
	}
}

type mqlIbmCisCertificateInternal struct {
	cachePEM string
}

func (r *mqlIbmCisZone) certificates() ([]any, error) {
	return r.certificateResources(listCisCertificates)
}

func (r *mqlIbmCisZone) originPullCertificates() ([]any, error) {
	return r.certificateResources(listCisOriginPullCertificates)
}

func (r *mqlIbmCisZone) certificateResources(list func(*sslcertificateapiv1.SslCertificateApiV1) ([]cisCertificate, error)) ([]any, error) {
	svc, err := conn(r.MqlRuntime).CisSsl(r.cacheInstanceCRN, r.Id.Data)
	if err != nil {
		return nil, err
	}
	certs, err := list(svc)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(certs))
	for _, c := range certs {
		res, err := CreateResource(r.MqlRuntime, "ibm.cis.certificate", cisCertificateArgs(r.cacheInstanceCRN, r.Id.Data, c))
		if err != nil {
			return nil, err
		}
		res.(*mqlIbmCisCertificate).cachePEM = c.PEM
		out = append(out, res)
	}
	return out, nil
}

// certificate parses an origin or origin pull certificate's PEM; null for a
// certificate the API returns without one.
func (r *mqlIbmCisCertificate) certificate() (plugin.Resource, error) {
	return parsedCertificate(r.MqlRuntime, r.cachePEM, &r.Certificate)
}
