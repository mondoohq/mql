// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// No Cloud Internet Services instance was available to measure; every
// answer below is synthetic, shaped after the SDK's models and its own test
// fixtures.

func TestCisTlsSettings(t *testing.T) {
	// Synthetic: each setting answered with a value; no target showed this.
	base := "/v1/" + testCisCRN + "/zones/" + testCisZone + "/"
	setting := func(id, value string) string {
		return `{"success": true, "errors": [], "messages": [],
			"result": {"id": "` + id + `", "value": ` + value + `, "editable": true, "modified_on": "2026-10-01T08:00:00Z"}}`
	}
	u := cisServer(t, byPath(t, map[string]string{
		base + "settings/ciphers":                  setting("ciphers", `["ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES256-GCM-SHA384"]`),
		base + "settings/opportunistic_encryption": setting("opportunistic_encryption", `"on"`),
		base + "settings/automatic_https_rewrites": setting("automatic_https_rewrites", `"off"`),
		base + "settings/tls_client_auth":          setting("tls_client_auth", `"on"`),
		base + "settings/security_header": setting("security_header", `{"strict_transport_security":
			{"enabled": true, "max_age": 31536000, "include_subdomains": true, "preload": false, "nosniff": true}}`),
		base + "dnssec": `{"success": true, "errors": [], "messages": [], "result": {"status": "active", "flags": 257,
			"algorithm": "13", "key_type": "ECDSAP256SHA256", "digest_type": "2", "digest_algorithm": "SHA256",
			"digest": "48E9", "ds": "example.com. 3600 IN DS 2371 13 2 48E9", "key_tag": 2371, "public_key": "mdsswUyr"}}`,
	}), nil)
	svc := cisSettingsClient(t, u)

	ciphers, err := cisCiphers(svc)
	require.NoError(t, err)
	assert.Equal(t, []string{"ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES256-GCM-SHA384"}, ciphers)

	v, err := cisOpportunisticEncryption(svc)
	require.NoError(t, err)
	assert.Equal(t, "on", v)
	v, err = cisAutomaticHttpsRewrites(svc)
	require.NoError(t, err)
	assert.Equal(t, "off", v)
	v, err = cisTlsClientAuth(svc)
	require.NoError(t, err)
	assert.Equal(t, "on", v)
	d, err := cisDnssec(svc)
	require.NoError(t, err)
	require.NotNil(t, d)
	assert.Equal(t, "active", *d.Status)
	assert.Equal(t, "13", *d.Algorithm)
	assert.Equal(t, "ECDSAP256SHA256", *d.KeyType)
	assert.Equal(t, "2", *d.DigestType)
	assert.Equal(t, "SHA256", *d.DigestAlgorithm)
	assert.Equal(t, int64(257), *d.Flags)
	assert.Equal(t, int64(2371), *d.KeyTag)
	assert.Equal(t, "example.com. 3600 IN DS 2371 13 2 48E9", *d.Ds)
	assert.Equal(t, "mdsswUyr", *d.PublicKey)

	h, err := cisHsts(svc)
	require.NoError(t, err)
	require.NotNil(t, h)
	assert.True(t, *h.Enabled)
	assert.Equal(t, int64(31536000), *h.MaxAge)
	assert.True(t, *h.IncludeSubdomains)
	assert.False(t, *h.Preload)
	assert.True(t, *h.Nosniff)
}

func TestCisTlsSettingsDefaults(t *testing.T) {
	// Synthetic: the default cipher set is an empty list, and an answer
	// without a result is no setting; no target showed this.
	base := "/v1/" + testCisCRN + "/zones/" + testCisZone + "/"
	empty := `{"success": true, "errors": [], "messages": [], "result": null}`
	u := cisServer(t, byPath(t, map[string]string{
		base + "settings/ciphers": `{"success": true, "errors": [], "messages": [],
			"result": {"id": "ciphers", "value": [], "editable": true, "modified_on": "2026-10-01T08:00:00Z"}}`,
		base + "settings/security_header": empty,
		base + "dnssec":                   empty,
	}), nil)
	svc := cisSettingsClient(t, u)

	ciphers, err := cisCiphers(svc)
	require.NoError(t, err)
	assert.Empty(t, ciphers)
	h, err := cisHsts(svc)
	require.NoError(t, err)
	assert.Nil(t, h)
	d, err := cisDnssec(svc)
	require.NoError(t, err)
	assert.Nil(t, d)
}

func TestDnssecValue(t *testing.T) {
	keyTag := func(d *cisDnssecSetting) *int64 { return d.KeyTag }
	algorithm := func(d *cisDnssecSetting) *string { return d.Algorithm }

	// Synthetic: no DNSSEC setting at all; no target showed this.
	_, ok := dnssecValue(nil, keyTag)
	assert.False(t, ok)

	// Synthetic: a disabled zone that reports only its status; no target
	// showed this.
	d := &cisDnssecSetting{Status: strp("disabled")}
	_, ok = dnssecValue(d, algorithm)
	assert.False(t, ok)

	// Synthetic: key tag 0 is a value, not an absence.
	zero := int64(0)
	d.KeyTag = &zero
	v, ok := dnssecValue(d, keyTag)
	assert.True(t, ok)
	assert.Equal(t, int64(0), v)
}

func TestCisTlsSettingsRefused(t *testing.T) {
	u := cisServer(t, refuseAll, nil)
	forbidden := llx.ErrorKind_ERROR_KIND_FORBIDDEN
	svc := cisSettingsClient(t, u)

	_, err := cisCiphers(svc)
	assert.Equal(t, forbidden, llx.KindOf(err))
	_, err = cisOpportunisticEncryption(svc)
	assert.Equal(t, forbidden, llx.KindOf(err))
	_, err = cisAutomaticHttpsRewrites(svc)
	assert.Equal(t, forbidden, llx.KindOf(err))
	_, err = cisTlsClientAuth(svc)
	assert.Equal(t, forbidden, llx.KindOf(err))
	_, err = cisDnssec(svc)
	assert.Equal(t, forbidden, llx.KindOf(err))
	_, err = cisHsts(svc)
	assert.Equal(t, forbidden, llx.KindOf(err))
	certs, err := listCisCertificates(cisSslClient(t, u))
	assert.Nil(t, certs)
	assert.Equal(t, forbidden, llx.KindOf(err))
}

func TestListCisCertificates(t *testing.T) {
	// Synthetic: one edge pack with two certificates and its primary
	// certificate as an ID, one pack pending validation without certificates,
	// one custom certificate, and one origin certificate; no target showed
	// this.
	base := "/v1/" + testCisCRN + "/zones/" + testCisZone + "/"
	var urls []*url.URL
	u := cisServer(t, byPath(t, map[string]string{
		base + "ssl/certificate_packs": `{"success": true, "errors": [], "messages": [],
			"result": [
				{"id": "pack-1", "type": "advanced", "hosts": ["example.com", "*.example.com"], "status": "active",
				 "primary_certificate": "cert-rsa",
				 "certificates": [
					{"id": "cert-rsa", "hosts": ["example.com", "*.example.com"], "status": "active", "issuer": "LetsEncrypt",
					 "signature": "SHA256WithRSA", "bundle_method": "ubiquitous", "zone_id": "zone-1",
					 "uploaded_on": "2026-09-01T08:00:00Z", "modified_on": "2026-09-01T08:00:00Z", "expires_on": "2026-12-01T08:00:00Z", "priority": 0},
					{"id": "cert-ecdsa", "hosts": [], "status": "active", "issuer": "LetsEncrypt",
					 "signature": "ECDSAWithSHA256", "expires_on": "2026-12-01T08:00:00.5Z"}
				 ]},
				{"id": "pack-2", "type": "universal", "hosts": ["example.org"], "status": "pending_validation", "certificates": []}
			],
			"result_info": {"page": 1, "per_page": 50, "total_pages": 1, "count": 2, "total_count": 2}}`,
		base + "custom_certificates": `{"success": true, "errors": [], "messages": [],
			"result": [{"id": "custom-1", "hosts": ["shop.example.com"], "issuer": "DigiCert", "signature": "SHA1WithRSA",
				"status": "expired", "bundle_method": "compatible", "zone_id": "zone-1", "uploaded_on": "2025-01-01T08:00:00Z",
				"modified_on": "2025-01-01T08:00:00Z", "expires_on": "2026-01-01T08:00:00Z", "priority": 1}],
			"result_info": {"page": 1, "per_page": 50, "total_pages": 1, "count": 1, "total_count": 1}}`,
		base + "origin_certificates": `{"success": true, "errors": [], "messages": [],
			"result": [{"id": "origin-1", "certificate": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
				"hostnames": ["origin.example.com"], "expires_on": "2041-09-01 08:00:00 +0000 UTC", "request_type": "origin-ecc",
				"requested_validity": 5475, "csr": "-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----"}],
			"result_info": {"page": 1, "per_page": 50, "count": 1, "total_count": 1}}`,
	}), &urls)

	certs, err := listCisCertificates(cisSslClient(t, u))
	require.NoError(t, err)
	require.Len(t, certs, 5)
	require.Len(t, urls, 3)
	for _, u := range urls {
		assert.Equal(t, "1", u.Query().Get("page"))
		assert.Equal(t, "50", u.Query().Get("per_page"))
	}

	rsa := cisCertificateArgs(testCisCRN, testCisZone, certs[0])
	assert.Equal(t, "ibm.cis.certificate/"+testCisCRN+"/"+testCisZone+"/edge/cert-rsa", rsa["__id"].Value)
	assert.Equal(t, "edge", rsa["kind"].Value)
	assert.Equal(t, "advanced", rsa["type"].Value)
	assert.Equal(t, "pack-1", rsa["packId"].Value)
	assert.Equal(t, "LetsEncrypt", rsa["issuer"].Value)
	assert.Equal(t, "SHA256WithRSA", rsa["signature"].Value)
	assert.Equal(t, "active", rsa["status"].Value)
	assert.Equal(t, time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC), *rsa["expiresOn"].Value.(*time.Time))

	ecdsa := cisCertificateArgs(testCisCRN, testCisZone, certs[1])
	assert.Equal(t, "ECDSAWithSHA256", ecdsa["signature"].Value)
	assert.Equal(t, []any{"example.com", "*.example.com"}, ecdsa["hosts"].Value, "a certificate without hosts takes its pack's")
	assert.NotNil(t, ecdsa["expiresOn"].Value, "fractional seconds parse")

	pending := cisCertificateArgs(testCisCRN, testCisZone, certs[2])
	assert.Equal(t, "pack-2", pending["id"].Value)
	assert.Equal(t, "pack-2", pending["packId"].Value)
	assert.Equal(t, "pending_validation", pending["status"].Value)
	assert.Equal(t, "", pending["issuer"].Value)
	assert.Nil(t, pending["expiresOn"].Value)

	custom := cisCertificateArgs(testCisCRN, testCisZone, certs[3])
	assert.Equal(t, "custom", custom["kind"].Value)
	assert.Equal(t, "", custom["type"].Value)
	assert.Equal(t, "", custom["packId"].Value)
	assert.Equal(t, "SHA1WithRSA", custom["signature"].Value)
	assert.Equal(t, "expired", custom["status"].Value)
	assert.Equal(t, "", certs[3].PEM)

	origin := cisCertificateArgs(testCisCRN, testCisZone, certs[4])
	assert.Equal(t, "origin", origin["kind"].Value)
	assert.Equal(t, "origin-ecc", origin["type"].Value)
	assert.Equal(t, []any{"origin.example.com"}, origin["hosts"].Value)
	assert.Equal(t, time.Date(2041, 9, 1, 8, 0, 0, 0, time.UTC), (*origin["expiresOn"].Value.(*time.Time)).UTC())
	assert.Contains(t, certs[4].PEM, "BEGIN CERTIFICATE")
}

func TestListCisCertificatesPages(t *testing.T) {
	// Synthetic: 51 custom certificates over two pages; no target showed this.
	base := "/v1/" + testCisCRN + "/zones/" + testCisZone + "/"
	emptyList := `{"success": true, "errors": [], "messages": [], "result": [], "result_info": {"page": 1, "per_page": 50, "count": 0, "total_count": 0}}`
	cert := func(i int) string {
		return `{"id": "c` + strconv.Itoa(i) + `", "hosts": ["example.com"], "status": "active"}`
	}
	var pages []string
	u := cisServer(t, func(r *http.Request) (int, string) {
		switch r.URL.Path {
		case base + "ssl/certificate_packs", base + "origin_certificates":
			return http.StatusOK, emptyList
		case base + "custom_certificates":
		default:
			t.Errorf("unexpected request %s", r.URL)
			return http.StatusNotFound, emptyList
		}
		page := r.URL.Query().Get("page")
		pages = append(pages, page)
		from, n := 0, 50
		if page == "2" {
			from, n = 50, 1
		}
		list := ""
		for i := from; i < from+n; i++ {
			if list != "" {
				list += ","
			}
			list += cert(i)
		}
		return http.StatusOK, `{"success": true, "errors": [], "messages": [], "result": [` + list + `],
			"result_info": {"page": ` + page + `, "per_page": 50, "count": ` + strconv.Itoa(n) + `, "total_count": 51}}`
	}, nil)

	certs, err := listCisCertificates(cisSslClient(t, u))
	require.NoError(t, err)
	assert.Len(t, certs, 51)
	assert.Equal(t, []string{"1", "2"}, pages)
	assert.Equal(t, "c50", certs[50].ID)
}

func TestListCisCertificatesEscapesCrn(t *testing.T) {
	// Synthetic: the CRN carries "/" and ":"; it must reach the API as one
	// escaped path segment, as the SDK sends it.
	var raw []string
	emptyList := `{"success": true, "errors": [], "messages": [], "result": [], "result_info": {"page": 1, "per_page": 50, "count": 0, "total_count": 0}}`
	u := cisServer(t, func(r *http.Request) (int, string) {
		raw = append(raw, r.URL.EscapedPath())
		return http.StatusOK, emptyList
	}, nil)
	_, err := listCisCertificates(cisSslClient(t, u))
	require.NoError(t, err)
	require.Len(t, raw, 3)
	assert.Equal(t, "/v1/"+url.PathEscape(testCisCRN)+"/zones/"+testCisZone+"/ssl/certificate_packs", raw[0])
}

func TestListCisOriginPullCertificates(t *testing.T) {
	// Synthetic: one uploaded zone-wide origin pull certificate, shaped after
	// the SDK's CertificatePack model; no target showed this.
	base := "/v1/" + testCisCRN + "/zones/" + testCisZone + "/"
	var urls []*url.URL
	u := cisServer(t, byPath(t, map[string]string{
		base + "origin_tls_client_auth": `{"success": true, "errors": [], "messages": [],
			"result": [{"id": "aop-1", "certificate": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
				"issuer": "Example CA", "signature": "ECDSAWithSHA384", "status": "active",
				"expires_on": "2027-06-01T00:00:00Z", "uploaded_on": "2026-06-01T00:00:00Z"}]}`,
	}), &urls)

	certs, err := listCisOriginPullCertificates(cisSslClient(t, u))
	require.NoError(t, err)
	require.Len(t, certs, 1)
	require.Len(t, urls, 1)
	assert.Empty(t, urls[0].RawQuery, "the listing is not paged")

	args := cisCertificateArgs(testCisCRN, testCisZone, certs[0])
	assert.Equal(t, "ibm.cis.certificate/"+testCisCRN+"/"+testCisZone+"/originPull/aop-1", args["__id"].Value)
	assert.Equal(t, "originPull", args["kind"].Value)
	assert.Equal(t, "Example CA", args["issuer"].Value)
	assert.Equal(t, "ECDSAWithSHA384", args["signature"].Value)
	assert.Equal(t, "active", args["status"].Value)
	assert.Equal(t, time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC), *args["expiresOn"].Value.(*time.Time))
	assert.Contains(t, certs[0].PEM, "BEGIN CERTIFICATE")
}

func TestListCisOriginPullCertificatesRefused(t *testing.T) {
	// Synthetic: the listing is refused; the refusal is an error, not an empty list.
	u := cisServer(t, refuseAll, nil)
	_, err := listCisOriginPullCertificates(cisSslClient(t, u))
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
}

func TestCisTimeData(t *testing.T) {
	// Synthetic: the formats the certificate APIs use; no target showed this.
	assert.Equal(t, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), *cisTimeData("2026-01-02T03:04:05Z").Value.(*time.Time))
	assert.NotNil(t, cisTimeData("2014-01-01T05:20:00.12345Z").Value)
	assert.Equal(t, time.Date(2041, 9, 1, 8, 0, 0, 120000000, time.UTC), (*cisTimeData("2041-09-01 08:00:00.12 +0000 UTC").Value.(*time.Time)).UTC())
	assert.Nil(t, cisTimeData("").Value)
	assert.Nil(t, cisTimeData("next year").Value)
}
