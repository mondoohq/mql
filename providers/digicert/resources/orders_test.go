// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Documented, not measured: the account these resources were verified on has
// no orders. The bodies below are the examples of DigiCert's Services API
// reference (list orders and order info, read 2026-12-24), shortened to the
// keys the provider reads and their neighbours.

func TestOrderRecordsFromTheList(t *testing.T) {
	const payload = `[
	  {
	    "id": 123456,
	    "certificate": {"id": 104, "common_name": "example.com", "dns_names": ["example2.com", "example3.com"], "signature_hash": "sha256"},
	    "status": "pending",
	    "is_renewed": false,
	    "date_created": "2018-10-16T17:29:56+00:00",
	    "organization": {"id": 112233, "name": "Epigyne Unwieldiness llc"},
	    "validity_years": 1,
	    "disable_renewal_notifications": false,
	    "container": {"id": 14, "name": "DigiCert Inc."},
	    "product": {"name_id": "ssl_plus", "name": "Standard SSL", "type": "ssl_certificate"},
	    "has_duplicates": false,
	    "product_name_id": "ssl_plus"
	  },
	  {
	    "id": 123457,
	    "certificate": {"id": 105, "common_name": "example.org", "dns_names": ["sub.example.org"], "valid_till": "2020-04-30", "days_remaining": 289, "signature_hash": "sha256"},
	    "status": "issued",
	    "is_renewed": false,
	    "date_created": "2019-04-30T18:02:50+00:00",
	    "organization": [],
	    "validity_years": 1,
	    "container": {"id": 14, "name": "CertCentral"},
	    "product": {"name_id": "ssl_dv_geotrust", "name": "GeoTrust Standard DV", "type": "dv_ssl_certificate"},
	    "has_duplicates": false,
	    "product_name_id": "ssl_dv_geotrust"
	  }
	]`
	var recs []orderRecord
	require.NoError(t, json.Unmarshal([]byte(payload), &recs))
	require.Len(t, recs, 2)

	pending := recs[0]
	assert.Equal(t, int64(123456), pending.ID)
	assert.Equal(t, "pending", pending.Status)
	assert.False(t, pending.IsRenewed)
	assert.Equal(t, int64(112233), pending.Organization.ID)
	assert.Equal(t, looseInt(1), pending.ValidityYears)
	assert.Equal(t, "ssl_plus", pending.Product.NameID)
	assert.Equal(t, "Standard SSL", pending.Product.Name)
	assert.Equal(t, "ssl_certificate", pending.Product.Type)
	assert.Equal(t, int64(104), pending.Certificate.ID)
	assert.Equal(t, "example.com", pending.Certificate.CommonName)
	assert.Equal(t, []string{"example2.com", "example3.com"}, pending.Certificate.DNSNames)
	assert.Equal(t, "sha256", pending.Certificate.SignatureHash)
	assert.Nil(t, pending.Certificate.ValidTill.Time(), "a pending order has no end of validity")
	require.NotNil(t, pending.DateCreated.Time())
	assert.True(t, pending.DateCreated.Time().Equal(time.Date(2018, 10, 16, 17, 29, 56, 0, time.UTC)))
	assert.True(t, pending.hasCertificate())

	issued := recs[1]
	// The list writes "no organization" as an empty array.
	assert.Equal(t, int64(0), issued.Organization.ID)
	require.NotNil(t, issued.Certificate.ValidTill.Time())
	assert.True(t, issued.Certificate.ValidTill.Time().Equal(time.Date(2020, 4, 30, 0, 0, 0, 0, time.UTC)))
}

func TestOrderRecordWithoutCertificate(t *testing.T) {
	// Synthetic: an order that names no certificate; no target showed this.
	for _, in := range []string{`{"id": 1}`, `{"id": 1, "certificate": {}}`, `{"id": 1, "certificate": {"id": 0, "common_name": ""}}`} {
		var rec orderRecord
		require.NoError(t, json.Unmarshal([]byte(in), &rec), in)
		assert.False(t, rec.hasCertificate(), in)
	}
	var rec orderRecord
	require.NoError(t, json.Unmarshal([]byte(`{"id": 1, "certificate": {"common_name": "example.com"}}`), &rec))
	assert.True(t, rec.hasCertificate())
}

func TestOrderDetail(t *testing.T) {
	// The reference's "Basic OV" example of an issued order.
	const payload = `{
	  "id": 123456789,
	  "certificate": {
	    "id": 234567890,
	    "thumbprint": "AB0123456789C0D1EF234AB56C7890DE12ABC3DE",
	    "serial_number": "123a56bc78d9e0a1234b567c89d01e23",
	    "common_name": "example.com",
	    "dns_names": ["example.com"],
	    "date_created": "2022-03-15T17:09:16+00:00",
	    "date_issued": "2022-03-15T19:09:17+00:00",
	    "valid_from": "2022-03-14",
	    "valid_till": "2023-03-15",
	    "days_remaining": 365,
	    "organization": {"id": 123456},
	    "organization_units": ["Not Fake Company Inc."],
	    "signature_hash": "sha256",
	    "key_size": 4096,
	    "ca_cert": {"id": "33621C1BDD0C9357", "name": "DigiCert TLS RSA SHA256 2020 CA1"},
	    "user_id": 123456,
	    "receipt_id": "1234567",
	    "purchased_dns_names": "1"
	  },
	  "status": "issued",
	  "validity_years": 1,
	  "order_valid_from": "2022-03-15",
	  "order_valid_till": "2023-03-15",
	  "auto_renew": 0,
	  "auto_reissue": 0,
	  "product": {"name_id": "ssl_basic", "name": "Basic OV", "type": "ssl_certificate", "validation_type": "ov", "validation_name": "OV", "csr_required": true},
	  "user": {"id": 1234567, "first_name": "Jane", "last_name": "Doe", "email": "jane.doe@example.com"},
	  "payment_method": "balance",
	  "dcv_method": "email",
	  "is_multi_year_plan": "1"
	}`
	var d orderDetail
	require.NoError(t, json.Unmarshal([]byte(payload), &d))
	assert.Equal(t, "AB0123456789C0D1EF234AB56C7890DE12ABC3DE", d.Certificate.Thumbprint)
	assert.Equal(t, "123a56bc78d9e0a1234b567c89d01e23", d.Certificate.SerialNumber)
	assert.Equal(t, looseInt(4096), d.Certificate.KeySize)
	assert.Equal(t, "DigiCert TLS RSA SHA256 2020 CA1", d.Certificate.CACert.Name)
	assert.Equal(t, []string{"Not Fake Company Inc."}, d.Certificate.OrganizationUnits)
	require.NotNil(t, d.Certificate.DateIssued.Time())
	assert.True(t, d.Certificate.DateIssued.Time().Equal(time.Date(2022, 3, 15, 19, 9, 17, 0, time.UTC)))
	require.NotNil(t, d.Certificate.ValidFrom.Time())
	assert.True(t, d.Certificate.ValidFrom.Time().Equal(time.Date(2022, 3, 14, 0, 0, 0, 0, time.UTC)))
	assert.Equal(t, "ov", d.Product.ValidationType)
	assert.Equal(t, int64(1234567), d.User.ID)
	assert.False(t, bool(d.AutoRenew))
	assert.Equal(t, "email", d.DCVMethod)
	require.NotNil(t, d.OrderValidTill.Time())
	assert.True(t, d.OrderValidTill.Time().Equal(time.Date(2023, 3, 15, 0, 0, 0, 0, time.UTC)))
}

func TestOrderDetailNotYetIssued(t *testing.T) {
	// The reference's "needs_approval" example has no issue date, validity,
	// thumbprint or serial number.
	const payload = `{"id": 1, "certificate": {"common_name": "example.com", "key_size": 2048, "ca_cert": {"id": "1", "name": "DigiCert SHA2 Secure Server CA"}}, "status": "needs_approval", "auto_renew": 1}`
	var d orderDetail
	require.NoError(t, json.Unmarshal([]byte(payload), &d))
	assert.Empty(t, d.Certificate.Thumbprint)
	assert.Empty(t, d.Certificate.SerialNumber)
	assert.Nil(t, d.Certificate.DateIssued.Time())
	assert.Nil(t, d.Certificate.ValidFrom.Time())
	assert.Nil(t, d.OrderValidTill.Time())
	assert.True(t, bool(d.AutoRenew))
	assert.Equal(t, int64(0), d.User.ID)
}

func TestLooseValues(t *testing.T) {
	// Synthetic: every spelling the reference's examples use for a number
	// or a flag, and values that are neither.
	ints := map[string]looseInt{`1`: 1, `"1"`: 1, `4096`: 4096, `"0"`: 0, `null`: 0, `""`: 0, `"many"`: 0, `1.5`: 0}
	for in, want := range ints {
		var got looseInt
		require.NoError(t, json.Unmarshal([]byte(in), &got), in)
		assert.Equal(t, want, got, in)
	}
	bools := map[string]looseBool{`1`: true, `"1"`: true, `true`: true, `0`: false, `"0"`: false, `false`: false, `null`: false, `"yes"`: false}
	for in, want := range bools {
		var got looseBool
		require.NoError(t, json.Unmarshal([]byte(in), &got), in)
		assert.Equal(t, want, got, in)
	}
	refs := map[string]int64{`{"id": 7, "name": "x"}`: 7, `[]`: 0, `null`: 0, `{}`: 0, `""`: 0}
	for in, want := range refs {
		var got idRef
		require.NoError(t, json.Unmarshal([]byte(in), &got), in)
		assert.Equal(t, want, got.ID, in)
	}
}
