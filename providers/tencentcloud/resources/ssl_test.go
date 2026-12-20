// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	ssl "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/ssl/v20191205"
)

func TestFetchSslCertificates(t *testing.T) {
	// Synthetic: Certificates shape from the SDK model ssl/v20191205.Certificates
	// (tencentcloud-sdk-go v1.3.206), which mirrors the DescribeCertificates
	// answer: an uploaded wildcard certificate about to expire, and an
	// expired one.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeCertificates", action)
		_, asksForKey := params["CertificatePrivateKey"]
		assert.False(t, asksForKey)
		return `{"TotalCount":2,"Certificates":[
			{"CertificateId":"9Bpk7XOu","Alias":"web","CertificateType":"SVR","Domain":"*.example.com","SubjectAltName":["*.example.com","example.com"],
			 "Status":1,"From":"upload","CertBeginTime":"2024-01-01 08:00:00","CertEndTime":"2025-01-01 07:59:59","IsExpiring":true,"IsWildcard":true,
			 "EncryptAlgorithm":"RSA 2048","AutoRenewFlag":0,"ProjectId":"0","InsertTime":"2024-01-02 00:00:00","Tags":[{"TagKey":"team","TagValue":"web"}]},
			{"CertificateId":"old","CertificateType":"SVR","Domain":"old.example.com","Status":3,"CertEndTime":"2023-01-01 00:00:00"}],
			"RequestId":"r"}`
	})
	c, err := ssl.NewClient(common.NewCredential("AKIDtest", "test"), "ap-guangzhou", api.profile())
	require.NoError(t, err)
	certs, err := fetchSslCertificates(c)
	require.NoError(t, err)
	require.Len(t, certs, 2)

	web := sslCertificateArgs(certs[0])
	assert.Equal(t, "issued", web["status"].Value)
	assert.Equal(t, []any{"*.example.com", "example.com"}, web["subjectAltNames"].Value)
	assert.Equal(t, time.Date(2024, 12, 31, 23, 59, 59, 0, time.UTC), *web["notAfter"].Value.(*time.Time))
	assert.Equal(t, true, web["expiring"].Value)
	assert.Equal(t, false, web["autoRenewEnabled"].Value)
	assert.Equal(t, map[string]any{"team": "web"}, web["tags"].Value)

	old := sslCertificateArgs(certs[1])
	assert.Equal(t, "expired", old["status"].Value)
	assert.Equal(t, []any{}, old["subjectAltNames"].Value)
	// The expired certificate omits IsExpiring, IsWildcard and AutoRenewFlag:
	// absent flags read as null, not as a measured false.
	assert.Nil(t, old["expiring"].Value)
	assert.Nil(t, old["wildcard"].Value)
	assert.Nil(t, old["autoRenewEnabled"].Value)
}

func TestSslStatus(t *testing.T) {
	// Synthetic: the documented certificate status codes and an unknown one; no target showed this.
	ten, unknown := uint64(10), uint64(99)
	assert.Equal(t, "revoked", sslStatus(&ten))
	assert.Equal(t, "99", sslStatus(&unknown), "an undocumented code stays visible as its number")
	assert.Equal(t, "", sslStatus(nil))
}
