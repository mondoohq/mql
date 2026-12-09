// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	slbclient "github.com/alibabacloud-go/slb-20140515/v4/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSlbServerCertificateArgs(t *testing.T) {
	// Synthetic: one DescribeServerCertificates record, shaped after the CLB
	// API reference; no target showed this.
	var body slbclient.DescribeServerCertificatesResponseBody
	require.NoError(t, json.Unmarshal([]byte(`{
		"ServerCertificates": {"ServerCertificate": [{
			"ServerCertificateId": "idkp-123-cn-test",
			"ServerCertificateName": "web",
			"CommonName": "www.example.com",
			"SubjectAlternativeNames": {"SubjectAlternativeName": ["www.example.com", "example.com"]},
			"Fingerprint": "68:08:1a",
			"CreateTimeStamp": 1504147745000,
			"ExpireTime": "2023-01-26T23:59:59Z",
			"IsAliCloudCertificate": 1,
			"AliCloudCertificateId": "775",
			"ResourceGroupId": "rg-1",
			"Tags": {"Tag": [{"TagKey": "env", "TagValue": "prod"}, {"TagKey": "", "TagValue": "x"}]}
		}]}
	}`), &body))
	c := body.ServerCertificates.ServerCertificate[0]
	args := slbServerCertificateArgs("cn-hangzhou", c)

	assert.Equal(t, "cn-hangzhou/idkp-123-cn-test", args["__id"].Value)
	assert.Equal(t, "idkp-123-cn-test", args["serverCertificateId"].Value)
	assert.Equal(t, "web", args["serverCertificateName"].Value)
	assert.Equal(t, "www.example.com", args["commonName"].Value)
	assert.Equal(t, []any{"www.example.com", "example.com"}, args["subjectAlternativeNames"].Value)
	assert.Equal(t, "68:08:1a", args["fingerprint"].Value)
	assert.Equal(t, time.UnixMilli(1504147745000).UTC(), *args["createTime"].Value.(*time.Time))
	// ExpireTimeStamp absent: the RFC 3339 string is the fallback
	assert.Equal(t, time.Date(2023, 1, 26, 23, 59, 59, 0, time.UTC), *args["expireTime"].Value.(*time.Time))
	assert.Equal(t, true, args["fromCertificateManagement"].Value)
	assert.Equal(t, "rg-1", args["resourceGroupId"].Value)
	assert.Equal(t, map[string]any{"env": "prod"}, args["tags"].Value)
}

func TestSlbServerCertificateArgsUploaded(t *testing.T) {
	// Synthetic: a certificate uploaded to CLB directly reports
	// IsAliCloudCertificate 0 and no SAN list; no target showed this.
	var c slbclient.DescribeServerCertificatesResponseBodyServerCertificatesServerCertificate
	require.NoError(t, json.Unmarshal([]byte(`{"ServerCertificateId":"abc","IsAliCloudCertificate":0}`), &c))
	args := slbServerCertificateArgs("cn-hangzhou", &c)
	assert.Equal(t, false, args["fromCertificateManagement"].Value)
	assert.Equal(t, []any{}, args["subjectAlternativeNames"].Value)
	assert.Nil(t, args["expireTime"].Value)
	assert.Nil(t, args["createTime"].Value)
	assert.Equal(t, map[string]any{}, args["tags"].Value)
}

func TestSlbCaCertificateArgs(t *testing.T) {
	// Synthetic: one DescribeCACertificates record, shaped after the CLB API
	// reference; no target showed this.
	var c slbclient.DescribeCACertificatesResponseBodyCACertificatesCACertificate
	require.NoError(t, json.Unmarshal([]byte(`{
		"CACertificateId": "139a00604ad-cn-east-hangzhou-01",
		"CACertificateName": "client-ca",
		"CommonName": "Example Root",
		"Fingerprint": "aa:bb",
		"ExpireTimeStamp": 1700000000000,
		"Tags": {"Tag": [{"TagKey": "team", "TagValue": "sec"}]}
	}`), &c))
	args := slbCaCertificateArgs("cn-hangzhou", &c)
	assert.Equal(t, "cn-hangzhou/139a00604ad-cn-east-hangzhou-01", args["__id"].Value)
	assert.Equal(t, "client-ca", args["caCertificateName"].Value)
	assert.Equal(t, "Example Root", args["commonName"].Value)
	assert.Equal(t, time.UnixMilli(1700000000000).UTC(), *args["expireTime"].Value.(*time.Time))
	assert.Nil(t, args["resourceGroupId"].Value)
	assert.Equal(t, map[string]any{"team": "sec"}, args["tags"].Value)
}

func TestMatchesSlbCertificate(t *testing.T) {
	assert.True(t, matchesSlbCertificate("cn-hangzhou", "c1", "cn-hangzhou", "c1"))
	// a listener whose region is unknown matches on the id alone
	assert.True(t, matchesSlbCertificate("cn-hangzhou", "c1", "", "c1"))
	assert.False(t, matchesSlbCertificate("cn-beijing", "c1", "cn-hangzhou", "c1"))
	assert.False(t, matchesSlbCertificate("cn-hangzhou", "c2", "cn-hangzhou", "c1"))
	assert.False(t, matchesSlbCertificate("cn-hangzhou", "", "cn-hangzhou", ""))
}
