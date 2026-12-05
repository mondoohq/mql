// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	wafclient "github.com/alibabacloud-go/waf-openapi-20211001/v7/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestWafDomainListenDecode decodes the Listen block of DescribeDomainDetail
// through the SDK's JSON tags and reads the custom cipher list the way
// customCiphers does.
func TestWafDomainListenDecode(t *testing.T) {
	// Synthetic: shape from the DescribeDomainDetail API reference; no live
	// WAF instance was available.
	var body wafclient.DescribeDomainDetailResponseBody
	require.NoError(t, json.Unmarshal([]byte(`{"Domain":"www.example.com","Listen":{"HttpsPorts":[443],
		"TLSVersion":"tlsv1.2","EnableTLSv3":false,"CipherSuite":99,
		"CustomCiphers":["ECDHE-ECDSA-AES128-GCM-SHA256","ECDHE-RSA-AES256-GCM-SHA384"]}}`), &body))
	require.NotNil(t, body.Listen)
	assert.Equal(t, []any{"ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES256-GCM-SHA384"},
		wafCustomCiphers(body.Listen.CustomCiphers))
}

func TestWafCustomCiphers(t *testing.T) {
	// Synthetic: nil and blank entries are dropped, the rest trimmed.
	in := []*string{nil, new(""), new(" ECDHE-RSA-AES128-GCM-SHA256 "), new("  ")}
	assert.Equal(t, []any{"ECDHE-RSA-AES128-GCM-SHA256"}, wafCustomCiphers(in))
	assert.Equal(t, []any{}, wafCustomCiphers(nil))
}
