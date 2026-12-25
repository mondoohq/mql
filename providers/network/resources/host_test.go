// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/network/connection"
	"go.mondoo.com/mql/providers/network/resources/dnsshake"
)

// Synthetic: the shapes a PTR lookup comes back in.
func TestPtrAnswer(t *testing.T) {
	const address = "203.0.113.7"

	ptr, err := ptrAnswer(address, map[string]dnsshake.DnsRecord{
		"PTR": {Type: "PTR", RCode: "NOERROR", RData: []string{"www.example.com."}},
	})
	require.NoError(t, err)
	require.NotNil(t, ptr)
	assert.Equal(t, []string{"www.example.com."}, ptr.RData)

	for name, records := range map[string]map[string]dnsshake.DnsRecord{
		"no such name":              {"PTR": {Type: "PTR", RCode: "NXDOMAIN"}},
		"the name has no PTR":       {},
		"a CNAME that leads astray": {"CNAME": {Type: "CNAME", RCode: "NOERROR", RData: []string{"7.0-24.example.com."}}},
	} {
		ptr, err := ptrAnswer(address, records)
		assert.NoError(t, err, name)
		assert.Nil(t, ptr, name)
	}

	for name, rec := range map[string]dnsshake.DnsRecord{
		"timeout":  {Type: "PTR", Error: errors.New("i/o timeout")},
		"servfail": {Type: "PTR", RCode: "SERVFAIL"},
		"refused":  {Type: "PTR", RCode: "REFUSED"},
	} {
		ptr, err := ptrAnswer(address, map[string]dnsshake.DnsRecord{"PTR": rec})
		assert.ErrorIs(t, err, llx.ErrTargetUnavailable, name)
		assert.Nil(t, ptr, name)
	}
}

func TestHostReverseRecordsOfANameIsNull(t *testing.T) {
	conn := connection.NewHostConnection(1, &inventory.Asset{}, &inventory.Config{Host: "www.example.com"})
	h := &mqlNetworkHost{MqlRuntime: &plugin.Runtime{Connection: conn}}
	res, err := h.reverseRecords()
	require.NoError(t, err)
	assert.Nil(t, res)
	assert.True(t, h.ReverseRecords.IsNull())
}
