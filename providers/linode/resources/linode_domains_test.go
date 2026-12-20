// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDomains(t *testing.T) {
	r, _ := testRoot(t, apiRoutes{
		// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-domains
		"/domains": page(`{"axfr_ips":[],"description":null,"domain":"example.org","expire_sec":300,"group":null,"id":1234,"master_ips":[],"refresh_sec":300,"retry_sec":300,"soa_email":"admin@example.org","status":"active","tags":["example tag"],"ttl_sec":300,"type":"master"}`),
		// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-domain-records
		"/domains/1234/records": page(
			`{"created":"2018-01-01T00:01:01","id":123456,"name":"test","port":80,"priority":50,"protocol":null,"service":null,"tag":null,"target":"192.0.2.0","ttl_sec":604800,"type":"A","updated":"2018-01-01T00:01:01","weight":50}`,
			`{"id":123457,"name":"","port":0,"priority":0,"protocol":null,"service":null,"tag":"issue","target":"letsencrypt.org","ttl_sec":0,"type":"CAA","weight":0}`,
		),
	})
	list := r.GetDomains()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 1)
	d := list.Data[0].(*mqlLinodeDomain)
	assert.Equal(t, "example.org", d.Domain.Data)
	assert.Equal(t, "master", d.Type.Data)
	assert.Equal(t, "admin@example.org", d.SoaEmail.Data)
	assert.Empty(t, d.AxfrIps.Data)
	assert.Equal(t, int64(300), d.TtlSeconds.Data)

	recs := d.GetRecords()
	require.NoError(t, recs.Error)
	require.Len(t, recs.Data, 2)
	a := recs.Data[0].(*mqlLinodeDomainRecord)
	assert.Equal(t, "A", a.Type.Data)
	assert.Equal(t, "192.0.2.0", a.Target.Data)
	assert.True(t, a.Tag.IsNull())
	rid, err := a.id()
	require.NoError(t, err)
	assert.Equal(t, "linode.domain/1234/record/123456", rid)
	assert.Equal(t, a.MqlID(), rid, "id() matches the cache id the record was created with")
	caa := recs.Data[1].(*mqlLinodeDomainRecord)
	assert.Equal(t, "issue", caa.Tag.Data)
	assert.True(t, caa.CreatedAt.IsNull())
}
