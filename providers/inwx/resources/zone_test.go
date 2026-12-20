// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/inwx/connection"
)

func TestListZones(t *testing.T) {
	// Synthetic: shaped after the nameserver.list output table of
	// https://account.inwx.de/en/help/apidoc/f/ch02s15.html (2.15.11); no target showed this.
	f := &fakeCaller{answers: map[string][]string{"nameserver.list": {`{"count": 2, "domains": [
		{"roId": 900001, "domain": "example.com", "type": "MASTER", "mail": "", "web": ""},
		{"roId": 900002, "domain": "example.org", "type": "SLAVE", "masterIp": "192.0.2.53"}
	]}`}}}
	zones, err := listZones(context.Background(), f)
	require.NoError(t, err)
	require.Len(t, zones, 2)
	assert.Equal(t, connection.Int(900001), zones[0].RoID)
	assert.Equal(t, connection.String("MASTER"), zones[0].Type)
	assert.Equal(t, connection.String(""), zones[0].MasterIP)
	assert.Equal(t, connection.String("192.0.2.53"), zones[1].MasterIP)
	assert.Equal(t, "nameserver.list", f.calls[0].method)
}

func TestFindZone(t *testing.T) {
	a := &mqlInwxDnsZone{Domain: plugin.TValue[string]{Data: "example.com"}}
	b := &mqlInwxDnsZone{Domain: plugin.TValue[string]{Data: "xn--mller-kva.de"}}
	list := []any{a, b}
	assert.Same(t, a, findZone(list, "EXAMPLE.com."))
	assert.Same(t, b, findZone(list, "müller.de", "xn--mller-kva.de"))
	assert.Nil(t, findZone(list, "example.net", ""))
}

// Synthetic: shaped after the nameserver.info output table of
// https://account.inwx.de/en/help/apidoc/f/ch02s15.html (2.15.10); no target showed this.
const nameserverInfoFixture = `{
	"roId": 900001,
	"domain": "example.com",
	"type": "MASTER",
	"count": 5,
	"record": [
		{"id": 1001, "name": "example.com", "type": "SOA", "content": "ns.inwx.de hostmaster.inwx.de 2026120101 10800 3600 604800 3600", "ttl": 86400, "prio": 0},
		{"id": "1002", "name": "example.com", "type": "A", "content": "192.0.2.1", "ttl": 3600, "prio": 0},
		{"id": 1003, "name": "example.com", "type": "MX", "content": "mail.example.com", "ttl": 3600, "prio": 10},
		{"id": 1004, "name": "www.example.com", "type": "URL", "content": "https://example.net", "ttl": 3600, "prio": 0, "urlRedirectType": "HEADER301", "urlAppend": false},
		{"id": 1005, "name": "example.com", "type": "TXT", "content": "v=spf1 -all", "ttl": 3600}
	]
}`

func TestGetZoneRecords(t *testing.T) {
	f := &fakeCaller{answers: map[string][]string{"nameserver.info": {nameserverInfoFixture}}}
	recs, err := getZoneRecords(context.Background(), f, 900001)
	require.NoError(t, err)
	require.Len(t, recs, 5)
	assert.Equal(t, int64(900001), f.calls[0].params["roId"])
	assert.Equal(t, connection.String("1001"), recs[0].ID, "a numeric id decodes as its string")
	assert.Equal(t, connection.String("1002"), recs[1].ID)
	assert.Equal(t, connection.String("192.0.2.1"), recs[1].Content)
	assert.Equal(t, int64(3600), *intPtr(recs[1].TTL))
	assert.Equal(t, int64(10), *intPtr(recs[2].Prio))
	assert.Equal(t, connection.String("HEADER301"), recs[3].URLRedirectType)

	f = &fakeCaller{answers: map[string][]string{"nameserver.info": {`{"roId": 900003, "domain": "empty.example", "count": 0}`}}}
	recs, err = getZoneRecords(context.Background(), f, 900003)
	require.NoError(t, err)
	assert.Empty(t, recs)
}

func TestRecordArgs(t *testing.T) {
	f := &fakeCaller{answers: map[string][]string{"nameserver.info": {nameserverInfoFixture}}}
	recs, err := getZoneRecords(context.Background(), f, 900001)
	require.NoError(t, err)

	a := recordArgs(900001, &recs[1])
	assert.Equal(t, "inwx.dnsZone.record/900001/1002", a["__id"].Value)
	assert.Equal(t, "A", a["type"].Value)
	assert.Equal(t, int64(3600), a["ttl"].Value)
	assert.Nil(t, a["priority"].Value, "an A record has no priority, the 0 INWX sends is not one")
	assert.Nil(t, a["urlRedirectType"].Value)
	assert.Nil(t, a["urlAppend"].Value)

	mx := recordArgs(900001, &recs[2])
	assert.Equal(t, int64(10), mx["priority"].Value)

	url := recordArgs(900001, &recs[3])
	assert.Equal(t, "HEADER301", url["urlRedirectType"].Value)
	assert.Equal(t, false, url["urlAppend"].Value)
	assert.Nil(t, url["priority"].Value)

	txt := recordArgs(900001, &recs[4])
	assert.Equal(t, "v=spf1 -all", txt["content"].Value)
	assert.Equal(t, int64(3600), txt["ttl"].Value)

	// Synthetic: an MX record without prio is null, not 0.
	noPrio := recordArgs(1, &nameserverRecord{ID: "x", Type: "MX"})
	assert.Nil(t, noPrio["priority"].Value)
	assert.Nil(t, noPrio["ttl"].Value)
	assert.Equal(t, llx.NilData, stringOrNull(""))
}
