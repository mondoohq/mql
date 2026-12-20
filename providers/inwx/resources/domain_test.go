// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/inwx/connection"
)

// Synthetic: shaped after the domain.list output table of
// https://account.inwx.de/en/help/apidoc/f/ch02s09.html (2.9.12), with the
// WHOIS-PROTECTION extData key of https://account.inwx.de/en/help/apidoc/f/ch03.html;
// no target showed this. The authCode and contact details are in the payload
// to prove they are not read.
const domainListFixture = `{
	"count": 3,
	"domain": [
		{
			"roId": 1234567,
			"domain": "example.com",
			"domain-ace": "example.com",
			"period": "1Y",
			"crDate": "2019-03-04T17:12:45Z",
			"exDate": "2027-03-04T17:12:45Z",
			"upDate": "2026-01-10T09:00:00Z",
			"reDate": "2027-03-04T17:12:45Z",
			"transferLock": true,
			"status": "OK",
			"authCode": "SECRET-AUTH-CODE",
			"renewalMode": "AUTORENEW",
			"transferMode": "DEFAULT",
			"registrant": 4711,
			"admin": 4711,
			"tech": 4712,
			"billing": 4712,
			"ns": ["ns.inwx.de", "ns2.inwx.de", "ns3.inwx.eu"],
			"noDelegation": false,
			"contact": {"registrant": {"name": "Ada Lovelace", "email": "dev@example.com"}},
			"extData": {"WHOIS-PROTECTION": true},
			"verificationStatus": "VERIFIED"
		},
		{
			"roId": 1234568,
			"domain": "müller.de",
			"domain-ace": "xn--mller-kva.de",
			"exDate": "2026-12-31",
			"transferLock": 0,
			"status": "OK",
			"renewalMode": "AUTOEXPIRE",
			"transferMode": "AUTOAPPROVE",
			"ns": ["ns1.example.net"],
			"noDelegation": 1,
			"extData": {"WHOIS-PROTECTION": "0"}
		},
		{
			"roId": 1234569,
			"domain": "example.org",
			"extData": []
		}
	]
}`

func decodeDomains(t *testing.T) []domainRecord {
	t.Helper()
	f := &fakeCaller{answers: map[string][]string{"domain.list": {domainListFixture}}}
	list, err := listDomains(context.Background(), f)
	require.NoError(t, err)
	require.Len(t, list, 3)
	return list
}

func TestDomainRecordDecode(t *testing.T) {
	list := decodeDomains(t)

	d := list[0]
	assert.Equal(t, connection.Int(1234567), d.RoID)
	assert.Equal(t, connection.String("example.com"), d.Domain)
	assert.Equal(t, connection.String("1Y"), d.Period)
	assert.Equal(t, connection.String("OK"), d.Status)
	assert.Equal(t, true, *d.TransferLock.Ptr())
	assert.Equal(t, connection.String("DEFAULT"), d.TransferMode)
	assert.Equal(t, int64(4711), *intPtr(d.Registrant))
	assert.Equal(t, int64(4712), *intPtr(d.Tech))
	assert.Equal(t, []connection.String{"ns.inwx.de", "ns2.inwx.de", "ns3.inwx.eu"}, d.NS)
	assert.Equal(t, connection.String("VERIFIED"), d.VerificationStatus)
	exp := connection.ParseTime(string(d.ExDate))
	require.NotNil(t, exp)
	assert.True(t, time.Date(2027, 3, 4, 17, 12, 45, 0, time.UTC).Equal(*exp))

	// The authCode and contact details have no field to land in.
	raw, err := json.Marshal(d)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "SECRET-AUTH-CODE")
	assert.NotContains(t, string(raw), "dev@example.com")

	d = list[1]
	assert.Equal(t, connection.String("xn--mller-kva.de"), d.DomainAce)
	assert.Equal(t, false, *d.TransferLock.Ptr())
	assert.Nil(t, connection.ParseTime(string(d.CrDate)), "absent date is null, not year 1")

	d = list[2]
	assert.Nil(t, d.TransferLock.Ptr(), "absent transferLock is null")
	assert.Nil(t, d.Registrant)
}

func TestDomainDerivedValues(t *testing.T) {
	list := decodeDomains(t)

	assert.Equal(t, true, *list[0].whoisProtection())
	assert.Equal(t, false, *list[1].whoisProtection(), `"0" is off`)
	assert.Nil(t, list[2].whoisProtection(), "extData sent as [] carries no setting")

	assert.Equal(t, true, *list[0].delegated())
	assert.Equal(t, false, *list[1].delegated(), "noDelegation 1 is not delegated")
	assert.Nil(t, list[2].delegated())

	assert.Equal(t, true, *list[0].autoRenew())
	assert.Equal(t, false, *list[1].autoRenew(), "AUTOEXPIRE does not renew")
	assert.Nil(t, list[2].autoRenew())
	assert.Equal(t, false, *(&domainRecord{RenewalMode: "AUTODELETE"}).autoRenew())
}

func TestUsesInwxDNS(t *testing.T) {
	assert.True(t, usesInwxDNS([]string{"ns.inwx.de", "ns2.inwx.de", "ns3.inwx.eu"}))
	assert.True(t, usesInwxDNS([]string{"NS4.INWX.COM.", "ns5.inwx.net"}))
	assert.False(t, usesInwxDNS([]string{"ns.inwx.de", "ns1.example.net"}), "one foreign server is not INWX DNS")
	assert.False(t, usesInwxDNS(nil))
	// Synthetic: look-alike hosts must not match.
	assert.False(t, usesInwxDNS([]string{"ns.notinwx.de"}))
	assert.False(t, usesInwxDNS([]string{"inwx.de.example.com"}))
}

func TestFindDomain(t *testing.T) {
	a := &mqlInwxDomain{Name: plugin.TValue[string]{Data: "example.com"}, AceName: plugin.TValue[string]{Data: "example.com"}}
	b := &mqlInwxDomain{Name: plugin.TValue[string]{Data: "müller.de"}, AceName: plugin.TValue[string]{Data: "xn--mller-kva.de"}}
	list := []any{a, b}
	assert.Same(t, a, findDomain(list, "Example.COM."))
	assert.Same(t, b, findDomain(list, "müller.de"))
	assert.Same(t, b, findDomain(list, "xn--mller-kva.de"))
	assert.Nil(t, findDomain(list, "example.net"))
}

func TestGetDNSSECInfo(t *testing.T) {
	// Synthetic: shaped after the dnssec.info output table of
	// https://account.inwx.de/en/help/apidoc/f/ch02s08.html (2.8.6); no target showed this.
	f := &fakeCaller{answers: map[string][]string{"dnssec.info": {`{"data": [
		{"domain": "Example.com", "keyCount": 2, "dnssecStatus": "MANUAL"},
		{"domain": "xn--mller-kva.de", "keyCount": "1", "dnssecStatus": "UPDATE"}
	]}`}}}
	info, err := getDNSSECInfo(context.Background(), f)
	require.NoError(t, err)
	require.Contains(t, info, "example.com")
	assert.Equal(t, connection.Int(2), info["example.com"].KeyCount)
	assert.Equal(t, connection.String("MANUAL"), info["example.com"].DNSSecStatus)
	assert.Equal(t, connection.Int(1), info["xn--mller-kva.de"].KeyCount)
	assert.Nil(t, f.calls[0].params, "one call for all domains, no domain filter")
}

func TestListDNSSECKeys(t *testing.T) {
	// Synthetic: shaped after the dnssec.listkeys output table of
	// https://account.inwx.de/en/help/apidoc/f/ch02s08.html (2.8.7); no target showed this.
	f := &fakeCaller{answers: map[string][]string{"dnssec.listkeys": {`{"dnskey": [
		{"ownerName": "example.com.", "id": 11, "domainId": 1234567, "keyTag": 2371, "flagId": 257, "algorithmId": 13, "publicKey": "mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==", "digestTypeId": 2, "digest": "D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A", "created": "2024-02-01T12:00:00Z", "status": "OK", "active": 1},
		{"ownerName": "other.com", "id": 12, "domainId": 7654321, "keyTag": 100, "flagId": 256, "algorithmId": 8, "digestTypeId": 2, "status": "DELETED", "active": 0},
		{"ownerName": "", "id": 13, "domainId": 1234567, "keyTag": 101, "flagId": 256, "algorithmId": 13, "status": "CREATE", "active": "1"}
	]}`}}}
	keys, err := listDNSSECKeys(context.Background(), f)
	require.NoError(t, err)
	require.Len(t, keys, 3)
	assert.Equal(t, 0, f.calls[0].params["pagelimit"], "pagelimit 0 is no limit")

	k := keys[0]
	assert.Equal(t, connection.Int(2371), k.KeyTag)
	assert.Equal(t, connection.Int(257), k.FlagID)
	assert.Equal(t, connection.Int(13), k.AlgorithmID)
	assert.Equal(t, connection.Int(2), k.DigestTypeID)
	assert.Equal(t, connection.String("OK"), k.Status)
	assert.Equal(t, true, *k.Active.Ptr())
	assert.Equal(t, false, *keys[1].Active.Ptr())

	mine := keysForDomain(keys, 1234567, "example.com", "example.com")
	require.Len(t, mine, 2, "matched by owner name with a trailing dot and by domain id")
	assert.Equal(t, connection.Int(11), mine[0].ID)
	assert.Equal(t, connection.Int(13), mine[1].ID)
	assert.Empty(t, keysForDomain(keys, 0, "example.net", ""))

	f = &fakeCaller{answers: map[string][]string{"dnssec.listkeys": {`{"dnskey": {}}`}}}
	keys, err = listDNSSECKeys(context.Background(), f)
	require.NoError(t, err)
	assert.Empty(t, keys)
}

func TestDNSSECCacheReadsInfoAndKeysIndependently(t *testing.T) {
	// Synthetic: dnssec.info refused while dnssec.listkeys answers; no target
	// showed this.
	f := &fakeCaller{
		answers: map[string][]string{"dnssec.listkeys": {`{"dnskey": [{"id": 7, "domain": "example.com", "keyTag": 12345, "flagId": 257, "algorithmId": 13, "digestTypeId": 2, "digest": "ab", "publicKey": "cd", "status": "OK", "active": 1}]}`}},
		errs:    map[string]error{"dnssec.info": &connection.RPCError{Method: "dnssec.info", Code: 2400, Msg: "Command failed"}},
	}
	var d dnssecCache
	ctx := context.Background()

	_, err := d.getInfo(ctx, f)
	require.Error(t, err)
	keys, err := d.getKeys(ctx, f)
	require.NoError(t, err, "a failed dnssec.info must not hide the key list")
	require.Len(t, keys, 1)

	// Each call runs once per scan, the failed one included.
	_, err = d.getInfo(ctx, f)
	require.Error(t, err)
	_, _ = d.getKeys(ctx, f)
	n := map[string]int{}
	for _, c := range f.calls {
		n[c.method]++
	}
	assert.Equal(t, map[string]int{"dnssec.info": 1, "dnssec.listkeys": 1}, n)
}
