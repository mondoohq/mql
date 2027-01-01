// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/namecheap/connection"
)

// Synthetic: the example response of
// https://www.namecheap.com/support/api/methods/domains/get-list/ as mirrored
// in namecheaptest/fixtures/domains_getList.xml of
// github.com/namecheap/go-namecheap-sdk, with the second domain's privacy and
// lock changed to cover the other values; no target showed this.
const domainsGetListFixture = `<?xml version="1.0" encoding="utf-8"?>
<ApiResponse Status="OK" xmlns="http://api.namecheap.com/xml.response">
	<Errors />
	<Warnings />
	<RequestedCommand>namecheap.domains.getlist</RequestedCommand>
	<CommandResponse Type="namecheap.domains.getList">
		<DomainGetListResult>
			<Domain ID="677625" Name="domain.com" User="user" Created="06/02/2021" Expires="06/02/2022" IsExpired="false" IsLocked="false" AutoRenew="true" WhoisGuard="ENABLED" IsPremium="false" IsOurDNS="false" />
			<Domain ID="677626" Name="domain2.net" User="user" Created="06/02/2021" Expires="06/02/2022" IsExpired="true" IsLocked="true" AutoRenew="false" WhoisGuard="NOTPRESENT" IsPremium="true" IsOurDNS="true" />
		</DomainGetListResult>
		<Paging>
			<TotalItems>2</TotalItems>
			<CurrentPage>1</CurrentPage>
			<PageSize>20</PageSize>
		</Paging>
	</CommandResponse>
	<Server>PHX01SBAPIEXT05</Server>
	<GMTTimeDifference>--4:00</GMTTimeDifference>
	<ExecutionTime>0.011</ExecutionTime>
</ApiResponse>`

func TestDomainListDecode(t *testing.T) {
	res, err := connection.Decode[domainListResponse]("namecheap.domains.getList", []byte(domainsGetListFixture))
	require.NoError(t, err)
	require.Len(t, res.Domains, 2)
	assert.Equal(t, paging{TotalItems: 2, CurrentPage: 1, PageSize: 20}, res.Paging)

	d := res.Domains[0]
	assert.Equal(t, "677625", d.ID)
	assert.Equal(t, "domain.com", d.Name)
	assert.Equal(t, "user", d.User)
	assert.Equal(t, "ENABLED", d.WhoisGuard)
	require.NotNil(t, parseBool(d.AutoRenew))
	assert.True(t, *parseBool(d.AutoRenew))
	assert.False(t, *parseBool(d.IsLocked))
	assert.False(t, *parseBool(d.IsOurDNS))
	assert.Equal(t, time.Date(2022, 6, 2, 0, 0, 0, 0, time.UTC), *parseDate(d.Expires))

	d2 := res.Domains[1]
	assert.True(t, *parseBool(d2.IsExpired))
	assert.True(t, *parseBool(d2.IsLocked))
	assert.True(t, *parseBool(d2.IsPremium))
	assert.True(t, *parseBool(d2.IsOurDNS))
	assert.Equal(t, "NOTPRESENT", d2.WhoisGuard)
}

func TestIsPrivacyEnabled(t *testing.T) {
	assert.True(t, isPrivacyEnabled("ENABLED"))
	assert.True(t, isPrivacyEnabled("enabled"))
	assert.False(t, isPrivacyEnabled("DISABLED"))
	assert.False(t, isPrivacyEnabled("NOTPRESENT"))
	assert.False(t, isPrivacyEnabled(""))
}

func TestListDomainsWalksPages(t *testing.T) {
	// Synthetic: paging per the Page/PageSize/TotalItems description of
	// https://www.namecheap.com/support/api/methods/domains/get-list/; no
	// target showed this.
	const total = 130
	var pages []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		assert.Equal(t, "namecheap.domains.getList", q.Get("Command"))
		assert.Equal(t, "100", q.Get("PageSize"))
		pages = append(pages, q.Get("Page"))
		p, _ := strconv.Atoi(q.Get("Page"))
		var b strings.Builder
		for i := (p - 1) * 100; i < min(p*100, total); i++ {
			fmt.Fprintf(&b, `<Domain ID="%d" Name="d%d.com" User="user" Created="01/01/2020" Expires="01/01/2030" IsExpired="false" IsLocked="true" AutoRenew="true" WhoisGuard="ENABLED" IsPremium="false" IsOurDNS="true" />`, i, i)
		}
		fmt.Fprintf(w, `<ApiResponse Status="OK"><Errors/><CommandResponse Type="namecheap.domains.getList"><DomainGetListResult>%s</DomainGetListResult><Paging><TotalItems>%d</TotalItems><CurrentPage>%d</CurrentPage><PageSize>100</PageSize></Paging></CommandResponse></ApiResponse>`, b.String(), total, p)
	}))
	defer srv.Close()

	list, err := listDomains(context.Background(), testConn(t, srv))
	require.NoError(t, err)
	assert.Len(t, list, total)
	assert.Equal(t, []string{"1", "2"}, pages)
	assert.Equal(t, "d129.com", list[total-1].Name)
}

func TestSplitDomain(t *testing.T) {
	sld, tld, err := splitDomain("Example.COM.")
	require.NoError(t, err)
	assert.Equal(t, "example", sld)
	assert.Equal(t, "com", tld)

	sld, tld, err = splitDomain("example.co.uk")
	require.NoError(t, err)
	assert.Equal(t, "example", sld)
	assert.Equal(t, "co.uk", tld, "a second-level TLD stays whole")

	_, _, err = splitDomain("localhost")
	assert.Error(t, err)
	_, _, err = splitDomain(".com")
	assert.Error(t, err)
}

func TestNormalizeDomain(t *testing.T) {
	assert.Equal(t, "example.com", normalizeDomain(" Example.Com. "))
	assert.Equal(t, domainResourceID("EXAMPLE.com"), domainResourceID("example.com."))
}

// Synthetic: the example response of
// https://www.namecheap.com/support/api/methods/domains/get-info/ as mirrored
// in namecheaptest/fixtures/domains_getInfo.xml of
// github.com/namecheap/go-namecheap-sdk, with Status, a WhoisGuard expiry and
// an active PremiumDNS subscription added from the field table there; no
// target showed this.
const domainsGetInfoFixture = `<?xml version="1.0" encoding="utf-8"?>
<ApiResponse Status="OK" xmlns="http://api.namecheap.com/xml.response">
	<Errors />
	<Warnings />
	<RequestedCommand>namecheap.domains.getinfo</RequestedCommand>
	<CommandResponse Type="namecheap.domains.getInfo">
		<DomainGetInfoResult Status="Ok" ID="1706717" DomainName="example.com" OwnerName="user" IsOwner="true" IsPremium="false">
			<DomainDetails>
				<CreatedDate>11/26/2021</CreatedDate>
				<ExpiredDate>11/26/2027</ExpiredDate>
				<NumYears>0</NumYears>
			</DomainDetails>
			<LockDetails />
			<Whoisguard Enabled="True">
				<ID>53536</ID>
				<ExpiredDate>11/26/2027</ExpiredDate>
				<EmailDetails WhoisGuardEmail="abc@whoisguard.com" ForwardedTo="owner@example.org" LastAutoEmailChangeDate="" AutoEmailChangeFrequencyDays="3" />
			</Whoisguard>
			<PremiumDnsSubscription>
				<UseAutoRenew>true</UseAutoRenew>
				<SubscriptionId>42</SubscriptionId>
				<CreatedDate>2025-01-01T00:00:00</CreatedDate>
				<ExpirationDate>2027-01-01T00:00:00</ExpirationDate>
				<IsActive>true</IsActive>
			</PremiumDnsSubscription>
			<DnsDetails ProviderType="PremiumDNS" IsUsingOurDNS="true" HostCount="2" EmailType="No Email Service" DynamicDNSStatus="false" IsFailover="false">
				<Nameserver>pdns1.registrar-servers.com</Nameserver>
				<Nameserver>pdns2.registrar-servers.com</Nameserver>
			</DnsDetails>
			<Modificationrights All="true" />
		</DomainGetInfoResult>
	</CommandResponse>
	<Server>PHX01APIEXT12</Server>
	<GMTTimeDifference>--5:00</GMTTimeDifference>
	<ExecutionTime>0.013</ExecutionTime>
</ApiResponse>`

func TestDomainInfoDecode(t *testing.T) {
	res, err := connection.Decode[domainInfoResponse]("namecheap.domains.getInfo", []byte(domainsGetInfoFixture))
	require.NoError(t, err)
	info := res.Result
	assert.Equal(t, "Ok", info.Status)
	assert.Equal(t, "PremiumDNS", info.DNS.ProviderType)
	assert.Equal(t, "True", info.Whoisguard.Enabled)
	assert.Equal(t, time.Date(2027, 11, 26, 0, 0, 0, 0, time.UTC), *parseDate(info.Whoisguard.ExpiredDate))
	require.NotNil(t, parseBool(info.PremiumDNS.IsActive))
	assert.True(t, *parseBool(info.PremiumDNS.IsActive))
}

func TestDomainInfoDecodeWithoutPrivacy(t *testing.T) {
	// Synthetic: verbatim namecheaptest/fixtures/domains_getInfo.xml of
	// github.com/namecheap/go-namecheap-sdk (no Status attribute, WhoisGuard
	// not allotted, no PremiumDNS); no target showed this.
	body := `<ApiResponse Status="OK" xmlns="http://api.namecheap.com/xml.response"><Errors /><CommandResponse Type="namecheap.domains.getInfo"><DomainGetInfoResult ID="1706717" DomainName="horse-family.com.ua" OwnerName="NCStaffvladlenf" IsOwner="false" IsPremium="false"><DomainDetails><CreatedDate>11/26/2021</CreatedDate><NumYears>0</NumYears></DomainDetails><LockDetails /><Whoisguard Enabled="NotAlloted"><ID>0</ID></Whoisguard><PremiumDnsSubscription><UseAutoRenew>false</UseAutoRenew><SubscriptionId>-1</SubscriptionId><CreatedDate>0001-01-01T00:00:00</CreatedDate><ExpirationDate>0001-01-01T00:00:00</ExpirationDate><IsActive>false</IsActive></PremiumDnsSubscription><DnsDetails ProviderType="FreeDNS" IsUsingOurDNS="true" HostCount="0" EmailType="No Email Service" DynamicDNSStatus="false" IsFailover="false"><Nameserver>freedns1.registrar-servers.com</Nameserver></DnsDetails><Modificationrights /></DomainGetInfoResult></CommandResponse></ApiResponse>`
	res, err := connection.Decode[domainInfoResponse]("namecheap.domains.getInfo", []byte(body))
	require.NoError(t, err)
	assert.Equal(t, "", res.Result.Status, "absent Status attribute reads empty, which status() reports as null")
	assert.Nil(t, parseDate(res.Result.Whoisguard.ExpiredDate), "no privacy expiry is null, not year 1")
	assert.Equal(t, "FreeDNS", res.Result.DNS.ProviderType)
	assert.False(t, *parseBool(res.Result.PremiumDNS.IsActive))
}

// Synthetic: the example response of
// https://www.namecheap.com/support/api/methods/domains-dns/get-hosts/ as
// mirrored in namecheaptest/fixtures/domains_dns_getHosts.xml of
// github.com/namecheap/go-namecheap-sdk, with a TXT record without IsActive
// added; no target showed this.
const getHostsFixture = `<?xml version="1.0" encoding="utf-8"?>
<ApiResponse Status="OK" xmlns="http://api.namecheap.com/xml.response">
	<Errors />
	<Warnings />
	<RequestedCommand>namecheap.domains.dns.gethosts</RequestedCommand>
	<CommandResponse Type="namecheap.domains.dns.getHosts">
		<DomainDNSGetHostsResult Domain="domain.net" EmailType="MX" IsUsingOurDNS="true">
			<host HostId="877748" Name="host33" Type="MX" Address="addr.domain.com." MXPref="10" TTL="1800" AssociatedAppTitle="" FriendlyName="" IsActive="true" IsDDNSEnabled="false" />
			<host HostId="877749" Name="@" Type="CNAME" Address="anotherdomain.com" MXPref="10" TTL="1800" AssociatedAppTitle="" FriendlyName="" IsActive="true" IsDDNSEnabled="false" />
			<host HostId="877750" Name="@" Type="TXT" Address="v=spf1 include:spf.efwd.registrar-servers.com ~all" MXPref="10" TTL="1799" />
		</DomainDNSGetHostsResult>
	</CommandResponse>
	<Server>PHX01SBAPIEXT06</Server>
	<GMTTimeDifference>--4:00</GMTTimeDifference>
	<ExecutionTime>0.417</ExecutionTime>
</ApiResponse>`

func TestGetHosts(t *testing.T) {
	var sld, tld string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "namecheap.domains.dns.getHosts", r.URL.Query().Get("Command"))
		sld, tld = r.URL.Query().Get("SLD"), r.URL.Query().Get("TLD")
		_, _ = w.Write([]byte(getHostsFixture))
	}))
	defer srv.Close()

	h, err := getHosts(context.Background(), testConn(t, srv), "domain.net")
	require.NoError(t, err)
	assert.Equal(t, "domain", sld)
	assert.Equal(t, "net", tld)
	assert.Equal(t, "MX", h.EmailType)
	require.Len(t, h.Hosts, 3)

	mx, cname, txt := h.Hosts[0], h.Hosts[1], h.Hosts[2]
	assert.Equal(t, "877748", mx.HostID)
	assert.Equal(t, "addr.domain.com.", mx.Address)
	assert.Equal(t, int64(10), mxPrefData(mx).Value)
	assert.Equal(t, llx.NilData, mxPrefData(cname), "the API sends MXPref=10 on a CNAME; it is not an MX preference")
	assert.Equal(t, int64(1800), intData(cname.TTL).Value)
	assert.True(t, *parseBool(cname.IsActive))
	assert.Nil(t, parseBool(txt.IsActive), "absent IsActive is null")

	assert.Equal(t, "namecheap.domain.record/domain.net/877748", recordID("Domain.net", mx))
	assert.NotEqual(t, recordID("domain.net", hostEntry{Type: "A", Name: "@", Address: "192.0.2.1"}),
		recordID("domain.net", hostEntry{Type: "A", Name: "@", Address: "192.0.2.2"}),
		"records without a HostId still get distinct ids")
}

func TestGetRegistrarLock(t *testing.T) {
	// Synthetic: the example response of
	// https://www.namecheap.com/support/api/methods/domains/get-registrar-lock/
	// (namecheaptest/fixtures/domains_getRegistrarLock.xml of
	// github.com/namecheap/go-namecheap-sdk); no target showed this.
	srv := testServer(t, map[string]string{
		"namecheap.domains.getRegistrarLock": `<ApiResponse Status="OK" xmlns="http://api.namecheap.com/xml.response"><Errors /><CommandResponse Type="namecheap.domains.getRegistrarLock"><DomainGetRegistrarLockResult Domain="example.com" RegistrarLockStatus="true" /></CommandResponse></ApiResponse>`,
	})
	locked, err := getRegistrarLock(context.Background(), testConn(t, srv), "example.com")
	require.NoError(t, err)
	assert.True(t, locked)

	// Synthetic: a response without the status attribute; no target showed this.
	srv = testServer(t, map[string]string{
		"namecheap.domains.getRegistrarLock": `<ApiResponse Status="OK"><Errors /><CommandResponse><DomainGetRegistrarLockResult Domain="example.com" /></CommandResponse></ApiResponse>`,
	})
	_, err = getRegistrarLock(context.Background(), testConn(t, srv), "example.com")
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err), "a missing lock status is not a false")
}

func TestGetNameServers(t *testing.T) {
	// Synthetic: the example response of
	// https://www.namecheap.com/support/api/methods/domains-dns/get-list/
	// (namecheaptest/fixtures/domains_dns_getList.xml of
	// github.com/namecheap/go-namecheap-sdk); no target showed this.
	srv := testServer(t, map[string]string{
		"namecheap.domains.dns.getList": `<?xml version="1.0" encoding="utf-8"?>
<ApiResponse Status="OK" xmlns="http://api.namecheap.com/xml.response">
	<Errors />
	<CommandResponse Type="namecheap.domains.dns.getList">
		<DomainDNSGetListResult Domain="domain.net" IsUsingOurDNS="true" IsPremiumDNS="false" IsUsingFreeDNS="false">
			<Nameserver>dns1.registrar-servers.com</Nameserver>
			<Nameserver>dns2.registrar-servers.com</Nameserver>
		</DomainDNSGetListResult>
	</CommandResponse>
</ApiResponse>`,
	})
	ns, err := getNameServers(context.Background(), testConn(t, srv), "domain.net")
	require.NoError(t, err)
	assert.Equal(t, []string{"dns1.registrar-servers.com", "dns2.registrar-servers.com"}, ns)
}

func TestGetEmailForwards(t *testing.T) {
	// Synthetic: namecheaptest/fixtures/domains_dns_getEmailForwarding.xml of
	// github.com/namecheap/go-namecheap-sdk, shaped like the sandbox capture
	// its API reference describes for
	// https://www.namecheap.com/support/api/methods/domains-dns/get-email-forwarding/;
	// no target showed this.
	srv := testServer(t, map[string]string{
		"namecheap.domains.dns.getEmailForwarding": `<?xml version="1.0" encoding="utf-8"?>
<ApiResponse Status="OK" xmlns="http://api.namecheap.com/xml.response">
  <Errors />
  <Warnings />
  <RequestedCommand>namecheap.domains.dns.getemailforwarding</RequestedCommand>
  <CommandResponse Type="namecheap.domains.dns.getEmailForwarding">
    <DomainDNSGetEmailForwardingResult Domain="terraform-provider.net">
      <Forward mailboxid="106568" mailbox="acc-fwd-1">acc-fwd-1@example.com</Forward>
      <Forward mailboxid="106567" mailbox="acc-fwd-2"> acc-fwd-2@example.com </Forward>
    </DomainDNSGetEmailForwardingResult>
  </CommandResponse>
</ApiResponse>`,
	})
	list, err := getEmailForwards(context.Background(), testConn(t, srv), "terraform-provider.net")
	require.NoError(t, err)
	assert.Equal(t, []emailForward{
		{Mailbox: "acc-fwd-1", ForwardTo: "acc-fwd-1@example.com"},
		{Mailbox: "acc-fwd-2", ForwardTo: "acc-fwd-2@example.com"},
	}, list)
}

func TestGetEmailForwardsNone(t *testing.T) {
	// Synthetic: an empty result element; no target showed this.
	srv := testServer(t, map[string]string{
		"namecheap.domains.dns.getEmailForwarding": `<ApiResponse Status="OK"><Errors /><CommandResponse><DomainDNSGetEmailForwardingResult Domain="example.com" /></CommandResponse></ApiResponse>`,
	})
	list, err := getEmailForwards(context.Background(), testConn(t, srv), "example.com")
	require.NoError(t, err)
	assert.Empty(t, list)
	assert.NotNil(t, list)
}

// Synthetic: getInfo answers with each PremiumDNS status; no target showed the
// absent and the unknown one.
func TestPremiumDNSEnabled(t *testing.T) {
	read := func(subscription string) (*mqlNamecheapDomain, bool, error) {
		srv := testServer(t, map[string]string{"namecheap.domains.getInfo": `<ApiResponse Status="OK" xmlns="http://api.namecheap.com/xml.response"><Errors />
			<CommandResponse Type="namecheap.domains.getInfo"><DomainGetInfoResult Status="Ok" DomainName="example.com">` +
			subscription + `</DomainGetInfoResult></CommandResponse></ApiResponse>`})
		d := &mqlNamecheapDomain{MqlRuntime: &plugin.Runtime{Connection: testConn(t, srv)}}
		d.Name.Data = "example.com"
		on, err := d.premiumDnsEnabled()
		return d, on, err
	}
	status := func(s string) string {
		return "<PremiumDnsSubscription><IsActive>" + s + "</IsActive></PremiumDnsSubscription>"
	}

	_, on, err := read(status("true"))
	require.NoError(t, err)
	assert.True(t, on)

	d, on, err := read(status("false"))
	require.NoError(t, err)
	assert.False(t, on)
	assert.False(t, d.PremiumDnsEnabled.IsNull(), "reported as off, not unknown")

	d, _, err = read("")
	require.NoError(t, err)
	assert.True(t, d.PremiumDnsEnabled.IsNull(), "not reported is not off")

	_, _, err = read(status("maybe"))
	assert.ErrorIs(t, err, llx.ErrMalformedData)
}
