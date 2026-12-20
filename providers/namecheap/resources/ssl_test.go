// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: the example response of
// https://www.namecheap.com/support/api/methods/ssl/get-list/ as mirrored in
// namecheaptest/fixtures/ssl_getList.xml of
// github.com/namecheap/go-namecheap-sdk, with ActivationExpireDate set on the
// first entry and left empty on the second, as the SDK's date table
// describes; no target showed this.
const sslGetListFixture = `<?xml version="1.0" encoding="utf-8"?>
<ApiResponse Status="OK" xmlns="http://api.namecheap.com/xml.response">
	<Errors />
	<CommandResponse Type="namecheap.ssl.getList">
		<SSLListResult>
			<SSL CertificateID="123456" HostName="example.com" SSLType="PositiveSSL" PurchaseDate="09/22/2020" ExpireDate="09/22/2021" ActivationExpireDate="10/22/2020" Status="Active" />
			<SSL CertificateID="123457" HostName="foo.example" SSLType="EV SSL" PurchaseDate="01/01/2021" ExpireDate="" ActivationExpireDate="" Status="NewPurchase" />
		</SSLListResult>
		<Paging>
			<TotalItems>2</TotalItems>
			<CurrentPage>1</CurrentPage>
			<PageSize>20</PageSize>
		</Paging>
	</CommandResponse>
</ApiResponse>`

func TestListSSLCertificates(t *testing.T) {
	srv := testServer(t, map[string]string{"namecheap.ssl.getList": sslGetListFixture})
	list, err := listSSLCertificates(context.Background(), testConn(t, srv))
	require.NoError(t, err)
	require.Len(t, list, 2)

	c := list[0]
	assert.Equal(t, "123456", c.CertificateID)
	assert.Equal(t, "example.com", c.HostName)
	assert.Equal(t, "PositiveSSL", c.SSLType)
	assert.Equal(t, "Active", c.Status)
	assert.Equal(t, time.Date(2021, 9, 22, 0, 0, 0, 0, time.UTC), *parseDate(c.ExpireDate))
	assert.Equal(t, time.Date(2020, 10, 22, 0, 0, 0, 0, time.UTC), *parseDate(c.ActivationExpireDate))
	assert.Equal(t, "namecheap.sslCertificate/123456", sslResourceID(c))

	unissued := list[1]
	assert.Equal(t, "EV SSL", unissued.SSLType)
	assert.Nil(t, parseDate(unissued.ExpireDate), "a certificate that was never issued has no expiry: null, not year 1")
}
