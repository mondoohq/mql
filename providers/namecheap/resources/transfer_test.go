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
// https://www.namecheap.com/support/api/methods/domains-transfer/get-list/ as
// mirrored in namecheaptest/fixtures/domains_transfer_getList.xml of
// github.com/namecheap/go-namecheap-sdk; no target showed this.
const transferGetListFixture = `<?xml version="1.0" encoding="utf-8"?>
<ApiResponse Status="OK" xmlns="http://api.namecheap.com/xml.response">
	<Errors />
	<RequestedCommand>namecheap.domains.transfer.getList</RequestedCommand>
	<CommandResponse Type="namecheap.domains.transfer.getList">
		<TransferGetListResult>
			<Transfer TransferID="101" DomainName="alpha.com" User="acct" TransferDate="05/20/2026" OrderID="9001" StatusID="5" Status="Transfer in progress" />
			<Transfer TransferID="102" DomainName="beta.net" User="acct" TransferDate="05/21/2026" OrderID="9002" StatusID="20" Status="Transfer completed" />
		</TransferGetListResult>
		<Paging>
			<TotalItems>2</TotalItems>
			<CurrentPage>1</CurrentPage>
			<PageSize>10</PageSize>
		</Paging>
	</CommandResponse>
</ApiResponse>`

func TestListTransfers(t *testing.T) {
	srv := testServer(t, map[string]string{"namecheap.domains.transfer.getList": transferGetListFixture})
	list, err := listTransfers(context.Background(), testConn(t, srv))
	require.NoError(t, err)
	require.Len(t, list, 2)

	tr := list[0]
	assert.Equal(t, "101", tr.TransferID)
	assert.Equal(t, "alpha.com", tr.DomainName)
	assert.Equal(t, "9001", tr.OrderID)
	assert.Equal(t, int64(5), intData(tr.StatusID).Value)
	assert.Equal(t, "Transfer in progress", tr.Status)
	assert.Equal(t, time.Date(2026, 5, 20, 0, 0, 0, 0, time.UTC), *parseDate(tr.TransferDate))
	assert.Equal(t, "namecheap.transfer/101", transferResourceID(tr))
	assert.Equal(t, "namecheap.transfer/beta.net/9002/05/21/2026", transferResourceID(transferEntry{DomainName: "Beta.net", OrderID: "9002", TransferDate: "05/21/2026"}))
}
