// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/linode/linodego"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// tokenMarker stands in for the token of a transfer. It is not shaped like a
// real token; the tests only check that it shows up nowhere.
const (
	tokenMarker      = "TOKEN-MARKER-A"
	otherTokenMarker = "TOKEN-MARKER-B"
)

var (
	// Synthetic: the field set of
	// https://techdocs.akamai.com/linode-api/reference/get-service-transfers
	// for a transfer this account sent; no target showed this.
	transferSentRecord = `{"created":"2021-02-11T16:37:03","entities":{"linodes":[111,222]},"expiry":"2021-02-12T16:37:03","is_sender":true,"status":"pending","token":"` + tokenMarker + `","updated":"2021-02-11T16:37:03"}`
	// Synthetic: a transfer this account received, whose instance belongs
	// to the sending account; no target showed this.
	transferReceivedRecord = `{"created":"2021-03-01T08:00:00","entities":{"linodes":[999]},"expiry":"2021-03-02T08:00:00","is_sender":false,"status":"accepted","token":"` + otherTokenMarker + `","updated":"2021-03-01T09:30:00"}`
	// Synthetic: a record with every optional value unset; no target showed this.
	transferBareRecord = `{"entities":{},"is_sender":false}`
)

func TestServiceTransfers(t *testing.T) {
	r, calls := testRoot(t, apiRoutes{
		"/account/service-transfers": page(transferSentRecord, transferReceivedRecord, transferBareRecord),
		"/linode/instances": page(
			`{"id":111,"label":"web-1","region":"us-central","type":"g6-standard-1","status":"running"}`,
			`{"id":333,"label":"other","region":"us-central","type":"g6-standard-1","status":"running"}`,
		),
	})
	list := r.GetServiceTransfers()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 3)

	sent := list.Data[0].(*mqlLinodeServiceTransfer)
	assert.Equal(t, "pending", sent.Status.Data)
	assert.True(t, sent.Outgoing.Data)
	assert.Equal(t, time.Date(2021, 2, 11, 16, 37, 3, 0, time.UTC), sent.CreatedAt.Data.UTC())
	assert.Equal(t, time.Date(2021, 2, 11, 16, 37, 3, 0, time.UTC), sent.UpdatedAt.Data.UTC())
	assert.Equal(t, time.Date(2021, 2, 12, 16, 37, 3, 0, time.UTC), sent.ExpiresAt.Data.UTC())
	assert.Equal(t, []any{int64(111), int64(222)}, sent.InstanceIds.Data)
	instances := sent.GetInstances()
	require.NoError(t, instances.Error)
	require.Len(t, instances.Data, 1, "an id the account's instance list does not hold is skipped")
	assert.Equal(t, "web-1", instances.Data[0].(*mqlLinodeInstance).Label.Data)

	received := list.Data[1].(*mqlLinodeServiceTransfer)
	assert.Equal(t, "accepted", received.Status.Data)
	assert.False(t, received.Outgoing.Data)
	assert.Equal(t, time.Date(2021, 3, 1, 9, 30, 0, 0, time.UTC), received.UpdatedAt.Data.UTC())
	assert.Equal(t, []any{int64(999)}, received.InstanceIds.Data, "the id of another account's instance is kept")
	foreign := received.GetInstances()
	require.NoError(t, foreign.Error)
	assert.Empty(t, foreign.Data)

	bare := list.Data[2].(*mqlLinodeServiceTransfer)
	assert.True(t, bare.Status.IsNull())
	assert.True(t, bare.CreatedAt.IsNull(), "an absent timestamp is null, not year 1")
	assert.True(t, bare.UpdatedAt.IsNull())
	assert.True(t, bare.ExpiresAt.IsNull())
	assert.Equal(t, []any{}, bare.InstanceIds.Data)
	assert.Empty(t, bare.GetInstances().Data)

	assert.NotEqual(t, sent.MqlID(), received.MqlID())
	assert.NotEqual(t, sent.MqlID(), bare.MqlID())
	for _, x := range list.Data {
		assert.NotContains(t, x.(*mqlLinodeServiceTransfer).MqlID(), "TOKEN-MARKER", "the cache id does not carry the token")
	}
	assert.Equal(t, 1, calls.get("/account/service-transfers"))
	assert.Equal(t, 1, calls.get("/linode/instances"), "the instances are listed once for every transfer")
}

// Synthetic: a transfer built by hand with a marker in place of the token;
// no target showed this.
func TestServiceTransferArgs(t *testing.T) {
	created := time.Date(2021, 2, 11, 16, 37, 3, 0, time.UTC)
	tr := &linodego.AccountServiceTransfer{
		Created:  &created,
		Entities: linodego.AccountServiceTransferEntity{Linodes: []int{111}},
		IsSender: true,
		Status:   linodego.AccountServiceTransferPending,
		Token:    tokenMarker,
	}
	args := serviceTransferArgs(tr)
	// The token is in no field, under no name, and not in the cache id.
	for name, v := range args {
		assert.NotContains(t, strings.ToLower(name), "token")
		assert.NotContains(t, fmt.Sprintf("%v", v.Value), tokenMarker, name)
	}
	assert.Equal(t, llx.BoolData(true), args["outgoing"])
	assert.Equal(t, llx.StringData("pending"), args["status"])
	assert.Equal(t, llx.NilData, args["expiresAt"])

	// The cache id is stable for one transfer and differs between two
	// transfers that are alike except for the token.
	assert.Equal(t, serviceTransferID(tr), serviceTransferID(tr))
	other := *tr
	other.Token = otherTokenMarker
	assert.NotEqual(t, serviceTransferID(tr), serviceTransferID(&other))
	assert.True(t, strings.HasPrefix(serviceTransferID(tr), "linode.serviceTransfer/"))
}

// Synthetic: a token without account:read_only. The refusal is an error
// naming the scope, not an account without transfers.
func TestServiceTransfersRefused(t *testing.T) {
	r, _ := testRoot(t, apiRoutes{"/account/service-transfers": `!403 {"errors":[{"reason":"Unauthorized"}]}`})
	list := r.GetServiceTransfers()
	require.Error(t, list.Error)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(list.Error))
	var lerr *llx.Error
	require.True(t, errors.As(list.Error, &lerr))
	assert.Equal(t, []string{"account:read_only"}, lerr.Permissions)
}
