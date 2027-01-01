// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/account"
	accounttypes "github.com/aws/aws-sdk-go-v2/service/account/types"
	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aws/connection"
)

func TestDelegatedServiceCacheKey(t *testing.T) {
	date := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	t.Run("with date", func(t *testing.T) {
		assert.Equal(t,
			"config.amazonaws.com/"+date.String(),
			delegatedServiceCacheKey("config.amazonaws.com", &date),
		)
	})

	t.Run("nil date does not panic", func(t *testing.T) {
		assert.NotPanics(t, func() {
			assert.Equal(t,
				"config.amazonaws.com",
				delegatedServiceCacheKey("config.amazonaws.com", nil),
			)
		})
	})
}

func TestAccountMultiPartyApproval(t *testing.T) {
	calls := 0
	newAccount := func(id string, out *account.GetMpaConfigurationOutput) *mqlAwsAccount {
		rt := testRuntime()
		conn := stubAwsConn(t, func(any) (any, error) { calls++; return out, nil })
		rt.Connection = conn
		if id == "" {
			id = conn.AccountId()
		}
		return &mqlAwsAccount{MqlRuntime: rt, Id: setString(id)}
	}

	// Synthetic: approval on, with a pending request to turn it off; no target showed this.
	started := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	on := newAccount("", &account.GetMpaConfigurationOutput{
		MpaApprovalTeamArn:      aws.String("arn:aws:mpa:us-east-1:123456789012:approval-team/t"),
		ProtectedActionsVersion: "V1",
		ConfigurationRequest: &accounttypes.ConfigurationRequestDetails{
			Operation: accounttypes.OperationDeleteMpaConfiguration, Status: accounttypes.RequestStatusPending, StartedAt: &started,
		},
	})
	assert.True(t, on.GetMultiPartyApprovalEnabled().Data)
	assert.Equal(t, "V1", on.GetMultiPartyApprovalProtectedActionsVersion().Data)
	assert.Equal(t, "DeleteMpaConfiguration", on.GetMultiPartyApprovalRequestOperation().Data)
	assert.Equal(t, "PENDING", on.GetMultiPartyApprovalRequestStatus().Data)
	assert.Equal(t, &started, on.GetMultiPartyApprovalRequestStartedAt().Data)
	assert.Equal(t, 1, calls, "one call feeds every field")

	// Synthetic: a management account that never set it up; no target showed this.
	off := newAccount("", &account.GetMpaConfigurationOutput{})
	assert.False(t, off.GetMultiPartyApprovalEnabled().Data)
	assert.False(t, off.GetMultiPartyApprovalEnabled().IsNull(), "not set up is a measured false")
	assert.True(t, off.GetMultiPartyApprovalTeamArn().IsNull())
	assert.True(t, off.GetMultiPartyApprovalRequestStatus().IsNull())

	// Synthetic: another account of the organization, for which the API would
	// answer with the caller's configuration; no target showed this.
	calls = 0
	other := newAccount("999999999999", &account.GetMpaConfigurationOutput{MpaApprovalTeamArn: aws.String("arn:team")})
	assert.True(t, other.GetMultiPartyApprovalEnabled().IsNull())
	assert.Equal(t, 0, calls)

	testRefusedRead(t, "account:GetMpaConfiguration", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[bool] {
		a := &mqlAwsAccount{MqlRuntime: rt, Id: setString(rt.Connection.(*connection.AwsConnection).AccountId())}
		return a.GetMultiPartyApprovalEnabled()
	})
}
