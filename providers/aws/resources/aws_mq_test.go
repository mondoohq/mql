// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/mq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func testMqBroker(rt *plugin.Runtime) *mqlAwsMqBroker {
	b := &mqlAwsMqBroker{MqlRuntime: rt, Region: setString("us-east-1"), Arn: setString("arn:aws:mq:us-east-1:123456789012:broker:orders:b-1")}
	b.region = "us-east-1"
	b.accountID = "123456789012"
	b.cacheBrokerId = "b-1"
	return b
}

// Synthetic: every field read from DescribeBroker is unknown when the call is
// refused, whichever of them is asked for first.
func TestMqBrokerRefusedDetails(t *testing.T) {
	type state struct {
		null bool
		err  error
	}
	fields := map[string]func(b *mqlAwsMqBroker) state{
		"engineVersion":          func(b *mqlAwsMqBroker) state { v := b.GetEngineVersion(); return state{v.IsNull(), v.Error} },
		"publiclyAccessible":     func(b *mqlAwsMqBroker) state { v := b.GetPubliclyAccessible(); return state{v.IsNull(), v.Error} },
		"authenticationStrategy": func(b *mqlAwsMqBroker) state { v := b.GetAuthenticationStrategy(); return state{v.IsNull(), v.Error} },
		"pendingAuthenticationStrategy": func(b *mqlAwsMqBroker) state {
			v := b.GetPendingAuthenticationStrategy()
			return state{v.IsNull(), v.Error}
		},
		"useAwsOwnedKey":          func(b *mqlAwsMqBroker) state { v := b.GetUseAwsOwnedKey(); return state{v.IsNull(), v.Error} },
		"kmsKey":                  func(b *mqlAwsMqBroker) state { v := b.GetKmsKey(); return state{v.IsNull(), v.Error} },
		"generalLogsEnabled":      func(b *mqlAwsMqBroker) state { v := b.GetGeneralLogsEnabled(); return state{v.IsNull(), v.Error} },
		"auditLogsEnabled":        func(b *mqlAwsMqBroker) state { v := b.GetAuditLogsEnabled(); return state{v.IsNull(), v.Error} },
		"generalLogGroup":         func(b *mqlAwsMqBroker) state { v := b.GetGeneralLogGroup(); return state{v.IsNull(), v.Error} },
		"auditLogGroup":           func(b *mqlAwsMqBroker) state { v := b.GetAuditLogGroup(); return state{v.IsNull(), v.Error} },
		"autoMinorVersionUpgrade": func(b *mqlAwsMqBroker) state { v := b.GetAutoMinorVersionUpgrade(); return state{v.IsNull(), v.Error} },
		"storageType":             func(b *mqlAwsMqBroker) state { v := b.GetStorageType(); return state{v.IsNull(), v.Error} },
		"subnets":                 func(b *mqlAwsMqBroker) state { v := b.GetSubnets(); return state{v.IsNull(), v.Error} },
		"securityGroups":          func(b *mqlAwsMqBroker) state { v := b.GetSecurityGroups(); return state{v.IsNull(), v.Error} },
		"pendingSecurityGroups":   func(b *mqlAwsMqBroker) state { v := b.GetPendingSecurityGroups(); return state{v.IsNull(), v.Error} },
		"maintenanceDayOfWeek":    func(b *mqlAwsMqBroker) state { v := b.GetMaintenanceDayOfWeek(); return state{v.IsNull(), v.Error} },
		"maintenanceTimeOfDay":    func(b *mqlAwsMqBroker) state { v := b.GetMaintenanceTimeOfDay(); return state{v.IsNull(), v.Error} },
		"maintenanceTimeZone":     func(b *mqlAwsMqBroker) state { v := b.GetMaintenanceTimeZone(); return state{v.IsNull(), v.Error} },
		"dataReplicationMode":     func(b *mqlAwsMqBroker) state { v := b.GetDataReplicationMode(); return state{v.IsNull(), v.Error} },
		"pendingDataReplicationMode": func(b *mqlAwsMqBroker) state {
			v := b.GetPendingDataReplicationMode()
			return state{v.IsNull(), v.Error}
		},
		"dataReplicationRole": func(b *mqlAwsMqBroker) state { v := b.GetDataReplicationRole(); return state{v.IsNull(), v.Error} },
		"replicationPartnerBrokerId": func(b *mqlAwsMqBroker) state {
			v := b.GetReplicationPartnerBrokerId()
			return state{v.IsNull(), v.Error}
		},
		"replicationPartnerRegion": func(b *mqlAwsMqBroker) state { v := b.GetReplicationPartnerRegion(); return state{v.IsNull(), v.Error} },
		"pendingEngineVersion":     func(b *mqlAwsMqBroker) state { v := b.GetPendingEngineVersion(); return state{v.IsNull(), v.Error} },
		"pendingHostInstanceType":  func(b *mqlAwsMqBroker) state { v := b.GetPendingHostInstanceType(); return state{v.IsNull(), v.Error} },
		"ldapServerMetadata":       func(b *mqlAwsMqBroker) state { v := b.GetLdapServerMetadata(); return state{v.IsNull(), v.Error} },
		"configurations":           func(b *mqlAwsMqBroker) state { v := b.GetConfigurations(); return state{v.IsNull(), v.Error} },
		"actionsRequired":          func(b *mqlAwsMqBroker) state { v := b.GetActionsRequired(); return state{v.IsNull(), v.Error} },
		"users":                    func(b *mqlAwsMqBroker) state { v := b.GetUsers(); return state{v.IsNull(), v.Error} },
		"tags":                     func(b *mqlAwsMqBroker) state { v := b.GetTags(); return state{v.IsNull(), v.Error} },
	}
	calls := 0
	newBroker := func(t *testing.T) *mqlAwsMqBroker {
		calls = 0
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			if _, ok := params.(*mq.DescribeBrokerInput); !ok {
				return nil, fmt.Errorf("unexpected operation %T", params)
			}
			calls++
			return refuseAll(params)
		})
		return testMqBroker(rt)
	}
	for name, get := range fields {
		t.Run(name, func(t *testing.T) {
			got := get(newBroker(t))
			require.NoError(t, got.err)
			assert.True(t, got.null)
		})
	}
	t.Run("structured errors on", func(t *testing.T) {
		enableStructuredErrors(t)
		b := newBroker(t)
		for name, get := range fields {
			got := get(b)
			require.Error(t, got.err, name)
			requireForbidden(t, got.err, "mq:DescribeBroker")
		}
		assert.Equal(t, 1, calls, "the refusal is remembered")
	})
}

// Synthetic: a broker that was read keeps answering false for a setting AWS
// reports as off.
func TestMqBrokerReadDetails(t *testing.T) {
	rt := testRuntime()
	rt.Connection = stubAwsConn(t, func(params any) (any, error) {
		return &mq.DescribeBrokerOutput{PubliclyAccessible: aws.Bool(false)}, nil
	})
	b := testMqBroker(rt)
	public := b.GetPubliclyAccessible()
	require.NoError(t, public.Error)
	assert.False(t, public.IsNull())
	assert.False(t, public.Data)
	logs := b.GetGeneralLogsEnabled()
	assert.False(t, logs.IsNull())
	assert.False(t, logs.Data)
}
