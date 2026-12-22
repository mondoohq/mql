// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/athena"
	athena_types "github.com/aws/aws-sdk-go-v2/service/athena/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestAthenaSystemTablesNotConfigured(t *testing.T) {
	// Measured: GetSystemTableConfiguration in an account without a system
	// tables configuration, 2026-11-09, failed with ResourceNotFoundException
	// "No configuration exists for table type ALL." The SDK wraps it in an
	// OperationError, so the check must unwrap.
	notFound := &athena_types.ResourceNotFoundException{Message: aws.String("No configuration exists for table type ALL.")}
	assert.True(t, athenaSystemTablesNotConfigured(notFound))
	assert.True(t, athenaSystemTablesNotConfigured(fmt.Errorf("operation error Athena: GetSystemTableConfiguration: %w", notFound)))

	// Synthetic: other failures are not "disabled".
	assert.False(t, athenaSystemTablesNotConfigured(&athena_types.InvalidRequestException{Message: aws.String("bad")}))
	assert.False(t, athenaSystemTablesNotConfigured(errors.New("connection reset")))
}

func TestAthenaSystemTableStatusMap(t *testing.T) {
	// Measured: `aws athena list-system-table-statuses` in an account without a
	// system tables configuration, 2026-11-09, returned exactly this item.
	measured := athenaSystemTableStatusMap([]athena_types.SystemTableStatus{
		{TableName: athena_types.SystemTableTypeQueryExecutions, Enabled: aws.Bool(false)},
	})
	assert.Equal(t, map[string]any{"QUERY_EXECUTIONS": false}, measured)

	// Synthetic: one enabled and one disabled table, plus an entry without an
	// Enabled value that must be left out rather than read as false.
	got := athenaSystemTableStatusMap([]athena_types.SystemTableStatus{
		{TableName: athena_types.SystemTableTypeQueryExecutions, Enabled: aws.Bool(true)},
		{TableName: "FUTURE_TABLE", Enabled: aws.Bool(false)},
		{TableName: "UNKNOWN_STATE"},
	})
	assert.Equal(t, map[string]any{
		"QUERY_EXECUTIONS": true,
		"FUTURE_TABLE":     false,
	}, got)

	assert.Empty(t, athenaSystemTableStatusMap(nil))
}

func TestWorkgroupSystemTableConfiguration(t *testing.T) {
	read := func(rt *plugin.Runtime, name string) *plugin.TValue[*mqlAwsAthenaSystemTableConfiguration] {
		return (&mqlAwsAthenaWorkgroup{MqlRuntime: rt, Name: setString(name), Region: setString("us-east-1")}).GetSystemTableConfiguration()
	}
	answer := func(t *testing.T, calls *int, out *athena.GetSystemTableConfigurationOutput, err error) *plugin.Runtime {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			if _, ok := params.(*athena.GetSystemTableConfigurationInput); !ok {
				return nil, fmt.Errorf("unexpected operation %T", params)
			}
			*calls++
			return out, err
		})
		return rt
	}

	// Synthetic: two workgroups of a region that has a configuration.
	t.Run("configured, read once per region", func(t *testing.T) {
		calls := 0
		created := time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)
		rt := answer(t, &calls, &athena.GetSystemTableConfigurationOutput{CreatedAt: &created}, nil)
		for _, name := range []string{"primary", "reports"} {
			got := read(rt, name)
			require.NoError(t, got.Error)
			require.NotNil(t, got.Data)
			assert.True(t, got.Data.Enabled.Data)
			assert.Equal(t, "us-east-1", got.Data.Region.Data)
			assert.Equal(t, created, *got.Data.CreatedAt.Data)
		}
		assert.Equal(t, 1, calls)
	})
	t.Run("no configuration means off", func(t *testing.T) {
		calls := 0
		got := read(answer(t, &calls, nil, &athena_types.ResourceNotFoundException{Message: aws.String("No configuration exists for table type ALL.")}), "primary")
		require.NoError(t, got.Error)
		require.NotNil(t, got.Data)
		assert.False(t, got.Data.Enabled.Data)
	})
	// Synthetic: the region has no Athena endpoint.
	t.Run("not available in the region", func(t *testing.T) {
		calls := 0
		noEndpoint := &net.DNSError{Err: "no such host", Name: "athena.us-east-1.amazonaws.com", IsNotFound: true}
		require.True(t, IsServiceNotAvailableInRegionError(noEndpoint))
		got := read(answer(t, &calls, nil, noEndpoint), "primary")
		require.NoError(t, got.Error)
		assert.True(t, got.IsNull())
	})
	t.Run("refused", func(t *testing.T) {
		testRefusedRead(t, "athena:GetSystemTableConfiguration", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[*mqlAwsAthenaSystemTableConfiguration] {
			return read(rt, "primary")
		})
	})
}
