// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/Snowflake-Labs/terraform-provider-snowflake/pkg/sdk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTaskExecuteAsUserName(t *testing.T) {
	// Synthetic: a task with EXECUTE AS USER set; no target showed this.
	got := taskExecuteAsUserName(sdk.Task{Owner: "TASK_OWNER", ExecuteAsUser: new(sdk.NewAccountObjectIdentifier("svc.reports@example.com"))})
	require.NotNil(t, got)
	assert.Equal(t, "svc.reports@example.com", *got)

	// Synthetic: no user set. The task runs as the system service, and the
	// owning role must not be reported in the user's place.
	assert.Nil(t, taskExecuteAsUserName(sdk.Task{Owner: "TASK_OWNER"}))
	assert.Nil(t, taskExecuteAsUserName(sdk.Task{ExecuteAsUser: &sdk.AccountObjectIdentifier{}}))
}

func TestTaskErrorIntegrationName(t *testing.T) {
	// Synthetic: with and without an error integration; no target showed this.
	assert.Equal(t, "TASK_ERRORS", taskErrorIntegrationName(sdk.Task{ErrorIntegration: new(sdk.NewAccountObjectIdentifier("TASK_ERRORS"))}))
	assert.Empty(t, taskErrorIntegrationName(sdk.Task{}))
}

func TestTaskLastSuspendedReason(t *testing.T) {
	// Synthetic: a task a user suspended, and one that was never suspended.
	got := taskLastSuspendedReason(sdk.Task{LastSuspendedReason: "USER_SUSPENDED"})
	require.NotNil(t, got)
	assert.Equal(t, "USER_SUSPENDED", *got)
	assert.Nil(t, taskLastSuspendedReason(sdk.Task{}))
}
