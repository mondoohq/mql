// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: a Durable Object application sized by instance type with SSH on
// and two environment variables, and a scheduled application sized by
// vcpu/memory/disk; no target showed this. Field names follow cloudflare-go's
// ApplicationListResponse tags.
const containerApplicationsBody = `{"success":true,"errors":[],"messages":[],"result":[
	{"id":"app-1","account_id":"acc","name":"api","created_at":"2026-01-02T03:04:05Z","updated_at":"2026-02-03T04:05:06Z",
	 "scheduling_policy":"default","instances":2,"max_instances":10,"active_rollout_id":"ro-1",
	 "configuration":{"image":"registry.cloudflare.com/acc/api:1.2","command":["serve","--port","8080"],
	   "entrypoint":["/bin/app"],"instance_type":"standard-1",
	   "environment_variables":[{"name":"DATABASE_URL","value":"postgres://user:secret@db/app"},{"name":"LOG_LEVEL","value":"debug"}],
	   "wrangler_ssh":{"enabled":true,"port":22}},
	 "durable_objects":{"namespace_id":"do-ns-1"}},
	{"id":"app-2","account_id":"acc","name":"batch","created_at":"2026-01-02T03:04:05Z","updated_at":"2026-01-02T03:04:05Z",
	 "scheduling_policy":"regional","instances":1,
	 "configuration":{"image":"docker.io/library/busybox:1","vcpu":0.5,"memory_mib":512,"disk":{"size_mb":2000}}}
],"result_info":{}}`

func TestContainerApplications(t *testing.T) {
	env := setupTestEnv(t)
	acc := createTestAccount(t, env)
	env.Mux.HandleFunc(fmt.Sprintf("/accounts/%s/containers/applications", testAccountID), firstPageOnly(containerApplicationsBody))

	result, err := acc.containerApplications()
	require.NoError(t, err)
	require.Len(t, result, 2)

	api := result[0].(*mqlCloudflareContainersApplication)
	assert.Equal(t, "api", api.Name.Data)
	assert.Equal(t, "registry.cloudflare.com/acc/api:1.2", api.Image.Data)
	assert.Equal(t, []any{"serve", "--port", "8080"}, api.Command.Data)
	assert.Equal(t, []any{"/bin/app"}, api.Entrypoint.Data)
	// Names only: a value can hold a secret.
	assert.Equal(t, []any{"DATABASE_URL", "LOG_LEVEL"}, api.EnvironmentVariableNames.Data)
	assert.Equal(t, "standard-1", api.InstanceType.Data)
	assert.True(t, api.Vcpu.IsNull())
	assert.True(t, api.MemoryMib.IsNull())
	assert.True(t, api.DiskMb.IsNull())
	assert.True(t, api.SshEnabled.Data)
	assert.Equal(t, int64(2), api.Instances.Data)
	assert.Equal(t, int64(10), api.MaxInstances.Data)
	assert.Equal(t, "ro-1", api.ActiveRolloutId.Data)
	assert.Equal(t, "do-ns-1", api.DurableObjectNamespaceId.Data)
	assert.Equal(t, 2, int(api.UpdatedAt.Data.Month()))

	batch := result[1].(*mqlCloudflareContainersApplication)
	assert.True(t, batch.InstanceType.IsNull())
	assert.Equal(t, 0.5, batch.Vcpu.Data)
	assert.Equal(t, int64(512), batch.MemoryMib.Data)
	assert.Equal(t, int64(2000), batch.DiskMb.Data)
	assert.True(t, batch.SshEnabled.IsNull())
	assert.True(t, batch.MaxInstances.IsNull())
	assert.True(t, batch.ActiveRolloutId.IsNull())
	assert.True(t, batch.DurableObjectNamespaceId.IsNull())
	assert.Equal(t, []any{}, batch.EnvironmentVariableNames.Data)
}
