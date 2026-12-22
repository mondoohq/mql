// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	ml "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/machinelearning/armmachinelearning/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

const mlTestWorkspace = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.MachineLearningServices/workspaces/ws"

func decodeMlSchedule(t *testing.T, name, properties string) *mqlAzureSubscriptionMachineLearningServiceWorkspaceSchedule {
	t.Helper()
	var s ml.Schedule
	require.NoError(t, json.Unmarshal([]byte(`{"id":"`+mlTestWorkspace+`/schedules/`+name+`","name":"`+name+`",
		"systemData":{"createdBy":"alex@example.com","createdByType":"User","lastModifiedBy":"44444444-4444-4444-4444-444444444444","lastModifiedByType":"Application"},
		"properties":`+properties+`}`), &s))
	res, err := mlScheduleToMql(cacheIDTestRuntime(), &s)
	require.NoError(t, err)
	return res
}

func TestMlScheduleToMql(t *testing.T) {
	// Synthetic: every body is shaped after the Microsoft.MachineLearningServices
	// 2024-04-01 REST reference; no target showed this.
	t.Run("cron schedule that submits a job", func(t *testing.T) {
		s := decodeMlSchedule(t, "nightly", `{
			"displayName":"Nightly","isEnabled":false,"provisioningState":"Succeeded",
			"trigger":{"triggerType":"Cron","expression":"0 2 * * *","timeZone":"Eastern Standard Time","startTime":"2026-06-01T00:00:01"},
			"action":{"actionType":"CreateJob","jobDefinition":{
				"jobType":"Command","command":"train --key hunter2","environmentVariables":{"TOKEN":"hunter2"},
				"computeId":"`+mlTestWorkspace+`/computes/cpu",
				"identity":{"identityType":"Managed","clientId":"55555555-5555-5555-5555-555555555555"}}}}`)
		assert.Equal(t, "Nightly", s.DisplayName.Data)
		assert.False(t, s.Enabled.Data)
		assert.False(t, s.Enabled.IsNull())
		assert.Equal(t, "Succeeded", s.ProvisioningState.Data)
		assert.Equal(t, "Cron", s.TriggerType.Data)
		assert.Equal(t, "0 2 * * *", s.CronExpression.Data)
		assert.True(t, s.RecurrenceFrequency.IsNull())
		assert.True(t, s.RecurrenceInterval.IsNull())
		assert.Equal(t, "Eastern Standard Time", s.TimeZone.Data)
		assert.Equal(t, "2026-06-01T00:00:01", s.StartTime.Data)
		assert.True(t, s.EndTime.IsNull(), "a schedule without an end runs indefinitely")
		assert.Equal(t, "CreateJob", s.ActionType.Data)
		assert.Equal(t, "Command", s.JobType.Data)
		assert.Equal(t, "Managed", s.JobIdentityType.Data)
		assert.Equal(t, "55555555-5555-5555-5555-555555555555", s.cacheRunAs.identityClientID)
		assert.Equal(t, mlTestWorkspace+"/computes/cpu", s.cacheRunAs.computeID)

		sd, err := s.systemMetadata()
		require.NoError(t, err)
		assert.Equal(t, "alex@example.com", sd.CreatedBy.Data)
		assert.Equal(t, "User", sd.CreatedByType.Data)
		assert.Equal(t, "Application", sd.LastModifiedByType.Data)
	})

	t.Run("recurrence schedule that invokes a batch endpoint", func(t *testing.T) {
		s := decodeMlSchedule(t, "weekly", `{
			"isEnabled":true,
			"trigger":{"triggerType":"Recurrence","frequency":"Week","interval":2,"endTime":"2027-01-01T00:00:00"},
			"action":{"actionType":"InvokeBatchEndpoint","endpointInvocationDefinition":{"a":"b"}}}`)
		assert.True(t, s.Enabled.Data)
		assert.Equal(t, "Recurrence", s.TriggerType.Data)
		assert.Equal(t, "Week", s.RecurrenceFrequency.Data)
		assert.Equal(t, int64(2), s.RecurrenceInterval.Data)
		assert.True(t, s.CronExpression.IsNull())
		assert.Equal(t, "2027-01-01T00:00:00", s.EndTime.Data)
		assert.Equal(t, "InvokeBatchEndpoint", s.ActionType.Data)
		assert.True(t, s.JobType.IsNull())
		assert.True(t, s.JobIdentityType.IsNull())

		mi, err := s.jobManagedIdentity()
		require.NoError(t, err)
		assert.Nil(t, mi)
		assert.True(t, s.JobManagedIdentity.IsNull())
		compute, err := s.jobCompute()
		require.NoError(t, err)
		assert.Nil(t, compute)
		assert.True(t, s.JobCompute.IsNull())
	})

	t.Run("action the SDK does not model", func(t *testing.T) {
		s := decodeMlSchedule(t, "import", `{"trigger":{"triggerType":"Cron"},"action":{"actionType":"ImportData"}}`)
		assert.Equal(t, "ImportData", s.ActionType.Data)
		assert.True(t, s.Enabled.IsNull(), "an absent flag is unknown, not disabled")
	})

	t.Run("no properties", func(t *testing.T) {
		s := decodeMlSchedule(t, "empty", `null`)
		assert.True(t, s.TriggerType.IsNull())
		assert.True(t, s.ActionType.IsNull())
	})
}

func TestMlJobToMql(t *testing.T) {
	// Synthetic: every body is shaped after the Microsoft.MachineLearningServices
	// 2024-04-01 REST reference; no target showed this.
	decode := func(t *testing.T, name, properties string) *mqlAzureSubscriptionMachineLearningServiceWorkspaceJob {
		t.Helper()
		var j ml.JobBase
		require.NoError(t, json.Unmarshal([]byte(`{"id":"`+mlTestWorkspace+`/jobs/`+name+`","name":"`+name+`","properties":`+properties+`}`), &j))
		res, err := mlJobToMql(cacheIDTestRuntime(), &j)
		require.NoError(t, err)
		return res
	}

	job := decode(t, "a", `{"jobType":"Pipeline","status":"Running","experimentName":"churn","displayName":"Churn",
		"tags":{"team":"ml"},"identity":{"identityType":"UserIdentity"}}`)
	assert.Equal(t, "Pipeline", job.JobType.Data)
	assert.Equal(t, "Running", job.Status.Data)
	assert.Equal(t, "churn", job.ExperimentName.Data)
	assert.Equal(t, "Churn", job.DisplayName.Data)
	assert.Equal(t, map[string]any{"team": "ml"}, job.Tags.Data)
	assert.Equal(t, "UserIdentity", job.IdentityType.Data)
	mi, err := job.managedIdentity()
	require.NoError(t, err)
	assert.Nil(t, mi)
	assert.True(t, job.ManagedIdentity.IsNull())

	bare := decode(t, "b", `{"jobType":"Spark"}`)
	assert.True(t, bare.IdentityType.IsNull(), "an unset identity is not reported as a token")
	assert.True(t, bare.Status.IsNull())
	compute, err := bare.compute()
	require.NoError(t, err)
	assert.Nil(t, compute)
	assert.True(t, bare.Compute.IsNull())

	assert.True(t, decode(t, "c", `null`).JobType.IsNull())
}

func TestMlJobRunAsFrom(t *testing.T) {
	const identityID = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai"
	// Synthetic: a managed identity named by each of the three IDs, and a
	// system-assigned one that names none; no target showed this.
	got := mlJobRunAsFrom(&ml.JobBaseProperties{Identity: &ml.ManagedIdentity{
		IdentityType: new(ml.IdentityConfigurationTypeManaged),
		ResourceID:   new(identityID),
		ClientID:     new("client"),
		ObjectID:     new("object"),
	}})
	assert.Equal(t, mlJobRunAs{
		identityType:       new("Managed"),
		identityResourceID: identityID,
		identityClientID:   "client",
		identityObjectID:   "object",
	}, got)

	system := mlJobRunAsFrom(&ml.JobBaseProperties{Identity: &ml.ManagedIdentity{IdentityType: new(ml.IdentityConfigurationTypeManaged)}})
	assert.Equal(t, mlJobRunAs{identityType: new("Managed")}, system)
	assert.Equal(t, mlJobRunAs{}, mlJobRunAsFrom(nil))
}

func TestUserAssignedIdentityByClient(t *testing.T) {
	// Synthetic: one identity without a client ID and one in upper case.
	blank := &mqlAzureSubscriptionManagedIdentity{ClientId: setString("")}
	match := &mqlAzureSubscriptionManagedIdentity{ClientId: setString("AAAAAAAA-1111-4111-8111-111111111111")}
	list := []any{blank, "not-an-identity", match}
	assert.Same(t, match, userAssignedIdentityByClient(list, "aaaaaaaa-1111-4111-8111-111111111111"))
	assert.Nil(t, userAssignedIdentityByClient(list, "bbbbbbbb-1111-4111-8111-111111111111"))
	assert.Nil(t, userAssignedIdentityByClient(list, ""), "an empty client ID never matches an identity without one")
}

func TestMlComputeByID(t *testing.T) {
	// Synthetic: ARM IDs that differ only in case name the same compute.
	cpu := &mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute{Id: setString(mlTestWorkspace + "/computes/cpu")}
	gpu := &mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute{Id: setString(mlTestWorkspace + "/computes/gpu")}
	list := []any{cpu, gpu}
	assert.Same(t, gpu, mlComputeByID(list, "/subscriptions/s/resourcegroups/RG/providers/Microsoft.MachineLearningServices/workspaces/ws/computes/GPU"))
	assert.Nil(t, mlComputeByID(list, "/subscriptions/s/resourceGroups/rg/providers/Microsoft.MachineLearningServices/virtualclusters/vc"))
}

// linkedPage is one page of a fake workspace listing.
type linkedPage struct {
	rows []*string
	next *string
}

// linkedPager returns pages in order, then the last one forever while it still
// carries a next link.
type linkedPager struct {
	pages []linkedPage
	calls int
	err   error
}

func (p *linkedPager) More() bool {
	return p.calls == 0 || p.pages[min(p.calls, len(p.pages))-1].next != nil
}

func (p *linkedPager) NextPage(context.Context) (linkedPage, error) {
	if p.err != nil {
		return linkedPage{}, p.err
	}
	p.calls++
	return p.pages[min(p.calls, len(p.pages))-1], nil
}

func TestMlCollect(t *testing.T) {
	// Synthetic: fake pagers; no target showed this.
	page := func(p linkedPage) ([]*string, *string) { return p.rows, p.next }
	pages := []linkedPage{
		{rows: []*string{new("a"), nil, new("b")}, next: new("p2")},
		{rows: []*string{new("c"), new("d")}},
	}

	all, err := mlCollect(context.Background(), &linkedPager{pages: pages}, page, 0)
	require.NoError(t, err)
	assert.Equal(t, []*string{new("a"), new("b"), new("c"), new("d")}, all)

	limited := &linkedPager{pages: pages}
	some, err := mlCollect(context.Background(), limited, page, 2)
	require.NoError(t, err)
	assert.Equal(t, []*string{new("a"), new("b")}, some)
	assert.Equal(t, 1, limited.calls, "no page is fetched past the limit")

	_, err = mlCollect(context.Background(), &linkedPager{pages: []linkedPage{{next: new("same")}}}, page, 0)
	assert.Error(t, err, "a next link that repeats must not loop forever")

	boom := errors.New("boom")
	_, err = mlCollect(context.Background(), &linkedPager{err: boom}, page, 0)
	assert.ErrorIs(t, err, boom)
}

func TestMlReadError(t *testing.T) {
	const perm = "Microsoft.MachineLearningServices/workspaces/jobs/read"
	// Synthetic: a refusal must be an error whether or not structured errors
	// are enabled, since these fields never shipped a null for it.
	setStructuredErrors(t, false)
	var denied *llx.Error
	require.ErrorAs(t, mlReadError(armError(http.StatusForbidden, ""), perm), &denied)
	assert.ErrorIs(t, denied, llx.ErrForbidden)
	assert.Equal(t, []string{perm}, denied.Permissions)

	throttled := armError(http.StatusTooManyRequests, "")
	assert.Equal(t, throttled, mlReadError(throttled, perm))
}
