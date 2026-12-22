// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

const testAccountPath = "/accounts/" + testAccountID

func newTestWorker(env *testEnv, name string) *mqlCloudflareWorkersWorker {
	w := &mqlCloudflareWorkersWorker{MqlRuntime: env.Runtime}
	w.Id.Data = name
	w.accountID = testAccountID
	return w
}

// Synthetic: the documented response shapes. No live account was read by any
// test in this file.
func TestWorkerCronTriggers(t *testing.T) {
	env := setupTestEnv(t)
	env.Mux.HandleFunc(testAccountPath+"/workers/scripts/nightly/schedules", func(w http.ResponseWriter, _ *http.Request) {
		jsonResponse(w, `{"success":true,"errors":[],"messages":[],"result":{"schedules":[
			{"cron":"0 3 * * *","created_on":"2026-01-02T03:04:05.123456Z","modified_on":"2026-02-03T04:05:06Z"},
			{"cron":"*/5 * * * *"}]}}`)
	})
	env.Mux.HandleFunc(testAccountPath+"/workers/scripts/locked/schedules", refuse(http.StatusForbidden))

	res, err := newTestWorker(env, "nightly").cronTriggers()
	require.NoError(t, err)
	require.Len(t, res, 2)
	first, second := res[0].(*mqlCloudflareWorkersWorkerCronTrigger), res[1].(*mqlCloudflareWorkersWorkerCronTrigger)
	assert.Equal(t, "0 3 * * *", first.Cron.Data)
	assert.Equal(t, time.February, first.UpdatedAt.Data.UTC().Month())
	assert.Equal(t, 2026, first.CreatedAt.Data.UTC().Year())
	assert.Equal(t, "*/5 * * * *", second.Cron.Data)
	assert.Nil(t, second.CreatedAt.Data)

	_, err = newTestWorker(env, "locked").cronTriggers()
	assert.ErrorIs(t, err, llx.ErrForbidden, "a refusal must not read as a Worker with no schedule")
}

// Synthetic: a member, an author who left, and a deployment with no author.
func TestWorkerDeploymentAuthor(t *testing.T) {
	env := setupTestEnv(t)
	createTestAccount(t, env)
	deploymentCalls, memberCalls := 0, 0
	env.Mux.HandleFunc(testAccountPath+"/workers/scripts/api/deployments", func(w http.ResponseWriter, r *http.Request) {
		deploymentCalls++
		assert.Equal(t, "100", r.URL.Query().Get("per_page"))
		jsonResponse(w, `{"success":true,"errors":[],"messages":[],"result":{"deployments":[
			{"id":"d3","created_on":"2026-01-03T00:00:00Z","source":"wrangler","author_email":"Ada@example.com",
			 "strategy":"percentage","versions":[],"annotations":{"workers/triggered_by":"deployment","workers/message":"m"}},
			{"id":"d2","created_on":"2026-01-02T00:00:00Z","source":"api","author_email":"gone@example.com","strategy":"percentage","versions":[]},
			{"id":"d1","created_on":"2026-01-01T00:00:00Z","source":"dash","strategy":"percentage","versions":[]}]}}`)
	})
	env.Mux.HandleFunc(testAccountPath+"/members", func(w http.ResponseWriter, _ *http.Request) {
		memberCalls++
		jsonResponse(w, `{"success":true,"result":[{"id":"m1","status":"accepted","user":{"id":"u1","email":"ada@example.com"}}],
			"result_info":{"page":1,"total_pages":1}}`)
	})

	res, err := newTestWorker(env, "api").deployments()
	require.NoError(t, err)
	require.Len(t, res, 3)
	assert.Equal(t, 1, deploymentCalls, "one page is read per Worker")

	latest := res[0].(*mqlCloudflareWorkersWorkerDeployment)
	assert.Equal(t, "wrangler", latest.Source.Data)
	assert.Equal(t, "deployment", latest.TriggeredBy.Data)
	author, err := latest.author()
	require.NoError(t, err)
	require.NotNil(t, author, "email addresses match without regard to case")
	assert.Equal(t, "m1", author.Id.Data)

	departed := res[1].(*mqlCloudflareWorkersWorkerDeployment)
	assert.True(t, departed.TriggeredBy.IsNull())
	author, err = departed.author()
	require.NoError(t, err)
	assert.Nil(t, author)
	assert.True(t, departed.Author.IsNull())
	assert.Equal(t, "gone@example.com", departed.AuthorEmail.Data)

	anonymous := res[2].(*mqlCloudflareWorkersWorkerDeployment)
	assert.True(t, anonymous.AuthorEmail.IsNull())
	_, err = anonymous.author()
	require.NoError(t, err)
	assert.True(t, anonymous.Author.IsNull())

	assert.Equal(t, 1, memberCalls, "members are listed once per account")
}

// Synthetic: the member list is refused. members() degrades that to an empty
// list, which must not make every author read as an outsider.
func TestWorkerDeploymentAuthorRefused(t *testing.T) {
	env := setupTestEnv(t)
	acc := createTestAccount(t, env)
	env.Mux.HandleFunc(testAccountPath+"/members", refuse(http.StatusForbidden))

	d := &mqlCloudflareWorkersWorkerDeployment{MqlRuntime: env.Runtime}
	d.accountID = testAccountID
	d.AuthorEmail.Data = "ada@example.com"
	_, err := d.author()
	assert.ErrorIs(t, err, llx.ErrForbidden)
	assert.False(t, d.Author.IsNull())

	members, err := acc.members()
	require.NoError(t, err)
	assert.Empty(t, members)
}

// Synthetic: a scheduled Workflow, and one whose script was deleted.
func TestAccountWorkflows(t *testing.T) {
	env := setupTestEnv(t)
	acc := createTestAccount(t, env)
	env.Mux.HandleFunc(testAccountPath+"/workflows", func(w http.ResponseWriter, r *http.Request) {
		// The SDK stops at the first empty page.
		if page := r.URL.Query().Get("page"); page != "" && page != "1" {
			jsonResponse(w, `{"success":true,"result":[],"result_info":{"page":2,"per_page":100}}`)
			return
		}
		jsonResponse(w, `{"success":true,"errors":[],"messages":[],"result":[
			{"id":"wf1","name":"digest","class_name":"Digest","script_name":"api","instances":{},
			 "created_on":"2026-01-01T00:00:00Z","modified_on":"2026-01-02T00:00:00Z","triggered_on":"2026-01-03T00:00:00Z",
			 "jurisdiction":"eu","script_deleted":false,
			 "schedules":[{"cron":"0 6 * * 1","next_instance":"2026-01-05T06:00:00Z"}]},
			{"id":"wf2","name":"orphan","class_name":"Orphan","script_name":"removed","instances":{},
			 "created_on":"2026-01-01T00:00:00Z","modified_on":"2026-01-02T00:00:00Z","triggered_on":null}],
			"result_info":{"page":1,"per_page":100}}`)
	})
	env.Mux.HandleFunc(testAccountPath+"/workers/scripts", func(w http.ResponseWriter, _ *http.Request) {
		jsonResponse(w, `{"success":true,"result":[{"id":"api","etag":"e","size":1}]}`)
	})

	res, err := acc.workflows()
	require.NoError(t, err)
	require.Len(t, res, 2)

	digest := res[0].(*mqlCloudflareAccountWorkflow)
	require.Len(t, digest.Schedules.Data, 1)
	schedule := digest.Schedules.Data[0].(*mqlCloudflareAccountWorkflowSchedule)
	assert.Equal(t, "0 6 * * 1", schedule.Cron.Data)
	assert.Equal(t, 6, schedule.NextRunAt.Data.UTC().Hour())
	assert.Equal(t, "eu", digest.Jurisdiction.Data)
	assert.False(t, digest.ScriptDeleted.IsNull())
	worker, err := digest.worker()
	require.NoError(t, err)
	require.NotNil(t, worker)
	assert.Equal(t, "api", worker.Id.Data)

	orphan := res[1].(*mqlCloudflareAccountWorkflow)
	assert.Empty(t, orphan.Schedules.Data)
	assert.Nil(t, orphan.LastTriggeredAt.Data, "never triggered is null, not year 1")
	assert.True(t, orphan.ScriptDeleted.IsNull(), "an unreported value is null, not false")
	assert.True(t, orphan.Jurisdiction.IsNull())
	worker, err = orphan.worker()
	require.NoError(t, err)
	assert.Nil(t, worker)
	assert.True(t, orphan.Worker.IsNull())
}

func TestAccountWorkflowsRefused(t *testing.T) {
	env := setupTestEnv(t)
	acc := createTestAccount(t, env)
	env.Mux.HandleFunc(testAccountPath+"/workflows", refuse(http.StatusForbidden))
	_, err := acc.workflows()
	assert.ErrorIs(t, err, llx.ErrForbidden)
}
