// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	hfmodels "go.mondoo.com/mql/providers/huggingface/internal/huggingface-hub-go/models"
)

// Synthetic: a job shaped after JobInfo in the Hub OpenAPI document; no live
// account was checked.
func TestJobArgs(t *testing.T) {
	timeout := float64(5400)
	msg := "Job failed with exit code 1"
	j := hfmodels.Job{
		ID:          "j1",
		CreatedAt:   "2026-07-22T16:06:25.079Z",
		StartedAt:   "2026-07-22T16:06:31.079Z",
		DockerImage: "python:3.12",
		Flavor:      "a10g-small",
		Timeout:     &timeout,
		Labels:      map[string]string{"team": "ml"},
		Secrets:     hfmodels.JobSecretNames{"HF_TOKEN"},
		Expose:      &hfmodels.JobExpose{Ports: []int64{8000, 8080}, PortsPublic: []int64{8080}},
		Owner:       hfmodels.JobAccount{ID: "o1", Name: "acme", Type: "org"},
		CreatedBy:   hfmodels.JobAccount{ID: "u1", Name: "alice"},
		Initiator:   &hfmodels.JobInitiator{ID: "u1", Type: "user", Name: "alice"},
		Status:      hfmodels.JobStatus{Stage: "ERROR", Message: &msg, SSHURL: "ssh://j1@ssh.hf.jobs"},
	}
	args := jobArgs(j)
	assert.Equal(t, "huggingface.job/j1", args["__id"].Value)
	assert.Equal(t, new(time.Date(2026, 7, 22, 16, 6, 31, 79000000, time.UTC)), args["startedAt"].Value)
	assert.Nil(t, args["finishedAt"].Value)
	assert.Equal(t, "python:3.12", args["dockerImage"].Value)
	assert.Nil(t, args["spaceId"].Value)
	assert.Equal(t, "a10g-small", args["flavor"].Value)
	assert.Equal(t, "acme", args["owner"].Value)
	assert.Equal(t, "alice", args["createdBy"].Value)
	assert.Equal(t, "user", args["initiatorType"].Value)
	assert.Equal(t, "alice", args["initiatorName"].Value)
	assert.Equal(t, map[string]any{"team": "ml"}, args["labels"].Value)
	assert.Equal(t, []any{"HF_TOKEN"}, args["secretNames"].Value)
	assert.Equal(t, []any{int64(8000), int64(8080)}, args["exposedPorts"].Value)
	assert.Equal(t, []any{int64(8080)}, args["publicPorts"].Value)
	assert.Equal(t, "ssh://j1@ssh.hf.jobs", args["sshUrl"].Value)
	assert.Equal(t, int64(5400), args["timeout"].Value)
	assert.Equal(t, "ERROR", args["stage"].Value)
	assert.Equal(t, msg, args["statusMessage"].Value)
	_, hasEnv := args["environment"]
	assert.False(t, hasEnv)
}

// Synthetic: a job started by a schedule, with nothing optional set; no live
// account showed this. A trigger that is not a user or organization has no
// name, a missing limit stays null rather than zero, and absent labels,
// secrets and ports read as none.
func TestJobArgsAbsentFields(t *testing.T) {
	args := jobArgs(hfmodels.Job{
		ID:        "j2",
		SpaceID:   "acme/runner",
		Initiator: &hfmodels.JobInitiator{ID: "s1", Type: "scheduled-job", Name: "ignored"},
		Status:    hfmodels.JobStatus{Stage: "SCHEDULING"},
	})
	assert.Equal(t, "acme/runner", args["spaceId"].Value)
	assert.Nil(t, args["dockerImage"].Value)
	assert.Equal(t, "scheduled-job", args["initiatorType"].Value)
	assert.Nil(t, args["initiatorName"].Value)
	assert.Nil(t, args["timeout"].Value)
	assert.Nil(t, args["sshUrl"].Value)
	assert.Nil(t, args["statusMessage"].Value)
	assert.Nil(t, args["startedAt"].Value)
	assert.Equal(t, map[string]any{}, args["labels"].Value)
	assert.Equal(t, []any{}, args["secretNames"].Value)
	assert.Equal(t, []any{}, args["exposedPorts"].Value)
	assert.Equal(t, []any{}, args["publicPorts"].Value)

	none := jobArgs(hfmodels.Job{ID: "j3"})
	assert.Nil(t, none["initiatorType"].Value)
	assert.Nil(t, none["initiatorName"].Value)
}

// Synthetic: a scheduled job shaped after ScheduledJobInfo in the Hub OpenAPI
// document; no live account was checked.
func TestScheduledJobArgs(t *testing.T) {
	yes, no := true, false
	timeout := float64(600)
	s := hfmodels.ScheduledJob{
		ID:          "s1",
		CreatedAt:   "2026-07-22T16:00:00.000Z",
		Schedule:    "0 9 * * 1",
		Suspend:     &yes,
		Concurrency: &no,
		Status: hfmodels.ScheduledJobStatus{
			LastJob:      &hfmodels.ScheduledLastJob{ID: "j1", At: "2026-07-28T09:00:00.000Z"},
			NextJobRunAt: "2026-08-04T09:00:00.000Z",
		},
		Owner: hfmodels.JobAccount{Name: "acme", Type: "org"},
		JobSpec: hfmodels.JobSpec{
			DockerImage: "python:3.12",
			Flavor:      "cpu-basic",
			Timeout:     &timeout,
			Secrets:     hfmodels.JobSecretNames{"HF_TOKEN"},
			Expose:      &hfmodels.JobExpose{Ports: []int64{8000}},
		},
	}
	args := scheduledJobArgs(s)
	assert.Equal(t, "huggingface.scheduledJob/s1", args["__id"].Value)
	assert.Equal(t, "0 9 * * 1", args["schedule"].Value)
	assert.Equal(t, true, args["suspend"].Value)
	assert.Equal(t, false, args["concurrency"].Value)
	assert.Equal(t, new(time.Date(2026, 7, 28, 9, 0, 0, 0, time.UTC)), args["lastJobAt"].Value)
	assert.Equal(t, new(time.Date(2026, 8, 4, 9, 0, 0, 0, time.UTC)), args["nextJobRunAt"].Value)
	assert.Equal(t, "acme", args["owner"].Value)
	assert.Equal(t, "python:3.12", args["dockerImage"].Value)
	assert.Equal(t, "cpu-basic", args["flavor"].Value)
	assert.Equal(t, int64(600), args["timeout"].Value)
	assert.Equal(t, []any{"HF_TOKEN"}, args["secretNames"].Value)
	assert.Equal(t, []any{int64(8000)}, args["exposedPorts"].Value)
	assert.Equal(t, []any{}, args["publicPorts"].Value)

	// Synthetic: a schedule that has not run yet and did not report its flags.
	fresh := scheduledJobArgs(hfmodels.ScheduledJob{ID: "s2"})
	assert.Nil(t, fresh["lastJobAt"].Value)
	assert.Nil(t, fresh["suspend"].Value, "an unreported suspend flag must not read as active")
	assert.Nil(t, fresh["concurrency"].Value)
}

// Synthetic: who set up a schedule and why it is suspended; no live account was
// checked. Both stay null when the Hub leaves them out.
func TestScheduledJobArgsInitiator(t *testing.T) {
	args := scheduledJobArgs(hfmodels.ScheduledJob{
		ID:            "s1",
		Initiator:     &hfmodels.JobAccount{ID: "u1", Name: "alice", Type: "user"},
		SuspendReason: "owner has no credits",
	})
	assert.Equal(t, "user", args["initiatorType"].Value)
	assert.Equal(t, "alice", args["initiatorName"].Value)
	assert.Equal(t, "owner has no credits", args["suspendReason"].Value)

	bare := scheduledJobArgs(hfmodels.ScheduledJob{ID: "s2"})
	assert.Nil(t, bare["initiatorType"].Value)
	assert.Nil(t, bare["initiatorName"].Value)
	assert.Nil(t, bare["suspendReason"].Value)
}

// Synthetic: one token held by a job and by the schedule that started it. The
// two resources must not share an id, since each resolves its owner in the
// namespace of its own job.
func TestJobAccessTokenArgs(t *testing.T) {
	tok := hfmodels.JobToken{OwnerName: "acme-ci", OrgName: "acme", TokenRole: "fineGrained", TokenID: "t1"}
	a := jobAccessTokenArgs("huggingface.job/x", tok)
	b := jobAccessTokenArgs("huggingface.scheduledJob/x", tok)
	assert.NotEqual(t, a["__id"].Value, b["__id"].Value)
	assert.Equal(t, "t1", a["id"].Value)
	assert.Equal(t, "acme-ci", a["ownerName"].Value)
	assert.Equal(t, "acme", a["organizationName"].Value)
	assert.Equal(t, "fineGrained", a["role"].Value)

	bare := jobAccessTokenArgs("huggingface.job/y", hfmodels.JobToken{OwnerName: "alice"})
	assert.Nil(t, bare["id"].Value)
	assert.Nil(t, bare["organizationName"].Value)
	assert.Nil(t, bare["role"].Value)
}
