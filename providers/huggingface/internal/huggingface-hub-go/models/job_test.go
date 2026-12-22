// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package models

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: a job shaped after JobInfo in the Hub OpenAPI document
// (https://huggingface.co/.well-known/openapi.json, read 2026-12-03); no live
// account was checked. The environment carries a value that must not survive
// decoding.
func TestJobDecode(t *testing.T) {
	raw := `{
		"id": "687fb701029421ae5549d998",
		"type": "job",
		"createdAt": "2026-07-22T16:06:25.079Z",
		"startedAt": "2026-07-22T16:06:31.079Z",
		"spaceId": "acme/runner",
		"flavor": "a10g-small",
		"timeout": 5400,
		"environment": {"DB_PASSWORD": "hunter2"},
		"command": ["python", "train.py", "--token", "hunter2"],
		"secrets": ["HF_TOKEN", "WANDB_API_KEY"],
		"labels": {"team": "ml"},
		"expose": {"ports": [8000, 8080], "portsPublic": [8080]},
		"owner": {"id": "5e9ecfc04957053f60648a3e", "name": "acme", "type": "org", "avatarUrl": "x"},
		"createdBy": {"id": "5e9ecfc04957053f60648a3f", "name": "alice"},
		"initiator": {"type": "scheduled-job", "id": "687fb701029421ae5549d999"},
		"status": {"stage": "RUNNING", "message": null, "sshUrl": "ssh://687fb701029421ae5549d998@ssh.hf.jobs"}
	}`
	var j Job
	require.NoError(t, json.Unmarshal([]byte(raw), &j))
	assert.Equal(t, "687fb701029421ae5549d998", j.ID)
	assert.Equal(t, "2026-07-22T16:06:31.079Z", j.StartedAt)
	assert.Equal(t, "", j.FinishedAt)
	assert.Equal(t, "acme/runner", j.SpaceID)
	assert.Equal(t, "", j.DockerImage)
	assert.Equal(t, "a10g-small", j.Flavor)
	require.NotNil(t, j.Timeout)
	assert.Equal(t, float64(5400), *j.Timeout)
	assert.Equal(t, JobSecretNames{"HF_TOKEN", "WANDB_API_KEY"}, j.Secrets)
	assert.Equal(t, map[string]string{"team": "ml"}, j.Labels)
	require.NotNil(t, j.Expose)
	assert.Equal(t, []int64{8000, 8080}, j.Expose.Ports)
	assert.Equal(t, []int64{8080}, j.Expose.PortsPublic)
	assert.Equal(t, "acme", j.Owner.Name)
	assert.Equal(t, "org", j.Owner.Type)
	assert.Equal(t, "alice", j.CreatedBy.Name)
	require.NotNil(t, j.Initiator)
	assert.Equal(t, "scheduled-job", j.Initiator.Type)
	assert.Equal(t, "687fb701029421ae5549d999", j.Initiator.ID)
	assert.Equal(t, "RUNNING", j.Status.Stage)
	assert.Nil(t, j.Status.Message)
	assert.Equal(t, "ssh://687fb701029421ae5549d998@ssh.hf.jobs", j.Status.SSHURL)

	reencoded, err := json.Marshal(j)
	require.NoError(t, err)
	assert.NotContains(t, string(reencoded), "hunter2", "environment values and the command line are never held")
}

// Synthetic: secrets as an array of names (the list response) and as an
// object of name to value (a job specification); no live account sent the
// object form. Only names survive either way.
func TestJobSecretNamesDecode(t *testing.T) {
	var s JobSecretNames
	require.NoError(t, json.Unmarshal([]byte(`["B","A"]`), &s))
	assert.Equal(t, JobSecretNames{"B", "A"}, s)

	s = nil
	require.NoError(t, json.Unmarshal([]byte(`{"TOKEN_B":"v2","TOKEN_A":"v1"}`), &s))
	assert.Equal(t, JobSecretNames{"TOKEN_A", "TOKEN_B"}, s)

	var j struct {
		Secrets JobSecretNames `json:"secrets"`
	}
	require.NoError(t, json.Unmarshal([]byte(`{"secrets":null}`), &j))
	assert.Nil(t, j.Secrets)
	require.NoError(t, json.Unmarshal([]byte(`{}`), &j))
	assert.Nil(t, j.Secrets)

	assert.Error(t, json.Unmarshal([]byte(`"HF_TOKEN"`), &s))
}

// Synthetic: a scheduled job shaped after ScheduledJobInfo in the Hub OpenAPI
// document; no live account was checked.
func TestScheduledJobDecode(t *testing.T) {
	raw := `{
		"id": "687fb701029421ae5549d999",
		"type": "scheduled-job",
		"createdAt": "2026-07-22T16:00:00.000Z",
		"schedule": "0 9 * * 1",
		"suspend": true,
		"concurrency": false,
		"suspendReason": "owner has no credits",
		"initiator": {"id": "0123456789abcdef01234567", "name": "alice", "type": "user", "avatarUrl": "x"},
		"status": {"lastJob": {"id": "687fb701029421ae5549d998", "at": "2026-07-28T09:00:00.000Z"}, "nextJobRunAt": "2026-08-04T09:00:00.000Z"},
		"owner": {"id": "5e9ecfc04957053f60648a3e", "name": "acme", "type": "org", "avatarUrl": "x"},
		"jobSpec": {
			"dockerImage": "python:3.12",
			"flavor": "cpu-basic",
			"timeout": 600,
			"environment": {"DB_PASSWORD": "hunter2"},
			"secrets": ["HF_TOKEN"],
			"hfToken": {"ownerName": "acme-ci", "orgName": "acme", "tokenRole": "fineGrained", "tokenId": "bbbbbbbbbbbbbbbbbbbbbbbb", "settingsUrl": "https://example.com/settings"},
			"labels": {"name": "weekly"},
			"expose": {"ports": [8000], "portsPublic": []}
		}
	}`
	var s ScheduledJob
	require.NoError(t, json.Unmarshal([]byte(raw), &s))
	assert.Equal(t, "0 9 * * 1", s.Schedule)
	require.NotNil(t, s.Suspend)
	assert.True(t, *s.Suspend)
	require.NotNil(t, s.Concurrency)
	assert.False(t, *s.Concurrency)
	require.NotNil(t, s.Status.LastJob)
	assert.Equal(t, "687fb701029421ae5549d998", s.Status.LastJob.ID)
	assert.Equal(t, "2026-07-28T09:00:00.000Z", s.Status.LastJob.At)
	assert.Equal(t, "2026-08-04T09:00:00.000Z", s.Status.NextJobRunAt)
	assert.Equal(t, "python:3.12", s.JobSpec.DockerImage)
	assert.Equal(t, "owner has no credits", s.SuspendReason)
	assert.Equal(t, &JobAccount{ID: "0123456789abcdef01234567", Name: "alice", Type: "user"}, s.Initiator)
	assert.Equal(t, &JobToken{OwnerName: "acme-ci", OrgName: "acme", TokenRole: "fineGrained", TokenID: "bbbbbbbbbbbbbbbbbbbbbbbb"}, s.JobSpec.HFToken)
	require.NotNil(t, s.JobSpec.Timeout)
	assert.Equal(t, float64(600), *s.JobSpec.Timeout)
	assert.Equal(t, JobSecretNames{"HF_TOKEN"}, s.JobSpec.Secrets)
	assert.Equal(t, []int64{}, s.JobSpec.Expose.PortsPublic)

	reencoded, err := json.Marshal(s)
	require.NoError(t, err)
	assert.NotContains(t, string(reencoded), "hunter2")
}

// Synthetic: a job of GET /api/jobs/{namespace} carries the token at its top
// level, and a job without one leaves the field out; no live account was
// checked.
func TestJobTokenDecode(t *testing.T) {
	var j Job
	require.NoError(t, json.Unmarshal([]byte(`{"id":"j1","hfToken":{"ownerName":"alice","tokenRole":"write"}}`), &j))
	assert.Equal(t, &JobToken{OwnerName: "alice", TokenRole: "write"}, j.HFToken)

	var bare Job
	require.NoError(t, json.Unmarshal([]byte(`{"id":"j2"}`), &bare))
	assert.Nil(t, bare.HFToken)
}
