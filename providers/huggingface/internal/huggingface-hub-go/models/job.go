// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package models

import (
	"encoding/json"
	"sort"
)

// Job is one entry of GET /api/jobs/{namespace} (JobInfo in the Hub OpenAPI
// document). Exactly one of DockerImage and SpaceID names what the job runs.
// The environment, the command and its arguments are never decoded: the
// environment holds values, and the command line can carry them too.
type Job struct {
	ID          string `json:"id"`
	CreatedAt   string `json:"createdAt"`
	StartedAt   string `json:"startedAt"`
	FinishedAt  string `json:"finishedAt"`
	DockerImage string `json:"dockerImage"`
	SpaceID     string `json:"spaceId"`
	Flavor      string `json:"flavor"`
	// Timeout is the run time limit in seconds. Nil when the job has none.
	Timeout   *float64          `json:"timeout"`
	Labels    map[string]string `json:"labels"`
	Secrets   JobSecretNames    `json:"secrets"`
	Expose    *JobExpose        `json:"expose"`
	Owner     JobAccount        `json:"owner"`
	CreatedBy JobAccount        `json:"createdBy"`
	Initiator *JobInitiator     `json:"initiator"`
	Status    JobStatus         `json:"status"`
	HFToken   *JobToken         `json:"hfToken"`
}

// JobToken describes the Hugging Face access token a job holds. It is absent
// on a job without one. The token value is never part of it; settingsUrl, a
// link to the token's settings page, is not decoded.
type JobToken struct {
	OwnerName string `json:"ownerName"`
	OrgName   string `json:"orgName"`
	TokenRole string `json:"tokenRole"`
	TokenID   string `json:"tokenId"`
}

// JobAccount is the user or organization a job belongs to, or the user who
// created it. Type is user or org; createdBy carries no type.
type JobAccount struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
}

// JobInitiator is what started a job: a user or an organization (Type user or
// org, with Name set), a scheduled job (scheduled-job), another job it was
// duplicated from (duplicated-job), or a webhook (webhook). ID names the
// initiator of each type.
type JobInitiator struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	Name string `json:"name"`
}

// JobExpose lists the ports a job serves through the Jobs proxy. Ports
// includes the public ones; PortsPublic are reachable without authentication.
type JobExpose struct {
	Ports       []int64 `json:"ports"`
	PortsPublic []int64 `json:"portsPublic"`
}

// JobStatus is the lifecycle stage of a job, the message that explains it, and
// the SSH endpoint of a job started with SSH access.
type JobStatus struct {
	Stage   string  `json:"stage"`
	Message *string `json:"message"`
	SSHURL  string  `json:"sshUrl"`
}

// JobSecretNames keeps the names of a job's secret environment variables. The
// list endpoints send the names as an array; a job specification sent as an
// object of name to value is reduced to its sorted keys while decoding, so a
// value is never held. Nil when the field was absent or null.
type JobSecretNames []string

func (s *JobSecretNames) UnmarshalJSON(data []byte) error {
	var names []string
	if err := json.Unmarshal(data, &names); err == nil {
		*s = names
		return nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	if m == nil {
		*s = nil
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	*s = keys
	return nil
}

// ScheduledJob is one entry of GET /api/scheduled-jobs/{namespace}
// (ScheduledJobInfo in the Hub OpenAPI document).
type ScheduledJob struct {
	ID        string `json:"id"`
	CreatedAt string `json:"createdAt"`
	// Schedule is a cron expression or one of @annually, @yearly, @monthly,
	// @weekly, @daily, or @hourly.
	Schedule    string             `json:"schedule"`
	Suspend     *bool              `json:"suspend"`
	Concurrency *bool              `json:"concurrency"`
	Status      ScheduledJobStatus `json:"status"`
	Owner       JobAccount         `json:"owner"`
	JobSpec     JobSpec            `json:"jobSpec"`
	// Initiator is the user or organization that set up the schedule.
	Initiator     *JobAccount `json:"initiator"`
	SuspendReason string      `json:"suspendReason"`
}

// ScheduledJobStatus names the last job the schedule started and when it
// starts the next one. LastJob is null before the first run.
type ScheduledJobStatus struct {
	LastJob      *ScheduledLastJob `json:"lastJob"`
	NextJobRunAt string            `json:"nextJobRunAt"`
}

type ScheduledLastJob struct {
	ID string `json:"id"`
	At string `json:"at"`
}

// JobSpec is the job a schedule starts. As with Job, the environment, the
// command and its arguments are never decoded.
type JobSpec struct {
	DockerImage string            `json:"dockerImage"`
	SpaceID     string            `json:"spaceId"`
	Flavor      string            `json:"flavor"`
	Timeout     *float64          `json:"timeout"`
	Labels      map[string]string `json:"labels"`
	Secrets     JobSecretNames    `json:"secrets"`
	Expose      *JobExpose        `json:"expose"`
	HFToken     *JobToken         `json:"hfToken"`
}
