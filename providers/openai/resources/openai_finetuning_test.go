// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/openai/openai-go/v4"
	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func testFineTuningJob(id, fineTunedModel string) *mqlOpenaiFineTuningJob {
	return &mqlOpenaiFineTuningJob{
		Id:             plugin.TValue[string]{Data: id, State: plugin.StateIsSet},
		FineTunedModel: plugin.TValue[string]{Data: fineTunedModel, State: plugin.StateIsSet},
	}
}

// Synthetic: a succeeded job, a job still running and a second succeeded job;
// no live organization was checked.
func TestJobProducingModel(t *testing.T) {
	done := testFineTuningJob("ftjob-1", "ft:gpt-4o-mini:org:triage:abc123")
	running := testFineTuningJob("ftjob-2", "")
	other := testFineTuningJob("ftjob-3", "ft:gpt-4o-mini:org:triage:def456")
	jobs := []any{done, running, other}

	assert.Same(t, done, jobProducingModel(jobs, "ft:gpt-4o-mini:org:triage:abc123"))
	assert.Same(t, other, jobProducingModel(jobs, "ft:gpt-4o-mini:org:triage:def456"))
	// a checkpoint model or a model whose job is not listed has no producer
	assert.Nil(t, jobProducingModel(jobs, "ft:gpt-4o-mini:org:triage:abc123:ckpt-step-10"))
	// an empty id must not match a job that has not produced a model yet
	assert.Nil(t, jobProducingModel(jobs, ""))
}

// Synthetic: a running DPO job with a Weights and Biases integration, shaped
// after openai-go v3.109.0 (finetuningjob.go); no live job was read.
func TestMapFineTuningJobMethodIntegrationAndEstimate(t *testing.T) {
	j := decodeJSON[openai.FineTuningJob](t, `{
		"id": "ftjob-10",
		"object": "fine_tuning.job",
		"model": "gpt-4o-mini",
		"status": "running",
		"created_at": 1764720000,
		"finished_at": null,
		"fine_tuned_model": null,
		"estimated_finish": 1764730000,
		"hyperparameters": {"n_epochs": "auto"},
		"error": {},
		"organization_id": "org-test",
		"result_files": ["file-res1"],
		"seed": 42,
		"trained_tokens": null,
		"training_file": "file-train",
		"validation_file": null,
		"metadata": {"team": "search"},
		"method": {"type": "dpo", "dpo": {}},
		"integrations": [{"type": "wandb", "wandb": {"project": "triage-ft", "entity": "acme-ml", "name": "run-1", "tags": ["ft"]}}]
	}`)

	args := mapFineTuningJob(j)
	assert.Equal(t, "dpo", args["method"].Value)
	assert.Equal(t, map[string]any{"team": "search"}, args["metadata"].Value)
	assert.Equal(t, int64(1764730000), timeValue(t, args, "estimatedFinish").Unix())
	assert.Equal(t, "triage-ft", args["wandbProject"].Value)
	assert.Equal(t, "acme-ml", args["wandbEntity"].Value)
}

// Synthetic: a finished job with no integration, metadata or estimate.
func TestMapFineTuningJobWithoutOptionalBlocks(t *testing.T) {
	j := decodeJSON[openai.FineTuningJob](t, `{
		"id": "ftjob-11",
		"model": "gpt-4o-mini",
		"status": "succeeded",
		"created_at": 1764720000,
		"finished_at": 1764730000,
		"estimated_finish": null,
		"hyperparameters": {"n_epochs": 3},
		"error": {},
		"result_files": [],
		"metadata": null,
		"integrations": null
	}`)

	args := mapFineTuningJob(j)
	assertNullFields(t, args, "method", "metadata", "estimatedFinish", "wandbProject", "wandbEntity")
}
