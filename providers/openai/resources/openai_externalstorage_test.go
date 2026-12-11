// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/openai/openai-go/v4"
	"github.com/stretchr/testify/assert"
)

// No organization with external storage was available, so the fixtures are
// Synthetic: built from the JSON tags of openai-go v3.109.0 and v4.6.0
// (adminorganizationexternalstorage.go).

// Synthetic: an AWS bucket whose role trust policy checks an external id.
func TestExternalStorageArgsAWS(t *testing.T) {
	c := decodeJSON[openai.ExternalStorageConfiguration](t, `{
		"id": "extstor_1",
		"object": "organization.external_storage",
		"created_at": 1764720000,
		"geography": "us",
		"project_id": "proj_abc",
		"status": "degraded",
		"provider": {
			"type": "aws",
			"account_id": "111122223333",
			"bucket": "openai-data",
			"external_id": "sentinel-external-id",
			"region": "us-east-1",
			"role_arn": "arn:aws:iam::111122223333:role/openai-storage"
		}
	}`)

	args := externalStorageArgs(c)
	assert.Equal(t, "extstor_1", args["__id"].Value)
	assert.Equal(t, "aws", args["provider"].Value)
	assert.Equal(t, "degraded", args["status"].Value)
	assert.Equal(t, "us", args["geography"].Value)
	assert.Equal(t, "openai-data", args["bucket"].Value)
	assert.Equal(t, "us-east-1", args["region"].Value)
	assert.Equal(t, "111122223333", args["accountId"].Value)
	assert.Equal(t, "arn:aws:iam::111122223333:role/openai-storage", args["roleArn"].Value)
	assertAbsent(t, args, "sentinel-external-id")
	assertNullFields(t, args, "accountName", "container", "tenantId", "audience", "tenancyOcid",
		"endpointUrl", "signingSecretHint")
}

// Synthetic: an Azure storage account.
func TestExternalStorageArgsAzure(t *testing.T) {
	c := decodeJSON[openai.ExternalStorageConfiguration](t, `{
		"id": "extstor_2",
		"created_at": 1764720000,
		"geography": "eu",
		"project_id": "proj_def",
		"status": "validated",
		"provider": {
			"type": "azure",
			"account_name": "openaidata",
			"container": "data",
			"region": "westeurope",
			"resource_group": "rg-openai",
			"subscription_id": "00000000-0000-0000-0000-000000000000",
			"tenant_id": "11111111-1111-1111-1111-111111111111"
		}
	}`)

	args := externalStorageArgs(c)
	assert.Equal(t, "azure", args["provider"].Value)
	assert.Equal(t, "openaidata", args["accountName"].Value)
	assert.Equal(t, "data", args["container"].Value)
	assert.Equal(t, "westeurope", args["region"].Value)
	assert.Equal(t, "rg-openai", args["resourceGroup"].Value)
	assertNullFields(t, args, "bucket", "accountId", "roleArn", "workloadIdentityPoolId")
}

// Synthetic: a custom endpoint whose signing secret is echoed back; only the
// hint may reach the schema.
func TestExternalStorageArgsCustomEndpoint(t *testing.T) {
	c := decodeJSON[openai.ExternalStorageConfiguration](t, `{
		"id": "extstor_3",
		"object": "organization.external_storage",
		"created_at": 1764720000,
		"geography": "us",
		"project_id": "proj_abc",
		"status": "validated",
		"provider": {
			"type": "custom_endpoint",
			"endpoint_url": "https://storage.example.com/openai",
			"signing_secret_hint": "...f00d",
			"signing_secret": "sentinel-signing-secret"
		}
	}`)

	args := externalStorageArgs(c)
	assert.Equal(t, "custom_endpoint", args["provider"].Value)
	assert.Equal(t, "https://storage.example.com/openai", args["endpointUrl"].Value)
	assert.Equal(t, "...f00d", args["signingSecretHint"].Value)
	assertAbsent(t, args, "sentinel-signing-secret")
	assertNullFields(t, args, "bucket", "region", "accountId", "roleArn", "tenancyOcid")
}
