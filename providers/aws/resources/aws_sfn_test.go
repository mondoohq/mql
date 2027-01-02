// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/utils/syncx"
)

func TestSfnStateMachineInitResolvesTheScannedAsset(t *testing.T) {
	// Synthetic: the connection cannot make a call, so the init has to answer
	// from the resource the lister cached under the ARN of the asset.
	const assetArn = "arn:aws:states:us-east-1:123456789012:stateMachine:orders"
	runtime := testAwsIdentifierRuntime(connection.PlatformStepfunctionsStatemachine, "asset", []string{assetArn})
	runtime.Resources = &syncx.Map[plugin.Resource]{}
	listed, err := CreateResource(runtime, ResourceAwsSfnStateMachine, map[string]*llx.RawData{"__id": llx.StringData(assetArn), "arn": llx.StringData(assetArn)})
	require.NoError(t, err)

	_, got, err := initAwsSfnStateMachine(runtime, map[string]*llx.RawData{})
	require.NoError(t, err)
	assert.Same(t, listed, got)

	// An asset of another platform does not lend its ARN.
	other := testAwsIdentifierRuntime(connection.PlatformAccount, "asset", []string{assetArn})
	_, _, err = initAwsSfnStateMachine(other, map[string]*llx.RawData{})
	assert.ErrorContains(t, err, "required to fetch")
}

func TestStepfunctionsStateMachineInitResolvesTheScannedAsset(t *testing.T) {
	// Synthetic: the connection cannot make a call, so the init has to answer
	// from the resource the lister cached under the ARN of the asset.
	const assetArn = "arn:aws:states:us-east-1:123456789012:stateMachine:orders"
	runtime := testAwsIdentifierRuntime(connection.PlatformStepfunctionsStatemachine, "asset", []string{assetArn})
	runtime.Resources = &syncx.Map[plugin.Resource]{}
	listed, err := CreateResource(runtime, ResourceAwsStepfunctionsStateMachine, map[string]*llx.RawData{"__id": llx.StringData(assetArn), "arn": llx.StringData(assetArn)})
	require.NoError(t, err)

	_, got, err := initAwsStepfunctionsStateMachine(runtime, map[string]*llx.RawData{})
	require.NoError(t, err)
	assert.Same(t, listed, got)

	// An asset of another platform does not lend its ARN.
	other := testAwsIdentifierRuntime(connection.PlatformAccount, "asset", []string{assetArn})
	_, _, err = initAwsStepfunctionsStateMachine(other, map[string]*llx.RawData{})
	assert.ErrorContains(t, err, "required to fetch")
}
