// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Synthetic: only a function with a durable execution timeout is durable;
// an unset or null timeout skips the job listing.
func TestIsDurableFunction(t *testing.T) {
	durable := &mqlAwsLambdaFunction{DurableExecutionTimeout: plugin.TValue[int64]{Data: 3600, State: plugin.StateIsSet}}
	assert.True(t, durable.isDurableFunction())

	plain := &mqlAwsLambdaFunction{DurableExecutionTimeout: plugin.TValue[int64]{State: plugin.StateIsSet | plugin.StateIsNull}}
	assert.False(t, plain.isDurableFunction())

	assert.False(t, (&mqlAwsLambdaFunction{}).isDurableFunction())
}
