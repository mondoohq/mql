// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestMinorUnits(t *testing.T) {
	// Synthetic: the API's documented example, "2500" is $25.00.
	v, err := minorUnits("2500")
	require.NoError(t, err)
	assert.Equal(t, int64(2500), v.Value)

	// Synthetic: an absent amount is null, never a zero cap.
	v, err = minorUnits("")
	require.NoError(t, err)
	assert.Nil(t, v.Value)

	// Synthetic: a decimal is not a minor-unit amount and must not be read as
	// some other number.
	_, err = minorUnits("25.00")
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
}

func TestExecutionRoleArn(t *testing.T) {
	// Synthetic: the role of an aws_role identity, from the API reference
	// example.
	assert.Equal(t, "arn:aws:iam::111122223333:role/ExampleAgentRole",
		executionRoleArn("aws_role", "arn:aws:iam::111122223333:role/ExampleAgentRole").Value)

	// Synthetic: a service account identity names no role.
	assert.Nil(t, executionRoleArn("service_account", "").Value)
	// Synthetic: a stray ARN on another identity type is not reported.
	assert.Nil(t, executionRoleArn("service_account", "arn:aws:iam::111122223333:role/x").Value)
	// Synthetic: an aws_role without a role reads null, not "".
	assert.Nil(t, executionRoleArn("aws_role", "").Value)
}

func TestSupportedCapabilityKeys(t *testing.T) {
	// Synthetic: an option Anthropic has not shipped yet is still listed,
	// the boolean `supported` flag is not an option, and unsupported options
	// are left out.
	keys, err := supportedCapabilityKeys(`{"supported": true, "low": {"supported": true}, "future_level": {"supported": true}, "max": {"supported": false}}`)
	require.NoError(t, err)
	assert.Equal(t, []any{"future_level", "low"}, keys)

	// Synthetic: no capability object reads as an empty list.
	keys, err = supportedCapabilityKeys("")
	require.NoError(t, err)
	assert.Equal(t, []any{}, keys)

	// Synthetic: malformed JSON is an error, not an empty list.
	_, err = supportedCapabilityKeys(`{"low": `)
	assert.Error(t, err)
}
