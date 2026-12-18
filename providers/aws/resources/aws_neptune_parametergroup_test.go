// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	neptune_types "github.com/aws/aws-sdk-go-v2/service/neptune/types"
	"github.com/stretchr/testify/assert"
)

func TestIsNeptuneParameterGroupFamily(t *testing.T) {
	// Measured: families DescribeDBClusterParameterGroups returned through the
	// Neptune client in us-east-1, 2026-12-08.
	assert.True(t, isNeptuneParameterGroupFamily(aws.String("neptune1")))
	assert.True(t, isNeptuneParameterGroupFamily(aws.String("neptune1.4")))
	assert.False(t, isNeptuneParameterGroupFamily(aws.String("aurora-mysql8.0")))
	assert.False(t, isNeptuneParameterGroupFamily(aws.String("docdb5.0")))
	// Synthetic: a group without a family is not Neptune's.
	assert.False(t, isNeptuneParameterGroupFamily(nil))
}

func TestNeptuneParameterMap(t *testing.T) {
	// Measured: neptune1.4 engine defaults in us-east-1, 2026-12-08, where
	// neptune_ml_iam_role has no value. Synthetic: the nameless parameter.
	got := neptuneParameterMap([]neptune_types.Parameter{
		{ParameterName: aws.String("neptune_enable_audit_log"), ParameterValue: aws.String("0")},
		{ParameterName: aws.String("neptune_ml_iam_role"), ParameterValue: nil},
		{ParameterName: nil, ParameterValue: aws.String("orphan")},
	})
	assert.Equal(t, map[string]any{
		"neptune_enable_audit_log": "0",
		"neptune_ml_iam_role":      "",
	}, got)
}

func TestNeptuneMlIamRoleArn(t *testing.T) {
	const account = "123456789012"
	tests := []struct {
		name   string
		params map[string]any
		want   string
	}{
		// Synthetic: a role in the scanned account resolves.
		{"own role", map[string]any{"neptune_ml_iam_role": "arn:aws:iam::123456789012:role/neptune-ml"}, "arn:aws:iam::123456789012:role/neptune-ml"},
		// Synthetic: a role path is kept.
		{"role path", map[string]any{"neptune_ml_iam_role": "arn:aws:iam::123456789012:role/svc/neptune-ml"}, "arn:aws:iam::123456789012:role/svc/neptune-ml"},
		// Measured: the engine default is an empty value.
		{"unset", map[string]any{"neptune_ml_iam_role": ""}, ""},
		// Synthetic: absent parameter.
		{"absent", map[string]any{}, ""},
		// Synthetic: another account's role is not resolved in this one.
		{"other account", map[string]any{"neptune_ml_iam_role": "arn:aws:iam::210987654321:role/neptune-ml"}, ""},
		// Synthetic: not an ARN.
		{"malformed", map[string]any{"neptune_ml_iam_role": "neptune-ml"}, ""},
		// Synthetic: an IAM user, not a role.
		{"user", map[string]any{"neptune_ml_iam_role": "arn:aws:iam::123456789012:user/neptune-ml"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, neptuneMlIamRoleArn(tt.params, account))
		})
	}
}
