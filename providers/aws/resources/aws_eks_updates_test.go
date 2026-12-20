// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	"github.com/stretchr/testify/assert"
)

// Synthetic: a platform version update's parameters, keyed by type; a
// parameter without a type is left out.
func TestEksUpdateParams(t *testing.T) {
	got := eksUpdateParams([]ekstypes.UpdateParam{
		{Type: ekstypes.UpdateParamTypePlatformVersion, Value: aws.String("eks.12")},
		{Type: ekstypes.UpdateParamTypePreviousPlatformVersion, Value: aws.String("eks.11")},
		{Value: aws.String("orphan")},
	})
	assert.Equal(t, map[string]any{"PlatformVersion": "eks.12", "PreviousPlatformVersion": "eks.11"}, got)
	assert.Empty(t, eksUpdateParams(nil))
}

// Synthetic: a failed update's error detail.
func TestEksUpdateErrors(t *testing.T) {
	got := eksUpdateErrors([]ekstypes.ErrorDetail{{
		ErrorCode:    ekstypes.ErrorCodeSubnetNotFound,
		ErrorMessage: aws.String("subnet missing"),
		ResourceIds:  []string{"subnet-1"},
	}, {}})
	assert.Equal(t, []any{
		map[string]any{"errorCode": "SubnetNotFound", "errorMessage": "subnet missing", "resourceIds": []any{"subnet-1"}},
		map[string]any{"errorCode": "", "errorMessage": "", "resourceIds": []any{}},
	}, got)
}
