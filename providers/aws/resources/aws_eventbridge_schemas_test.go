// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	schemastypes "github.com/aws/aws-sdk-go-v2/service/schemas/types"
	"github.com/aws/smithy-go"
	"github.com/stretchr/testify/assert"
)

func TestIsSchemasAccessDenied(t *testing.T) {
	call := func(err error) error {
		return &smithy.OperationError{ServiceID: "schemas", OperationName: "GetResourcePolicy", Err: err}
	}

	// Measured: a role with a deny on schemas:GetResourcePolicy in eu-west-3,
	// 2026-12-29.
	refused := call(&schemastypes.ForbiddenException{})
	assert.True(t, isSchemasAccessDenied(refused))
	// Measured: the same answer to schemas:ListRegistries.
	assert.Equal(t, dispositionUnreadable, classifyError("schemas", refused))
	// Measured: a registry without a policy in eu-west-3, 2026-12-29.
	assert.False(t, isSchemasAccessDenied(call(&schemastypes.NotFoundException{})))
	// Synthetic: any other failure.
	assert.False(t, isSchemasAccessDenied(errors.New("connection reset")))
}
