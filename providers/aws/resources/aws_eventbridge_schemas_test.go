// Copyright Mondoo, Inc. 2024, 2027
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

func TestSchemaRegistryExternalAccountPrincipals(t *testing.T) {
	// Synthetic: no target showed these policies; the cases are in
	// checkExternalAccountPrincipals.
	checkExternalAccountPrincipals(t, func(doc, account string) externalAccountsSubject {
		r := &mqlAwsEventbridgeSchemaRegistry{
			MqlRuntime: testRuntime(),
			Arn:        setString("arn:aws:schemas:us-east-1:" + account + ":registry/orders"),
		}
		r.Policy = setString(doc)
		return externalAccountsSubject{r.externalAccountPrincipals, &r.ExternalAccountPrincipals, &r.PolicyStatements}
	})
}
