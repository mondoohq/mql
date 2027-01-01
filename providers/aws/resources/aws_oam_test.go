// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestOamSinkPolicyConditions(t *testing.T) {
	// Measured: sink policies in eu-west-3, 2026-12-29. A limit on the telemetry
	// types leaves the sink open to every account, a limit on the organization
	// does not.
	assert.False(t, hasSourceScopingCondition(map[string]any{
		"ForAllValues:StringEquals": map[string]any{"oam:ResourceTypes": "AWS::CloudWatch::Metric"},
	}))
	assert.True(t, hasSourceScopingCondition(map[string]any{
		"StringEquals": map[string]any{"aws:PrincipalOrgID": "o-exampleorgid"},
	}))
}

func TestOamSinkExternalAccountPrincipals(t *testing.T) {
	// Synthetic: no target showed these policies; the cases are in
	// checkExternalAccountPrincipals.
	checkExternalAccountPrincipals(t, func(doc, account string) externalAccountsSubject {
		r := &mqlAwsOamSink{
			MqlRuntime: testRuntime(),
			Arn:        setString("arn:aws:oam:us-east-1:" + account + ":sink/example-sink"),
		}
		r.Policy = setString(doc)
		return externalAccountsSubject{r.externalAccountPrincipals, &r.ExternalAccountPrincipals, &r.PolicyStatements}
	})
}
