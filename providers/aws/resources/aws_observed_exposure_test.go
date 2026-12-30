// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	aatypes "github.com/aws/aws-sdk-go-v2/service/accessanalyzer/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

const (
	testRoleArn  = "arn:aws:iam::111122223333:role/shared"
	testTableArn = "arn:aws:dynamodb:us-east-1:111122223333:table/orders"
)

// Synthetic: an unused-access finding on a role is not external access, so the
// role's edge drops it.
func TestEdgeTypeFilterDropsUnused(t *testing.T) {
	stub := &accessAnalyzerStub{v2Findings: map[string][]aatypes.FindingSummaryV2{
		testAnalyzerArn:       {v2Finding("f-ext", "ExternalAccess", testRoleArn)},
		testUnusedAnalyzerArn: {v2Finding("f-unused", "UnusedIAMRole", testRoleArn)},
	}}
	rt := stub.runtime(t)
	rootWithAnalyzers(t, rt,
		testAnalyzer(testAnalyzerArn, "ACCOUNT", "ACTIVE", "us-east-1"),
		testAnalyzer(testUnusedAnalyzerArn, "ACCOUNT_UNUSED_ACCESS", "ACTIVE", "us-east-1"))

	role := &mqlAwsIamRole{MqlRuntime: rt, Arn: setString(testRoleArn)}
	edge := role.GetExternalAccessFindings()
	require.NoError(t, edge.Error)
	assert.Equal(t, []string{"f-ext"}, findingIDs(t, edge.Data))
}

// Synthetic: a new edge in a region without an external-access analyzer is
// NotApplicable naming the region, whatever the flag; in a covered region it
// returns the resource's findings.
func TestEdgeCoverageStrict(t *testing.T) {
	newRuntime := func(t *testing.T) *plugin.Runtime {
		stub := &accessAnalyzerStub{v2Findings: map[string][]aatypes.FindingSummaryV2{
			testEuAnalyzerArn: {
				v2Finding("f-table", "ExternalAccess", testTableArn),
				v2Finding("f-other", "ExternalAccess", "arn:aws:dynamodb:eu-west-1:111122223333:table/other"),
			},
		}}
		rt := stub.runtime(t)
		rootWithAnalyzers(t, rt, testAnalyzer(testEuAnalyzerArn, "ACCOUNT", "ACTIVE", "eu-west-1"))
		return rt
	}

	for _, structured := range []bool{false, true} {
		t.Run(map[bool]string{false: "flag off", true: "flag on"}[structured], func(t *testing.T) {
			if structured {
				enableStructuredErrors(t)
			}
			rt := newRuntime(t)
			table := &mqlAwsDynamodbTable{MqlRuntime: rt, Arn: setString(testTableArn), Region: setString("us-east-1")}
			err := table.GetExternalAccessFindings().Error
			require.Error(t, err)
			assert.ErrorIs(t, err, llx.ErrNotApplicable)
			assert.Contains(t, err.Error(), "us-east-1")

			covered := &mqlAwsDynamodbTable{MqlRuntime: rt, Arn: setString(testTableArn), Region: setString("eu-west-1")}
			edge := covered.GetExternalAccessFindings()
			require.NoError(t, edge.Error)
			assert.Equal(t, []string{"f-table"}, findingIDs(t, edge.Data))
		})
	}
}

// Synthetic: a secret's edge matches on the secret's ARN, which ends in the
// six characters Secrets Manager appends; a region without an analyzer is
// NotApplicable, not an empty list that reads as "shared with no one".
func TestSecretEdge(t *testing.T) {
	const secretArn = "arn:aws:secretsmanager:eu-west-1:111122223333:secret:prod/db-AbCdEf"
	stub := &accessAnalyzerStub{v2Findings: map[string][]aatypes.FindingSummaryV2{
		testEuAnalyzerArn: {
			v2Finding("f-secret", "ExternalAccess", secretArn),
			v2Finding("f-other", "ExternalAccess", "arn:aws:secretsmanager:eu-west-1:111122223333:secret:prod/db-GhIjKl"),
		},
	}}
	rt := stub.runtime(t)
	rootWithAnalyzers(t, rt, testAnalyzer(testEuAnalyzerArn, "ACCOUNT", "ACTIVE", "eu-west-1"))

	covered := &mqlAwsSecretsmanagerSecret{MqlRuntime: rt, Arn: setString(secretArn), Region: setString("eu-west-1")}
	edge := covered.GetExternalAccessFindings()
	require.NoError(t, edge.Error)
	assert.Equal(t, []string{"f-secret"}, findingIDs(t, edge.Data))

	uncovered := &mqlAwsSecretsmanagerSecret{
		MqlRuntime: rt,
		Arn:        setString("arn:aws:secretsmanager:us-east-1:111122223333:secret:prod/db-AbCdEf"),
		Region:     setString("us-east-1"),
	}
	err := uncovered.GetExternalAccessFindings().Error
	require.Error(t, err)
	assert.ErrorIs(t, err, llx.ErrNotApplicable)
	assert.Contains(t, err.Error(), "us-east-1")
}

// Synthetic: an existing edge in a region without an analyzer is NotApplicable
// with structured errors and an empty list without them; a refused list is
// likewise an error only with structured errors.
func TestExistingEdgeCoverageUnderFlag(t *testing.T) {
	bucket := func(rt *plugin.Runtime) *mqlAwsS3Bucket {
		return &mqlAwsS3Bucket{
			MqlRuntime: rt,
			Arn:        setString("arn:aws:s3:::shared"),
			Exists:     plugin.TValue[bool]{Data: true, State: plugin.StateIsSet},
			Location:   setString("us-east-1"),
		}
	}
	noAnalyzerRuntime := func(t *testing.T) *plugin.Runtime {
		stub := &accessAnalyzerStub{}
		rt := stub.runtime(t)
		rootWithAnalyzers(t, rt, testAnalyzer(testEuAnalyzerArn, "ACCOUNT", "ACTIVE", "eu-west-1"))
		return rt
	}

	t.Run("flag off", func(t *testing.T) {
		edge := bucket(noAnalyzerRuntime(t)).GetExternalAccessFindings()
		require.NoError(t, edge.Error)
		assert.Equal(t, []any{}, edge.Data)
	})

	t.Run("flag on", func(t *testing.T) {
		enableStructuredErrors(t)
		err := bucket(noAnalyzerRuntime(t)).GetExternalAccessFindings().Error
		require.Error(t, err)
		assert.ErrorIs(t, err, llx.ErrNotApplicable)
		assert.Contains(t, err.Error(), "us-east-1")
	})

	refusedRuntime := func(t *testing.T) *plugin.Runtime {
		stub := &accessAnalyzerStub{v2Err: map[string]error{testAnalyzerArn: accessAnalyzerDenied("access-analyzer:ListFindings")}}
		rt := stub.runtime(t)
		rootWithAnalyzers(t, rt, testAnalyzer(testAnalyzerArn, "ACCOUNT", "ACTIVE", "us-east-1"))
		return rt
	}

	t.Run("refused, flag off", func(t *testing.T) {
		key := &mqlAwsKmsKey{MqlRuntime: refusedRuntime(t), Arn: setString("arn:aws:kms:us-east-1:111122223333:key/k"), Region: setString("us-east-1")}
		edge := key.GetExternalAccessFindings()
		require.NoError(t, edge.Error)
		assert.Equal(t, []any{}, edge.Data)
	})

	t.Run("refused, flag on", func(t *testing.T) {
		enableStructuredErrors(t)
		key := &mqlAwsKmsKey{MqlRuntime: refusedRuntime(t), Arn: setString("arn:aws:kms:us-east-1:111122223333:key/k"), Region: setString("us-east-1")}
		assert.ErrorIs(t, key.GetExternalAccessFindings().Error, llx.ErrForbidden)
	})
}

// Synthetic: analyzers in two regions, the findings listing refused in
// eu-west-1 only (an SCP scoped to one region). A table in eu-west-1 must not
// read as reachable by no one; a table in us-east-1 keeps its answer.
func TestEdgeRefusedRegionIsForbidden(t *testing.T) {
	enableStructuredErrors(t)
	stub := &accessAnalyzerStub{
		v2Findings: map[string][]aatypes.FindingSummaryV2{
			testAnalyzerArn: {v2Finding("f-table", "ExternalAccess", testTableArn)},
		},
		v2Err: map[string]error{testEuAnalyzerArn: accessAnalyzerDenied("access-analyzer:ListFindings")},
	}
	rt := stub.runtime(t)
	rootWithAnalyzers(t, rt,
		testAnalyzer(testAnalyzerArn, "ACCOUNT", "ACTIVE", "us-east-1"),
		testAnalyzer(testEuAnalyzerArn, "ACCOUNT", "ACTIVE", "eu-west-1"))

	refused := &mqlAwsDynamodbTable{MqlRuntime: rt, Arn: setString("arn:aws:dynamodb:eu-west-1:111122223333:table/shared"), Region: setString("eu-west-1")}
	err := refused.GetExternalAccessFindings().Error
	require.Error(t, err)
	assert.ErrorIs(t, err, llx.ErrForbidden)

	readable := &mqlAwsDynamodbTable{MqlRuntime: rt, Arn: setString(testTableArn), Region: setString("us-east-1")}
	edge := readable.GetExternalAccessFindings()
	require.NoError(t, edge.Error)
	assert.Equal(t, []string{"f-table"}, findingIDs(t, edge.Data))
}

// Synthetic: AWS reports a role's trust-policy grant in every region with an
// analyzer; the role's edge returns it once, from the first region.
func TestEdgeGlobalResourceOneRegion(t *testing.T) {
	stub := &accessAnalyzerStub{v2Findings: map[string][]aatypes.FindingSummaryV2{
		testAnalyzerArn:   {v2Finding("f-us", "ExternalAccess", testRoleArn)},
		testEuAnalyzerArn: {v2Finding("f-eu", "ExternalAccess", testRoleArn)},
	}}
	rt := stub.runtime(t)
	rootWithAnalyzers(t, rt,
		testAnalyzer(testAnalyzerArn, "ACCOUNT", "ACTIVE", "us-east-1"),
		testAnalyzer(testEuAnalyzerArn, "ACCOUNT", "ACTIVE", "eu-west-1"))

	role := &mqlAwsIamRole{MqlRuntime: rt, Arn: setString(testRoleArn)}
	edge := role.GetExternalAccessFindings()
	require.NoError(t, edge.Error)
	assert.Equal(t, []string{"f-eu"}, findingIDs(t, edge.Data))
}

func TestSameResourceArn(t *testing.T) {
	cases := []struct {
		finding, resource string
		want              bool
	}{
		{testTableArn, testTableArn, true},
		// Synthetic: mql builds DynamoDB ARNs with "aws"; in GovCloud Access
		// Analyzer reports the real partition.
		{"arn:aws-us-gov:dynamodb:us-gov-west-1:111122223333:table/orders", "arn:aws:dynamodb:us-gov-west-1:111122223333:table/orders", true},
		// Synthetic: the canonical EC2 snapshot ARN has no account.
		{"arn:aws:ec2:us-east-1::snapshot/snap-0abc", "arn:aws:ec2:us-east-1:111122223333:snapshot/snap-0abc", true},
		{"arn:aws:dynamodb:us-east-1:111122223333:table/orders", "arn:aws:dynamodb:eu-west-1:111122223333:table/orders", false},
		{"arn:aws:dynamodb:us-east-1:444455556666:table/orders", testTableArn, false},
		{"arn:aws:dynamodb:us-east-1:111122223333:table/order", testTableArn, false},
		{"not-an-arn", testTableArn, false},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, sameResourceArn(c.finding, c.resource), "%s vs %s", c.finding, c.resource)
	}
}

// Synthetic: a role reported in two regions, where the alphabetically first
// (eu-west-1) was read only in part: its first analyzer returned the finding,
// its second was refused. The fully read us-east-1 wins, so the edge does not
// answer from partial data.
func TestEdgeGlobalResourcePrefersFullyReadRegion(t *testing.T) {
	const euOrgAnalyzerArn = "arn:aws:access-analyzer:eu-west-1:111122223333:analyzer/organization"
	stub := &accessAnalyzerStub{
		v2Findings: map[string][]aatypes.FindingSummaryV2{
			testAnalyzerArn:   {v2Finding("f-us", "ExternalAccess", testRoleArn)},
			testEuAnalyzerArn: {v2Finding("f-eu", "ExternalAccess", testRoleArn)},
		},
		v2Err: map[string]error{euOrgAnalyzerArn: accessAnalyzerDenied("access-analyzer:ListFindings")},
	}
	rt := stub.runtime(t)
	rootWithAnalyzers(t, rt,
		testAnalyzer(testAnalyzerArn, "ACCOUNT", "ACTIVE", "us-east-1"),
		testAnalyzer(testEuAnalyzerArn, "ACCOUNT", "ACTIVE", "eu-west-1"),
		testAnalyzer(euOrgAnalyzerArn, "ORGANIZATION", "ACTIVE", "eu-west-1"))

	role := &mqlAwsIamRole{MqlRuntime: rt, Arn: setString(testRoleArn)}
	edge := role.GetExternalAccessFindings()
	require.NoError(t, edge.Error)
	assert.Equal(t, []string{"f-us"}, findingIDs(t, edge.Data))
}

// Synthetic: when only a partly read region has findings for the resource,
// they are kept: they are real findings, and no complete region contradicts
// them.
func TestOneRegionsFindingsFallsBackToRefusedRegion(t *testing.T) {
	f := func(id, region string) *mqlAwsIamAccessAnalyzerFinding {
		return &mqlAwsIamAccessAnalyzerFinding{Id: setString(id), Region: setString(region)}
	}
	refusedEu := func(r string) bool { return r == "eu-west-1" }
	got := oneRegionsFindings([]any{f("a", "eu-west-1"), f("b", "eu-west-1")}, refusedEu)
	assert.Equal(t, []string{"a", "b"}, findingIDs(t, got))

	got = oneRegionsFindings([]any{f("eu", "eu-west-1"), f("us", "us-east-1"), f("ap", "ap-south-1")}, refusedEu)
	assert.Equal(t, []string{"ap"}, findingIDs(t, got), "first fully read region by name")
}
