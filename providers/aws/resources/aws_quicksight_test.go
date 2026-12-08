// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	qstypes "github.com/aws/aws-sdk-go-v2/service/quicksight/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestQuicksightIdentityRegionFromError(t *testing.T) {
	// Synthetic: the shape of the AccessDeniedException Quick Sight returns
	// when an identity API is called outside the identity region.
	err := &qstypes.AccessDeniedException{Message: aws.String("Operation is being called from endpoint us-west-2, but your identity region is eu-central-1. Please use the eu-central-1 endpoint.")}
	assert.Equal(t, "eu-central-1", quicksightIdentityRegionFromError(fmt.Errorf("wrapped: %w", err)))

	// Synthetic: GovCloud-style region names have more segments.
	assert.Equal(t, "us-gov-west-1", quicksightIdentityRegionFromError(errors.New("your identity region is us-gov-west-1.")))

	// Synthetic: unrelated errors name no region.
	assert.Equal(t, "", quicksightIdentityRegionFromError(errors.New("User is not authorized")))
	assert.Equal(t, "", quicksightIdentityRegionFromError(nil))
}

func TestQuicksightProbeRegion(t *testing.T) {
	// Synthetic: us-east-1 first when enabled, else the first enabled region.
	assert.Equal(t, "us-east-1", quicksightProbeRegion([]string{"eu-west-1", "us-east-1"}))
	assert.Equal(t, "eu-west-1", quicksightProbeRegion([]string{"eu-west-1", "eu-central-1"}))
	assert.Equal(t, "us-east-1", quicksightProbeRegion(nil))
}

func TestQuicksightErrorClassifiers(t *testing.T) {
	// Measured: an account without a subscription answers DescribeAccountSettings,
	// DescribeAccountSubscription, ListNamespaces, and DescribeIpRestriction
	// with ResourceNotFoundException (us-east-1 and us-west-2, 2026-12-08).
	notFound := &qstypes.ResourceNotFoundException{Message: aws.String("Account settings not found")}
	assert.True(t, isQuicksightAbsent(fmt.Errorf("op: %w", notFound)))
	assert.False(t, isQuicksightAccessDenied(notFound))

	// Synthetic: edition and pricing refusals mean the feature does not exist for the account.
	assert.True(t, isQuicksightAbsent(&qstypes.UnsupportedUserEditionException{}))
	assert.True(t, isQuicksightAbsent(&qstypes.UnsupportedPricingPlanException{}))

	// Synthetic: a denial is not an absence, and a transport error is neither.
	denied := &qstypes.AccessDeniedException{Message: aws.String("not authorized")}
	assert.True(t, isQuicksightAccessDenied(fmt.Errorf("op: %w", denied)))
	assert.False(t, isQuicksightAbsent(denied))
	transport := errors.New("dial tcp: connection refused")
	assert.False(t, isQuicksightAccessDenied(transport))
	assert.False(t, isQuicksightAbsent(transport))
	assert.False(t, isQuicksightAbsent(nil))
}

func TestQuicksightNamespacesIdentityRegion(t *testing.T) {
	// Synthetic: the default namespace's capacity region is the identity region.
	nss := []qstypes.NamespaceInfoV2{
		{Name: aws.String("tenant-a"), CapacityRegion: aws.String("us-west-2")},
		{Name: aws.String("default"), CapacityRegion: aws.String("eu-west-1")},
	}
	assert.Equal(t, "eu-west-1", quicksightNamespacesIdentityRegion(nss, "us-east-1"))
	// Synthetic: without a default namespace the probed region is kept.
	assert.Equal(t, "us-east-1", quicksightNamespacesIdentityRegion(nss[:1], "us-east-1"))
	assert.Equal(t, "us-east-1", quicksightNamespacesIdentityRegion([]qstypes.NamespaceInfoV2{{Name: aws.String("default")}}, "us-east-1"))
}

func TestQuicksightIdentityPropagationTargets(t *testing.T) {
	// Synthetic: a service listed twice keeps both entries' targets.
	got := quicksightIdentityPropagationTargets([]qstypes.AuthorizedTargetsByService{
		{Service: qstypes.ServiceTypeRedshift, AuthorizedTargets: []string{"arn:a"}},
		{Service: qstypes.ServiceTypeQbusiness, AuthorizedTargets: []string{"app-1"}},
		{Service: qstypes.ServiceTypeRedshift, AuthorizedTargets: []string{"arn:b"}},
	})
	assert.Equal(t, map[string]any{
		"REDSHIFT":  []any{"arn:a", "arn:b"},
		"QBUSINESS": []any{"app-1"},
	}, got)
	// Synthetic: a service with no targets still appears.
	assert.Equal(t, map[string]any{"ATHENA": []any{}}, quicksightIdentityPropagationTargets([]qstypes.AuthorizedTargetsByService{{Service: qstypes.ServiceTypeAthena}}))
}

func TestQuicksightDeniedCapabilities(t *testing.T) {
	// Synthetic: only DENY counts, and the names come out sorted.
	got := quicksightDeniedCapabilities(&qstypes.Capabilities{
		ShareDataSources: qstypes.CapabilityStateDeny,
		ExportToCsv:      qstypes.CapabilityStateDeny,
		ExportToPdf:      qstypes.CapabilityState("ALLOW"),
	})
	assert.Equal(t, []string{"ExportToCsv", "ShareDataSources"}, got)
	assert.Empty(t, quicksightDeniedCapabilities(&qstypes.Capabilities{}))
	assert.Empty(t, quicksightDeniedCapabilities(nil))
}

func TestQuicksightAssignmentIdentities(t *testing.T) {
	// Synthetic: keys documented as user/group; plural and capitalized spellings accepted, others ignored.
	users, groups := quicksightAssignmentIdentities(map[string][]string{
		"user":   {"bob", "alice"},
		"Groups": {"admins"},
		"other":  {"x"},
	})
	assert.Equal(t, []string{"alice", "bob"}, users)
	assert.Equal(t, []string{"admins"}, groups)

	users, groups = quicksightAssignmentIdentities(nil)
	assert.Empty(t, users)
	assert.Empty(t, groups)
}

func TestQuicksightPrincipalType(t *testing.T) {
	cases := []struct {
		principal, kind, namespace string
	}{
		// Synthetic: principal ARN shapes from the Quick Sight permissions documentation.
		{"arn:aws:quicksight:us-east-1:111122223333:user/default/alice", "user", "default"},
		{"arn:aws:quicksight:us-east-1:111122223333:group/tenant-a/analysts", "group", "tenant-a"},
		{"arn:aws:quicksight:us-east-1:111122223333:namespace/default", "namespace", ""},
		{"arn:aws:iam::111122223333:root", "account", ""},
		// Synthetic: an IAM-federated user name carries a slash of its own.
		{"arn:aws:quicksight:us-east-1:111122223333:user/default/role/session", "user", "default"},
		{"not-an-arn", "", ""},
	}
	for _, c := range cases {
		kind, ns := quicksightPrincipalType(c.principal)
		assert.Equal(t, c.kind, kind, c.principal)
		assert.Equal(t, c.namespace, ns, c.principal)
	}
}

func TestQuicksightNetworkInterfaceIds(t *testing.T) {
	// Synthetic: two interfaces in one subnet report the subnet once; nil ids are skipped.
	subnets, enis := quicksightNetworkInterfaceIds([]qstypes.NetworkInterface{
		{SubnetId: aws.String("subnet-1"), NetworkInterfaceId: aws.String("eni-1")},
		{SubnetId: aws.String("subnet-1"), NetworkInterfaceId: aws.String("eni-2")},
		{SubnetId: aws.String("subnet-2")},
	})
	assert.Equal(t, []string{"subnet-1", "subnet-2"}, subnets)
	assert.Equal(t, []string{"eni-1", "eni-2"}, enis)
}

func TestQuicksightParseDataSourceRefs(t *testing.T) {
	t.Run("redshift with IAM and identity propagation", func(t *testing.T) {
		// Synthetic: Port is a plain int32 on RedshiftParameters.
		refs := quicksightParseDataSourceRefs(&qstypes.DataSourceParametersMemberRedshiftParameters{Value: qstypes.RedshiftParameters{
			Host: aws.String("cluster.example"), Port: 5439, Database: aws.String("dev"), ClusterId: aws.String("analytics"),
			IAMParameters:               &qstypes.RedshiftIAMParameters{RoleArn: aws.String("arn:aws:iam::111122223333:role/qs")},
			IdentityCenterConfiguration: &qstypes.IdentityCenterConfiguration{EnableIdentityPropagation: aws.Bool(true)},
		}})
		require.NotNil(t, refs.host)
		assert.Equal(t, "cluster.example", *refs.host)
		require.NotNil(t, refs.port)
		assert.Equal(t, int64(5439), *refs.port)
		assert.Equal(t, "dev", *refs.database)
		assert.Equal(t, "analytics", refs.redshiftClusterId)
		assert.Equal(t, "arn:aws:iam::111122223333:role/qs", refs.roleArn)
		require.NotNil(t, refs.identityPropagationEnabled)
		assert.True(t, *refs.identityPropagationEnabled)
	})
	t.Run("postgres pointer port", func(t *testing.T) {
		// Synthetic: Port is *int32 on PostgreSqlParameters.
		refs := quicksightParseDataSourceRefs(&qstypes.DataSourceParametersMemberPostgreSqlParameters{Value: qstypes.PostgreSqlParameters{
			Host: aws.String("db.example"), Port: aws.Int32(5432), Database: aws.String("app"),
		}})
		require.NotNil(t, refs.port)
		assert.Equal(t, int64(5432), *refs.port)
		assert.Nil(t, refs.identityPropagationEnabled)
		assert.Empty(t, refs.roleArn)
	})
	t.Run("athena", func(t *testing.T) {
		refs := quicksightParseDataSourceRefs(&qstypes.DataSourceParametersMemberAthenaParameters{Value: qstypes.AthenaParameters{
			WorkGroup: aws.String("primary"), RoleArn: aws.String("arn:aws:iam::111122223333:role/athena"),
		}})
		assert.Equal(t, "primary", refs.athenaWorkgroup)
		assert.Equal(t, "arn:aws:iam::111122223333:role/athena", refs.roleArn)
		assert.Nil(t, refs.host)
		assert.Nil(t, refs.port)
	})
	t.Run("s3 manifest", func(t *testing.T) {
		refs := quicksightParseDataSourceRefs(&qstypes.DataSourceParametersMemberS3Parameters{Value: qstypes.S3Parameters{
			ManifestFileLocation: &qstypes.ManifestFileLocation{Bucket: aws.String("reports"), Key: aws.String("m.json")},
		}})
		assert.Equal(t, "reports", refs.s3Bucket)
	})
	t.Run("rds", func(t *testing.T) {
		refs := quicksightParseDataSourceRefs(&qstypes.DataSourceParametersMemberRdsParameters{Value: qstypes.RdsParameters{
			InstanceId: aws.String("db-1"), Database: aws.String("orders"),
		}})
		assert.Equal(t, "db-1", refs.rdsInstanceId)
		assert.Equal(t, "orders", *refs.database)
	})
	t.Run("absent", func(t *testing.T) {
		refs := quicksightParseDataSourceRefs(nil)
		assert.Nil(t, refs.host)
		assert.Nil(t, refs.port)
		assert.Nil(t, quicksightDataSourceParams(nil))
	})
}

func TestQuicksightMemoRetriesAfterError(t *testing.T) {
	var m quicksightMemo[int]
	calls := 0
	_, err := m.get(func() (int, error) { calls++; return 0, errors.New("throttled") })
	require.Error(t, err)
	v, err := m.get(func() (int, error) { calls++; return 7, nil })
	require.NoError(t, err)
	assert.Equal(t, 7, v)
	v, _ = m.get(func() (int, error) { calls++; return 9, nil })
	assert.Equal(t, 7, v)
	assert.Equal(t, 2, calls)
}

func TestQuicksightValidRegion(t *testing.T) {
	// Synthetic: region shapes AWS uses.
	assert.True(t, quicksightValidRegion("us-east-1"))
	assert.True(t, quicksightValidRegion("us-gov-west-1"))
	assert.True(t, quicksightValidRegion("ap-southeast-5"))
	// Synthetic: values that must never become an endpoint host.
	assert.False(t, quicksightValidRegion(""))
	assert.False(t, quicksightValidRegion("us-east-1.evil.example"))
	assert.False(t, quicksightValidRegion("evil.example/us-east-1"))
	assert.False(t, quicksightValidRegion("US-EAST-1"))
}

func TestQuicksightNamespacesIdentityRegionRejectsBadRegion(t *testing.T) {
	// Synthetic: a malformed capacity region keeps the probed region.
	nss := []qstypes.NamespaceInfoV2{{Name: aws.String("default"), CapacityRegion: aws.String("x.example")}}
	assert.Equal(t, "us-east-1", quicksightNamespacesIdentityRegion(nss, "us-east-1"))
}

func TestQuicksightOwnArn(t *testing.T) {
	// Synthetic: only ARNs of the scanned account are looked up.
	assert.True(t, quicksightOwnArn("arn:aws:iam::111122223333:role/qs", "111122223333"))
	assert.False(t, quicksightOwnArn("arn:aws:iam::444455556666:role/qs", "111122223333"))
	assert.False(t, quicksightOwnArn("", "111122223333"))
	assert.False(t, quicksightOwnArn("not-an-arn", "111122223333"))
}

func TestQuicksightByArn(t *testing.T) {
	// Synthetic: order follows the requested ARNs, unknown and repeated ARNs are skipped.
	list := []any{"arn:a", "arn:b", "arn:c"}
	id := func(r any) string { return r.(string) }
	assert.Equal(t, []any{"arn:c", "arn:a"}, quicksightByArn(list, []string{"arn:c", "arn:x", "arn:a", "arn:c"}, id))
	assert.Equal(t, []any{}, quicksightByArn(list, nil, id))
}

func TestQuicksightPhysicalTableSources(t *testing.T) {
	// Synthetic: every physical table kind names its data source; duplicates collapse and the result is sorted.
	got := quicksightPhysicalTableSources(map[string]qstypes.PhysicalTable{
		"t1": &qstypes.PhysicalTableMemberRelationalTable{Value: qstypes.RelationalTable{DataSourceArn: aws.String("arn:ds/b")}},
		"t2": &qstypes.PhysicalTableMemberCustomSql{Value: qstypes.CustomSql{DataSourceArn: aws.String("arn:ds/a")}},
		"t3": &qstypes.PhysicalTableMemberS3Source{Value: qstypes.S3Source{DataSourceArn: aws.String("arn:ds/b")}},
		"t4": &qstypes.PhysicalTableMemberSaaSTable{Value: qstypes.SaaSTable{DataSourceArn: aws.String("arn:ds/c")}},
		"t5": &qstypes.PhysicalTableMemberFileSource{Value: qstypes.FileSource{}},
	})
	assert.Equal(t, []string{"arn:ds/a", "arn:ds/b", "arn:ds/c"}, got)
	assert.Empty(t, quicksightPhysicalTableSources(nil))
}

func TestQuicksightTopicDataSetArns(t *testing.T) {
	// Synthetic: datasets without an ARN are skipped.
	got := quicksightTopicDataSetArns(&qstypes.TopicDetails{DataSets: []qstypes.DatasetMetadata{
		{DatasetArn: aws.String("arn:ds/1")}, {}, {DatasetArn: aws.String("arn:ds/2")},
	}})
	assert.Equal(t, []string{"arn:ds/1", "arn:ds/2"}, got)
	assert.Empty(t, quicksightTopicDataSetArns(nil))
}

func TestIsQuicksightUnsupported(t *testing.T) {
	// Synthetic: DescribeDataSet answers a dataset built from an uploaded file with InvalidParameterValueException.
	assert.True(t, isQuicksightUnsupported(fmt.Errorf("op: %w", &qstypes.InvalidParameterValueException{Message: aws.String("The data set type is not supported through API yet")})))
	assert.False(t, isQuicksightUnsupported(&qstypes.AccessDeniedException{}))
	assert.False(t, isQuicksightUnsupported(nil))
}

func TestQuicksightOwnRegionalArn(t *testing.T) {
	// Synthetic: registered KMS key ARNs are looked up only in the scanned account and a well-formed region.
	assert.True(t, quicksightOwnRegionalArn("arn:aws:kms:us-east-1:111122223333:key/abc", "111122223333"))
	assert.False(t, quicksightOwnRegionalArn("arn:aws:kms:us-east-1:444455556666:key/abc", "111122223333"))
	assert.False(t, quicksightOwnRegionalArn("arn:aws:kms:bad.example:111122223333:key/abc", "111122223333"))
	assert.False(t, quicksightOwnRegionalArn("", "111122223333"))
}

func TestQuicksightPolicyArnResolvable(t *testing.T) {
	// Synthetic: customer-managed policies of the account and AWS managed policies resolve, others do not.
	assert.True(t, quicksightPolicyArnResolvable("arn:aws:iam::111122223333:policy/qs-s3", "111122223333"))
	assert.True(t, quicksightPolicyArnResolvable("arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess", "111122223333"))
	assert.False(t, quicksightPolicyArnResolvable("arn:aws:iam::444455556666:policy/qs-s3", "111122223333"))
	assert.False(t, quicksightPolicyArnResolvable("", "111122223333"))
}
