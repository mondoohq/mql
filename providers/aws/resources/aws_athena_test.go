// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/athena"
	athena_types "github.com/aws/aws-sdk-go-v2/service/athena/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestAthenaBucketFromS3Location(t *testing.T) {
	// resultBucket() feeds the output into aws.s3.bucket by name, so anything
	// that isn't a well-formed s3:// URI must yield "" (→ null bucket), never a
	// bogus bucket name.
	cases := []struct {
		name string
		in   string
		want string
	}{
		{name: "bucket with prefix", in: "s3://my-results-bucket/queries/2024/", want: "my-results-bucket"},
		{name: "bucket with trailing slash", in: "s3://my-results-bucket/", want: "my-results-bucket"},
		{name: "bucket only", in: "s3://my-results-bucket", want: "my-results-bucket"},
		{name: "empty string", in: "", want: ""},
		{name: "missing scheme", in: "my-results-bucket/queries", want: ""},
		{name: "wrong scheme", in: "https://example.com/path", want: ""},
		{name: "scheme only", in: "s3://", want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, athenaBucketFromS3Location(tc.in))
		})
	}
}

func TestAthenaLambdaArnFromParams(t *testing.T) {
	const fnArn = "arn:aws:lambda:us-east-1:123456789012:function:my-connector"
	const metaArn = "arn:aws:lambda:us-east-1:123456789012:function:my-metadata"

	cases := []struct {
		name   string
		params map[string]any
		want   string
	}{
		{name: "nil map", params: nil, want: ""},
		{name: "empty map", params: map[string]any{}, want: ""},
		{name: "function key", params: map[string]any{"function": fnArn}, want: fnArn},
		{name: "metadata-function key", params: map[string]any{"metadata-function": metaArn}, want: metaArn},
		{
			name:   "function preferred over metadata-function",
			params: map[string]any{"function": fnArn, "metadata-function": metaArn},
			want:   fnArn,
		},
		{
			name:   "record-function alone is ignored",
			params: map[string]any{"record-function": "arn:aws:lambda:us-east-1:123456789012:function:records"},
			want:   "",
		},
		{name: "non-arn value", params: map[string]any{"function": "just-a-name"}, want: ""},
		{name: "non-string value", params: map[string]any{"function": 42}, want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, athenaLambdaArnFromParams(tc.params))
		})
	}
}

func TestAthenaColumnsToDict(t *testing.T) {
	t.Run("empty slice returns empty list", func(t *testing.T) {
		assert.Empty(t, athenaColumnsToDict(nil))
		assert.Empty(t, athenaColumnsToDict([]athena_types.Column{}))
	})

	t.Run("maps name, type, and comment", func(t *testing.T) {
		cols := []athena_types.Column{
			{Name: aws.String("id"), Type: aws.String("bigint"), Comment: aws.String("primary key")},
			{Name: aws.String("created_at"), Type: aws.String("timestamp")}, // nil comment
		}
		got := athenaColumnsToDict(cols)
		require.Len(t, got, 2)

		first, ok := got[0].(map[string]any)
		require.True(t, ok)
		assert.Equal(t, "id", first["name"])
		assert.Equal(t, "bigint", first["type"])
		assert.Equal(t, "primary key", first["comment"])

		second, ok := got[1].(map[string]any)
		require.True(t, ok)
		assert.Equal(t, "created_at", second["name"])
		assert.Equal(t, "timestamp", second["type"])
		// nil *string comment must degrade to "" rather than panic.
		assert.Equal(t, "", second["comment"])
	})
}

func TestAthenaCatalogHasNoTags(t *testing.T) {
	// Measured: us-east-1, 2026-10-30. ListTagsForResource on the built-in
	// catalog's ARN answered with this error.
	assert.True(t, athenaCatalogHasNoTags(athenaAPIErr("ResourceNotFoundException",
		"Could not find valid resource from ARN: arn:aws:athena:us-east-1:000000000000:datacatalog/AwsDataCatalog")))

	// Synthetic: a refusal and a malformed request still surface; no target
	// showed these.
	assert.False(t, athenaCatalogHasNoTags(athenaAPIErr("AccessDeniedException", "not authorized")))
	assert.False(t, athenaCatalogHasNoTags(athenaAPIErr("InvalidRequestException", "invalid ARN")))
	// Synthetic: a transport error is not an API answer.
	assert.False(t, athenaCatalogHasNoTags(errors.New("dial tcp: connection refused")))
}

func TestAthenaWorkgroupManagedQueryResults(t *testing.T) {
	read := func(cfg *athena_types.WorkGroupConfiguration) *mqlAwsAthenaWorkgroup {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			if _, ok := params.(*athena.GetWorkGroupInput); ok {
				return &athena.GetWorkGroupOutput{WorkGroup: &athena_types.WorkGroup{Name: aws.String("analytics"), Configuration: cfg}}, nil
			}
			return nil, fmt.Errorf("unexpected operation %T", params)
		})
		wg := &mqlAwsAthenaWorkgroup{MqlRuntime: rt}
		wg.Name = plugin.TValue[string]{Data: "analytics", State: plugin.StateIsSet}
		wg.Region = plugin.TValue[string]{Data: "us-east-1", State: plugin.StateIsSet}
		return wg
	}

	// Synthetic: the states of the managed query results configuration.
	for _, tc := range []struct {
		name       string
		cfg        *athena_types.WorkGroupConfiguration
		want, null bool
		wantKey    string
	}{
		{name: "no configuration returned", null: true},
		{name: "not configured", cfg: &athena_types.WorkGroupConfiguration{}},
		{name: "off", cfg: &athena_types.WorkGroupConfiguration{ManagedQueryResultsConfiguration: &athena_types.ManagedQueryResultsConfiguration{}}},
		{name: "on", cfg: &athena_types.WorkGroupConfiguration{ManagedQueryResultsConfiguration: &athena_types.ManagedQueryResultsConfiguration{Enabled: true}}, want: true},
		{
			name: "on with a key", want: true, wantKey: "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555",
			cfg: &athena_types.WorkGroupConfiguration{ManagedQueryResultsConfiguration: &athena_types.ManagedQueryResultsConfiguration{
				Enabled: true,
				EncryptionConfiguration: &athena_types.ManagedQueryResultsEncryptionConfiguration{
					KmsKey: aws.String("arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555"),
				},
			}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wg := read(tc.cfg)
			got := wg.GetManagedQueryResultsEnabled()
			require.NoError(t, got.Error)
			assert.Equal(t, tc.null, got.IsNull())
			assert.Equal(t, tc.want, got.Data)
			key := wg.GetManagedQueryResultsKmsKey()
			require.NoError(t, key.Error)
			if tc.wantKey == "" {
				assert.True(t, key.IsNull())
				return
			}
			require.NotNil(t, key.Data)
			assert.Equal(t, tc.wantKey, key.Data.Arn.Data)
		})
	}
}

func TestAthenaWorkgroupIdentityCenterAndAccessGrants(t *testing.T) {
	const (
		instanceArn = "arn:aws:sso:::instance/ssoins-1234567890abcdef"
		appArn      = "arn:aws:sso::123456789012:application/ssoins-1234567890abcdef/apl-abcdef1234567890"
	)
	read := func(answer func(params any) (any, error)) *mqlAwsAthenaWorkgroup {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, answer)
		return &mqlAwsAthenaWorkgroup{MqlRuntime: rt, Name: setString("analytics"), Region: setString("us-east-1")}
	}
	describe := func(wg *athena_types.WorkGroup) func(params any) (any, error) {
		return func(any) (any, error) { return &athena.GetWorkGroupOutput{WorkGroup: wg}, nil }
	}

	// Synthetic: a workgroup with both features on.
	wg := read(describe(&athena_types.WorkGroup{
		IdentityCenterApplicationArn: aws.String(appArn),
		Configuration: &athena_types.WorkGroupConfiguration{
			IdentityCenterConfiguration: &athena_types.IdentityCenterConfiguration{
				EnableIdentityCenter: aws.Bool(true), IdentityCenterInstanceArn: aws.String(instanceArn),
			},
			QueryResultsS3AccessGrantsConfiguration: &athena_types.QueryResultsS3AccessGrantsConfiguration{EnableS3AccessGrants: aws.Bool(true)},
		},
	}))
	assert.True(t, wg.GetIdentityCenterEnabled().Data)
	assert.Equal(t, instanceArn, wg.GetIdentityCenterInstanceArn().Data)
	assert.Equal(t, appArn, wg.GetIdentityCenterApplicationArn().Data)
	assert.True(t, wg.GetResultS3AccessGrantsEnabled().Data)

	// Synthetic: both features explicitly off.
	wg = read(describe(&athena_types.WorkGroup{Configuration: &athena_types.WorkGroupConfiguration{
		IdentityCenterConfiguration:             &athena_types.IdentityCenterConfiguration{EnableIdentityCenter: aws.Bool(false)},
		QueryResultsS3AccessGrantsConfiguration: &athena_types.QueryResultsS3AccessGrantsConfiguration{EnableS3AccessGrants: aws.Bool(false)},
	}}))
	assert.False(t, wg.GetIdentityCenterEnabled().IsNull())
	assert.False(t, wg.GetIdentityCenterEnabled().Data)
	assert.False(t, wg.GetResultS3AccessGrantsEnabled().IsNull())
	assert.False(t, wg.GetResultS3AccessGrantsEnabled().Data)

	// Synthetic: a workgroup that reports neither.
	wg = read(describe(&athena_types.WorkGroup{Configuration: &athena_types.WorkGroupConfiguration{}}))
	assert.True(t, wg.GetIdentityCenterEnabled().IsNull())
	assert.True(t, wg.GetIdentityCenterInstanceArn().IsNull())
	assert.True(t, wg.GetIdentityCenterApplicationArn().IsNull())
	assert.True(t, wg.GetResultS3AccessGrantsEnabled().IsNull())

	// Synthetic: GetWorkGroup is refused.
	testRefusedRead(t, "athena:GetWorkGroup", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[bool] {
		wg := &mqlAwsAthenaWorkgroup{MqlRuntime: rt, Name: setString("analytics"), Region: setString("us-east-1")}
		return wg.GetIdentityCenterEnabled()
	})
}
