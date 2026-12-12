// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"strconv"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	cf_types "github.com/aws/aws-sdk-go-v2/service/cloudformation/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalizeDriftStatus(t *testing.T) {
	// Empty maps to NOT_CHECKED because the SDK enum's zero value carries
	// no semantic meaning, but the field's contract promises one of four
	// documented strings.
	cases := []struct {
		in, want string
	}{
		{"", "NOT_CHECKED"},
		{"NOT_CHECKED", "NOT_CHECKED"},
		{"DRIFTED", "DRIFTED"},
		{"IN_SYNC", "IN_SYNC"},
		{"UNKNOWN", "UNKNOWN"},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			assert.Equal(t, tc.want, normalizeDriftStatus(tc.in))
		})
	}
}

func TestCfnTagsToMap(t *testing.T) {
	t.Run("empty input returns empty map (not nil)", func(t *testing.T) {
		got := cfnTagsToMap(nil)
		require.NotNil(t, got)
		assert.Empty(t, got)
	})

	t.Run("nil key entries are skipped", func(t *testing.T) {
		// Nil keys can't be indexed and would panic on deref. Defensive
		// skip — AWS shouldn't return them but we don't trust the wire.
		got := cfnTagsToMap([]cf_types.Tag{
			{Key: nil, Value: aws.String("v")},
			{Key: aws.String("ok"), Value: aws.String("yes")},
		})
		assert.Equal(t, map[string]any{"ok": "yes"}, got)
	})

	t.Run("nil value becomes empty string", func(t *testing.T) {
		got := cfnTagsToMap([]cf_types.Tag{
			{Key: aws.String("k"), Value: nil},
		})
		assert.Equal(t, map[string]any{"k": ""}, got)
	})
}

func TestStackParameterToDict(t *testing.T) {
	t.Run("required fields only emits key/value", func(t *testing.T) {
		got := stackParameterToDict(cf_types.Parameter{
			ParameterKey:   aws.String("InstanceType"),
			ParameterValue: aws.String("t3.micro"),
		})
		assert.Equal(t, map[string]any{
			"key":   "InstanceType",
			"value": "t3.micro",
		}, got)
	})

	t.Run("uses lowercase mql-style keys, not SDK CamelCase", func(t *testing.T) {
		// Regression: prior implementation round-tripped through
		// json.Marshal on cf_types.Parameter, leaking SDK field names
		// (ParameterKey/ParameterValue) to mql users.
		got := stackParameterToDict(cf_types.Parameter{
			ParameterKey:   aws.String("k"),
			ParameterValue: aws.String("v"),
		})
		_, hasCamel := got["ParameterKey"]
		assert.False(t, hasCamel, "must not surface SDK CamelCase")
		assert.Contains(t, got, "key")
		assert.Contains(t, got, "value")
	})

	t.Run("ResolvedValue only emitted when set", func(t *testing.T) {
		without := stackParameterToDict(cf_types.Parameter{
			ParameterKey:   aws.String("k"),
			ParameterValue: aws.String("v"),
		})
		assert.NotContains(t, without, "resolvedValue")

		with := stackParameterToDict(cf_types.Parameter{
			ParameterKey:   aws.String("k"),
			ParameterValue: aws.String("v"),
			ResolvedValue:  aws.String("ssm-resolved"),
		})
		assert.Equal(t, "ssm-resolved", with["resolvedValue"])
	})

	t.Run("UsePreviousValue only emitted when set", func(t *testing.T) {
		got := stackParameterToDict(cf_types.Parameter{
			ParameterKey:     aws.String("k"),
			ParameterValue:   aws.String("v"),
			UsePreviousValue: aws.Bool(true),
		})
		assert.Equal(t, true, got["usePreviousValue"])
	})

	t.Run("nil key/value collapse to empty strings", func(t *testing.T) {
		got := stackParameterToDict(cf_types.Parameter{})
		assert.Equal(t, map[string]any{"key": "", "value": ""}, got)
	})
}

func TestStackOutputToDict(t *testing.T) {
	t.Run("required fields only emits key/value", func(t *testing.T) {
		got := stackOutputToDict(cf_types.Output{
			OutputKey:   aws.String("BucketName"),
			OutputValue: aws.String("my-bucket"),
		})
		assert.Equal(t, map[string]any{
			"key":   "BucketName",
			"value": "my-bucket",
		}, got)
	})

	t.Run("description and exportName emitted only when set", func(t *testing.T) {
		full := stackOutputToDict(cf_types.Output{
			OutputKey:   aws.String("k"),
			OutputValue: aws.String("v"),
			Description: aws.String("desc"),
			ExportName:  aws.String("export"),
		})
		assert.Equal(t, "desc", full["description"])
		assert.Equal(t, "export", full["exportName"])

		minimal := stackOutputToDict(cf_types.Output{
			OutputKey:   aws.String("k"),
			OutputValue: aws.String("v"),
		})
		assert.NotContains(t, minimal, "description")
		assert.NotContains(t, minimal, "exportName")
	})
}

func TestStackSetSummaryCacheKey(t *testing.T) {
	t.Run("nil StackSetId signals skip", func(t *testing.T) {
		// Two summaries with nil StackSetId in the same region would
		// otherwise collide on the synthetic "<region>/" __id.
		_, ok := stackSetSummaryCacheKey("us-east-1", cf_types.StackSetSummary{
			StackSetId: nil,
		})
		assert.False(t, ok)
	})

	t.Run("composes region/stackSetId", func(t *testing.T) {
		id, ok := stackSetSummaryCacheKey("us-east-1", cf_types.StackSetSummary{
			StackSetId: aws.String("my-set:abc123"),
		})
		assert.True(t, ok)
		assert.Equal(t, "us-east-1/my-set:abc123", id)
	})

	t.Run("empty StackSetId still composes (only nil skips)", func(t *testing.T) {
		// Empty-string StackSetId is structurally distinct from nil and
		// we let it through — AWS shouldn't return it, but if it does
		// the caller's downstream validation will catch it.
		id, ok := stackSetSummaryCacheKey("us-east-1", cf_types.StackSetSummary{
			StackSetId: aws.String(""),
		})
		assert.True(t, ok)
		assert.Equal(t, "us-east-1/", id)
	})
}

func TestManagedExecutionActive(t *testing.T) {
	t.Run("nil ManagedExecution is false", func(t *testing.T) {
		// AWS docs: false is the documented default when the field is
		// absent (one operation at a time).
		assert.False(t, managedExecutionActive(nil))
	})

	t.Run("nil Active inside non-nil struct is false", func(t *testing.T) {
		assert.False(t, managedExecutionActive(&cf_types.ManagedExecution{Active: nil}))
	})

	t.Run("true passes through", func(t *testing.T) {
		assert.True(t, managedExecutionActive(&cf_types.ManagedExecution{Active: aws.Bool(true)}))
	})

	t.Run("false passes through", func(t *testing.T) {
		assert.False(t, managedExecutionActive(&cf_types.ManagedExecution{Active: aws.Bool(false)}))
	})
}

// fakeCfnStackLister serves DescribeStacks and ListStackResources from
// fixed pages, keyed by stack id.
type fakeCfnStackLister struct {
	stackPages    [][]cf_types.Stack
	resourcePages map[string][][]cf_types.StackResourceSummary
	listErr       map[string]error
	listCalls     int
}

func (f *fakeCfnStackLister) DescribeStacks(_ context.Context, in *cloudformation.DescribeStacksInput, _ ...func(*cloudformation.Options)) (*cloudformation.DescribeStacksOutput, error) {
	page := 0
	if in.NextToken != nil {
		page, _ = strconv.Atoi(*in.NextToken)
	}
	out := &cloudformation.DescribeStacksOutput{Stacks: f.stackPages[page]}
	if page+1 < len(f.stackPages) {
		out.NextToken = aws.String(strconv.Itoa(page + 1))
	}
	return out, nil
}

func (f *fakeCfnStackLister) ListStackResources(_ context.Context, in *cloudformation.ListStackResourcesInput, _ ...func(*cloudformation.Options)) (*cloudformation.ListStackResourcesOutput, error) {
	f.listCalls++
	if err := f.listErr[*in.StackName]; err != nil {
		return nil, err
	}
	pages := f.resourcePages[*in.StackName]
	page := 0
	if in.NextToken != nil {
		page, _ = strconv.Atoi(*in.NextToken)
	}
	if len(pages) == 0 {
		return &cloudformation.ListStackResourcesOutput{}, nil
	}
	out := &cloudformation.ListStackResourcesOutput{StackResourceSummaries: pages[page]}
	if page+1 < len(pages) {
		out.NextToken = aws.String(strconv.Itoa(page + 1))
	}
	return out, nil
}

type fakeAPIError struct{ code string }

func (e fakeAPIError) Error() string     { return e.code }
func (e fakeAPIError) ErrorCode() string { return e.code }

func TestBuildCfnPhysicalIdIndex(t *testing.T) {
	// Synthetic: two stacks over two DescribeStacks pages; the first stack's
	// resources span two ListStackResources pages; a third stack was deleted
	// between the listing and its resource read.
	stackA := "arn:aws:cloudformation:us-west-2:123456789012:stack/a/1"
	stackB := "arn:aws:cloudformation:us-west-2:123456789012:stack/b/2"
	stackGone := "arn:aws:cloudformation:us-west-2:123456789012:stack/gone/3"
	queueURL := "https://sqs.us-west-2.amazonaws.com/123456789012/queue-a"
	taskDefArn := "arn:aws:ecs:us-west-2:123456789012:task-definition/app:1"
	res := func(typ, id string) cf_types.StackResourceSummary {
		return cf_types.StackResourceSummary{ResourceType: aws.String(typ), PhysicalResourceId: aws.String(id)}
	}
	fake := &fakeCfnStackLister{
		stackPages: [][]cf_types.Stack{
			{{StackId: aws.String(stackA), StackName: aws.String("a")}},
			{{StackId: aws.String(stackB), StackName: aws.String("b")}, {StackId: aws.String(stackGone), StackName: aws.String("gone")}},
		},
		resourcePages: map[string][][]cf_types.StackResourceSummary{
			stackA: {
				{res("AWS::SQS::Queue", queueURL)},
				{res("AWS::SNS::Topic", "arn:aws:sns:us-west-2:123456789012:topic-a"), {ResourceType: aws.String("AWS::SQS::Queue")}},
			},
			stackB: {{res("AWS::ECS::TaskDefinition", taskDefArn), res("AWS::ECS::Cluster", "queue-a")}},
		},
		listErr: map[string]error{stackGone: fakeAPIError{code: "ValidationError"}},
	}

	owners, stacks, err := buildCfnPhysicalIdIndex(context.Background(), fake)
	require.NoError(t, err)
	assert.Len(t, stacks, 3)
	assert.Equal(t, 4, fake.listCalls, "one ListStackResources call per stack, plus one for the second page of stack a")
	assert.Equal(t, stackA, owners[cfnOwnerKey("AWS::SQS::Queue", queueURL)])
	assert.Equal(t, stackA, owners[cfnOwnerKey("AWS::SNS::Topic", "arn:aws:sns:us-west-2:123456789012:topic-a")])
	assert.Equal(t, stackB, owners[cfnOwnerKey("AWS::ECS::TaskDefinition", taskDefArn)])
	// The key includes the resource type: a cluster named like the queue URL's
	// last segment does not claim anything for the queue type.
	_, ok := owners[cfnOwnerKey("AWS::SQS::Queue", "queue-a")]
	assert.False(t, ok)
	_, ok = owners[cfnOwnerKey("AWS::SQS::Queue", "https://sqs.us-west-2.amazonaws.com/123456789012/hand-made")]
	assert.False(t, ok)
	assert.Len(t, owners, 4, "a resource with no physical id is skipped")
}

func TestBuildCfnPhysicalIdIndexPropagatesErrors(t *testing.T) {
	stackA := "arn:aws:cloudformation:us-west-2:123456789012:stack/a/1"
	fake := &fakeCfnStackLister{
		stackPages: [][]cf_types.Stack{{{StackId: aws.String(stackA)}}},
		listErr:    map[string]error{stackA: fakeAPIError{code: "Throttling"}},
	}
	_, _, err := buildCfnPhysicalIdIndex(context.Background(), fake)
	require.Error(t, err)
}

type mapValueCache map[string]any

func (m mapValueCache) GetCachedValue(key string) (any, bool) { v, ok := m[key]; return v, ok }
func (m mapValueCache) SetCachedValue(key string, val any)    { m[key] = val }

func TestCfnPhysicalIdIndexForRetriesAfterError(t *testing.T) {
	cache := mapValueCache{}
	calls := 0
	build := func() (map[string]string, map[string]cf_types.Stack, error) {
		calls++
		if calls == 1 {
			return nil, nil, errors.New("throttled")
		}
		return map[string]string{cfnOwnerKey("AWS::SQS::Queue", "q"): "stack"}, map[string]cf_types.Stack{"stack": {}}, nil
	}

	_, err := cfnPhysicalIdIndexFor(cache, "k", build)
	require.Error(t, err)

	idx, err := cfnPhysicalIdIndexFor(cache, "k", build)
	require.NoError(t, err)
	require.Equal(t, "stack", idx.owners[cfnOwnerKey("AWS::SQS::Queue", "q")])

	again, err := cfnPhysicalIdIndexFor(cache, "k", build)
	require.NoError(t, err)
	require.Same(t, idx, again, "a successful build is reused")
	require.Equal(t, 2, calls)
}
