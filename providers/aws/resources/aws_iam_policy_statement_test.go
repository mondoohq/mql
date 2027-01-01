// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// setString / setMap / setDict build resolved TValue fields so resource methods
// can be exercised without a runtime — GetOrCompute returns the set value
// without invoking the (runtime-backed) compute function.
func setString(v string) plugin.TValue[string] {
	return plugin.TValue[string]{Data: v, State: plugin.StateIsSet}
}

func setMap(v map[string]any) plugin.TValue[map[string]any] {
	return plugin.TValue[map[string]any]{Data: v, State: plugin.StateIsSet}
}

func setDict(v any) plugin.TValue[any] {
	return plugin.TValue[any]{Data: v, State: plugin.StateIsSet}
}

// wildcardPolicyPair is one resource's deprecated isPublic and its
// replacement hasWildcardPolicy, with the fields each one marks null.
type wildcardPolicyPair struct {
	isPublic, hasWildcardPolicy func() (bool, error)
	isPublicField, newField     *plugin.TValue[bool]
}

// TestHasWildcardPolicyMatchesIsPublic checks that, on every resource where
// isPublic only reads the resource policy, hasWildcardPolicy answers the same
// value and is null in the same case.
func TestHasWildcardPolicyMatchesIsPublic(t *testing.T) {
	resources := map[string]func(plugin.TValue[[]any]) wildcardPolicyPair{
		"aws.kms.key": func(st plugin.TValue[[]any]) wildcardPolicyPair {
			r := &mqlAwsKmsKey{PolicyStatements: st}
			return wildcardPolicyPair{r.isPublic, r.hasWildcardPolicy, &r.IsPublic, &r.HasWildcardPolicy}
		},
		"aws.sns.topic": func(st plugin.TValue[[]any]) wildcardPolicyPair {
			r := &mqlAwsSnsTopic{PolicyStatements: st}
			return wildcardPolicyPair{r.isPublic, r.hasWildcardPolicy, &r.IsPublic, &r.HasWildcardPolicy}
		},
		"aws.sqs.queue": func(st plugin.TValue[[]any]) wildcardPolicyPair {
			r := &mqlAwsSqsQueue{PolicyStatements: st}
			return wildcardPolicyPair{r.isPublic, r.hasWildcardPolicy, &r.IsPublic, &r.HasWildcardPolicy}
		},
		"aws.ecr.repository": func(st plugin.TValue[[]any]) wildcardPolicyPair {
			r := &mqlAwsEcrRepository{PolicyStatements: st}
			return wildcardPolicyPair{r.isPublic, r.hasWildcardPolicy, &r.IsPublic, &r.HasWildcardPolicy}
		},
		"aws.secretsmanager.secret": func(st plugin.TValue[[]any]) wildcardPolicyPair {
			r := &mqlAwsSecretsmanagerSecret{PolicyStatements: st}
			return wildcardPolicyPair{r.isPublic, r.hasWildcardPolicy, &r.IsPublic, &r.HasWildcardPolicy}
		},
		"aws.efs.filesystem": func(st plugin.TValue[[]any]) wildcardPolicyPair {
			r := &mqlAwsEfsFilesystem{PolicyStatements: st}
			return wildcardPolicyPair{r.isPublic, r.hasWildcardPolicy, &r.IsPublic, &r.HasWildcardPolicy}
		},
		"aws.backup.vault": func(st plugin.TValue[[]any]) wildcardPolicyPair {
			r := &mqlAwsBackupVault{PolicyStatements: st}
			return wildcardPolicyPair{r.isPublic, r.hasWildcardPolicy, &r.IsPublic, &r.HasWildcardPolicy}
		},
		"aws.bedrock.agentCore.gateway": func(st plugin.TValue[[]any]) wildcardPolicyPair {
			r := &mqlAwsBedrockAgentCoreGateway{PolicyStatements: st}
			return wildcardPolicyPair{r.isPublic, r.hasWildcardPolicy, &r.IsPublic, &r.HasWildcardPolicy}
		},
		"aws.bedrock.agentCore.runtime": func(st plugin.TValue[[]any]) wildcardPolicyPair {
			r := &mqlAwsBedrockAgentCoreRuntime{PolicyStatements: st}
			return wildcardPolicyPair{r.isPublic, r.hasWildcardPolicy, &r.IsPublic, &r.HasWildcardPolicy}
		},
		"aws.bedrock.agentCore.runtimeEndpoint": func(st plugin.TValue[[]any]) wildcardPolicyPair {
			r := &mqlAwsBedrockAgentCoreRuntimeEndpoint{PolicyStatements: st}
			return wildcardPolicyPair{r.isPublic, r.hasWildcardPolicy, &r.IsPublic, &r.HasWildcardPolicy}
		},
		"aws.bedrock.customModel": func(st plugin.TValue[[]any]) wildcardPolicyPair {
			r := &mqlAwsBedrockCustomModel{PolicyStatements: st}
			return wildcardPolicyPair{r.isPublic, r.hasWildcardPolicy, &r.IsPublic, &r.HasWildcardPolicy}
		},
		"aws.qBusiness.application": func(st plugin.TValue[[]any]) wildcardPolicyPair {
			r := &mqlAwsQBusinessApplication{PolicyStatements: st}
			return wildcardPolicyPair{r.isPublic, r.hasWildcardPolicy, &r.IsPublic, &r.HasWildcardPolicy}
		},
		"aws.s3vectors.vectorBucket": func(st plugin.TValue[[]any]) wildcardPolicyPair {
			r := &mqlAwsS3vectorsVectorBucket{PolicyStatements: st}
			return wildcardPolicyPair{r.isPublic, r.hasWildcardPolicy, &r.IsPublic, &r.HasWildcardPolicy}
		},
		"aws.sagemaker.modelPackageGroup": func(st plugin.TValue[[]any]) wildcardPolicyPair {
			r := &mqlAwsSagemakerModelPackageGroup{PolicyStatements: st}
			return wildcardPolicyPair{r.isPublic, r.hasWildcardPolicy, &r.IsPublic, &r.HasWildcardPolicy}
		},
	}

	// Synthetic: policy statement shapes; no target showed these.
	wildcard := &mqlAwsIamPolicyStatement{
		Effect:     setString("Allow"),
		Principals: setMap(map[string]any{"AWS": []any{"*"}}),
	}
	scoped := &mqlAwsIamPolicyStatement{
		Effect:     setString("Allow"),
		Principals: setMap(map[string]any{"AWS": []any{"arn:aws:iam::123456789012:root"}}),
	}
	statements := map[string]plugin.TValue[[]any]{
		"wildcard": {Data: []any{wildcard}, State: plugin.StateIsSet},
		"scoped":   {Data: []any{scoped}, State: plugin.StateIsSet},
		"unread":   {State: plugin.StateIsSet | plugin.StateIsNull},
	}

	for resource, build := range resources {
		for name, st := range statements {
			t.Run(resource+"/"+name, func(t *testing.T) {
				p := build(st)
				old, err := p.isPublic()
				require.NoError(t, err)
				got, err := p.hasWildcardPolicy()
				require.NoError(t, err)
				assert.Equal(t, old, got)
				assert.Equal(t, p.isPublicField.IsNull(), p.newField.IsNull())
				if name == "wildcard" {
					assert.True(t, got)
				}
			})
		}
	}
}

// TestHasWildcardPolicyOnPolicyOnlyResources covers the resources that have
// hasWildcardPolicy and no deprecated isPublic beside it.
func TestHasWildcardPolicyOnPolicyOnlyResources(t *testing.T) {
	type predicate struct {
		hasWildcardPolicy func() (bool, error)
		field             *plugin.TValue[bool]
	}
	resources := map[string]func(plugin.TValue[[]any]) predicate{
		"aws.eventbridge.eventBus": func(st plugin.TValue[[]any]) predicate {
			r := &mqlAwsEventbridgeEventBus{PolicyStatements: st}
			return predicate{r.hasWildcardPolicy, &r.HasWildcardPolicy}
		},
		"aws.s3.bucket.accessPoint": func(st plugin.TValue[[]any]) predicate {
			r := &mqlAwsS3BucketAccessPoint{PolicyStatements: st}
			return predicate{r.hasWildcardPolicy, &r.HasWildcardPolicy}
		},
		"aws.glue.resourcePolicy": func(st plugin.TValue[[]any]) predicate {
			r := &mqlAwsGlueResourcePolicy{PolicyStatements: st}
			return predicate{r.hasWildcardPolicy, &r.HasWildcardPolicy}
		},
	}

	// Synthetic: policy statement shapes; no target showed these.
	wildcard := &mqlAwsIamPolicyStatement{
		Effect:     setString("Allow"),
		Principals: setMap(map[string]any{"AWS": []any{"*"}}),
	}
	// Synthetic: the grant EventBridge writes for PutPermission with an
	// organization condition, a wildcard principal scoped by aws:PrincipalOrgID.
	orgScoped := &mqlAwsIamPolicyStatement{
		Effect:     setString("Allow"),
		Principals: setMap(map[string]any{"AWS": []any{"*"}}),
		Conditions: setDict(map[string]any{"StringEquals": map[string]any{"aws:PrincipalOrgID": "o-123"}}),
	}
	account := &mqlAwsIamPolicyStatement{
		Effect:     setString("Allow"),
		Principals: setMap(map[string]any{"AWS": []any{"arn:aws:iam::123456789012:root"}}),
	}
	tests := []struct {
		name     string
		st       plugin.TValue[[]any]
		want     bool
		wantNull bool
	}{
		{"wildcard", plugin.TValue[[]any]{Data: []any{account, wildcard}, State: plugin.StateIsSet}, true, false},
		{"wildcard scoped to an organization", plugin.TValue[[]any]{Data: []any{orgScoped}, State: plugin.StateIsSet}, false, false},
		{"another account", plugin.TValue[[]any]{Data: []any{account}, State: plugin.StateIsSet}, false, false},
		{"no policy", plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}, false, false},
		{"policy not read", plugin.TValue[[]any]{State: plugin.StateIsSet | plugin.StateIsNull}, false, true},
	}
	for resource, build := range resources {
		for _, tt := range tests {
			t.Run(resource+"/"+tt.name, func(t *testing.T) {
				p := build(tt.st)
				got, err := p.hasWildcardPolicy()
				require.NoError(t, err)
				assert.Equal(t, tt.want, got)
				assert.Equal(t, tt.wantNull, p.field.IsNull())
			})
		}
	}
}

func TestPolicyUnread(t *testing.T) {
	// Synthetic: the three states a policy field can be in.
	assert.True(t, policyUnread(&plugin.TValue[any]{State: plugin.StateIsSet | plugin.StateIsNull}),
		"null without an error is a policy nobody read")
	assert.False(t, policyUnread(&plugin.TValue[any]{State: plugin.StateIsSet}),
		"a resource without a policy reads as an empty value")
	assert.False(t, policyUnread(&plugin.TValue[string]{State: plugin.StateIsSet | plugin.StateIsNull, Error: assert.AnError}),
		"a failed read is an error, not an unread policy")
}

func TestPolicyStatementHasPublicPrincipal(t *testing.T) {
	tests := []struct {
		name       string
		effect     string
		principals map[string]any
		want       bool
	}{
		{"allow wildcard", "Allow", map[string]any{"AWS": []any{"*"}}, true},
		{"allow wildcard lowercase effect", "allow", map[string]any{"AWS": []any{"*"}}, true},
		{"deny wildcard", "Deny", map[string]any{"AWS": []any{"*"}}, false},
		{"allow specific", "Allow", map[string]any{"AWS": []any{"arn:aws:iam::123456789012:root"}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stmt := &mqlAwsIamPolicyStatement{
				Effect:     setString(tt.effect),
				Principals: setMap(tt.principals),
			}
			got, err := stmt.hasPublicPrincipal()
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestStatementsAllowPublic(t *testing.T) {
	wildcard := map[string]any{"AWS": []any{"*"}}
	specific := map[string]any{"AWS": []any{"arn:aws:iam::123456789012:root"}}
	// A condition on a source-scoping key makes a wildcard grant private.
	scopingCondition := map[string]any{"StringEquals": map[string]any{"aws:PrincipalOrgID": "o-123"}}
	// A condition that does NOT scope the principal (region) leaves the grant
	// effectively public — this is the behaviour shared with allowsPublicAccess.
	regionCondition := map[string]any{"StringEquals": map[string]any{"aws:RequestedRegion": "us-east-1"}}
	// The AWS-generated default SNS topic policy: a wildcard principal pinned to
	// the owning account with aws:SourceOwner. Every default topic carries it.
	sourceOwnerCondition := map[string]any{"StringEquals": map[string]any{"AWS:SourceOwner": "123456789012"}}
	// A wildcard aws:SourceOwner pins nothing and stays public.
	wildcardSourceOwnerCondition := map[string]any{"StringEquals": map[string]any{"AWS:SourceOwner": "*"}}

	newStmt := func(effect string, principals map[string]any, conditions any) *mqlAwsIamPolicyStatement {
		return &mqlAwsIamPolicyStatement{
			Effect:     setString(effect),
			Principals: setMap(principals),
			Conditions: setDict(conditions),
		}
	}

	tests := []struct {
		name       string
		statements []any
		want       bool
	}{
		{"public, no conditions", []any{newStmt("Allow", wildcard, nil)}, true},
		{"public scoped by source condition", []any{newStmt("Allow", wildcard, scopingCondition)}, false},
		{"public with non-scoping region condition", []any{newStmt("Allow", wildcard, regionCondition)}, true},
		{"default sns topic policy scoped by source owner", []any{newStmt("Allow", wildcard, sourceOwnerCondition)}, false},
		{"public with wildcard source owner", []any{newStmt("Allow", wildcard, wildcardSourceOwnerCondition)}, true},
		{"wildcard but denied", []any{newStmt("Deny", wildcard, nil)}, false},
		{"specific principal", []any{newStmt("Allow", specific, nil)}, false},
		{"no statements", []any{}, false},
		{
			"mixed: scoped public then unscoped public",
			[]any{newStmt("Allow", wildcard, scopingCondition), newStmt("Allow", wildcard, nil)},
			true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := statementsAllowPublic(tt.statements)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestPolicyStatementHasPublicPrincipalNotPrincipal covers Allow + NotPrincipal,
// which grants everyone *except* the listed principals and is therefore public
// by construction. Only Principal was consulted before, so a bucket policy of
// this shape reported not-public.
func TestPolicyStatementHasPublicPrincipalNotPrincipal(t *testing.T) {
	tests := []struct {
		name          string
		effect        string
		principals    map[string]any
		notPrincipals map[string]any
		want          bool
	}{
		{
			name:          "allow with notPrincipal is public",
			effect:        "Allow",
			notPrincipals: map[string]any{"AWS": []any{"arn:aws:iam::111111111111:role/Admin"}},
			want:          true,
		},
		{
			name:          "deny with notPrincipal is not public",
			effect:        "Deny",
			notPrincipals: map[string]any{"AWS": []any{"arn:aws:iam::111111111111:role/Admin"}},
			want:          false,
		},
		{
			name:          "empty notPrincipal falls back to principal",
			effect:        "Allow",
			principals:    map[string]any{"AWS": []any{"arn:aws:iam::111111111111:root"}},
			notPrincipals: map[string]any{},
			want:          false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stmt := &mqlAwsIamPolicyStatement{
				Effect:        setString(tt.effect),
				Principals:    setMap(tt.principals),
				NotPrincipals: setMap(tt.notPrincipals),
			}
			got, err := stmt.hasPublicPrincipal()
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestStatementsAllowPublicNegatedCondition covers the operator gate through
// the public-facing predicate: a wildcard principal scoped by a *negated*
// operator is not scoped at all, and must still report public.
func TestStatementsAllowPublicNegatedCondition(t *testing.T) {
	wildcard := map[string]any{"AWS": []any{"*"}}

	tests := []struct {
		name      string
		condition map[string]any
		want      bool
	}{
		{
			name:      "StringEquals on a scoping key is scoped",
			condition: map[string]any{"StringEquals": map[string]any{"aws:PrincipalOrgID": "o-123"}},
			want:      false,
		},
		{
			name:      "StringNotEquals on a scoping key is NOT scoped",
			condition: map[string]any{"StringNotEquals": map[string]any{"aws:PrincipalOrgID": "o-123"}},
			want:      true,
		},
		{
			name:      "Null on a scoping key is NOT scoped",
			condition: map[string]any{"Null": map[string]any{"aws:PrincipalOrgID": "true"}},
			want:      true,
		},
		{
			name:      "kms:CallerAccount is scoped",
			condition: map[string]any{"StringEquals": map[string]any{"kms:CallerAccount": "111111111111"}},
			want:      false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stmt := &mqlAwsIamPolicyStatement{
				Effect:     setString("Allow"),
				Principals: setMap(wildcard),
				Conditions: setDict(any(tt.condition)),
			}
			got, err := statementsAllowPublic([]any{stmt})
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// setStrings builds a resolved list field, as setString does for scalars.
func setStrings(v ...string) plugin.TValue[[]any] {
	data := make([]any, 0, len(v))
	for _, s := range v {
		data = append(data, s)
	}
	return plugin.TValue[[]any]{Data: data, State: plugin.StateIsSet}
}

// A NotAction or NotResource inverts the set the statement applies to, so an
// exclusion list only has to be non-empty to be broader than any wildcard the
// statement could have written out. hasPublicPrincipal already reads
// NotPrincipal this way.
func TestPolicyStatementWildcardsThroughNegatedFields(t *testing.T) {
	t.Run("action", func(t *testing.T) {
		tests := []struct {
			name       string
			actions    []string
			notActions []string
			want       bool
		}{
			{"specific actions", []string{"s3:GetObject"}, nil, false},
			{"global wildcard action", []string{"*"}, nil, true},
			{"service wildcard action", []string{"s3:*"}, nil, true},
			{
				// Every action in AWS except the IAM ones: near-administrator,
				// and reported as no wildcard while only Action was consulted.
				name:       "not action",
				actions:    nil,
				notActions: []string{"iam:*"},
				want:       true,
			},
			{"not action with a specific exclusion", nil, []string{"s3:DeleteBucket"}, true},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				stmt := &mqlAwsIamPolicyStatement{
					Actions:    setStrings(tt.actions...),
					NotActions: setStrings(tt.notActions...),
				}
				got, err := stmt.hasWildcardAction()
				require.NoError(t, err)
				assert.Equal(t, tt.want, got)
			})
		}
	})

	t.Run("resource", func(t *testing.T) {
		tests := []struct {
			name         string
			resources    []string
			notResources []string
			want         bool
		}{
			{"specific resources", []string{"arn:aws:s3:::my-bucket"}, nil, false},
			{"global wildcard resource", []string{"*"}, nil, true},
			{"service namespace wildcard resource", []string{"arn:aws:s3:::*"}, nil, true},
			{
				// Every resource except the one named, which no written-out
				// wildcard could exceed.
				name:         "not resource",
				resources:    nil,
				notResources: []string{"arn:aws:secretsmanager:us-east-1:000000000000:secret:prod"},
				want:         true,
			},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				stmt := &mqlAwsIamPolicyStatement{
					Resources:    setStrings(tt.resources...),
					NotResources: setStrings(tt.notResources...),
				}
				got, err := stmt.hasWildcardResource()
				require.NoError(t, err)
				assert.Equal(t, tt.want, got)
			})
		}
	})
}

// statementsAllowWildcard is what hasWildcardAllow reports, so the negated
// fields have to reach it through an Allow and stay out of it through a Deny.
func TestStatementsAllowWildcardWithNegatedFields(t *testing.T) {
	tests := []struct {
		name string
		stmt *mqlAwsIamPolicyStatement
		want bool
	}{
		{
			name: "allow with not action",
			stmt: &mqlAwsIamPolicyStatement{
				Effect:     setString("Allow"),
				Actions:    setStrings(),
				NotActions: setStrings("iam:*"),
				Resources:  setStrings("arn:aws:s3:::my-bucket"),
			},
			want: true,
		},
		{
			// A Deny that excludes a set is a guardrail, not a grant.
			name: "deny with not action",
			stmt: &mqlAwsIamPolicyStatement{
				Effect:     setString("Deny"),
				Actions:    setStrings(),
				NotActions: setStrings("iam:*"),
				Resources:  setStrings("arn:aws:s3:::my-bucket"),
			},
			want: false,
		},
		{
			name: "allow with not resource",
			stmt: &mqlAwsIamPolicyStatement{
				Effect:       setString("Allow"),
				Actions:      setStrings("s3:GetObject"),
				NotActions:   setStrings(),
				Resources:    setStrings(),
				NotResources: setStrings("arn:aws:s3:::my-bucket"),
			},
			want: true,
		},
		{
			name: "allow with neither",
			stmt: &mqlAwsIamPolicyStatement{
				Effect:       setString("Allow"),
				Actions:      setStrings("s3:GetObject"),
				NotActions:   setStrings(),
				Resources:    setStrings("arn:aws:s3:::my-bucket"),
				NotResources: setStrings(),
			},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := statementsAllowWildcard([]any{tt.stmt})
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

const (
	testTopicArn = "arn:aws:sns:us-east-1:123456789012:MyTopic"
	testQueueArn = "arn:aws:sqs:us-east-1:123456789012:MyQueue"
)

// topicWithPolicy and queueWithPolicy build a resource whose attribute fetch
// already holds the given access policy, so the policy predicates run their
// real path (policy, policyStatements, predicate) without a connection.
func topicWithPolicy(statements string) *mqlAwsSnsTopic {
	topic := snsTopicWithAttributes(map[string]string{
		"Policy": `{"Version":"2012-10-17","Statement":[` + statements + `]}`,
	})
	topic.MqlRuntime = testRuntime()
	return topic
}

func queueWithPolicy(statements string) *mqlAwsSqsQueue {
	q := sqsQueueWithAttributes(map[string]string{
		"QueueArn": testQueueArn,
		"Policy":   `{"Version":"2012-10-17","Statement":[` + statements + `]}`,
	})
	q.MqlRuntime = testRuntime()
	return q
}

func TestTopicEnforceSslOnly(t *testing.T) {
	const insecure = `"Condition":{"Bool":{"aws:SecureTransport":"false"}}`
	const topic = `"Resource":"` + testTopicArn + `"`
	// Synthetic: topic policies that deny publishing without TLS to varying
	// extent; no target showed these. The first case has the shape of the
	// statement the SNS documentation gives for this.
	for _, tc := range []struct {
		name       string
		statements string
		want       bool
	}{
		{"publish denied", `{"Sid":"AllowPublishThroughSSLOnly","Action":"SNS:Publish","Effect":"Deny","Resource":["` + testTopicArn + `"],` + insecure + `,"Principal":"*"}`, true},
		{"every sns action", `{"Effect":"Deny","Principal":{"AWS":"*"},"Action":"sns:*",` + topic + `,` + insecure + `}`, true},
		{"every action on any resource", `{"Effect":"Deny","Principal":"*","Action":"*","Resource":"*",` + insecure + `}`, true},
		{"publish among others", `{"Effect":"Deny","Principal":"*","Action":["sns:Subscribe","sns:Publish"],` + topic + `,` + insecure + `}`, true},
		{"beside an allow", `{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"sns:Publish",` + topic + `},{"Effect":"Deny","Principal":"*","Action":"sns:Publish",` + topic + `,` + insecure + `}`, true},
		{"another action", `{"Effect":"Deny","Principal":"*","Action":"sns:Subscribe",` + topic + `,` + insecure + `}`, false},
		{"all but one action", `{"Effect":"Deny","Principal":"*","NotAction":"sns:Subscribe",` + topic + `,` + insecure + `}`, false},
		{"another topic", `{"Effect":"Deny","Principal":"*","Action":"sns:Publish","Resource":"arn:aws:sns:us-east-1:123456789012:Other",` + insecure + `}`, false},
		{"all but some topic", `{"Effect":"Deny","Principal":"*","Action":"sns:Publish","NotResource":"arn:aws:sns:us-east-1:123456789012:Other",` + insecure + `}`, false},
		{"one account", `{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::210987654321:root"},"Action":"sns:Publish",` + topic + `,` + insecure + `}`, false},
		{"all but one role", `{"Effect":"Deny","NotPrincipal":{"AWS":"arn:aws:iam::123456789012:role/legacy"},"Action":"sns:Publish",` + topic + `,` + insecure + `}`, false},
		{"a second condition", `{"Effect":"Deny","Principal":"*","Action":"sns:Publish",` + topic + `,"Condition":{"Bool":{"aws:SecureTransport":"false"},"IpAddress":{"aws:SourceIp":"203.0.113.0/24"}}}`, false},
		{"tls required to be on", `{"Effect":"Deny","Principal":"*","Action":"sns:Publish",` + topic + `,"Condition":{"Bool":{"aws:SecureTransport":"true"}}}`, false},
		{"an allow", `{"Effect":"Allow","Principal":"*","Action":"sns:Publish",` + topic + `,` + insecure + `}`, false},
		{"no deny at all", `{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sns:Publish",` + topic + `,"Condition":{"StringEquals":{"AWS:SourceOwner":"123456789012"}}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			topic := topicWithPolicy(tc.statements)
			got, err := topic.enforceSslOnly()
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			assert.False(t, topic.EnforceSslOnly.IsNull(), "a policy that was read gives an answer, not null")
		})
	}
}

func TestQueueEnforceSslOnly(t *testing.T) {
	const insecure = `"Condition":{"Bool":{"aws:SecureTransport":"false"}}`
	const queue = `"Resource":"` + testQueueArn + `"`
	// Synthetic: queue policies that deny requests without TLS to varying
	// extent; no target showed these.
	for _, tc := range []struct {
		name       string
		statements string
		want       bool
	}{
		{"every sqs action", `{"Effect":"Deny","Principal":"*","Action":"sqs:*",` + queue + `,` + insecure + `}`, true},
		{"service prefix in capitals", `{"Effect":"Deny","Principal":{"AWS":"*"},"Action":"SQS:*",` + queue + `,` + insecure + `}`, true},
		{"every action on any resource", `{"Effect":"Deny","Principal":"*","Action":"*","Resource":"*",` + insecure + `}`, true},
		{"send and receive only", `{"Effect":"Deny","Principal":"*","Action":["sqs:SendMessage","sqs:ReceiveMessage"],` + queue + `,` + insecure + `}`, false},
		{"another queue", `{"Effect":"Deny","Principal":"*","Action":"sqs:*","Resource":"arn:aws:sqs:us-east-1:123456789012:Other",` + insecure + `}`, false},
		{"one account", `{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::210987654321:root"},"Action":"sqs:*",` + queue + `,` + insecure + `}`, false},
		{"a second key", `{"Effect":"Deny","Principal":"*","Action":"sqs:*",` + queue + `,"Condition":{"Bool":{"aws:SecureTransport":"false","aws:ViaAWSService":"false"}}}`, false},
		{"an allow", `{"Effect":"Allow","Principal":"*","Action":"sqs:*",` + queue + `,` + insecure + `}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := queueWithPolicy(tc.statements)
			got, err := q.enforceSslOnly()
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	// Synthetic: a queue that never had a policy. The policy was read and is
	// empty, so nothing denies plain HTTP: a measured false, not null.
	t.Run("no policy", func(t *testing.T) {
		q := sqsQueueWithAttributes(map[string]string{"QueueArn": testQueueArn})
		q.MqlRuntime = testRuntime()
		got, err := q.enforceSslOnly()
		require.NoError(t, err)
		assert.False(t, got)
		assert.False(t, q.EnforceSslOnly.IsNull())
	})
}

func TestExternalAccountPrincipals(t *testing.T) {
	// Synthetic: access policies naming principals of several kinds; no target
	// showed these. 123456789012 owns the topic and the queue.
	for _, tc := range []struct {
		name       string
		statements string
		want       []any
	}{
		{"own account only", `{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"*","Resource":"*"}`, []any{}},
		{"another account's root", `{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::210987654321:root"},"Action":"*","Resource":"*"}`, []any{"210987654321"}},
		{"a bare account id", `{"Effect":"Allow","Principal":{"AWS":"210987654321"},"Action":"*","Resource":"*"}`, []any{"210987654321"}},
		{"a role in another account", `{"Effect":"Allow","Principal":{"AWS":["arn:aws:iam::123456789012:role/own","arn:aws:iam::210987654321:role/partner"]},"Action":"*","Resource":"*"}`, []any{"210987654321"}},
		{"sorted and listed once", `{"Effect":"Allow","Principal":{"AWS":["333333333333","111111111111"]},"Action":"*","Resource":"*"},{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111111111111:user/a"},"Action":"*","Resource":"*"}`, []any{"111111111111", "333333333333"}},
		{"denied account", `{"Effect":"Deny","Principal":{"AWS":"210987654321"},"Action":"*","Resource":"*"}`, []any{}},
		{"service principal", `{"Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},"Action":"*","Resource":"*"}`, []any{}},
		{"wildcard principal", `{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*"}`, []any{}},
		{"account in a condition only", `{"Effect":"Allow","Principal":{"Service":"s3.amazonaws.com"},"Action":"*","Resource":"*","Condition":{"StringEquals":{"aws:SourceAccount":"210987654321"}}}`, []any{}},
	} {
		t.Run("topic/"+tc.name, func(t *testing.T) {
			got, err := topicWithPolicy(tc.statements).externalAccountPrincipals()
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
		t.Run("queue/"+tc.name, func(t *testing.T) {
			got, err := queueWithPolicy(tc.statements).externalAccountPrincipals()
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	// Synthetic: an ARN that names no account. Without the owner every account
	// in the policy would be reported as external, so this is an error.
	t.Run("owner unknown", func(t *testing.T) {
		stmts := plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}
		var field plugin.TValue[[]any]
		_, err := resourceExternalAccountPrincipals(&stmts, &field, "arn:aws:s3:::acme-logs")
		assert.Error(t, err)
		_, err = resourceExternalAccountPrincipals(&stmts, &field, "")
		assert.Error(t, err)
	})
}

const testKeyArn = "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"

func keyWithPolicy(statements string) *mqlAwsKmsKey {
	return &mqlAwsKmsKey{
		MqlRuntime: testRuntime(),
		Arn:        setString(testKeyArn),
		Policy:     setString(`{"Version":"2012-10-17","Statement":[` + statements + `]}`),
	}
}

func secretWithPolicy(doc string) *mqlAwsSecretsmanagerSecret {
	return &mqlAwsSecretsmanagerSecret{
		MqlRuntime:     testRuntime(),
		Arn:            setString(testSecretArn),
		ResourcePolicy: setString(doc),
	}
}

func TestKeyAndSecretExternalAccountPrincipals(t *testing.T) {
	// Synthetic: policies naming principals of several kinds; no target showed
	// these. 123456789012 owns the key and the secret. The first case has the
	// shape of the default key policy, which names the owner's root only.
	for _, tc := range []struct {
		name       string
		statements string
		want       []any
	}{
		{"own account root", `{"Sid":"Enable IAM User Permissions","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"kms:*","Resource":"*"}`, []any{}},
		{"another account's root", `{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::210987654321:root"},"Action":"*","Resource":"*"}`, []any{"210987654321"}},
		{"own and foreign roles", `{"Effect":"Allow","Principal":{"AWS":["arn:aws:iam::123456789012:role/own","arn:aws:iam::210987654321:role/partner"]},"Action":"*","Resource":"*"}`, []any{"210987654321"}},
		{"sorted and listed once", `{"Effect":"Allow","Principal":{"AWS":["333333333333","111111111111"]},"Action":"*","Resource":"*"},{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111111111111:user/a"},"Action":"*","Resource":"*"}`, []any{"111111111111", "333333333333"}},
		{"denied account", `{"Effect":"Deny","Principal":{"AWS":"210987654321"},"Action":"*","Resource":"*"}`, []any{}},
		{"service principal", `{"Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},"Action":"*","Resource":"*"}`, []any{}},
		{"account in a condition only", `{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"*","Resource":"*","Condition":{"StringEquals":{"kms:CallerAccount":"210987654321"}}}`, []any{}},
	} {
		t.Run("key/"+tc.name, func(t *testing.T) {
			key := keyWithPolicy(tc.statements)
			got, err := key.externalAccountPrincipals()
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			assert.False(t, key.ExternalAccountPrincipals.IsNull(), "a policy that was read gives an answer, not null")
		})
		t.Run("secret/"+tc.name, func(t *testing.T) {
			got, err := secretWithPolicy(`{"Version":"2012-10-17","Statement":[` + tc.statements + `]}`).externalAccountPrincipals()
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	// Synthetic: a secret that never had a resource policy. GetResourcePolicy
	// answers without a document, which was read and names no one.
	t.Run("secret without a policy", func(t *testing.T) {
		secret := secretWithPolicy("")
		got, err := secret.externalAccountPrincipals()
		require.NoError(t, err)
		assert.Equal(t, []any{}, got)
		assert.False(t, secret.ExternalAccountPrincipals.IsNull())
	})

	// Synthetic: a key policy AWS refused to disclose reads null. An empty
	// list would claim that the policy names no other account.
	t.Run("unread key policy is null", func(t *testing.T) {
		key := &mqlAwsKmsKey{
			MqlRuntime: testRuntime(),
			Arn:        setString(testKeyArn),
			Policy:     plugin.TValue[string]{State: plugin.StateIsSet | plugin.StateIsNull},
		}
		got, err := key.externalAccountPrincipals()
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.True(t, key.ExternalAccountPrincipals.IsNull())
	})

	// Synthetic: a resource policy field left null by a read that never
	// happened.
	t.Run("unread secret policy is null", func(t *testing.T) {
		secret := &mqlAwsSecretsmanagerSecret{
			MqlRuntime:     testRuntime(),
			Arn:            setString(testSecretArn),
			ResourcePolicy: plugin.TValue[string]{State: plugin.StateIsSet | plugin.StateIsNull},
		}
		got, err := secret.externalAccountPrincipals()
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.True(t, secret.ExternalAccountPrincipals.IsNull())
	})

	// Synthetic: the policy read failed, as it does when it is refused.
	t.Run("failed read is an error", func(t *testing.T) {
		refused := errors.New("AccessDenied")
		failed := plugin.TValue[string]{State: plugin.StateIsSet | plugin.StateIsNull, Error: refused}

		key := &mqlAwsKmsKey{MqlRuntime: testRuntime(), Arn: setString(testKeyArn), Policy: failed}
		_, err := key.externalAccountPrincipals()
		assert.ErrorIs(t, err, refused)

		secret := &mqlAwsSecretsmanagerSecret{MqlRuntime: testRuntime(), Arn: setString(testSecretArn), ResourcePolicy: failed}
		_, err = secret.externalAccountPrincipals()
		assert.ErrorIs(t, err, refused)
	})

	// Synthetic: a policy that is not JSON.
	t.Run("unparseable policy is an error", func(t *testing.T) {
		_, err := secretWithPolicy(`{"Statement":`).externalAccountPrincipals()
		assert.Error(t, err)
	})
}

// A policy that could not be read supports no claim about it: false on
// enforceSslOnly is an answer, and so is an empty account list.
func TestTopicAndQueuePolicyPredicatesWhenThePolicyIsUnknown(t *testing.T) {
	// Synthetic: a policy field left null by a read that never happened.
	t.Run("unread policy is null", func(t *testing.T) {
		unread := plugin.TValue[any]{State: plugin.StateIsSet | plugin.StateIsNull}

		topic := &mqlAwsSnsTopic{MqlRuntime: testRuntime(), Arn: setString(testTopicArn), Policy: unread}
		ssl, err := topic.enforceSslOnly()
		require.NoError(t, err)
		assert.False(t, ssl)
		assert.True(t, topic.EnforceSslOnly.IsNull())
		accounts, err := topic.externalAccountPrincipals()
		require.NoError(t, err)
		assert.Nil(t, accounts)
		assert.True(t, topic.ExternalAccountPrincipals.IsNull())

		q := &mqlAwsSqsQueue{MqlRuntime: testRuntime(), Arn: setString(testQueueArn), Policy: unread}
		ssl, err = q.enforceSslOnly()
		require.NoError(t, err)
		assert.False(t, ssl)
		assert.True(t, q.EnforceSslOnly.IsNull())
		accounts, err = q.externalAccountPrincipals()
		require.NoError(t, err)
		assert.Nil(t, accounts)
		assert.True(t, q.ExternalAccountPrincipals.IsNull())
	})

	// Synthetic: the attribute read failed, as it does when it is refused.
	t.Run("failed read is an error", func(t *testing.T) {
		refused := errors.New("AccessDenied")
		failed := plugin.TValue[any]{State: plugin.StateIsSet | plugin.StateIsNull, Error: refused}

		topic := &mqlAwsSnsTopic{MqlRuntime: testRuntime(), Arn: setString(testTopicArn), Policy: failed}
		_, err := topic.enforceSslOnly()
		assert.ErrorIs(t, err, refused)
		_, err = topic.externalAccountPrincipals()
		assert.ErrorIs(t, err, refused)

		q := &mqlAwsSqsQueue{MqlRuntime: testRuntime(), Arn: setString(testQueueArn), Policy: failed}
		_, err = q.enforceSslOnly()
		assert.ErrorIs(t, err, refused)
		_, err = q.externalAccountPrincipals()
		assert.ErrorIs(t, err, refused)
	})

	// Synthetic: a policy attribute that is not JSON.
	t.Run("unparseable policy is an error", func(t *testing.T) {
		topic := snsTopicWithAttributes(map[string]string{"Policy": `{"Statement":`})
		topic.MqlRuntime = testRuntime()
		_, err := topic.enforceSslOnly()
		assert.Error(t, err)
		_, err = topic.externalAccountPrincipals()
		assert.Error(t, err)

		q := sqsQueueWithAttributes(map[string]string{"QueueArn": testQueueArn, "Policy": `{"Statement":`})
		q.MqlRuntime = testRuntime()
		_, err = q.enforceSslOnly()
		assert.Error(t, err)
		_, err = q.externalAccountPrincipals()
		assert.Error(t, err)
	})
}

// externalAccountsSubject is one resource's externalAccountPrincipals, with
// the field it marks null and the statement list it reads.
type externalAccountsSubject struct {
	get        func() ([]any, error)
	field      *plugin.TValue[[]any]
	statements *plugin.TValue[[]any]
}

// checkExternalAccountPrincipals runs the cases that every resource with an
// externalAccountPrincipals field has to pass. build returns the resource as
// account owns it, with doc as its policy document; an empty doc is a
// resource without a policy, and an empty account one whose owner is unknown.
// The policy fields run their real path from the document on.
func checkExternalAccountPrincipals(t *testing.T, build func(doc, account string) externalAccountsSubject) {
	t.Helper()
	const owner = "111122223333"
	policy := func(statements string) string {
		return `{"Version":"2012-10-17","Statement":[` + statements + `]}`
	}
	allow := func(principal string) string {
		return `{"Effect":"Allow","Principal":{"AWS":` + principal + `},"Action":"*","Resource":"*"}`
	}

	// Synthetic: the owner's own root and role beside a role and a bare ID of
	// two other accounts. Only the other two are listed, sorted; a resource
	// that took its owner from anywhere but its own ARN would list three.
	t.Run("other accounts only", func(t *testing.T) {
		s := build(policy(allow(`["arn:aws:iam::777788889999:role/partner","arn:aws:iam::`+owner+`:root"]`)+`,`+
			allow(`["444455556666","arn:aws:iam::`+owner+`:role/own"]`)), owner)
		got, err := s.get()
		require.NoError(t, err)
		assert.Equal(t, []any{"444455556666", "777788889999"}, got)
		assert.False(t, s.field.IsNull(), "a policy that was read gives an answer, not null")
	})

	// Synthetic: a Deny, a service principal and a wildcard name no account.
	t.Run("no account named", func(t *testing.T) {
		s := build(policy(`{"Effect":"Deny","Principal":{"AWS":"444455556666"},"Action":"*","Resource":"*"},`+
			`{"Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},"Action":"*","Resource":"*"},`+
			`{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*"}`), owner)
		got, err := s.get()
		require.NoError(t, err)
		assert.Equal(t, []any{}, got)
	})

	// Synthetic: a resource without a policy was read and names no one:
	// empty, not null.
	t.Run("no policy", func(t *testing.T) {
		s := build("", owner)
		got, err := s.get()
		require.NoError(t, err)
		assert.Equal(t, []any{}, got)
		assert.False(t, s.field.IsNull())
	})

	// Synthetic: a statement list that is null stands for a policy nobody
	// read. An empty list would claim that the policy names no other account.
	t.Run("unread policy is null", func(t *testing.T) {
		s := build("", owner)
		*s.statements = plugin.TValue[[]any]{State: plugin.StateIsSet | plugin.StateIsNull}
		got, err := s.get()
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.True(t, s.field.IsNull())
	})

	// Synthetic: a document that is not a policy is an error, never an empty
	// list.
	t.Run("malformed policy", func(t *testing.T) {
		_, err := build(`{"Statement":"nothing"}`, owner).get()
		assert.Error(t, err)
	})

	// Synthetic: an ARN without an account. Without the owner every account
	// in the policy would count as external, so this is an error.
	t.Run("owner unknown", func(t *testing.T) {
		_, err := build(policy(allow(`"444455556666"`)), "").get()
		assert.Error(t, err)
	})
}
