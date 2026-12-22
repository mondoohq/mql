// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	nethttp "net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	s3controltypes "github.com/aws/aws-sdk-go-v2/service/s3control/types"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aws/resources/awspolicy"
)

func TestS3BucketArnValidation(t *testing.T) {
	tests := []struct {
		name   string
		arnStr string
		valid  bool
	}{
		{"standard partition", "arn:aws:s3:::my-bucket", true},
		{"govcloud partition", "arn:aws-us-gov:s3:::my-bucket", true},
		{"china partition", "arn:aws-cn:s3:::my-bucket", true},
		{"wrong service", "arn:aws:ec2:us-east-1:123456789012:instance/i-1234", false},
		{"not an ARN", "not-an-arn", false},
		{"empty string", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parsed, err := arn.Parse(tt.arnStr)
			isValidS3 := err == nil && parsed.Service == "s3"
			assert.Equal(t, tt.valid, isValidS3)
		})
	}
}

// s3HTTPError builds an S3-style error carrying an HTTP status code, mirroring
// what the SDK surfaces for GetBucketLogging / GetBucketPolicyStatus etc.
func s3HTTPError(code int, apiErr error) error {
	return &smithyhttp.ResponseError{
		Response: &smithyhttp.Response{Response: &nethttp.Response{StatusCode: code}},
		Err:      apiErr,
	}
}

// TestIsS3BucketInaccessible guards the cross-account regression: a CloudTrail
// organization trail references a log bucket owned by the management account, so
// a member-account scan must treat the resulting 403 (and a deleted-bucket 404)
// as "no data" rather than failing the check, while genuine errors still surface.
func TestIsS3BucketInaccessible(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil error", nil, false},
		{"cross-account 403 AccessDenied", s3HTTPError(403, &smithy.GenericAPIError{Code: "AccessDenied", Message: "Access Denied"}), true},
		{"bare 403 forbidden", s3HTTPError(403, &smithy.GenericAPIError{Code: "Forbidden"}), true},
		{"deleted bucket 404", s3HTTPError(404, &smithy.GenericAPIError{Code: "NoSuchBucket"}), true},
		{"typed NotFound", &s3types.NotFound{}, true},
		{"transient 500", s3HTTPError(500, &smithy.GenericAPIError{Code: "InternalError"}), false},
		{"unrelated error", errors.New("boom"), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isS3BucketInaccessible(tt.err))
		})
	}
}

// pabConfig builds a Block Public Access configuration with all four flags set.
func TestMergePublicAccessBlocks(t *testing.T) {
	// Synthetic: a setting is on when either the bucket or the account has it.
	account := &s3controltypes.PublicAccessBlockConfiguration{RestrictPublicBuckets: aws.Bool(true), IgnorePublicAcls: aws.Bool(false)}
	got := mergePublicAccessBlocks(pabConfig(false, false, true, false), account)
	assert.Equal(t, pabConfig(false, false, true, true), got)

	assert.Nil(t, mergePublicAccessBlocks(nil, nil))
	assert.Equal(t, pabConfig(false, false, false, true), mergePublicAccessBlocks(nil, account),
		"the account setting applies to a bucket without its own")
	assert.Equal(t, pabConfig(true, false, false, false), mergePublicAccessBlocks(pabConfig(true, false, false, false), nil),
		"an unread account setting leaves the bucket's own")

	// A public policy on a bucket with no block of its own is neutralized by
	// the account's RestrictPublicBuckets.
	assert.True(t, s3BucketIsPublic(nil, true, false))
	assert.False(t, s3BucketIsPublic(mergePublicAccessBlocks(nil, account), true, false))
}

func TestS3PublicVerdict(t *testing.T) {
	// Synthetic: every combination of an unread signal with the setting that
	// would suppress it.
	cases := []struct {
		name                   string
		pab                    *s3types.PublicAccessBlockConfiguration
		policyKnown, policyPub bool
		aclKnown, aclPub       bool
		want                   tribool
	}{
		{"both read, nothing public", nil, true, false, true, false, triFalse},
		{"public policy, ACL unread", nil, true, true, false, false, triTrue},
		{"policy not public, ACL unread", nil, true, false, false, false, triUnknown},
		{"policy not public, ACL unread but ignored", pabConfig(false, false, true, false), true, false, false, false, triFalse},
		{"policy unread, ACL not public", nil, false, false, true, false, triUnknown},
		{"policy unread but restricted, ACL not public", pabConfig(false, false, false, true), false, false, true, false, triFalse},
		{"public ACL, policy unread", nil, false, false, true, true, triTrue},
		{"nothing read", nil, false, false, false, false, triUnknown},
		{"nothing read, both suppressed", pabConfig(false, false, true, true), false, false, false, false, triFalse},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, s3PublicVerdict(c.pab, c.policyKnown, c.policyPub, c.aclKnown, c.aclPub))
		})
	}
}

func pabConfig(blockAcls, blockPolicy, ignoreAcls, restrictBuckets bool) *s3types.PublicAccessBlockConfiguration {
	return &s3types.PublicAccessBlockConfiguration{
		BlockPublicAcls:       aws.Bool(blockAcls),
		BlockPublicPolicy:     aws.Bool(blockPolicy),
		IgnorePublicAcls:      aws.Bool(ignoreAcls),
		RestrictPublicBuckets: aws.Bool(restrictBuckets),
	}
}

// TestS3BucketIsPublic pins AWS's actual Block Public Access semantics.
// BlockPublicAcls and BlockPublicPolicy only reject *new* public grants, so
// they must not suppress one that already exists; only IgnorePublicAcls and
// RestrictPublicBuckets neutralize existing ACL and policy grants respectively.
// Treating any of the four as "not public" reported the standard
// static-site/CDN bucket (blockPublicAcls on, `Principal: "*"` policy) private.
func TestS3BucketIsPublic(t *testing.T) {
	tests := []struct {
		name           string
		pab            *s3types.PublicAccessBlockConfiguration
		policyIsPublic bool
		aclIsPublic    bool
		want           bool
	}{
		{"no pab, nothing public", nil, false, false, false},
		{"no pab, public policy", nil, true, false, true},
		{"no pab, public acl", nil, false, true, true},

		{"blockPublicAcls on, public policy still public", pabConfig(true, false, false, false), true, false, true},
		{"blockPublicPolicy on, public policy still public", pabConfig(false, true, false, false), true, false, true},
		{"blockPublicAcls+ignorePublicAcls on, public policy still public", pabConfig(true, false, true, false), true, false, true},
		{"blockPublicAcls on, public acl still public", pabConfig(true, false, false, false), false, true, true},

		{"restrictPublicBuckets suppresses a public policy", pabConfig(false, false, false, true), true, false, false},
		{"ignorePublicAcls suppresses a public acl", pabConfig(false, false, true, false), false, true, false},

		{"restrictPublicBuckets does not suppress a public acl", pabConfig(false, false, false, true), false, true, true},
		{"ignorePublicAcls does not suppress a public policy", pabConfig(false, false, true, false), true, false, true},

		{"all four on", pabConfig(true, true, true, true), true, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, s3BucketIsPublic(tt.pab, tt.policyIsPublic, tt.aclIsPublic))
		})
	}
}

func TestS3GrantsArePublic(t *testing.T) {
	group := func(uri string) s3types.Grant {
		return s3types.Grant{Grantee: &s3types.Grantee{Type: s3types.TypeGroup, URI: aws.String(uri)}}
	}
	assert.False(t, s3GrantsArePublic(nil))
	assert.False(t, s3GrantsArePublic([]s3types.Grant{{Grantee: nil}}))
	assert.False(t, s3GrantsArePublic([]s3types.Grant{group("http://acs.amazonaws.com/groups/s3/LogDelivery")}))
	assert.True(t, s3GrantsArePublic([]s3types.Grant{group(s3AllUsersGroup)}))
	assert.True(t, s3GrantsArePublic([]s3types.Grant{group(s3AuthenticatedUsersGroup)}))
	assert.False(t, s3GrantsArePublic([]s3types.Grant{
		{Grantee: &s3types.Grantee{Type: s3types.TypeCanonicalUser, ID: aws.String("abc")}},
	}))
}

func TestS3PolicyGrantsPublicAccess(t *testing.T) {
	parse := func(t *testing.T, doc string) *awspolicy.S3BucketPolicy {
		t.Helper()
		var p awspolicy.S3BucketPolicy
		require.NoError(t, json.Unmarshal([]byte(doc), &p))
		return &p
	}

	assert.False(t, s3PolicyGrantsPublicAccess(nil))

	assert.True(t, s3PolicyGrantsPublicAccess(parse(t, `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}]}`)))

	assert.False(t, s3PolicyGrantsPublicAccess(parse(t, `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111111111111:root"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}]}`)))

	// a wildcard principal under Deny is not a public grant
	assert.False(t, s3PolicyGrantsPublicAccess(parse(t, `{"Version":"2012-10-17","Statement":[
		{"Effect":"Deny","Principal":{"AWS":"*"},"Action":"s3:*","Resource":"arn:aws:s3:::b/*"}]}`)))
}

func TestEnforceSslOnlyNeedsADenyThatCoversTheBucket(t *testing.T) {
	const insecure = `"Condition":{"Bool":{"aws:SecureTransport":"false"}}`
	const bucket, objects = `"arn:aws:s3:::acme-logs"`, `"arn:aws:s3:::acme-logs/*"`
	const everything = `"Resource":[` + bucket + `,` + objects + `]`
	const base = `"Effect":"Deny","Principal":"*","Action":"s3:*",`
	// Synthetic: bucket policies that deny requests without TLS to varying extent.
	for _, tc := range []struct {
		name       string
		statements string
		want       bool
	}{
		{"bucket and objects", `{` + base + everything + `,` + insecure + `}`, true},
		{"principal as a map", `{"Effect":"Deny","Principal":{"AWS":"*"},"Action":"*",` + everything + `,` + insecure + `}`, true},
		{"one pattern for both", `{` + base + `"Resource":"arn:aws:s3:::acme-logs*",` + insecure + `}`, true},
		{"any resource", `{` + base + `"Resource":"*",` + insecure + `}`, true},
		{"other partition", `{` + base + `"Resource":["arn:aws-us-gov:s3:::acme-logs","arn:aws-us-gov:s3:::acme-logs/*"],` + insecure + `}`, true},
		{"split over two statements", `{` + base + `"Resource":` + bucket + `,` + insecure + `},{` + base + `"Resource":` + objects + `,` + insecure + `}`, true},
		{"objects only", `{` + base + `"Resource":` + objects + `,` + insecure + `}`, false},
		{"bucket only", `{` + base + `"Resource":` + bucket + `,` + insecure + `}`, false},
		{"one prefix", `{` + base + `"Resource":[` + bucket + `,"arn:aws:s3:::acme-logs/a/*"],` + insecure + `}`, false},
		{"another bucket", `{` + base + `"Resource":["arn:aws:s3:::acme","arn:aws:s3:::acme/*"],` + insecure + `}`, false},
		{"all but some resources", `{` + base + `"NotResource":"arn:aws:s3:::acme-logs/public/*",` + insecure + `}`, false},
		{"one action", `{"Effect":"Deny","Principal":"*","Action":"s3:GetObject",` + everything + `,` + insecure + `}`, false},
		{"all but one action", `{"Effect":"Deny","Principal":"*","NotAction":"s3:GetObject",` + everything + `,` + insecure + `}`, false},
		{"one account", `{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"s3:*",` + everything + `,` + insecure + `}`, false},
		{"all but one role", `{"Effect":"Deny","NotPrincipal":{"AWS":"arn:aws:iam::123456789012:role/legacy"},"Action":"s3:*",` + everything + `,` + insecure + `}`, false},
		{"services only", `{"Effect":"Deny","Principal":{"Service":"*"},"Action":"s3:*",` + everything + `,` + insecure + `}`, false},
		{"a second operator", `{` + base + everything + `,"Condition":{"Bool":{"aws:SecureTransport":"false"},"IpAddress":{"aws:SourceIp":"203.0.113.0/24"}}}`, false},
		{"a second key", `{` + base + everything + `,"Condition":{"Bool":{"aws:SecureTransport":"false","aws:ViaAWSService":"false"}}}`, false},
		{"an Allow", `{"Effect":"Allow","Principal":"*","Action":"s3:*",` + everything + `,` + insecure + `}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := testRuntime()
			b := &mqlAwsS3Bucket{MqlRuntime: rt, Name: setString("acme-logs"), Arn: setString("arn:aws:s3:::acme-logs")}
			b.Policy = plugin.TValue[*mqlAwsS3BucketPolicy]{State: plugin.StateIsSet, Data: &mqlAwsS3BucketPolicy{
				MqlRuntime: rt, Document: setString(`{"Version":"2012-10-17","Statement":[` + tc.statements + `]}`),
			}}
			got, err := b.enforceSslOnly()
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestPolicyWildcardMatch(t *testing.T) {
	assert.True(t, policyWildcardMatch("*", ""))
	assert.True(t, policyWildcardMatch("a*c", "abbc"))
	assert.True(t, policyWildcardMatch("a?c", "abc"))
	assert.False(t, policyWildcardMatch("a?c", "ac"))
	assert.False(t, policyWildcardMatch("abc", "abcd"))
	assert.False(t, policyWildcardMatch("a*c", "abcd"))
	assert.False(t, policyWildcardMatch("ABC", "abc"))
	assert.False(t, policyWildcardMatch("?", ""))
	assert.False(t, policyWildcardMatch("", "a"))
	assert.True(t, policyWildcardMatch("", ""))

	// A trailing star, consecutive stars, and a match that takes extending the
	// last star past its first candidate.
	assert.True(t, policyWildcardMatch("abc*", "abc"))
	assert.True(t, policyWildcardMatch("abc*", "abcdef"))
	assert.True(t, policyWildcardMatch("a**c", "abbc"))
	assert.True(t, policyWildcardMatch("**", ""))
	assert.True(t, policyWildcardMatch("a*bc", "abbc"))
}

func TestPolicyWildcardMatchManyStars(t *testing.T) {
	// Synthetic: a pattern that takes exponential time when every star is
	// retried at every position.
	arn := strings.Repeat("a", 80)
	done := make(chan bool, 2)
	go func() {
		done <- policyWildcardMatch(strings.Repeat("*a", 5000)+"b", arn)
		done <- policyWildcardMatch(strings.Repeat("*a", 40)+"b", arn)
	}()
	for range 2 {
		select {
		case matched := <-done:
			assert.False(t, matched)
		case <-time.After(5 * time.Second):
			t.Fatal("matching a pattern with many stars did not finish")
		}
	}
}

func TestBucketPublicAccessBlockRead(t *testing.T) {
	newBucket := func(t *testing.T, config *s3types.PublicAccessBlockConfiguration, refuse error) *mqlAwsS3Bucket {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			if _, ok := params.(*s3.GetPublicAccessBlockInput); !ok {
				return nil, fmt.Errorf("unexpected operation %T", params)
			}
			if refuse != nil {
				return nil, refuse
			}
			return &s3.GetPublicAccessBlockOutput{PublicAccessBlockConfiguration: config}, nil
		})
		return &mqlAwsS3Bucket{
			MqlRuntime: rt, Name: setString("acme-logs"), Arn: setString("arn:aws:s3:::acme-logs"), Location: setString("us-east-1"),
			Exists: plugin.TValue[bool]{Data: true, State: plugin.StateIsSet},
		}
	}
	flags := func(b *mqlAwsS3Bucket) map[string]*plugin.TValue[bool] {
		return map[string]*plugin.TValue[bool]{
			"blockPublicAcls": b.GetBlockPublicAcls(), "blockPublicPolicy": b.GetBlockPublicPolicy(),
			"ignorePublicAcls": b.GetIgnorePublicAcls(), "restrictPublicBuckets": b.GetRestrictPublicBuckets(),
		}
	}

	t.Run("no configuration means off", func(t *testing.T) {
		// Synthetic: the answer for a bucket without a configuration.
		b := newBucket(t, nil, awsAPIErr(404, "NoSuchPublicAccessBlockConfiguration", "The public access block configuration was not found"))
		for name, got := range flags(b) {
			require.NoError(t, got.Error, name)
			assert.False(t, got.IsNull(), name)
			assert.False(t, got.Data, name)
		}
		assert.True(t, b.GetBlockPublicAccess().IsNull())
	})
	t.Run("configured", func(t *testing.T) {
		b := newBucket(t, &s3types.PublicAccessBlockConfiguration{
			BlockPublicAcls: new(true), BlockPublicPolicy: new(true), IgnorePublicAcls: new(true), RestrictPublicBuckets: new(true),
		}, nil)
		for name, got := range flags(b) {
			require.NoError(t, got.Error, name)
			assert.True(t, got.Data, name)
		}
	})

	// Synthetic: the refusal of a role without s3:GetBucketPublicAccessBlock.
	denied := awsAPIErr(403, "AccessDenied", "Access Denied")
	t.Run("refused, structured errors off", func(t *testing.T) {
		requireStructuredErrorsOff(t)
		b := newBucket(t, nil, denied)
		for name, got := range flags(b) {
			require.NoError(t, got.Error, name)
			assert.True(t, got.IsNull(), name)
		}
		for name, null := range map[string]bool{
			"blockPublicAccess": b.GetBlockPublicAccess().IsNull(), "publicAccessBlock": b.GetPublicAccessBlock().IsNull(),
		} {
			assert.True(t, null, name)
		}
	})
	t.Run("refused, structured errors on", func(t *testing.T) {
		enableStructuredErrors(t)
		b := newBucket(t, nil, denied)
		for _, got := range flags(b) {
			requireForbidden(t, got.Error, "s3:GetBucketPublicAccessBlock")
		}
		requireForbidden(t, b.GetBlockPublicAccess().Error, "s3:GetBucketPublicAccessBlock")
		requireForbidden(t, b.GetPublicAccessBlock().Error, "s3:GetBucketPublicAccessBlock")
		// public reads the configuration too and keeps its other sources.
		_, err := b.fetchPublicAccessBlock()
		require.NoError(t, err)
	})
	t.Run("bucket whose region is not known", func(t *testing.T) {
		b := newBucket(t, nil, nil)
		b.Location = setString("")
		for name, got := range flags(b) {
			require.NoError(t, got.Error, name)
			assert.True(t, got.IsNull(), name)
		}
	})
}

func TestBucketLogging(t *testing.T) {
	bucket := func(rt *plugin.Runtime) *mqlAwsS3Bucket {
		return &mqlAwsS3Bucket{
			MqlRuntime: rt, Name: setString("acme-logs"), Location: setString("us-east-1"),
			Exists: plugin.TValue[bool]{Data: true, State: plugin.StateIsSet},
		}
	}
	answer := func(t *testing.T, out *s3.GetBucketLoggingOutput, err error) *plugin.Runtime {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			if _, ok := params.(*s3.GetBucketLoggingInput); !ok {
				return nil, fmt.Errorf("unexpected operation %T", params)
			}
			return out, err
		})
		return rt
	}

	// Synthetic: a bucket that was read, without and with logging.
	t.Run("read", func(t *testing.T) {
		got := bucket(answer(t, &s3.GetBucketLoggingOutput{}, nil)).GetLogging()
		require.NoError(t, got.Error)
		assert.False(t, got.IsNull())
		assert.Equal(t, map[string]any{}, got.Data)

		got = bucket(answer(t, &s3.GetBucketLoggingOutput{LoggingEnabled: &s3types.LoggingEnabled{
			TargetBucket: new("acme-access-logs"), TargetPrefix: new("s3/"),
		}}, nil)).GetLogging()
		require.NoError(t, got.Error)
		assert.Equal(t, map[string]any{"TargetBucket": "acme-access-logs", "TargetPrefix": "s3/"}, got.Data)
	})

	// Synthetic: nothing was read, so logging is unknown and not off.
	t.Run("not read", func(t *testing.T) {
		enableStructuredErrors(t)
		gone := bucket(answer(t, nil, awsAPIErr(404, "NoSuchBucket", "The specified bucket does not exist")))
		noRegion := bucket(answer(t, nil, nil))
		noRegion.Location = setString("")
		placeholder := bucket(answer(t, nil, nil))
		placeholder.Exists.Data = false
		for name, b := range map[string]*mqlAwsS3Bucket{"gone": gone, "unknown region": noRegion, "placeholder": placeholder} {
			got := b.GetLogging()
			require.NoError(t, got.Error, name)
			assert.True(t, got.IsNull(), name)
		}
	})

	t.Run("refused", func(t *testing.T) {
		testRefusedRead(t, "s3:GetBucketLogging", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[map[string]any] {
			return bucket(rt).GetLogging()
		})
	})
}
