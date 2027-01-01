// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	oss "github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss"
	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss/credentials"
	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss/retry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/alicloud/connection"
)

// Every case in this file is synthetic: no live access point was read. The
// bodies follow the shapes in the tests of the Object Storage Service SDK, and
// the account IDs are made up.

// ossAccessPointRequest is what the fake service saw of one request.
type ossAccessPointRequest struct {
	op          string // buckets, list, detail or policy
	bucket      string // the bucket in the path, empty for an account-level call
	accessPoint string
	token       string
	maxKeys     string
}

// ossAccessPointFake returns a client whose requests are answered by handler.
func ossAccessPointFake(t *testing.T, region string, handler func(ossAccessPointRequest) ossAnswer) *oss.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		req := ossAccessPointRequest{
			op:          "buckets",
			bucket:      strings.Trim(r.URL.Path, "/"),
			accessPoint: r.Header.Get("x-oss-access-point-name"),
			token:       q.Get("continuation-token"),
			maxKeys:     q.Get("max-keys"),
		}
		switch {
		case q.Has("accessPointPolicy"):
			req.op = "policy"
		case q.Has("accessPoint") && req.accessPoint != "":
			req.op = "detail"
		case q.Has("accessPoint"):
			req.op = "list"
		}
		answer := handler(req)
		w.WriteHeader(answer.status)
		_, _ = w.Write([]byte(answer.body))
	}))
	t.Cleanup(srv.Close)

	return oss.NewClient(oss.LoadDefaultConfig().
		WithRegion(region).
		WithEndpoint(srv.URL).
		WithUsePathStyle(true).
		WithRetryer(retry.NopRetryer{}).
		WithCredentialsProvider(credentials.NewStaticCredentialsProvider("id", "secret")))
}

// ossAccessPointPage renders a ListAccessPoints page of the test account.
func ossAccessPointPage(next string, entries ...string) ossAnswer {
	truncated := ""
	if next != "" {
		truncated = "<IsTruncated>true</IsTruncated><NextContinuationToken>" + next + "</NextContinuationToken>"
	}
	return ossAnswer{200, "<ListAccessPointsResult>" + truncated + "<AccountId>" + ossTestOwner + "</AccountId><AccessPoints>" +
		strings.Join(entries, "") + "</AccessPoints></ListAccessPointsResult>"}
}

func ossAccessPointEntry(bucket, name, origin, vpcID string) string {
	return fmt.Sprintf("<AccessPoint><Bucket>%s</Bucket><AccessPointName>%s</AccessPointName><Alias>%s-ossalias</Alias>"+
		"<NetworkOrigin>%s</NetworkOrigin><VpcConfiguration><VpcId>%s</VpcId></VpcConfiguration><Status>enable</Status></AccessPoint>",
		bucket, name, name, origin, vpcID)
}

const ossAccessPointBuckets = `<ListAllMyBucketsResult><Buckets>
	<Bucket><Name>example</Name><Region>cn-shanghai</Region></Bucket>
	<Bucket><Name>other</Name><Region>cn-beijing</Region></Bucket>
</Buckets></ListAllMyBucketsResult>`

// testOssWithAccessPoints returns the service whose regions answer from the
// given handlers. The bucket listing, which goes to the default region, is
// answered by buckets.
func testOssWithAccessPoints(t *testing.T, buckets ossAnswer, regions map[string]func(ossAccessPointRequest) ossAnswer) *mqlAlicloudOss {
	t.Helper()
	clients := map[string]any{
		"oss/" + connection.DefaultRegion: ossAccessPointFake(t, connection.DefaultRegion, func(ossAccessPointRequest) ossAnswer { return buckets }),
	}
	names := []string{}
	for region, handler := range regions {
		names = append(names, region)
		clients["oss/"+region] = ossAccessPointFake(t, region, handler)
	}
	require.NotContains(t, names, connection.DefaultRegion, "the default region answers the bucket listing")
	// the fan-out follows the order of the region filter
	if len(names) == 2 && names[0] > names[1] {
		names[0], names[1] = names[1], names[0]
	}
	return &mqlAlicloudOss{MqlRuntime: testRuntime(names, clients)}
}

func ossAccessPointKeys(list []any) []string {
	res := []string{}
	for _, entry := range list {
		ap := entry.(*mqlAlicloudOssAccessPoint)
		res = append(res, ap.Region.Data+"/"+ap.MqlID())
	}
	return res
}

func TestOssAccessPointPolicyAbsent(t *testing.T) {
	svcErr := func(status int, code string) error {
		return &oss.ServiceError{StatusCode: status, Code: code}
	}
	// Synthetic: a 404 with a code the SDK does not name.
	assert.True(t, ossAccessPointPolicyAbsent(svcErr(404, "NoSuchAccessPointPolicy")))
	// Synthetic: the same answer wrapped by a caller.
	assert.True(t, ossAccessPointPolicyAbsent(fmt.Errorf("policy: %w", svcErr(404, "NoSuchAccessPointPolicy"))))
	// Synthetic: the access point itself is gone, the code the SDK tests wait for.
	assert.False(t, ossAccessPointPolicyAbsent(svcErr(404, "NoSuchAccessPoint")))
	// Synthetic: the bucket is gone, the code the SDK tests assert.
	assert.False(t, ossAccessPointPolicyAbsent(svcErr(404, "NoSuchBucket")))
	// Synthetic: a refusal is not an absent policy.
	assert.False(t, ossAccessPointPolicyAbsent(svcErr(403, "AccessDenied")))
	// Synthetic: neither is a server fault or a transport failure.
	assert.False(t, ossAccessPointPolicyAbsent(svcErr(503, "ServiceUnavailable")))
	assert.False(t, ossAccessPointPolicyAbsent(errors.New("dial tcp: i/o timeout")))
}

func TestOssAccessPointCreatedAt(t *testing.T) {
	str := func(s string) *string { return &s }
	// Synthetic: the value in the SDK's GetAccessPoint test, Unix seconds.
	got := ossAccessPointCreatedAt(str("1626769503"))
	require.NotNil(t, got)
	assert.Equal(t, time.Date(2021, 7, 20, 8, 25, 3, 0, time.UTC), *got)
	// Synthetic: surrounding whitespace.
	require.NotNil(t, ossAccessPointCreatedAt(str(" 1626769503\n")))
	// Synthetic: an absent, empty, zero or non-numeric value is no time.
	assert.Nil(t, ossAccessPointCreatedAt(nil))
	assert.Nil(t, ossAccessPointCreatedAt(str("")))
	assert.Nil(t, ossAccessPointCreatedAt(str("0")))
	assert.Nil(t, ossAccessPointCreatedAt(str("2021-07-20T08:25:03Z")))
}

func TestOssAccessPointsAcrossRegions(t *testing.T) {
	buckets := ossAnswer{200, ossAccessPointBuckets}

	// Synthetic: two pages in one region, and a second endpoint that returns
	// an access point the first already listed.
	t.Run("walks every page and keeps an access point once", func(t *testing.T) {
		var seen []ossAccessPointRequest
		beijing := func(req ossAccessPointRequest) ossAnswer {
			seen = append(seen, req)
			switch req.token {
			case "":
				return ossAccessPointPage("second",
					ossAccessPointEntry("other", "ap-1", "vpc", "vpc-example"),
					ossAccessPointEntry("other", "", "internet", ""),
					ossAccessPointEntry("", "ap-nobucket", "internet", ""))
			case "second":
				return ossAccessPointPage("", ossAccessPointEntry("other", "ap-2", "internet", ""))
			}
			return ossRefusal(400, "InvalidArgument")
		}
		shanghai := func(ossAccessPointRequest) ossAnswer {
			return ossAccessPointPage("",
				ossAccessPointEntry("other", "ap-1", "vpc", "vpc-example"),
				ossAccessPointEntry("example", "ap-1", "internet", ""))
		}
		svc := testOssWithAccessPoints(t, buckets, map[string]func(ossAccessPointRequest) ossAnswer{"cn-beijing": beijing, "cn-shanghai": shanghai})

		v := svc.GetAccessPoints()
		require.NoError(t, v.Error)
		assert.Equal(t, []string{"cn-beijing/other/ap-1", "cn-beijing/other/ap-2", "cn-shanghai/example/ap-1"}, ossAccessPointKeys(v.Data))

		require.Len(t, seen, 2)
		assert.Equal(t, ossAccessPointRequest{op: "list", maxKeys: "1000"}, seen[0], "the account listing names no bucket")
		assert.Equal(t, "second", seen[1].token)

		first := v.Data[0].(*mqlAlicloudOssAccessPoint)
		assert.Equal(t, "ap-1", first.Name.Data)
		assert.Equal(t, "ap-1-ossalias", first.Alias.Data)
		assert.Equal(t, "enable", first.Status.Data)
		assert.Equal(t, "vpc", first.NetworkOrigin.Data)
		assert.Equal(t, ossTestOwner, first.AccountId.Data)
		assert.Equal(t, "vpc-example", first.cacheVpcID)
		assert.Equal(t, "other", first.GetBucket().Data.Name.Data)
		assert.Empty(t, v.Data[1].(*mqlAlicloudOssAccessPoint).cacheVpcID)
	})

	// Synthetic: an endpoint that lists an access point of a bucket in another
	// region. The access point takes the region of its bucket.
	t.Run("the region is that of the bucket", func(t *testing.T) {
		svc := testOssWithAccessPoints(t, buckets, map[string]func(ossAccessPointRequest) ossAnswer{
			"cn-beijing": func(ossAccessPointRequest) ossAnswer {
				return ossAccessPointPage("", ossAccessPointEntry("example", "ap-1", "internet", ""))
			},
		})
		v := svc.GetAccessPoints()
		require.NoError(t, v.Error)
		assert.Equal(t, []string{"cn-shanghai/example/ap-1"}, ossAccessPointKeys(v.Data))
	})

	// Synthetic: the buckets cannot be listed. The access points are still
	// listed, with the region of the endpoint that returned them.
	t.Run("an unreadable bucket listing does not fail the list", func(t *testing.T) {
		svc := testOssWithAccessPoints(t, ossDenied, map[string]func(ossAccessPointRequest) ossAnswer{
			"cn-beijing": func(ossAccessPointRequest) ossAnswer {
				return ossAccessPointPage("", ossAccessPointEntry("example", "ap-1", "internet", ""))
			},
		})
		v := svc.GetAccessPoints()
		require.NoError(t, v.Error)
		assert.Equal(t, []string{"cn-beijing/example/ap-1"}, ossAccessPointKeys(v.Data))
	})

	// Synthetic: one region refuses the listing.
	t.Run("a refused region is skipped", func(t *testing.T) {
		svc := testOssWithAccessPoints(t, buckets, map[string]func(ossAccessPointRequest) ossAnswer{
			"cn-beijing": func(ossAccessPointRequest) ossAnswer { return ossDenied },
			"cn-shanghai": func(ossAccessPointRequest) ossAnswer {
				return ossAccessPointPage("", ossAccessPointEntry("example", "ap-1", "internet", ""))
			},
		})
		v := svc.GetAccessPoints()
		require.NoError(t, v.Error)
		assert.Len(t, v.Data, 1)
	})

	// Synthetic: every region refuses, with structured errors on.
	t.Run("a listing refused everywhere is an error", func(t *testing.T) {
		enableStructuredErrors(t)
		svc := testOssWithAccessPoints(t, buckets, map[string]func(ossAccessPointRequest) ossAnswer{
			"cn-beijing": func(ossAccessPointRequest) ossAnswer { return ossDenied },
		})
		err := svc.GetAccessPoints().Error
		require.ErrorIs(t, err, llx.ErrForbidden)
		var le *llx.Error
		require.ErrorAs(t, err, &le)
		assert.Contains(t, le.Permissions, "oss:ListAccessPoints")
	})

	// Synthetic: the second page of a region fails.
	t.Run("a failed second page fails the list", func(t *testing.T) {
		svc := testOssWithAccessPoints(t, buckets, map[string]func(ossAccessPointRequest) ossAnswer{
			"cn-beijing": func(req ossAccessPointRequest) ossAnswer {
				if req.token == "" {
					return ossAccessPointPage("second", ossAccessPointEntry("other", "ap-1", "internet", ""))
				}
				return ossDenied
			},
			"cn-shanghai": func(ossAccessPointRequest) ossAnswer { return ossAccessPointPage("") },
		})
		require.Error(t, svc.GetAccessPoints().Error)
	})

	// Synthetic: a service that keeps handing back the token it was given.
	t.Run("a stuck cursor ends the walk", func(t *testing.T) {
		calls := 0
		svc := testOssWithAccessPoints(t, buckets, map[string]func(ossAccessPointRequest) ossAnswer{
			"cn-beijing": func(ossAccessPointRequest) ossAnswer {
				calls++
				if calls > 5 {
					return ossUnhealthy
				}
				return ossAccessPointPage("same", ossAccessPointEntry("other", "ap-1", "internet", ""))
			},
		})
		v := svc.GetAccessPoints()
		require.NoError(t, v.Error)
		assert.Len(t, v.Data, 1)
		assert.Equal(t, 2, calls)
	})

	// Synthetic: a page marked as not truncated that still carries a token.
	t.Run("a page that is not truncated ends the walk", func(t *testing.T) {
		calls := 0
		svc := testOssWithAccessPoints(t, buckets, map[string]func(ossAccessPointRequest) ossAnswer{
			"cn-beijing": func(ossAccessPointRequest) ossAnswer {
				calls++
				return ossAnswer{200, `<ListAccessPointsResult><IsTruncated>false</IsTruncated><NextContinuationToken>more</NextContinuationToken></ListAccessPointsResult>`}
			},
		})
		v := svc.GetAccessPoints()
		require.NoError(t, v.Error)
		assert.Empty(t, v.Data)
		assert.Equal(t, 1, calls)
	})
}

// testOssBucketWithAccessPoints returns the bucket "example" in cn-shanghai
// whose requests are answered by handler.
func testOssBucketWithAccessPoints(t *testing.T, handler func(ossAccessPointRequest) ossAnswer) *mqlAlicloudOssBucket {
	t.Helper()
	client := ossAccessPointFake(t, "cn-shanghai", handler)
	bucket := &mqlAlicloudOssBucket{MqlRuntime: testRuntime(nil, map[string]any{"oss/cn-shanghai": client})}
	bucket.Name = plugin.TValue[string]{Data: "example", State: plugin.StateIsSet}
	bucket.Region = plugin.TValue[string]{Data: "cn-shanghai", State: plugin.StateIsSet}
	return bucket
}

func TestOssBucketAccessPoints(t *testing.T) {
	// Synthetic: a bucket listing whose entries do not repeat the bucket.
	t.Run("lists the access points of the bucket", func(t *testing.T) {
		var seen []ossAccessPointRequest
		bucket := testOssBucketWithAccessPoints(t, func(req ossAccessPointRequest) ossAnswer {
			seen = append(seen, req)
			return ossAccessPointPage("", ossAccessPointEntry("", "ap-1", "vpc", "vpc-example"))
		})
		v := bucket.GetAccessPoints()
		require.NoError(t, v.Error)
		assert.Equal(t, []string{"cn-shanghai/example/ap-1"}, ossAccessPointKeys(v.Data))
		assert.Equal(t, []ossAccessPointRequest{{op: "list", bucket: "example", maxKeys: "100"}}, seen)
		assert.Same(t, bucket, v.Data[0].(*mqlAlicloudOssAccessPoint).GetBucket().Data)
	})

	// Synthetic: the credential may not list access points. A new field has no
	// null to fall back to, with or without structured errors.
	t.Run("a refusal is an error", func(t *testing.T) {
		bucket := testOssBucketWithAccessPoints(t, func(ossAccessPointRequest) ossAnswer { return ossDenied })
		err := bucket.GetAccessPoints().Error
		require.ErrorIs(t, err, llx.ErrForbidden)
		var le *llx.Error
		require.ErrorAs(t, err, &le)
		assert.Contains(t, le.Permissions, "oss:ListAccessPoints")
	})
}

// testOssAccessPoint returns the access point "ap-1" of the bucket "example"
// with the given network origin fields, and the count of requests per operation.
func testOssAccessPoint(t *testing.T, vpcID string, answers map[string]ossAnswer) (*mqlAlicloudOssAccessPoint, map[string]int) {
	t.Helper()
	calls := map[string]int{}
	var seen []ossAccessPointRequest
	bucket := testOssBucketWithAccessPoints(t, func(req ossAccessPointRequest) ossAnswer {
		calls[req.op]++
		seen = append(seen, req)
		if req.op == "list" {
			return ossAccessPointPage("", ossAccessPointEntry("example", "ap-1", "vpc", vpcID))
		}
		if a, ok := answers[req.op]; ok {
			return a
		}
		return ossRefusal(404, "NoSuchConfiguration")
	})
	v := bucket.GetAccessPoints()
	require.NoError(t, v.Error)
	require.Len(t, v.Data, 1)
	t.Cleanup(func() {
		for _, req := range seen {
			if req.op == "detail" || req.op == "policy" {
				assert.Equal(t, "example", req.bucket)
				assert.Equal(t, "ap-1", req.accessPoint)
			}
		}
	})
	return v.Data[0].(*mqlAlicloudOssAccessPoint), calls
}

func TestOssAccessPointDetails(t *testing.T) {
	// Synthetic: the GetAccessPoint body of the SDK's tests, with made-up names.
	t.Run("details", func(t *testing.T) {
		ap, calls := testOssAccessPoint(t, "", map[string]ossAnswer{"detail": {200, `<GetAccessPointResult>
			<AccessPointName>ap-1</AccessPointName><Bucket>example</Bucket><AccountId>1000000000000001</AccountId>
			<AccessPointArn>acs:oss:cn-shanghai:1000000000000001:accesspoint/ap-1</AccessPointArn>
			<CreationDate>1626769503</CreationDate>
			<Endpoints><PublicEndpoint>public.example.invalid</PublicEndpoint><InternalEndpoint>internal.example.invalid</InternalEndpoint></Endpoints>
			<PublicAccessBlockConfiguration><BlockPublicAccess>true</BlockPublicAccess></PublicAccessBlockConfiguration>
		</GetAccessPointResult>`}})

		assert.Equal(t, "acs:oss:cn-shanghai:1000000000000001:accesspoint/ap-1", ap.GetArn().Data)
		assert.Equal(t, "public.example.invalid", ap.GetPublicEndpoint().Data)
		assert.Equal(t, "internal.example.invalid", ap.GetInternalEndpoint().Data)
		created := ap.GetCreatedAt()
		require.NoError(t, created.Error)
		require.NotNil(t, created.Data)
		assert.Equal(t, int64(1626769503), created.Data.Unix())
		blocked := ap.GetBlockPublicAccess()
		require.NoError(t, blocked.Error)
		assert.False(t, blocked.IsNull())
		assert.True(t, blocked.Data)
		assert.Equal(t, 1, calls["detail"], "the fields share one read of the details")
	})

	// Synthetic: details that carry none of the optional elements.
	t.Run("absent elements are null", func(t *testing.T) {
		ap, _ := testOssAccessPoint(t, "", map[string]ossAnswer{"detail": {200, `<GetAccessPointResult><AccessPointName>ap-1</AccessPointName></GetAccessPointResult>`}})
		for name, read := range map[string]func() (bool, error){
			"arn":               func() (bool, error) { v := ap.GetArn(); return v.IsNull(), v.Error },
			"publicEndpoint":    func() (bool, error) { v := ap.GetPublicEndpoint(); return v.IsNull(), v.Error },
			"internalEndpoint":  func() (bool, error) { v := ap.GetInternalEndpoint(); return v.IsNull(), v.Error },
			"createdAt":         func() (bool, error) { v := ap.GetCreatedAt(); return v.IsNull(), v.Error },
			"blockPublicAccess": func() (bool, error) { v := ap.GetBlockPublicAccess(); return v.IsNull(), v.Error },
		} {
			null, err := read()
			require.NoError(t, err, name)
			assert.True(t, null, name)
		}
	})

	// Synthetic: a block public access configuration without its element, whose
	// default the SDK documents as false.
	t.Run("block public access element absent", func(t *testing.T) {
		ap, _ := testOssAccessPoint(t, "", map[string]ossAnswer{"detail": {200, `<GetAccessPointResult><PublicAccessBlockConfiguration></PublicAccessBlockConfiguration></GetAccessPointResult>`}})
		blocked := ap.GetBlockPublicAccess()
		require.NoError(t, blocked.Error)
		assert.False(t, blocked.IsNull())
		assert.False(t, blocked.Data)
	})

	// Synthetic: the credential may not read the details.
	t.Run("a refusal is an error", func(t *testing.T) {
		ap, calls := testOssAccessPoint(t, "", map[string]ossAnswer{"detail": ossDenied})
		err := ap.GetBlockPublicAccess().Error
		require.ErrorIs(t, err, llx.ErrForbidden)
		var le *llx.Error
		require.ErrorAs(t, err, &le)
		assert.Contains(t, le.Permissions, "oss:GetAccessPoint")
		require.ErrorIs(t, ap.GetArn().Error, llx.ErrForbidden)
		assert.Equal(t, 1, calls["detail"])
	})
}

func TestOssAccessPointPolicyFields(t *testing.T) {
	// Synthetic: one open statement, one grant to another account and one to
	// a RAM user of the scanned account.
	doc := ossAnswer{200, `{"Version":"1","Statement":[
		{"Effect":"Allow","Principal":["*"],"Action":["oss:GetObject"],"Resource":["acs:oss:cn-shanghai:1000000000000001:accesspoint/ap-1/object/*"]},
		{"Effect":"Allow","Principal":["2000000000000002","3000000000000003"],"Action":["oss:ListObjects"],"Resource":["acs:oss:cn-shanghai:1000000000000001:accesspoint/ap-1"]}]}`}

	t.Run("policy attached", func(t *testing.T) {
		ap, calls := testOssAccessPoint(t, "", map[string]ossAnswer{"policy": doc})
		ossTestRamUsers(t, ap.MqlRuntime, ossTestUser)

		statements := ap.GetPolicyStatements()
		require.NoError(t, statements.Error)
		require.Len(t, statements.Data, 2)
		second := statements.Data[1].(*mqlAlicloudRamPolicyStatement)
		assert.Equal(t, []any{"oss:ListObjects"}, second.Action.Data)
		assert.Equal(t, "oss-access-point/example/ap-1/1", second.MqlID())

		wildcard := ap.GetHasWildcardPolicy()
		require.NoError(t, wildcard.Error)
		assert.False(t, wildcard.IsNull())
		assert.True(t, wildcard.Data)

		external := ap.GetExternalPrincipals()
		require.NoError(t, external.Error)
		assert.Equal(t, []any{ossTestForeign}, external.Data)
		assert.Equal(t, 1, calls["policy"], "the three fields share one read of the policy")
	})

	// Synthetic: a policy that names the account and a source range only.
	t.Run("no wildcard grant", func(t *testing.T) {
		ap, _ := testOssAccessPoint(t, "", map[string]ossAnswer{"policy": {200, `{"Statement":[
			{"Effect":"Allow","Principal":["*"],"Action":["oss:GetObject"],"Resource":["*"],"Condition":{"IpAddress":{"acs:SourceIp":["192.0.2.0/24"]}}},
			{"Effect":"Allow","Principal":["1000000000000001"],"Action":["oss:GetObject"],"Resource":["*"]}]}`}})
		wildcard := ap.GetHasWildcardPolicy()
		require.NoError(t, wildcard.Error)
		assert.False(t, wildcard.IsNull())
		assert.False(t, wildcard.Data)
		external := ap.GetExternalPrincipals()
		require.NoError(t, external.Error)
		assert.False(t, external.IsNull())
		assert.Empty(t, external.Data)
	})

	for name, answer := range map[string]ossAnswer{
		// Synthetic: a 404 whose code the SDK does not name.
		"no policy": ossRefusal(404, "NoSuchAccessPointPolicy"),
		// Synthetic: an empty document.
		"blank policy": {200, " "},
	} {
		t.Run(name, func(t *testing.T) {
			ap, _ := testOssAccessPoint(t, "", map[string]ossAnswer{"policy": answer})

			policy := ap.GetPolicy()
			require.NoError(t, policy.Error)
			assert.Empty(t, strings.TrimSpace(policy.Data))

			statements := ap.GetPolicyStatements()
			require.NoError(t, statements.Error)
			assert.False(t, statements.IsNull())
			assert.Empty(t, statements.Data)

			wildcard := ap.GetHasWildcardPolicy()
			require.NoError(t, wildcard.Error)
			assert.True(t, wildcard.IsNull(), "no policy is not a policy without a wildcard grant")

			external := ap.GetExternalPrincipals()
			require.NoError(t, external.Error)
			assert.True(t, external.IsNull())
		})
	}

	// Synthetic: the access point was deleted after it was listed.
	t.Run("a missing access point is not a missing policy", func(t *testing.T) {
		ap, _ := testOssAccessPoint(t, "", map[string]ossAnswer{"policy": ossRefusal(404, "NoSuchAccessPoint")})
		require.Error(t, ap.GetPolicy().Error)
		require.Error(t, ap.GetHasWildcardPolicy().Error)
	})

	// Synthetic: the credential may not read the policy.
	t.Run("a refusal is an error", func(t *testing.T) {
		ap, _ := testOssAccessPoint(t, "", map[string]ossAnswer{"policy": ossDenied})
		err := ap.GetPolicy().Error
		require.ErrorIs(t, err, llx.ErrForbidden)
		var le *llx.Error
		require.ErrorAs(t, err, &le)
		assert.Contains(t, le.Permissions, "oss:GetAccessPointPolicy")
		require.ErrorIs(t, ap.GetPolicyStatements().Error, llx.ErrForbidden)
		require.ErrorIs(t, ap.GetHasWildcardPolicy().Error, llx.ErrForbidden)
		require.ErrorIs(t, ap.GetExternalPrincipals().Error, llx.ErrForbidden)
	})

	// Synthetic: a document that is not a policy.
	t.Run("policy unparseable", func(t *testing.T) {
		ap, _ := testOssAccessPoint(t, "", map[string]ossAnswer{"policy": {200, `{"Statement":`}})
		require.Error(t, ap.GetPolicyStatements().Error)
		require.Error(t, ap.GetHasWildcardPolicy().Error)
	})

	// Synthetic: a listing that named no account.
	t.Run("account unknown", func(t *testing.T) {
		ap, _ := testOssAccessPoint(t, "", map[string]ossAnswer{"policy": doc})
		ap.AccountId = plugin.TValue[string]{State: plugin.StateIsSet | plugin.StateIsNull}
		external := ap.GetExternalPrincipals()
		require.NoError(t, external.Error)
		assert.True(t, external.IsNull(), "without the account no principal can be called external")
	})
}

func TestOssAccessPointReferences(t *testing.T) {
	// Synthetic: an access point whose VPC configuration holds an empty ID,
	// as the internet entry of the SDK's listing test does.
	t.Run("no vpc", func(t *testing.T) {
		ap, _ := testOssAccessPoint(t, "", nil)
		vpc := ap.GetVpc()
		require.NoError(t, vpc.Error)
		assert.True(t, vpc.IsNull())
	})

	// Synthetic: the VPC is looked up in the region of the access point.
	t.Run("vpc of the region", func(t *testing.T) {
		ap, _ := testOssAccessPoint(t, "vpc-example", nil)
		_, err := CreateResource(ap.MqlRuntime, "alicloud.vpc.network", map[string]*llx.RawData{
			"__id": llx.StringData("cn-beijing/vpc-example"), "vpcId": llx.StringData("vpc-example"), "regionId": llx.StringData("cn-beijing"),
		})
		require.NoError(t, err)
		want, err := CreateResource(ap.MqlRuntime, "alicloud.vpc.network", map[string]*llx.RawData{
			"__id": llx.StringData("cn-shanghai/vpc-example"), "vpcId": llx.StringData("vpc-example"), "regionId": llx.StringData("cn-shanghai"),
		})
		require.NoError(t, err)
		vpc := ap.GetVpc()
		require.NoError(t, vpc.Error)
		assert.Same(t, want, vpc.Data)
	})

	// Synthetic: an access point listed without its bucket resource finds the
	// bucket by name.
	t.Run("bucket by name", func(t *testing.T) {
		runtime := testRuntime(nil, nil)
		want, err := CreateResource(runtime, "alicloud.oss.bucket", map[string]*llx.RawData{
			"__id": llx.StringData("example"), "name": llx.StringData("example"), "region": llx.StringData("cn-shanghai"),
		})
		require.NoError(t, err)
		name, bucketName := "ap-1", "example"
		ap, err := newOssAccessPoint(runtime, "cn-shanghai", nil, ossListedAccessPoint{AccessPoint: oss.AccessPoint{AccessPointName: &name, Bucket: &bucketName}})
		require.NoError(t, err)
		require.NotNil(t, ap)
		assert.True(t, ap.AccountId.IsNull(), "a listing without an account leaves it null")
		bucket := ap.GetBucket()
		require.NoError(t, bucket.Error)
		assert.Same(t, want, bucket.Data)
	})
}
