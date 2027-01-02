// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	nethttp "net/http"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	ecrtypes "github.com/aws/aws-sdk-go-v2/service/ecr/types"
	ecrpublic_types "github.com/aws/aws-sdk-go-v2/service/ecrpublic/types"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aws/connection"
)

func TestEcrImageArn(t *testing.T) {
	tests := []struct {
		name     string
		info     ImageInfo
		expected string
	}{
		{
			name: "private image is regional and uses the ecr service",
			info: ImageInfo{
				Region:     "us-west-2",
				RegistryId: "123456789012",
				RepoName:   "my-repo",
				Digest:     "sha256:abc",
			},
			expected: "arn:aws:ecr:us-west-2:123456789012:image/my-repo/sha256:abc",
		},
		{
			name: "public image uses the ecr-public service and carries no region",
			info: ImageInfo{
				Public:     true,
				Region:     "us-east-1",
				RegistryId: "123456789012",
				RepoName:   "my-repo",
				Digest:     "sha256:abc",
			},
			expected: "arn:aws:ecr-public::123456789012:image/my-repo/sha256:abc",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, ecrImageArn(tc.info))
		})
	}
}

func TestEcrRepositoryArn(t *testing.T) {
	tests := []struct {
		name       string
		public     bool
		region     string
		registryId string
		repoName   string
		expected   string
	}{
		{
			name:       "private repository is regional",
			region:     "eu-central-1",
			registryId: "123456789012",
			repoName:   "my-repo",
			expected:   "arn:aws:ecr:eu-central-1:123456789012:repository/my-repo",
		},
		{
			// The public shape is what initAwsEcrRepository parses to route the
			// lookup at ecrpublic; a regional "ecr" ARN never matches, which is
			// why aws.ecr.image.repository was null for every public image.
			name:       "public repository names ecr-public and drops the region",
			public:     true,
			region:     "us-east-1",
			registryId: "123456789012",
			repoName:   "my-repo",
			expected:   "arn:aws:ecr-public::123456789012:repository/my-repo",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, ecrRepositoryArn(tc.public, tc.region, tc.registryId, tc.repoName))
		})
	}
}

func TestEcrRepositoryDiscoveryID(t *testing.T) {
	const (
		account   = "123456789012"
		name      = "app"
		privateAr = "arn:aws:ecr:us-east-1:" + account + ":repository/" + name
		publicArn = "arn:aws:ecr-public::" + account + ":repository/" + name
	)
	private := &mqlAwsEcrRepository{
		Name:   setString(name),
		Arn:    setString(privateAr),
		Region: setString("us-east-1"),
		Public: plugin.TValue[bool]{Data: false, State: plugin.StateIsSet},
	}
	public := &mqlAwsEcrRepository{
		Name:   setString(name),
		Arn:    setString(publicArn),
		Region: setString("us-east-1"),
		Public: plugin.TValue[bool]{Data: true, State: plugin.StateIsSet},
	}

	// Private repositories keep their name as the discovery id so their
	// platform ids stay stable.
	assert.Equal(t, name, ecrRepositoryDiscoveryID(private))
	// Public repositories use their ARN, which names ecr-public and carries no
	// region.
	assert.Equal(t, publicArn, ecrRepositoryDiscoveryID(public))
	// An ARN-only public repository (Public not populated) is still detected.
	assert.Equal(t, publicArn, ecrRepositoryDiscoveryID(&mqlAwsEcrRepository{
		Name: setString(name),
		Arn:  setString(publicArn),
	}))

	privateID := MondooObjectID(awsObject{
		account: account, region: private.Region.Data,
		id: ecrRepositoryDiscoveryID(private), service: "ecr", objectType: "repository",
	})
	publicID := MondooObjectID(awsObject{
		account: account, region: public.Region.Data,
		id: ecrRepositoryDiscoveryID(public), service: "ecr", objectType: "repository",
	})
	require.NotEqual(t, privateID, publicID,
		"a private and a public ECR repository with the same name in us-east-1 must not share a platform id")
}

func TestEcrEvaluationTime(t *testing.T) {
	epoch := time.Unix(0, 0)
	real := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)

	t.Run("nil stays nil", func(t *testing.T) {
		assert.Nil(t, ecrEvaluationTime(nil))
	})

	t.Run("unix epoch reads as absent", func(t *testing.T) {
		// ECR returns epoch 0 for a lifecycle policy it has never evaluated.
		// Forwarding it renders as a 1969 date and makes lastEvaluatedAt == null
		// false, so the never-evaluated policy looks evaluated.
		assert.Nil(t, ecrEvaluationTime(&epoch))
	})

	t.Run("epoch in a non-UTC location reads as absent", func(t *testing.T) {
		// AWS reported this as 1969-12-31T16:00:00-08:00; the instant, not the
		// rendered date, is what identifies the sentinel.
		pacific := time.FixedZone("PST", -8*60*60)
		local := epoch.In(pacific)
		assert.Nil(t, ecrEvaluationTime(&local))
	})

	t.Run("go zero time reads as absent", func(t *testing.T) {
		var zero time.Time
		assert.Nil(t, ecrEvaluationTime(&zero))
	})

	t.Run("a real evaluation time is preserved", func(t *testing.T) {
		got := ecrEvaluationTime(&real)
		require.NotNil(t, got)
		assert.Equal(t, real, *got)
	})
}

func TestEcrReplicationConfigurationToDict(t *testing.T) {
	strPtr := func(s string) *string { return &s }

	t.Run("nil configuration yields nil", func(t *testing.T) {
		assert.Nil(t, ecrReplicationConfigurationToDict(nil))
	})

	t.Run("keys match the documented lowercase names", func(t *testing.T) {
		cfg := &ecrtypes.ReplicationConfiguration{
			Rules: []ecrtypes.ReplicationRule{
				{
					Destinations: []ecrtypes.ReplicationDestination{
						{Region: strPtr("us-west-2"), RegistryId: strPtr("123456789012")},
					},
					RepositoryFilters: []ecrtypes.RepositoryFilter{
						{Filter: strPtr("prod-"), FilterType: ecrtypes.RepositoryFilterTypePrefixMatch},
					},
				},
			},
		}

		got := ecrReplicationConfigurationToDict(cfg)
		require.NotNil(t, got)

		// convert.JsonToDict over the untagged SDK struct emitted "Rules";
		// replicationConfiguration["rules"] was null for every registry.
		assert.NotContains(t, got, "Rules")

		rules, ok := got["rules"].([]any)
		require.True(t, ok, "rules must be a list")
		require.Len(t, rules, 1)

		rule, ok := rules[0].(map[string]any)
		require.True(t, ok)
		assert.NotContains(t, rule, "Destinations")
		assert.NotContains(t, rule, "RepositoryFilters")

		destinations, ok := rule["destinations"].([]any)
		require.True(t, ok, "destinations must be a list")
		require.Len(t, destinations, 1)
		assert.Equal(t, map[string]any{
			"region":     "us-west-2",
			"registryId": "123456789012",
		}, destinations[0])

		filters, ok := rule["repositoryFilters"].([]any)
		require.True(t, ok, "repositoryFilters must be a list")
		require.Len(t, filters, 1)
		assert.Equal(t, map[string]any{
			"filter":     "prod-",
			"filterType": "PREFIX_MATCH",
		}, filters[0])
	})

	t.Run("zero values are reported, not dropped", func(t *testing.T) {
		// A rule with no filters replicates everything, and a nil string is an
		// empty value rather than a missing key. Omitting either would make a
		// query for the key read null and quietly skip the rule.
		cfg := &ecrtypes.ReplicationConfiguration{
			Rules: []ecrtypes.ReplicationRule{
				{
					Destinations: []ecrtypes.ReplicationDestination{
						{Region: nil, RegistryId: strPtr("")},
					},
				},
			},
		}

		got := ecrReplicationConfigurationToDict(cfg)
		rules := got["rules"].([]any)
		require.Len(t, rules, 1)
		rule := rules[0].(map[string]any)

		filters, ok := rule["repositoryFilters"]
		require.True(t, ok, "repositoryFilters key must be present even with no filters")
		assert.Equal(t, []any{}, filters)

		destinations := rule["destinations"].([]any)
		require.Len(t, destinations, 1)
		assert.Equal(t, map[string]any{
			"region":     "",
			"registryId": "",
		}, destinations[0])
	})

	t.Run("a registry with no rules still reports the rules key", func(t *testing.T) {
		got := ecrReplicationConfigurationToDict(&ecrtypes.ReplicationConfiguration{})
		require.NotNil(t, got)
		assert.Equal(t, []any{}, got["rules"])
	})
}

// A denied policy read must not be reported as "grants nothing". These pin the
// two halves of that: policyStatements keeps the unread case null instead of
// collapsing it to an empty list, and isPublic keeps it null instead of false.
func TestEcrRepositoryPolicyStatementsUnreadable(t *testing.T) {
	t.Run("unread policy yields a null statement list", func(t *testing.T) {
		repo := &mqlAwsEcrRepository{}
		// policy() already ran and reported the read as denied.
		repo.Policy = plugin.TValue[any]{State: plugin.StateIsSet | plugin.StateIsNull}
		repo.policyUnreadable = true

		got, err := repo.policyStatements()
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.True(t, repo.PolicyStatements.IsNull(),
			"an unread policy must leave policyStatements null, not an empty list")
	})

	t.Run("policy read and absent yields an empty statement list", func(t *testing.T) {
		repo := &mqlAwsEcrRepository{}
		// The repository genuinely carries no policy: the read succeeded.
		repo.Policy = plugin.TValue[any]{State: plugin.StateIsSet | plugin.StateIsNull}
		repo.policyUnreadable = false

		got, err := repo.policyStatements()
		require.NoError(t, err)
		assert.Equal(t, []any{}, got)
		assert.False(t, repo.PolicyStatements.IsNull(),
			"a policy that was read and found absent is a measured empty list")
	})
}

func TestEcrRepositoryIsPublicUnknownWhenPolicyUnread(t *testing.T) {
	t.Run("null statement list reports isPublic as null, not false", func(t *testing.T) {
		repo := &mqlAwsEcrRepository{}
		repo.PolicyStatements = plugin.TValue[[]any]{State: plugin.StateIsSet | plugin.StateIsNull}

		_, err := repo.isPublic()
		require.NoError(t, err)
		assert.True(t, repo.IsPublic.IsNull(),
			"a repository whose policy could not be read must not be reported as not-public")
	})

	t.Run("empty statement list reports isPublic as false", func(t *testing.T) {
		repo := &mqlAwsEcrRepository{}
		repo.PolicyStatements = plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}

		got, err := repo.isPublic()
		require.NoError(t, err)
		assert.False(t, got)
		assert.False(t, repo.IsPublic.IsNull(),
			"a policy that was read and grants nothing is a measured false")
	})

	t.Run("the unread and the not-public cases are distinguishable", func(t *testing.T) {
		unread := &mqlAwsEcrRepository{}
		unread.PolicyStatements = plugin.TValue[[]any]{State: plugin.StateIsSet | plugin.StateIsNull}
		_, err := unread.isPublic()
		require.NoError(t, err)

		notPublic := &mqlAwsEcrRepository{}
		notPublic.PolicyStatements = plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}
		_, err = notPublic.isPublic()
		require.NoError(t, err)

		assert.NotEqual(t, notPublic.IsPublic.IsNull(), unread.IsPublic.IsNull(),
			"an unread policy and a policy that grants nothing must not render alike")
	})
}

// ecrDeniedErr is the 403 shape Is400AccessDeniedError matches: the repository
// may well carry a policy, the scan role was simply not allowed to read it.
func ecrDeniedErr() error {
	return &awshttp.ResponseError{
		ResponseError: &smithyhttp.ResponseError{
			Response: &smithyhttp.Response{Response: &nethttp.Response{StatusCode: 403}},
			Err:      errors.New("AccessDeniedException: not authorized to perform ecr:GetRepositoryPolicy"),
		},
	}
}

func TestClassifyEcrPolicyError(t *testing.T) {
	msg := "policy not found"

	t.Run("a denied read is unreadable, not absent", func(t *testing.T) {
		// This is the classification the whole fix turns on: reading it as
		// absent lets isPublic report false on a policy nobody ever saw.
		assert.Equal(t, ecrPolicyOutcomeUnreadable, classifyEcrPolicyError(ecrDeniedErr(), false))
		assert.Equal(t, ecrPolicyOutcomeUnreadable, classifyEcrPolicyError(ecrDeniedErr(), true))
	})

	t.Run("a denial wrapped by the SDK is still unreadable", func(t *testing.T) {
		wrapped := fmt.Errorf("operation error ECR: GetRepositoryPolicy: %w", ecrDeniedErr())
		assert.Equal(t, ecrPolicyOutcomeUnreadable, classifyEcrPolicyError(wrapped, false))
	})

	t.Run("private RepositoryPolicyNotFoundException is absent", func(t *testing.T) {
		err := &ecrtypes.RepositoryPolicyNotFoundException{Message: &msg}
		assert.Equal(t, ecrPolicyOutcomeAbsent, classifyEcrPolicyError(err, false))
	})

	t.Run("public RepositoryPolicyNotFoundException is absent", func(t *testing.T) {
		err := &ecrpublic_types.RepositoryPolicyNotFoundException{Message: &msg}
		assert.Equal(t, ecrPolicyOutcomeAbsent, classifyEcrPolicyError(err, true))
	})

	t.Run("the private not-found type does not satisfy the public branch", func(t *testing.T) {
		// The two SDKs declare distinct types under the same name; matching the
		// wrong one would read a real failure as "no policy attached".
		err := &ecrtypes.RepositoryPolicyNotFoundException{Message: &msg}
		assert.Equal(t, ecrPolicyOutcomeFailed, classifyEcrPolicyError(err, true))
	})

	t.Run("a repository that no longer exists is a failure, not an absent policy", func(t *testing.T) {
		err := &ecrtypes.RepositoryNotFoundException{Message: &msg}
		assert.Equal(t, ecrPolicyOutcomeFailed, classifyEcrPolicyError(err, false))
	})

	t.Run("a transport error is a failure, not an absent policy", func(t *testing.T) {
		assert.Equal(t, ecrPolicyOutcomeFailed, classifyEcrPolicyError(errors.New("connection reset by peer"), false))
	})
}

func TestEcrRepositoriesMatchingTags(t *testing.T) {
	const (
		tagged   = "arn:aws:ecr:us-east-1:000000000000:repository/tagged"
		untagged = "arn:aws:ecr:us-east-1:000000000000:repository/untagged"
		other    = "arn:aws:ecr:us-east-1:000000000000:repository/other"
		denied   = "arn:aws:ecr:us-east-1:000000000000:repository/denied"
	)
	repos := []string{tagged, untagged, other, denied}
	arnOf := func(r string) string { return r }
	fetch := func(_ context.Context, repoArn string) (map[string]string, error) {
		switch repoArn {
		case tagged:
			return map[string]string{"env": "test"}, nil
		case other:
			return map[string]string{"env": "prod"}, nil
		case denied:
			return nil, ecrDeniedErr()
		}
		return map[string]string{}, nil
	}

	t.Run("no tag filter keeps every repository without reading tags", func(t *testing.T) {
		calls := 0
		counting := func(ctx context.Context, repoArn string) (map[string]string, error) {
			calls++
			return fetch(ctx, repoArn)
		}
		kept, tagsByArn := ecrRepositoriesMatchingTags(context.Background(), connection.GeneralDiscoveryFilters{}, repos, arnOf, counting)
		assert.Equal(t, repos, kept)
		assert.Nil(t, tagsByArn)
		assert.Zero(t, calls)
	})

	t.Run("include filter keeps only matching repositories", func(t *testing.T) {
		filters := connection.GeneralDiscoveryFilters{Tags: map[string]string{"env": "test"}}
		kept, tagsByArn := ecrRepositoriesMatchingTags(context.Background(), filters, repos, arnOf, fetch)
		assert.Equal(t, []string{tagged}, kept)
		assert.Equal(t, map[string]string{"env": "test"}, tagsByArn[tagged])
	})

	t.Run("include filter accepts any of a CSV value list", func(t *testing.T) {
		filters := connection.GeneralDiscoveryFilters{Tags: map[string]string{"env": "test,prod"}}
		kept, _ := ecrRepositoriesMatchingTags(context.Background(), filters, repos, arnOf, fetch)
		assert.Equal(t, []string{tagged, other}, kept)
	})

	t.Run("exclude filter drops matching repositories and keeps unreadable ones", func(t *testing.T) {
		filters := connection.GeneralDiscoveryFilters{ExcludeTags: map[string]string{"env": "test"}}
		kept, _ := ecrRepositoriesMatchingTags(context.Background(), filters, repos, arnOf, fetch)
		assert.Equal(t, []string{untagged, other, denied}, kept)
	})

	t.Run("only tag sets that were read are returned for seeding", func(t *testing.T) {
		filters := connection.GeneralDiscoveryFilters{ExcludeTags: map[string]string{"env": "test"}}
		_, tagsByArn := ecrRepositoriesMatchingTags(context.Background(), filters, repos, arnOf, fetch)

		readEmpty, ok := tagsByArn[untagged]
		assert.True(t, ok, "a repository read with no tags carries a measured empty set")
		assert.Empty(t, readEmpty)
		assert.NotNil(t, readEmpty, "a measured empty set must stay non-nil so it is seeded")

		_, ok = tagsByArn[denied]
		assert.False(t, ok, "a denied tag read must not be seeded as an empty tag set")
	})
}

// Synthetic: delete replication on and absent; no target showed this.
func TestEcrReplicationConfigurationDeleteReplication(t *testing.T) {
	got := ecrReplicationConfigurationToDict(&ecrtypes.ReplicationConfiguration{
		Rules: []ecrtypes.ReplicationRule{
			{DeleteReplication: &ecrtypes.DeleteReplication{Enabled: true}},
			{},
		},
	})
	rules := got["rules"].([]any)
	require.Len(t, rules, 2)
	assert.Equal(t, true, rules[0].(map[string]any)["deleteReplicationEnabled"])
	// AWS documents an absent setting as not replicating deletions.
	assert.Equal(t, false, rules[1].(map[string]any)["deleteReplicationEnabled"])
}

type fakeEcrBatchGetImager struct {
	manifests map[string]string
	err       error
	calls     int
}

func (f *fakeEcrBatchGetImager) BatchGetImage(_ context.Context, in *ecr.BatchGetImageInput, _ ...func(*ecr.Options)) (*ecr.BatchGetImageOutput, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	out := &ecr.BatchGetImageOutput{}
	for _, id := range in.ImageIds {
		if m, ok := f.manifests[*id.ImageDigest]; ok {
			out.Images = append(out.Images, ecrtypes.Image{ImageId: &id, ImageManifest: aws.String(m)})
		}
	}
	return out, nil
}

func fakeEcrImage(digest, mediaType string) *mqlAwsEcrImage {
	return &mqlAwsEcrImage{
		Arn:        plugin.TValue[string]{Data: ecrImageArn(ImageInfo{Region: "us-east-1", RegistryId: "123456789012", RepoName: "app", Digest: digest}), State: plugin.StateIsSet},
		Digest:     plugin.TValue[string]{Data: digest, State: plugin.StateIsSet},
		MediaType:  plugin.TValue[string]{Data: mediaType, State: plugin.StateIsSet},
		Region:     plugin.TValue[string]{Data: "us-east-1", State: plugin.StateIsSet},
		RegistryId: plugin.TValue[string]{Data: "123456789012", State: plugin.StateIsSet},
		RepoName:   plugin.TValue[string]{Data: "app", State: plugin.StateIsSet},
	}
}

// docker buildx pushes a multi-platform image as an index plus one untagged
// image per platform and per attestation. Only the index is an asset.
func TestEcrIndexChildArns(t *testing.T) {
	const (
		ociIndex    = "application/vnd.oci.image.index.v1+json"
		ociManifest = "application/vnd.oci.image.manifest.v1+json"
	)
	index := fakeEcrImage("sha256:index", ociIndex)
	amd64 := fakeEcrImage("sha256:amd64", ociManifest)
	attestation := fakeEcrImage("sha256:attestation", ociManifest)
	standalone := fakeEcrImage("sha256:standalone", ociManifest)
	images := []*mqlAwsEcrImage{index, amd64, attestation, standalone}

	fake := &fakeEcrBatchGetImager{manifests: map[string]string{
		"sha256:index": `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[` +
			`{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:amd64","platform":{"os":"linux","architecture":"amd64"}},` +
			`{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:attestation","platform":{"os":"unknown","architecture":"unknown"},"annotations":{"vnd.docker.reference.type":"attestation-manifest"}}]}`,
	}}
	children := ecrIndexChildArns(context.Background(), func(string) ecrBatchGetImager { return fake }, images)
	assert.Equal(t, map[string]bool{amd64.Arn.Data: true, attestation.Arn.Data: true}, children)
	assert.Equal(t, 1, fake.calls)

	t.Run("no index, no call", func(t *testing.T) {
		fake := &fakeEcrBatchGetImager{}
		children := ecrIndexChildArns(context.Background(), func(string) ecrBatchGetImager { return fake }, []*mqlAwsEcrImage{standalone})
		assert.Empty(t, children)
		assert.Equal(t, 0, fake.calls)
	})

	t.Run("unreadable index keeps every image", func(t *testing.T) {
		fake := &fakeEcrBatchGetImager{err: errors.New("access denied")}
		children := ecrIndexChildArns(context.Background(), func(string) ecrBatchGetImager { return fake }, images)
		assert.Empty(t, children)
	})
}

// Only an untagged image referenced by a discovered index is skipped. A media
// type is set by whoever pushes the image, so it alone never hides one.
func TestEcrSkipAsIndexChild(t *testing.T) {
	child := fakeEcrImage("sha256:child", "application/vnd.oci.image.manifest.v1+json")
	attestationOnly := fakeEcrImage("sha256:attestation", "application/vnd.oci.image.manifest.v1+json")
	attestationOnly.ArtifactMediaType = plugin.TValue[string]{Data: "application/vnd.docker.attestation.manifest.v1+json", State: plugin.StateIsSet}
	taggedChild := fakeEcrImage("sha256:tagged", "application/vnd.oci.image.manifest.v1+json")
	taggedChild.Tags = plugin.TValue[[]any]{Data: []any{"v1"}, State: plugin.StateIsSet}
	children := map[string]bool{child.Arn.Data: true, taggedChild.Arn.Data: true}

	assert.True(t, ecrSkipAsIndexChild(child, children))
	assert.False(t, ecrSkipAsIndexChild(attestationOnly, children), "attestation media type but not referenced by an index")
	assert.False(t, ecrSkipAsIndexChild(taggedChild, children), "tagged images are always discovered")
}

func TestEcrImageScanTimes(t *testing.T) {
	completed := time.Date(2026, 5, 4, 3, 2, 1, 0, time.UTC)
	updated := time.Date(2026, 5, 3, 0, 0, 0, 0, time.UTC)
	image := func(rt *plugin.Runtime) *mqlAwsEcrImage {
		return &mqlAwsEcrImage{MqlRuntime: rt, Region: setString("us-east-1"), RepoName: setString("app"), Digest: setString("sha256:abc")}
	}
	read := func(answer func(params any) (any, error)) *mqlAwsEcrImage {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, answer)
		return image(rt)
	}

	// Synthetic: findings on two pages, the times only on the first.
	img := read(func(params any) (any, error) {
		if params.(*ecr.DescribeImageScanFindingsInput).NextToken != nil {
			return &ecr.DescribeImageScanFindingsOutput{ImageScanFindings: &ecrtypes.ImageScanFindings{}}, nil
		}
		return &ecr.DescribeImageScanFindingsOutput{
			NextToken: aws.String("2"),
			ImageScanFindings: &ecrtypes.ImageScanFindings{
				ImageScanCompletedAt: &completed, VulnerabilitySourceUpdatedAt: &updated,
			},
		}, nil
	})
	require.NoError(t, img.GetScanCompletedAt().Error)
	assert.Equal(t, &completed, img.GetScanCompletedAt().Data)
	assert.Equal(t, &updated, img.GetVulnerabilitySourceUpdatedAt().Data)

	// Synthetic: the image was never scanned.
	img = read(func(any) (any, error) { return nil, &ecrtypes.ScanNotFoundException{} })
	require.NoError(t, img.GetScanCompletedAt().Error)
	assert.Nil(t, img.GetScanCompletedAt().Data)
	assert.Nil(t, img.GetVulnerabilitySourceUpdatedAt().Data)

	// Synthetic: the scan findings are refused.
	testRefusedRead(t, "ecr:DescribeImageScanFindings", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[*time.Time] {
		return image(rt).GetScanCompletedAt()
	})
	testRefusedRead(t, "ecr:DescribeImageScanFindings", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[*time.Time] {
		return image(rt).GetVulnerabilitySourceUpdatedAt()
	})
}

func TestEcrRepositoryExternalAccountPrincipals(t *testing.T) {
	// Synthetic: no target showed these policies; the cases are in
	// checkExternalAccountPrincipals.
	checkExternalAccountPrincipals(t, func(doc, account string) externalAccountsSubject {
		r := &mqlAwsEcrRepository{
			MqlRuntime: testRuntime(),
			Arn:        setString("arn:aws:ecr:us-east-1:" + account + ":repository/app"),
		}
		// The policy field holds the parsed document, and is null for a
		// repository without one.
		if doc == "" {
			r.Policy = plugin.TValue[any]{State: plugin.StateIsSet | plugin.StateIsNull}
		} else {
			var parsed any
			require.NoError(t, json.Unmarshal([]byte(doc), &parsed))
			r.Policy = setDict(parsed)
		}
		return externalAccountsSubject{r.externalAccountPrincipals, &r.ExternalAccountPrincipals, &r.PolicyStatements}
	})
}

func TestEcrRepositoryExternalAccountPrincipalsUnreadPolicy(t *testing.T) {
	// Synthetic: a repository whose GetRepositoryPolicy was refused, as
	// markPolicyUnreadable leaves it; no target showed this. Nothing is known
	// about what the policy grants, so the answer is null and not empty.
	repo := &mqlAwsEcrRepository{
		MqlRuntime: testRuntime(),
		Arn:        setString("arn:aws:ecr:us-east-1:111122223333:repository/app"),
	}
	_, err := repo.markPolicyUnreadable()
	require.NoError(t, err)
	got, err := repo.externalAccountPrincipals()
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.True(t, repo.ExternalAccountPrincipals.IsNull())
}
