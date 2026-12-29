// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/codebuild"
	cbtypes "github.com/aws/aws-sdk-go-v2/service/codebuild/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestCodebuildBucketName(t *testing.T) {
	// CodeBuild artifact/cache/log locations are bare "bucket" or
	// "bucket/prefix" strings (occasionally with an s3:// scheme). The typed
	// aws.s3.bucket ref must resolve to just the bucket, and anything without a
	// bucket must yield "" (→ null ref) rather than a bogus name.
	cases := []struct {
		name string
		in   string
		want string
	}{
		{name: "bare bucket", in: "my-artifacts-bucket", want: "my-artifacts-bucket"},
		{name: "bucket with prefix", in: "my-artifacts-bucket/builds/out", want: "my-artifacts-bucket"},
		{name: "s3 scheme with prefix", in: "s3://my-artifacts-bucket/builds", want: "my-artifacts-bucket"},
		{name: "s3 scheme bucket only", in: "s3://my-artifacts-bucket", want: "my-artifacts-bucket"},
		{name: "empty", in: "", want: ""},
		{name: "scheme only", in: "s3://", want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, codebuildBucketName(tc.in))
		})
	}
}

func TestCodebuildSourceAuth(t *testing.T) {
	secretArn := "arn:aws:secretsmanager:us-east-1:123456789012:secret:mqlv-cb-auth-secret-5bvmCt"
	connArn := "arn:aws:codeconnections:us-east-1:123456789012:connection/b644327f-265a-4574-a5e3-27bb636d96b6"
	cases := []struct {
		name         string
		src          *cbtypes.ProjectSource
		wantType     string
		wantResource string
		wantSecret   string
	}{
		{
			// Measured: GITHUB project with SECRETS_MANAGER auth, us-east-1, 2026-12-04.
			name: "secrets manager",
			src: &cbtypes.ProjectSource{Type: cbtypes.SourceTypeGithub, Auth: &cbtypes.SourceAuth{
				Type: cbtypes.SourceAuthTypeSecretsManager, Resource: aws.String(secretArn),
			}},
			wantType: "SECRETS_MANAGER", wantResource: secretArn, wantSecret: secretArn,
		},
		{
			// Measured: NO_SOURCE project, us-east-1, 2026-12-04. The API returns no Auth.
			name:     "no auth",
			src:      &cbtypes.ProjectSource{Type: cbtypes.SourceTypeNoSource},
			wantType: "", wantResource: "", wantSecret: "",
		},
		{
			// Synthetic: CODECONNECTIONS auth; CodeBuild rejects a PENDING connection, so no target showed this.
			name: "codeconnections",
			src: &cbtypes.ProjectSource{Type: cbtypes.SourceTypeGithub, Auth: &cbtypes.SourceAuth{
				Type: cbtypes.SourceAuthTypeCodeconnections, Resource: aws.String(connArn),
			}},
			wantType: "CODECONNECTIONS", wantResource: connArn, wantSecret: "",
		},
		{
			// Synthetic: OAUTH auth without a resource; no target showed this.
			name:     "oauth without resource",
			src:      &cbtypes.ProjectSource{Type: cbtypes.SourceTypeGithub, Auth: &cbtypes.SourceAuth{Type: cbtypes.SourceAuthTypeOauth}},
			wantType: "OAUTH", wantResource: "", wantSecret: "",
		},
		{
			// Synthetic: SECRETS_MANAGER auth whose resource is not an ARN; no target showed this.
			name: "secrets manager with non-arn resource",
			src: &cbtypes.ProjectSource{Type: cbtypes.SourceTypeGithub, Auth: &cbtypes.SourceAuth{
				Type: cbtypes.SourceAuthTypeSecretsManager, Resource: aws.String("my-secret"),
			}},
			wantType: "SECRETS_MANAGER", wantResource: "my-secret", wantSecret: "",
		},
		{
			// Synthetic: SECRETS_MANAGER auth pointing at an ARN of another service; no target showed this.
			name: "secrets manager with connection arn",
			src: &cbtypes.ProjectSource{Type: cbtypes.SourceTypeGithub, Auth: &cbtypes.SourceAuth{
				Type: cbtypes.SourceAuthTypeSecretsManager, Resource: aws.String(connArn),
			}},
			wantType: "SECRETS_MANAGER", wantResource: connArn, wantSecret: "",
		},
		{
			// Synthetic: project without a source; no target showed this.
			name:     "nil source",
			src:      nil,
			wantType: "", wantResource: "", wantSecret: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotType, gotResource := codebuildSourceAuth(tc.src)
			assert.Equal(t, tc.wantType, gotType)
			assert.Equal(t, tc.wantResource, gotResource)
			assert.Equal(t, tc.wantSecret, codebuildSourceAuthSecretArn(gotType, gotResource))
		})
	}
}

func TestCodebuildCloudWatchLogsEnabled(t *testing.T) {
	// Synthetic: CodeBuild logs to CloudWatch unless the project turns it off.
	assert.True(t, codebuildCloudWatchLogsEnabled(nil))
	assert.True(t, codebuildCloudWatchLogsEnabled(&cbtypes.LogsConfig{S3Logs: &cbtypes.S3LogsConfig{}}))
	assert.True(t, codebuildCloudWatchLogsEnabled(&cbtypes.LogsConfig{
		CloudWatchLogs: &cbtypes.CloudWatchLogsConfig{Status: cbtypes.LogsConfigStatusTypeEnabled},
	}))
	assert.False(t, codebuildCloudWatchLogsEnabled(&cbtypes.LogsConfig{
		CloudWatchLogs: &cbtypes.CloudWatchLogsConfig{Status: cbtypes.LogsConfigStatusTypeDisabled},
	}))
}

func TestCodebuildPullRequestPolicy(t *testing.T) {
	// Synthetic: no webhook, and a webhook without a policy.
	for _, webhook := range []*cbtypes.Webhook{nil, {Secret: aws.String("s3cr3t")}} {
		approval, roles := codebuildPullRequestPolicy(webhook)
		assert.Nil(t, approval.Value)
		assert.Nil(t, roles.Value)
	}

	// Synthetic: pull requests from forks wait for a maintainer.
	approval, roles := codebuildPullRequestPolicy(&cbtypes.Webhook{PullRequestBuildPolicy: &cbtypes.PullRequestBuildPolicy{
		RequiresCommentApproval: cbtypes.PullRequestBuildCommentApprovalForkPullRequests,
		ApproverRoles:           []cbtypes.PullRequestBuildApproverRole{cbtypes.PullRequestBuildApproverRoleGithubMaintain, cbtypes.PullRequestBuildApproverRoleGithubAdmin},
	}})
	assert.Equal(t, "FORK_PULL_REQUESTS", approval.Value)
	assert.Equal(t, []any{"GITHUB_MAINTAIN", "GITHUB_ADMIN"}, roles.Value)

	// Synthetic: approval is off and no role is listed.
	approval, roles = codebuildPullRequestPolicy(&cbtypes.Webhook{PullRequestBuildPolicy: &cbtypes.PullRequestBuildPolicy{
		RequiresCommentApproval: cbtypes.PullRequestBuildCommentApprovalDisabled,
	}})
	assert.Equal(t, "DISABLED", approval.Value)
	assert.Equal(t, []any{}, roles.Value)
}

// Synthetic: the policy fields are set on the project resource itself.
func TestCodebuildProjectPullRequestPolicyFields(t *testing.T) {
	res, err := newMqlAwsCodebuildProject(testRuntime(), stubAwsConn(t, refuseAll), "us-east-1", cbtypes.Project{
		Arn:  aws.String("arn:aws:codebuild:us-east-1:123456789012:project/app"),
		Name: aws.String("app"),
		Webhook: &cbtypes.Webhook{PullRequestBuildPolicy: &cbtypes.PullRequestBuildPolicy{
			RequiresCommentApproval: cbtypes.PullRequestBuildCommentApprovalAllPullRequests,
		}},
	})
	require.NoError(t, err)
	project := res.(*mqlAwsCodebuildProject)
	assert.Equal(t, "ALL_PULL_REQUESTS", project.WebhookPullRequestCommentApproval.Data)
	assert.False(t, project.WebhookPullRequestApproverRoles.IsNull())
}

func TestCodebuildLastBuildStartedAt(t *testing.T) {
	started := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	read := func(t *testing.T, ids []string, builds []cbtypes.Build, refused error) *plugin.TValue[*time.Time] {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			switch in := params.(type) {
			case *codebuild.ListBuildsForProjectInput:
				// CodeBuild refuses a sort order for a project with more than 100 builds.
				assert.Empty(t, in.SortOrder)
				return &codebuild.ListBuildsForProjectOutput{Ids: ids}, refused
			case *codebuild.BatchGetBuildsInput:
				assert.Equal(t, ids[:1], in.Ids)
				return &codebuild.BatchGetBuildsOutput{Builds: builds}, nil
			}
			return nil, fmt.Errorf("unexpected call %T", params)
		})
		project := &mqlAwsCodebuildProject{MqlRuntime: rt, Name: setString("web")}
		project.region = "us-east-1"
		return project.GetLastBuildStartedAt()
	}

	// Synthetic: a project with two builds, one that never ran, and a build
	// that CodeBuild does not return; no target showed this.
	got := read(t, []string{"web:2", "web:1"}, []cbtypes.Build{{StartTime: &started}}, nil)
	require.NoError(t, got.Error)
	assert.Equal(t, started, *got.Data)

	got = read(t, nil, nil, nil)
	require.NoError(t, got.Error)
	assert.True(t, got.IsNull())

	require.Error(t, read(t, []string{"web:1"}, nil, nil).Error, "a build without an answer is not a project without builds")

	// Synthetic: the refusal of a role without codebuild:ListBuildsForProject.
	enableStructuredErrors(t)
	denied := awsAPIErr(400, "AccessDeniedException", "User is not authorized to perform: codebuild:ListBuildsForProject")
	requireForbidden(t, read(t, nil, nil, denied).Error, "codebuild:ListBuildsForProject")
}
