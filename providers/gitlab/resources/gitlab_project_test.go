// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gitlab "gitlab.com/gitlab-org/api/client-go/v3"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func memberRolesList(roles ...*gitlab.MemberRole) func() ([]*gitlab.MemberRole, error) {
	return func() ([]*gitlab.MemberRole, error) { return roles, nil }
}

func TestResolveMemberRole(t *testing.T) {
	// Synthetic: role ids and names; no target showed this.
	groupRoles := memberRolesList(
		&gitlab.MemberRole{ID: 7, Name: "Security reviewer"},
		nil,
		&gitlab.MemberRole{ID: 9, Name: "Release manager"},
	)
	instanceRoles := memberRolesList(&gitlab.MemberRole{ID: 42, Name: "Instance auditor"})

	t.Run("present in the group list", func(t *testing.T) {
		role, err := resolveMemberRole(9, groupRoles, instanceRoles)
		require.NoError(t, err)
		require.NotNil(t, role)
		assert.Equal(t, "Release manager", role.Name)
	})

	t.Run("falls back to the instance list", func(t *testing.T) {
		role, err := resolveMemberRole(42, groupRoles, instanceRoles)
		require.NoError(t, err)
		require.NotNil(t, role)
		assert.Equal(t, "Instance auditor", role.Name)
	})

	t.Run("absent id reads no list", func(t *testing.T) {
		called := false
		probe := func() ([]*gitlab.MemberRole, error) {
			called = true
			return nil, nil
		}
		role, err := resolveMemberRole(0, probe)
		require.NoError(t, err)
		assert.Nil(t, role)
		assert.False(t, called, "a grant without a custom role must not trigger a listing")
	})

	t.Run("id in no list is null", func(t *testing.T) {
		role, err := resolveMemberRole(1234, groupRoles, instanceRoles)
		require.NoError(t, err)
		assert.Nil(t, role)
	})

	t.Run("refused list is skipped when another list holds the role", func(t *testing.T) {
		refused := func() ([]*gitlab.MemberRole, error) { return nil, llx.Forbidden(errors.New("403")) }
		role, err := resolveMemberRole(42, refused, instanceRoles)
		require.NoError(t, err)
		require.NotNil(t, role)
		assert.EqualValues(t, 42, role.ID)
	})

	t.Run("refused list is an error when no list holds the role", func(t *testing.T) {
		refused := func() ([]*gitlab.MemberRole, error) { return nil, llx.Forbidden(errors.New("403")) }
		role, err := resolveMemberRole(1234, groupRoles, refused)
		assert.Nil(t, role)
		assert.ErrorIs(t, err, llx.ErrForbidden)
	})
}

func TestTopLevelNamespacePath(t *testing.T) {
	// Synthetic: path shapes GitLab returns for projects and groups.
	assert.Equal(t, "acme", topLevelNamespacePath("acme/platform/api"))
	assert.Equal(t, "acme", topLevelNamespacePath("acme/api"))
	assert.Equal(t, "acme", topLevelNamespacePath("acme"))
	assert.Equal(t, "acme", topLevelNamespacePath("/acme/api/"))
	assert.Equal(t, "", topLevelNamespacePath(""))
}

func TestClassifyMemberRolesError(t *testing.T) {
	// Synthetic: status codes GitLab documents for the member roles API.
	status := func(code int) error {
		return &gitlab.ErrorResponse{StatusCode: code, Response: &http.Response{StatusCode: code}}
	}

	assert.NoError(t, classifyMemberRolesError(nil, "instance"))
	assert.NoError(t, classifyMemberRolesError(status(404), "instance"), "404 means no custom roles in this scope")
	assert.ErrorIs(t, classifyMemberRolesError(status(403), "instance"), llx.ErrForbidden)
	assert.ErrorIs(t, classifyMemberRolesError(status(401), "instance"), llx.ErrUnauthenticated)

	transport := errors.New("connection refused")
	err := classifyMemberRolesError(transport, "instance")
	assert.ErrorIs(t, err, transport)
	assert.NotErrorIs(t, err, llx.ErrForbidden, "a transport error is not a refusal")
}

func TestGitlabProjectArgsDuoSecuritySettings(t *testing.T) {
	decode := func(t *testing.T, payload string) map[string]*llx.RawData {
		t.Helper()
		prj := &gitlab.Project{}
		require.NoError(t, json.Unmarshal([]byte(payload), prj))
		return getGitlabProjectArgs(prj)
	}
	keys := []string{
		"duoSastFalsePositiveDetectionEnabled",
		"duoSastVulnerabilityResolutionEnabled",
		"duoSecretDetectionFalsePositiveDetectionEnabled",
	}

	// Synthetic: attribute names from the GitLab Projects API response; the
	// values differ per toggle so a swapped mapping fails. No target showed this.
	t.Run("each toggle maps to its own field", func(t *testing.T) {
		args := decode(t, `{"id":1,"duo_sast_fp_detection_enabled":true,"duo_sast_vr_workflow_enabled":false,"duo_secret_detection_fp_enabled":true}`)
		assert.Equal(t, true, args["duoSastFalsePositiveDetectionEnabled"].Value)
		assert.Equal(t, false, args["duoSastVulnerabilityResolutionEnabled"].Value)
		assert.Equal(t, true, args["duoSecretDetectionFalsePositiveDetectionEnabled"].Value)

		args = decode(t, `{"id":1,"duo_sast_fp_detection_enabled":false,"duo_sast_vr_workflow_enabled":true,"duo_secret_detection_fp_enabled":false}`)
		assert.Equal(t, false, args["duoSastFalsePositiveDetectionEnabled"].Value)
		assert.Equal(t, true, args["duoSastVulnerabilityResolutionEnabled"].Value)
		assert.Equal(t, false, args["duoSecretDetectionFalsePositiveDetectionEnabled"].Value)
	})

	// Synthetic: GitLab omits the attributes when the license lacks GitLab Duo
	// features; they must read false, not null. No target showed this.
	t.Run("omitted attributes read false", func(t *testing.T) {
		args := decode(t, `{"id":1}`)
		for _, k := range keys {
			require.Contains(t, args, k)
			assert.Equal(t, false, args[k].Value, k)
		}
	})
}

func TestProjectCIPolicyDecodesHardeningSettings(t *testing.T) {
	// Synthetic: attribute names from the GitLab Projects API; booleans
	// alternate and numbers differ so a tag on the wrong field fails. No target
	// showed these values.
	ci := &projectCIPolicy{}
	require.NoError(t, json.Unmarshal([]byte(`{
		"ci_pipeline_variables_minimum_override_role": "maintainer",
		"restrict_user_defined_variables": false,
		"ci_push_repository_for_job_token_allowed": true,
		"ci_separated_caches": false,
		"allow_pipeline_trigger_approve_deployment": true,
		"protect_merge_request_pipelines": false,
		"ci_forward_deployment_enabled": true,
		"ci_forward_deployment_rollback_allowed": false,
		"ci_restrict_pipeline_cancellation_role": "developer",
		"ci_display_pipeline_variables": true,
		"ci_config_path": "ci/main.yml@acme/pipelines",
		"keep_latest_artifact": false,
		"ci_delete_pipelines_in_seconds": 2592000,
		"build_timeout": 3600
	}`), ci))

	assert.Equal(t, "maintainer", *ci.PipelineVariablesMinimumOverrideRole)
	require.NotNil(t, ci.RestrictUserDefinedVariables)
	assert.False(t, *ci.RestrictUserDefinedVariables)
	assert.True(t, *ci.PushRepositoryForJobTokenAllowed)
	assert.False(t, *ci.SeparatedCaches)
	assert.True(t, *ci.AllowPipelineTriggerApproveDeployment)
	assert.False(t, *ci.ProtectMergeRequestPipelines)
	assert.True(t, *ci.ForwardDeploymentEnabled)
	assert.False(t, *ci.ForwardDeploymentRollbackAllowed)
	assert.Equal(t, "developer", *ci.RestrictPipelineCancellationRole)
	assert.True(t, *ci.DisplayPipelineVariables)
	assert.Equal(t, "ci/main.yml@acme/pipelines", *ci.ciConfigPath())
	assert.False(t, *ci.KeepLatestArtifact)
	assert.EqualValues(t, 2592000, *ci.ciDeletePipelinesInSeconds())
	assert.EqualValues(t, 3600, *ci.BuildTimeout)
}

func TestProjectCIPolicyDefaultsAndWithheldSettings(t *testing.T) {
	// Synthetic: GitLab sends null for the default configuration path and for
	// "keep pipelines forever"; a token below Maintainer gets neither key.
	ci := &projectCIPolicy{}
	require.NoError(t, json.Unmarshal([]byte(`{"ci_config_path": null, "ci_delete_pipelines_in_seconds": null}`), ci))
	require.NotNil(t, ci.ciConfigPath())
	assert.Equal(t, "", *ci.ciConfigPath(), "an explicit null is the default .gitlab-ci.yml")
	require.NotNil(t, ci.ciDeletePipelinesInSeconds())
	assert.EqualValues(t, 0, *ci.ciDeletePipelinesInSeconds(), "an explicit null means pipelines are never deleted")

	withheld := &projectCIPolicy{}
	require.NoError(t, json.Unmarshal([]byte(`{"id": 7}`), withheld))
	assert.Nil(t, withheld.ciConfigPath(), "a withheld setting must read null, not the default path")
	assert.Nil(t, withheld.ciDeletePipelinesInSeconds())
	assert.Nil(t, withheld.SeparatedCaches)
	assert.Nil(t, withheld.BuildTimeout)
	assert.Nil(t, withheld.RestrictUserDefinedVariables, "a withheld setting must read null, not unrestricted")

	// Synthetic: an Owner on GitLab 17.1 to 17.7 who enabled the restriction.
	restricted := &projectCIPolicy{}
	require.NoError(t, json.Unmarshal([]byte(`{"restrict_user_defined_variables": true}`), restricted))
	require.NotNil(t, restricted.RestrictUserDefinedVariables)
	assert.True(t, *restricted.RestrictUserDefinedVariables)
}

func TestProjectSettingsPolicyDecode(t *testing.T) {
	// Synthetic: attribute names from the GitLab Projects API. No target
	// showed these values.
	settings := &projectSettingsPolicy{}
	require.NoError(t, json.Unmarshal([]byte(`{
		"enforce_auth_checks_on_uploads": true,
		"only_allow_merge_if_all_status_checks_passed": false,
		"merge_trains_skip_train_allowed": true,
		"merge_train_enforcement": "enforced",
		"external_authorization_classification_label": "confidential",
		"mirror_user_id": 42,
		"mirror_overwrites_diverged_branches": false
	}`), settings))
	assert.True(t, *settings.EnforceAuthChecksOnUploads)
	assert.False(t, *settings.OnlyAllowMergeIfAllStatusChecksPassed)
	assert.True(t, *settings.MergeTrainsSkipTrainAllowed)
	assert.Equal(t, "enforced", *settings.MergeTrainEnforcement)
	assert.Equal(t, "confidential", *settings.ExternalAuthorizationClassificationLabel)
	assert.EqualValues(t, 42, *settings.MirrorUserID)
	assert.False(t, *settings.MirrorOverwritesDivergedBranches)
}

func TestGitlabProjectArgsFeatureAccessLevels(t *testing.T) {
	// Synthetic: each access level gets a different value so a swapped mapping
	// fails. No target showed these values.
	prj := &gitlab.Project{}
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": 1,
		"releases_access_level": "enabled",
		"pages_access_level": "public",
		"environments_access_level": "private",
		"package_registry_access_level": "disabled",
		"feature_flags_access_level": "enabled",
		"infrastructure_access_level": "private",
		"monitor_access_level": "disabled",
		"analytics_access_level": "public",
		"requirements_access_level": "private",
		"marked_for_deletion_on": "2026-12-01",
		"topics": ["payments", "pci"]
	}`), prj))
	args := getGitlabProjectArgs(prj)

	assert.Equal(t, "enabled", args["releasesAccessLevel"].Value)
	assert.Equal(t, "public", args["pagesAccessLevel"].Value)
	assert.Equal(t, "private", args["environmentsAccessLevel"].Value)
	assert.Equal(t, "disabled", args["packageRegistryAccessLevel"].Value)
	assert.Equal(t, "enabled", args["featureFlagsAccessLevel"].Value)
	assert.Equal(t, "private", args["infrastructureAccessLevel"].Value)
	assert.Equal(t, "disabled", args["monitorAccessLevel"].Value)
	assert.Equal(t, "public", args["analyticsAccessLevel"].Value)
	assert.Equal(t, "private", args["requirementsAccessLevel"].Value)
	assert.Equal(t, []any{"payments", "pci"}, args["topics"].Value)
	require.NotNil(t, args["markedForDeletionOn"].Value)
	assert.Equal(t, "2026-12-01", args["markedForDeletionOn"].Value.(*time.Time).Format("2006-01-02"))

	// Synthetic: a project not scheduled for deletion.
	args = getGitlabProjectArgs(&gitlab.Project{ID: 2})
	assert.Nil(t, args["markedForDeletionOn"].Value, "a project not scheduled for deletion must read null, not year 1")
}

func TestProjectCIFieldsFollowTheSharedPayload(t *testing.T) {
	newProject := func(t *testing.T, status int, body string) *mqlGitlabProject {
		t.Helper()
		runtime := newTestGroupRuntime(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "/api/v4/projects/7", r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			fmt.Fprint(w, body)
		}))
		res, err := CreateResource(runtime, "gitlab.project", map[string]*llx.RawData{"id": llx.IntData(7)})
		require.NoError(t, err)
		return res.(*mqlGitlabProject)
	}

	// Synthetic: a Maintainer token reads the CI/CD settings and a pull mirror user.
	p := newProject(t, http.StatusOK, `{"id": 7, "ci_separated_caches": false, "build_timeout": 600, "mirror_user_id": 0}`)
	caches := p.GetCiSeparatedCaches()
	require.NoError(t, caches.Error)
	assert.False(t, caches.Data)
	assert.Zero(t, caches.State&plugin.StateIsNull, "a reported false must not read null")
	assert.EqualValues(t, 600, p.GetBuildTimeout().Data)
	assert.NotZero(t, p.GetKeepLatestArtifact().State&plugin.StateIsNull, "an attribute missing from the payload reads null")
	mirrorUser := p.GetMirrorUser()
	require.NoError(t, mirrorUser.Error)
	assert.NotZero(t, mirrorUser.State&plugin.StateIsNull, "mirror_user_id 0 means no pull mirror")

	// Synthetic: a token that cannot read the project at all.
	denied := newProject(t, http.StatusForbidden, `{"message": "403 Forbidden"}`)
	timeout := denied.GetBuildTimeout()
	require.NoError(t, timeout.Error)
	assert.NotZero(t, timeout.State&plugin.StateIsNull)
	enforced := denied.GetEnforceAuthChecksOnUploads()
	require.NoError(t, enforced.Error)
	assert.NotZero(t, enforced.State&plugin.StateIsNull)
}

// newStatusProject returns a project whose every API call answers status. The
// seeded name and path keep init from reading the project itself.
func newStatusProject(t *testing.T, status int) *mqlGitlabProject {
	t.Helper()
	runtime := newTestGroupRuntime(t, statusHandler(status))
	res, err := CreateResource(runtime, "gitlab.project", map[string]*llx.RawData{"id": llx.IntData(7), "name": llx.StringData("api"), "path": llx.StringData("api")})
	require.NoError(t, err)
	return res.(*mqlGitlabProject)
}

func TestProjectGatedReadsClassifyRefusals(t *testing.T) {
	// Synthetic: GitLab answers 404 on a tier without the feature and 403 for
	// a caller below the required role; no target showed these.
	for name, read := range map[string]func(*mqlGitlabProject) (bool, error){
		"mergeMethod":           func(p *mqlGitlabProject) (bool, error) { return gatedResult(p.GetMergeMethod()) },
		"forkedFromProject":     func(p *mqlGitlabProject) (bool, error) { return gatedResult(p.GetForkedFromProject()) },
		"buildTimeout":          func(p *mqlGitlabProject) (bool, error) { return gatedResult(p.GetBuildTimeout()) },
		"integrations":          func(p *mqlGitlabProject) (bool, error) { return gatedResult(p.GetIntegrations()) },
		"protectedEnvironments": func(p *mqlGitlabProject) (bool, error) { return gatedResult(p.GetProtectedEnvironments()) },
		"jobTokenScope":         func(p *mqlGitlabProject) (bool, error) { return gatedResult(p.GetJobTokenScope()) },
		"securitySettings":      func(p *mqlGitlabProject) (bool, error) { return gatedResult(p.GetSecuritySettings()) },
		"auditEvents":           func(p *mqlGitlabProject) (bool, error) { return gatedResult(p.GetAuditEvents()) },
	} {
		t.Run(name, func(t *testing.T) {
			assertGatedRead(t, func(t *testing.T, status int) (bool, error) { return read(newStatusProject(t, status)) })
		})
	}
}

func TestGetIssueLockVersion(t *testing.T) {
	// Synthetic: GET /projects/:id/issues/:iid on GitLab 19.7+, which carries
	// lock_version; no target showed this value.
	client, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/v4/projects/12/issues/3", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id": 901, "iid": 3, "project_id": 12, "lock_version": 7}`)
	}))
	v, err := getIssueLockVersion(client, 12, 3)
	require.NoError(t, err)
	require.NotNil(t, v)
	assert.Equal(t, int64(7), *v)

	// Synthetic: GitLab before 19.7 omits lock_version, which reads as null.
	older, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id": 901, "iid": 3, "project_id": 12}`)
	}))
	v, err = getIssueLockVersion(older, 12, 3)
	require.NoError(t, err)
	assert.Nil(t, v)

	// Synthetic: a token without access to the issue is a refusal.
	denied, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"message": "403 Forbidden"}`)
	}))
	_, err = getIssueLockVersion(denied, 12, 3)
	assert.True(t, errors.Is(err, llx.ErrForbidden))
}

func TestProjectApprovalsAndPushRulesWithoutTheFeature(t *testing.T) {
	// Synthetic: GitLab answers 404 on an edition without the feature.
	for name, read := range map[string]func(*mqlGitlabProject) (bool, error){
		"approvalSettings": func(p *mqlGitlabProject) (bool, error) {
			v := p.GetApprovalSettings()
			return v.State&plugin.StateIsNull != 0, v.Error
		},
		"approvalRules": func(p *mqlGitlabProject) (bool, error) {
			v := p.GetApprovalRules()
			return v.State&plugin.StateIsNull != 0, v.Error
		},
		"pushRules": func(p *mqlGitlabProject) (bool, error) {
			v := p.GetPushRules()
			return v.State&plugin.StateIsNull != 0, v.Error
		},
	} {
		t.Run(name, func(t *testing.T) {
			assertTierMissing(t, func(t *testing.T, status int) (bool, error) { return read(newStatusProject(t, status)) })
		})
	}
}

// newAnswerProject returns a project whose every API call answers 200 and body.
func newAnswerProject(t *testing.T, body string) *mqlGitlabProject {
	t.Helper()
	runtime := newTestGroupRuntime(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, body)
	}))
	res, err := CreateResource(runtime, "gitlab.project", map[string]*llx.RawData{"id": llx.IntData(7), "name": llx.StringData("api"), "path": llx.StringData("api")})
	require.NoError(t, err)
	return res.(*mqlGitlabProject)
}

func TestProjectPushRulesNeverConfigured(t *testing.T) {
	// Synthetic: GitLab documents a 200 with a null body for a project that has
	// the feature and never configured it.
	rules := newAnswerProject(t, `null`).GetPushRules()
	require.NoError(t, rules.Error)
	require.NotNil(t, rules.Data, "no rules configured is off, not unavailable")
	assert.False(t, rules.Data.PreventSecrets.Data)
	assert.Zero(t, rules.Data.PreventSecrets.State&plugin.StateIsNull)
	assert.NotZero(t, rules.Data.Id.State&plugin.StateIsNull)
	assert.NotZero(t, rules.Data.CreatedAt.State&plugin.StateIsNull)

	rules = newAnswerProject(t, `{"id": 3, "prevent_secrets": true}`).GetPushRules()
	require.NoError(t, rules.Error)
	assert.EqualValues(t, 3, rules.Data.Id.Data)
	assert.True(t, rules.Data.PreventSecrets.Data)
}

func TestProtectedBranchCodeOwnerApproval(t *testing.T) {
	// Synthetic: Community Edition leaves the attribute out of the listing.
	branches := newAnswerProject(t, `[
		{"id": 1, "name": "main", "allow_force_push": true},
		{"id": 2, "name": "release", "code_owner_approval_required": false},
		{"id": 3, "name": "stable", "code_owner_approval_required": true}
	]`).GetProtectedBranches()
	require.NoError(t, branches.Error)
	require.Len(t, branches.Data, 3)

	unreported := branches.Data[0].(*mqlGitlabProjectProtectedBranch)
	assert.NotZero(t, unreported.CodeOwnerApproval.State&plugin.StateIsNull)
	assert.True(t, unreported.AllowForcePush.Data)
	off := branches.Data[1].(*mqlGitlabProjectProtectedBranch)
	assert.Zero(t, off.CodeOwnerApproval.State&plugin.StateIsNull)
	assert.False(t, off.CodeOwnerApproval.Data)
	assert.True(t, branches.Data[2].(*mqlGitlabProjectProtectedBranch).CodeOwnerApproval.Data)
}

func TestProtectedBranchDefaultBranch(t *testing.T) {
	// Synthetic: rule names chosen to cover the matching GitLab's RefMatcher does.
	const body = `[{"id": 1, "name": %q, "allow_force_push": true}]`
	for _, tc := range []struct {
		name          string
		rule          string
		defaultBranch string
		want          bool
	}{
		{"exact name", "main", "main", true},
		{"other name", "release", "main", false},
		{"catch-all", "*", "main", true},
		{"prefix", "ma*", "main", true},
		{"suffix", "*in", "main", true},
		{"middle", "m*n", "main", true},
		{"star matches nothing", "main*", "main", true},
		{"star crosses slashes", "release/*", "release/1/x", true},
		{"several stars", "*lea*/*", "release/1", true},
		{"backtracks to the last suffix", "*-x", "a-x-x", true},
		{"anchored at the start", "ai*", "main", false},
		{"anchored at the end", "*ai", "main", false},
		{"prefix and suffix may not overlap", "mai*ain", "main", false},
		{"case-sensitive", "MA*", "main", false},
		{"question mark is literal", "?ain", "main", false},
		{"question mark is literal beside a star", "?ai*", "main", false},
		{"dot is literal", "v.*", "v1x", false},
		{"no default branch", "*", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			project := newAnswerProject(t, fmt.Sprintf(body, tc.rule))
			project.DefaultBranch = plugin.TValue[string]{Data: tc.defaultBranch, State: plugin.StateIsSet}

			branches := project.GetProtectedBranches()
			require.NoError(t, branches.Error)
			require.Len(t, branches.Data, 1)
			assert.Equal(t, tc.want, branches.Data[0].(*mqlGitlabProjectProtectedBranch).DefaultBranch.Data)
		})
	}
}

func TestDecodeProjectSecuritySettings(t *testing.T) {
	// Synthetic: the attribute under its current name, its name before GitLab
	// 17.9, and neither.
	for _, tc := range []struct {
		name string
		body string
		want *bool
	}{
		{"on", `{"project_id": 7, "secret_push_protection_enabled": true}`, new(true)},
		{"off", `{"project_id": 7, "secret_push_protection_enabled": false}`, new(false)},
		{"old name", `{"project_id": 7, "pre_receive_secret_detection_enabled": true}`, new(true)},
		{"not reported", `{"project_id": 7}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings, got, err := decodeProjectSecuritySettings(json.RawMessage(tc.body))
			require.NoError(t, err)
			require.NotNil(t, settings)
			assert.Equal(t, tc.want, got)
		})
	}

	settings, _, err := decodeProjectSecuritySettings(json.RawMessage(`null`))
	require.NoError(t, err)
	assert.Nil(t, settings)
}

func TestDeployKeySharedByProjects(t *testing.T) {
	// Measured: GitLab CE 19.7.0, 2026-12-23. Deploy key 1 may push to project
	// 34 and only read project 35.
	runtime := newTestGroupRuntime(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `[{"id": 1, "title": "shared key", "can_push": %t}]`, r.URL.Path == "/api/v4/projects/34/deploy_keys")
	}))
	canPush := map[int64]bool{}
	for _, id := range []int64{35, 34} {
		p := &mqlGitlabProject{MqlRuntime: runtime, Id: plugin.TValue[int64]{Data: id, State: plugin.StateIsSet}}
		keys, err := p.deployKeys()
		require.NoError(t, err)
		require.Len(t, keys, 1)
		key := keys[0].(*mqlGitlabProjectDeployKey)
		assert.Equal(t, id, key.projectID)
		canPush[id] = key.CanPush.Data
	}
	assert.Equal(t, map[int64]bool{34: true, 35: false}, canPush)
}

func TestLabelsAskForCounts(t *testing.T) {
	// Measured: GitLab CE 19.7.0, 2026-12-23. The counts are only in the
	// response to with_counts=true.
	runtime := newTestGroupRuntime(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("with_counts") != "true" {
			fmt.Fprint(w, `[{"id": 1, "name": "l000"}]`)
			return
		}
		fmt.Fprint(w, `[{"id": 1, "name": "l000", "open_issues_count": 3, "open_merge_requests_count": 1}]`)
	}))
	id := plugin.TValue[int64]{Data: 34, State: plugin.StateIsSet}

	labels, err := (&mqlGitlabProject{MqlRuntime: runtime, Id: id}).labels()
	require.NoError(t, err)
	require.Len(t, labels, 1)
	assert.EqualValues(t, 3, labels[0].(*mqlGitlabProjectLabel).OpenIssuesCount.Data)
	assert.EqualValues(t, 1, labels[0].(*mqlGitlabProjectLabel).OpenMergeRequestsCount.Data)

	labels, err = (&mqlGitlabGroup{MqlRuntime: runtime, Id: id}).labels()
	require.NoError(t, err)
	require.Len(t, labels, 1)
	assert.EqualValues(t, 3, labels[0].(*mqlGitlabGroupLabel).OpenIssuesCount.Data)
}

func TestGitlabProjectArgsHardeningSettings(t *testing.T) {
	keys := map[string]string{
		"webBasedCommitSigningEnabled":        "web_based_commit_signing_enabled",
		"unwantedCharactersWarningEnabled":    "warn_about_potentially_unwanted_characters",
		"duoRemoteFlowsEnabled":               "duo_remote_flows_enabled",
		"securityPolicyPipelineAccessEnabled": "spp_repository_pipeline_access",
	}
	decode := func(t *testing.T, payload string) map[string]*llx.RawData {
		t.Helper()
		prj := &gitlab.Project{}
		require.NoError(t, json.Unmarshal([]byte(payload), prj))
		return getGitlabProjectArgs(prj)
	}

	// Synthetic: each toggle set alone, so a swapped mapping fails; no target showed this.
	for field, attribute := range keys {
		t.Run(field, func(t *testing.T) {
			args := decode(t, `{"id":1,"`+attribute+`":true}`)
			for other := range keys {
				assert.Equal(t, other == field, args[other].Value, other)
			}
		})
	}

	// Synthetic: repository format and merge train limit; no target showed this.
	t.Run("reported values", func(t *testing.T) {
		args := decode(t, `{"id":1,"repository_object_format":"sha256","max_pipelines_per_merge_train":20}`)
		assert.Equal(t, "sha256", args["repositoryObjectFormat"].Value)
		assert.Equal(t, int64(20), args["maxPipelinesPerMergeTrain"].Value)
	})

	// Synthetic: an older instance omits the limit; no target showed this.
	t.Run("omitted limit is null, not zero", func(t *testing.T) {
		assert.Nil(t, decode(t, `{"id":1}`)["maxPipelinesPerMergeTrain"].Value)
	})
}
