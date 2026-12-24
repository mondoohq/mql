// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package execruntime

import (
	"encoding/json"
	"os"
	"strings"
)

// DefaultBranchEnv names the repository's default branch on CI platforms that
// don't expose it themselves: Azure Pipelines, CircleCI and Jenkins outside a
// multibranch project. It has no effect on GitHub Actions and GitLab CI, which
// report the default branch, or outside a detected CI platform.
//
// Only the name of the branch is compared with it. A Jenkins job outside a
// multibranch project that also builds forks should not set it, because a fork's
// branch can have the same name.
const DefaultBranchEnv = "MONDOO_DEFAULT_BRANCH"

// OnDefaultBranch reports whether this run builds the repository's default
// branch, as opposed to a feature branch, a tag or a pull request. It is false
// wherever that cannot be told: outside GitHub Actions, GitLab CI, Jenkins,
// Azure Pipelines and CircleCI, and on the last three when neither the
// platform nor DefaultBranchEnv names the default branch.
func (c *RuntimeEnv) OnDefaultBranch() bool {
	switch c.Id {
	case GITLAB:
		// CI_COMMIT_BRANCH is unset in merge request pipelines and for tags.
		branch := environmentProvider.Getenv("CI_COMMIT_BRANCH")
		return branch != "" && branch == environmentProvider.Getenv("CI_DEFAULT_BRANCH")

	case GITHUB:
		// GitHub Actions has no variable for the default branch; the event
		// payload carries it.
		if environmentProvider.Getenv("GITHUB_REF_TYPE") != "branch" {
			return false
		}
		event := readGithubEvent(environmentProvider.Getenv("GITHUB_EVENT_PATH"))
		branch := environmentProvider.Getenv("GITHUB_REF_NAME")
		if branch == "" || branch != event.Repository.DefaultBranch {
			return false
		}
		name := environmentProvider.Getenv("GITHUB_EVENT_NAME")
		if name == "workflow_run" {
			// It has the default branch as its ref whatever the run that
			// started it was built from.
			return buildsGithubRef(event.WorkflowRun.Event) && event.WorkflowRun.HeadBranch == branch
		}
		return buildsGithubRef(name)

	case JENKINS:
		// Multibranch projects set CHANGE_ID for change requests and TAG_NAME
		// for tags; neither counts. BRANCH_IS_PRIMARY comes from the SCM source
		// (branch-api 2.6.4+). A freestyle job's GIT_BRANCH is remote-qualified,
		// e.g. origin/main.
		if environmentProvider.Getenv("CHANGE_ID") != "" || environmentProvider.Getenv("TAG_NAME") != "" {
			return false
		}
		if environmentProvider.Getenv("BRANCH_IS_PRIMARY") == "true" {
			return true
		}
		branch := environmentProvider.Getenv("BRANCH_NAME")
		if branch == "" {
			branch = strings.TrimPrefix(environmentProvider.Getenv("GIT_BRANCH"), "origin/")
		}
		return isConfiguredDefaultBranch(branch)

	case AZUREPIPELINE:
		// Azure Pipelines has no variable for the default branch. Pull request
		// builds check out refs/pull/..., tags refs/tags/...; only refs/heads/
		// can be a branch push.
		if environmentProvider.Getenv("BUILD_REASON") == "PullRequest" {
			return false
		}
		ref := environmentProvider.Getenv("BUILD_SOURCEBRANCH")
		if !strings.HasPrefix(ref, "refs/heads/") {
			return false
		}
		return isConfiguredDefaultBranch(strings.TrimPrefix(ref, "refs/heads/"))

	case CIRCLE:
		// The default branch is only a pipeline value
		// (pipeline.git.branch.is_default), not an environment variable. Pull
		// requests from forks build as pull/<n> and never match.
		if environmentProvider.Getenv("CIRCLE_TAG") != "" {
			return false
		}
		return isConfiguredDefaultBranch(environmentProvider.Getenv("CIRCLE_BRANCH"))
	}
	return false
}

// isConfiguredDefaultBranch reports whether branch is the one DefaultBranchEnv
// names, written either as a name or as refs/heads/<name>.
func isConfiguredDefaultBranch(branch string) bool {
	want := strings.TrimPrefix(strings.TrimSpace(environmentProvider.Getenv(DefaultBranchEnv)), "refs/heads/")
	return want != "" && branch == want
}

// buildsGithubRef reports whether a GitHub Actions event builds the branch the
// run names as its ref. Other events either build a merge ref (pull_request) or
// have the default branch as their ref while the workflow commonly checks out a
// pull request (pull_request_target, issue_comment, repository_dispatch).
func buildsGithubRef(event string) bool {
	switch event {
	case "push", "schedule", "workflow_dispatch":
		return true
	}
	return false
}

// githubEvent holds the fields of the event payload that OnDefaultBranch reads.
type githubEvent struct {
	Repository struct {
		DefaultBranch string `json:"default_branch"`
	} `json:"repository"`
	WorkflowRun struct {
		Event      string `json:"event"`
		HeadBranch string `json:"head_branch"`
	} `json:"workflow_run"`
}

// readGithubEvent reads the event payload. It is empty when it cannot be read.
func readGithubEvent(eventPath string) githubEvent {
	if eventPath == "" {
		return githubEvent{}
	}
	data, err := os.ReadFile(eventPath)
	if err != nil {
		return githubEvent{}
	}
	var event githubEvent
	if err := json.Unmarshal(data, &event); err != nil {
		return githubEvent{}
	}
	return event
}
