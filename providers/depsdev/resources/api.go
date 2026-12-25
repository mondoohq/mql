// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"go.mondoo.com/mql/llx"
)

// errNotGitHubProject marks a project identifier that is not a github.com
// repository (e.g. a GitLab or Bitbucket source). Callers use it to tell a
// genuinely-unsupported project apart from a real GitHub API failure.
var errNotGitHubProject = errors.New("not a GitHub repository")

const depsDevBaseURL = "https://api.deps.dev/v3"
const githubAPIBaseURL = "https://api.github.com"

// API response structs for deps.dev v3

type depsDevPackageResponse struct {
	PackageKey struct {
		System string `json:"system"`
		Name   string `json:"name"`
	} `json:"packageKey"`
	Versions []depsDevVersionSummary `json:"versions"`
}

type depsDevVersionSummary struct {
	VersionKey struct {
		System  string `json:"system"`
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"versionKey"`
	IsDefault   bool      `json:"isDefault"`
	PublishedAt time.Time `json:"publishedAt"`
}

type depsDevVersionResponse struct {
	VersionKey struct {
		System  string `json:"system"`
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"versionKey"`
	IsDefault   bool      `json:"isDefault"`
	PublishedAt time.Time `json:"publishedAt"`
	Licenses    []string  `json:"licenses"`
	Links       []struct {
		Label string `json:"label"`
		URL   string `json:"url"`
	} `json:"links"`
	Registries      []string `json:"registries"`
	SlsaProvenances []struct {
		SourceRepository string `json:"sourceRepository"`
		Commit           string `json:"commit"`
		URL              string `json:"url"`
		Verified         bool   `json:"verified"`
	} `json:"slsaProvenances"`
	RelatedProjects []struct {
		ProjectKey struct {
			ID string `json:"id"`
		} `json:"projectKey"`
		RelationType       string `json:"relationType"`
		RelationProvenance string `json:"relationProvenance"`
	} `json:"relatedProjects"`
}

type depsDevProjectResponse struct {
	ProjectKey struct {
		ID string `json:"id"`
	} `json:"projectKey"`
	OpenIssuesCount int                       `json:"openIssuesCount"`
	StarsCount      int                       `json:"starsCount"`
	ForksCount      int                       `json:"forksCount"`
	License         string                    `json:"license"`
	Description     string                    `json:"description"`
	Homepage        string                    `json:"homepage"`
	Scorecard       *depsDevScorecardResponse `json:"scorecard"`
}

type depsDevScorecardResponse struct {
	Date         time.Time               `json:"date"`
	OverallScore float64                 `json:"overallScore"`
	Checks       []depsDevScorecardCheck `json:"checks"`
}

type depsDevScorecardCheck struct {
	Name          string `json:"name"`
	Score         int    `json:"score"`
	Reason        string `json:"reason"`
	Documentation struct {
		ShortDescription string `json:"shortDescription"`
		URL              string `json:"url"`
	} `json:"documentation"`
}

// statusError classifies a response other than 200 by its status.
func statusError(resp *http.Response, err error) error {
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return llx.NotFound(err)
	case resp.StatusCode == http.StatusTooManyRequests,
		// GitHub answers 403 to a client that used up its rate limit.
		resp.StatusCode == http.StatusForbidden && resp.Header.Get("X-RateLimit-Remaining") == "0":
		return llx.TooManyRequests(err)
	case resp.StatusCode >= http.StatusInternalServerError:
		return llx.Unavailable(err)
	}
	return err
}

// fetchPackage retrieves package info (all versions) from deps.dev.
// GET /v3/systems/go/packages/{package}
func fetchPackage(client *http.Client, modulePath string) (*depsDevPackageResponse, error) {
	u := fmt.Sprintf("%s/systems/go/packages/%s", depsDevBaseURL, url.PathEscape(modulePath))

	resp, err := client.Get(u)
	if err != nil {
		return nil, fmt.Errorf("deps.dev API request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, statusError(resp, fmt.Errorf("deps.dev API returned %d for package %s: %s", resp.StatusCode, modulePath, string(body)))
	}

	var result depsDevPackageResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode deps.dev response: %w", err)
	}

	return &result, nil
}

// fetchVersion retrieves a specific version's details (licenses, related projects).
// GET /v3/systems/go/packages/{package}/versions/{version}
func fetchVersion(client *http.Client, modulePath, version string) (*depsDevVersionResponse, error) {
	u := fmt.Sprintf("%s/systems/go/packages/%s/versions/%s",
		depsDevBaseURL, url.PathEscape(modulePath), url.PathEscape(version))

	resp, err := client.Get(u)
	if err != nil {
		return nil, fmt.Errorf("deps.dev API request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, statusError(resp, fmt.Errorf("deps.dev API returned %d for version %s@%s: %s", resp.StatusCode, modulePath, version, string(body)))
	}

	var result depsDevVersionResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode deps.dev response: %w", err)
	}

	return &result, nil
}

// fetchProject retrieves project info (stars, forks, scorecard) from deps.dev.
// GET /v3/projects/{project}
func fetchProject(client *http.Client, projectID string) (*depsDevProjectResponse, error) {
	u := fmt.Sprintf("%s/projects/%s", depsDevBaseURL, url.PathEscape(projectID))

	resp, err := client.Get(u)
	if err != nil {
		return nil, fmt.Errorf("deps.dev API request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, statusError(resp, fmt.Errorf("deps.dev API returned %d for project %s: %s", resp.StatusCode, projectID, string(body)))
	}

	var result depsDevProjectResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode deps.dev response: %w", err)
	}

	return &result, nil
}

type githubRepoResponse struct {
	Archived bool `json:"archived"`
}

// githubOwnerRepo extracts "owner/repo" from a deps.dev project identifier in
// the format "github.com/owner/repo" or "github.com/owner/repo/subpath". It
// returns errNotGitHubProject (wrapped) when the identifier is not a github.com
// repository.
func githubOwnerRepo(projectID string) (string, error) {
	parts := strings.Split(projectID, "/")
	if len(parts) < 3 || parts[0] != "github.com" {
		return "", fmt.Errorf("%w: %s", errNotGitHubProject, projectID)
	}
	return parts[1] + "/" + parts[2], nil
}

// fetchGitHubRepo retrieves repository info from the GitHub API.
// The projectID is expected to be in the format "github.com/owner/repo" or
// "github.com/owner/repo/subpath" (only owner/repo is used).
func fetchGitHubRepo(client *http.Client, projectID string) (*githubRepoResponse, error) {
	ownerRepo, err := githubOwnerRepo(projectID)
	if err != nil {
		return nil, err
	}

	u := fmt.Sprintf("%s/repos/%s", githubAPIBaseURL, ownerRepo)
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create GitHub API request: %w", err)
	}

	// Use GITHUB_TOKEN for authentication if available to avoid rate limiting
	if token := os.Getenv("GITHUB_TOKEN"); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GitHub API request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, statusError(resp, fmt.Errorf("GitHub API returned %d for %s: %s", resp.StatusCode, ownerRepo, string(body)))
	}

	var result githubRepoResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode GitHub API response: %w", err)
	}

	return &result, nil
}
