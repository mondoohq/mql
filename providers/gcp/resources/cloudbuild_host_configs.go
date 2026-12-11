// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"strings"

	cloudbuild "cloud.google.com/go/cloudbuild/apiv1/v2"
	"cloud.google.com/go/cloudbuild/apiv1/v2/cloudbuildpb"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/gcp/connection"
	"go.mondoo.com/mql/types"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
)

func (g *mqlGcpProjectCloudBuildService) githubEnterpriseConfigs() ([]any, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(cloudbuild.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	client, err := cloudbuild.NewClient(ctx, option.WithCredentials(creds), connection.GRPCClientTraceOption())
	if err != nil {
		return nil, err
	}
	defer client.Close()

	locations, err := g.cloudBuildLocations(ctx)
	if err != nil {
		return nil, err
	}
	// ListGitHubEnterpriseConfigs returns every config of the location in one
	// response; it has no pagination.
	configs, err := listCloudBuildPerLocation(ctx, locations, func(ctx context.Context, location string) ([]*cloudbuildpb.GitHubEnterpriseConfig, error) {
		resp, err := client.ListGitHubEnterpriseConfigs(ctx, &cloudbuildpb.ListGithubEnterpriseConfigsRequest{
			Parent: fmt.Sprintf("projects/%s/locations/%s", projectId, location),
		})
		if err != nil {
			return nil, err
		}
		return resp.GetConfigs(), nil
	})
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(configs))
	for _, c := range configs {
		r, err := CreateResource(g.MqlRuntime, "gcp.project.cloudBuildService.githubEnterpriseConfig", map[string]*llx.RawData{
			"__id":        llx.StringData(c.GetName()),
			"projectId":   llx.StringData(projectId),
			"name":        llx.StringData(c.GetName()),
			"location":    llx.StringData(cloudBuildConfigLocation(c.GetName())),
			"displayName": llx.StringData(c.GetDisplayName()),
			"hostUrl":     llx.StringData(c.GetHostUrl()),
			"appId":       llx.IntData(c.GetAppId()),
			"createTime":  llx.TimeDataPtr(timestampAsTimePtr(c.GetCreateTime())),
			"hasSslCa":    llx.BoolData(strings.TrimSpace(c.GetSslCa()) != ""),
		})
		if err != nil {
			return nil, err
		}
		cfg := r.(*mqlGcpProjectCloudBuildServiceGithubEnterpriseConfig)
		cfg.cachePeeredNetwork = c.GetPeeredNetwork()
		s := c.GetSecrets()
		// The *Name fields beside these are deprecated in favor of the
		// version names.
		cfg.cachePrivateKeySecret = s.GetPrivateKeyVersionName()
		cfg.cacheWebhookSecret = s.GetWebhookSecretVersionName()
		cfg.cacheOauthSecret = s.GetOauthSecretVersionName()
		cfg.cacheOauthClientIdSecret = s.GetOauthClientIdVersionName()
		res = append(res, cfg)
	}
	return res, nil
}

type mqlGcpProjectCloudBuildServiceGithubEnterpriseConfigInternal struct {
	cachePeeredNetwork       string
	cachePrivateKeySecret    string
	cacheWebhookSecret       string
	cacheOauthSecret         string
	cacheOauthClientIdSecret string
}

func (g *mqlGcpProjectCloudBuildServiceGithubEnterpriseConfig) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectCloudBuildServiceGithubEnterpriseConfig) peeredNetwork() (*mqlGcpProjectComputeServiceNetwork, error) {
	return cloudBuildPeeredNetwork(g.MqlRuntime, &g.PeeredNetwork, g.cachePeeredNetwork)
}

func (g *mqlGcpProjectCloudBuildServiceGithubEnterpriseConfig) privateKeySecret() (*mqlGcpProjectSecretmanagerServiceSecret, error) {
	return cloudBuildSecret(g.MqlRuntime, &g.PrivateKeySecret, g.cachePrivateKeySecret, g.ProjectId.Data)
}

func (g *mqlGcpProjectCloudBuildServiceGithubEnterpriseConfig) webhookSecret() (*mqlGcpProjectSecretmanagerServiceSecret, error) {
	return cloudBuildSecret(g.MqlRuntime, &g.WebhookSecret, g.cacheWebhookSecret, g.ProjectId.Data)
}

func (g *mqlGcpProjectCloudBuildServiceGithubEnterpriseConfig) oauthSecret() (*mqlGcpProjectSecretmanagerServiceSecret, error) {
	return cloudBuildSecret(g.MqlRuntime, &g.OauthSecret, g.cacheOauthSecret, g.ProjectId.Data)
}

func (g *mqlGcpProjectCloudBuildServiceGithubEnterpriseConfig) oauthClientIdSecret() (*mqlGcpProjectSecretmanagerServiceSecret, error) {
	return cloudBuildSecret(g.MqlRuntime, &g.OauthClientIdSecret, g.cacheOauthClientIdSecret, g.ProjectId.Data)
}

func (g *mqlGcpProjectCloudBuildService) bitbucketServerConfigs() ([]any, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(cloudbuild.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	client, err := cloudbuild.NewClient(ctx, option.WithCredentials(creds), connection.GRPCClientTraceOption())
	if err != nil {
		return nil, err
	}
	defer client.Close()

	locations, err := g.cloudBuildLocations(ctx)
	if err != nil {
		return nil, err
	}
	configs, err := listCloudBuildPerLocation(ctx, locations, func(ctx context.Context, location string) ([]*cloudbuildpb.BitbucketServerConfig, error) {
		var out []*cloudbuildpb.BitbucketServerConfig
		it := client.ListBitbucketServerConfigs(ctx, &cloudbuildpb.ListBitbucketServerConfigsRequest{
			Parent:   fmt.Sprintf("projects/%s/locations/%s", projectId, location),
			PageSize: 1000,
		})
		for {
			c, err := it.Next()
			if err == iterator.Done {
				return out, nil
			}
			if err != nil {
				return nil, err
			}
			out = append(out, c)
		}
	})
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(configs))
	for _, c := range configs {
		r, err := CreateResource(g.MqlRuntime, "gcp.project.cloudBuildService.bitbucketServerConfig", map[string]*llx.RawData{
			"__id":                  llx.StringData(c.GetName()),
			"projectId":             llx.StringData(projectId),
			"name":                  llx.StringData(c.GetName()),
			"location":              llx.StringData(cloudBuildConfigLocation(c.GetName())),
			"hostUri":               llx.StringData(c.GetHostUri()),
			"username":              llx.StringData(c.GetUsername()),
			"createTime":            llx.TimeDataPtr(timestampAsTimePtr(c.GetCreateTime())),
			"peeredNetworkIpRange":  llx.StringData(c.GetPeeredNetworkIpRange()),
			"hasSslCa":              llx.BoolData(strings.TrimSpace(c.GetSslCa()) != ""),
			"connectedRepositories": llx.ArrayData(bitbucketConnectedRepositories(c.GetConnectedRepositories()), types.String),
		})
		if err != nil {
			return nil, err
		}
		cfg := r.(*mqlGcpProjectCloudBuildServiceBitbucketServerConfig)
		cfg.cachePeeredNetwork = c.GetPeeredNetwork()
		s := c.GetSecrets()
		cfg.cacheAdminAccessTokenSecret = s.GetAdminAccessTokenVersionName()
		cfg.cacheReadAccessTokenSecret = s.GetReadAccessTokenVersionName()
		cfg.cacheWebhookSecret = s.GetWebhookSecretVersionName()
		res = append(res, cfg)
	}
	return res, nil
}

type mqlGcpProjectCloudBuildServiceBitbucketServerConfigInternal struct {
	cachePeeredNetwork          string
	cacheAdminAccessTokenSecret string
	cacheReadAccessTokenSecret  string
	cacheWebhookSecret          string
}

func (g *mqlGcpProjectCloudBuildServiceBitbucketServerConfig) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectCloudBuildServiceBitbucketServerConfig) peeredNetwork() (*mqlGcpProjectComputeServiceNetwork, error) {
	return cloudBuildPeeredNetwork(g.MqlRuntime, &g.PeeredNetwork, g.cachePeeredNetwork)
}

func (g *mqlGcpProjectCloudBuildServiceBitbucketServerConfig) adminAccessTokenSecret() (*mqlGcpProjectSecretmanagerServiceSecret, error) {
	return cloudBuildSecret(g.MqlRuntime, &g.AdminAccessTokenSecret, g.cacheAdminAccessTokenSecret, g.ProjectId.Data)
}

func (g *mqlGcpProjectCloudBuildServiceBitbucketServerConfig) readAccessTokenSecret() (*mqlGcpProjectSecretmanagerServiceSecret, error) {
	return cloudBuildSecret(g.MqlRuntime, &g.ReadAccessTokenSecret, g.cacheReadAccessTokenSecret, g.ProjectId.Data)
}

func (g *mqlGcpProjectCloudBuildServiceBitbucketServerConfig) webhookSecret() (*mqlGcpProjectSecretmanagerServiceSecret, error) {
	return cloudBuildSecret(g.MqlRuntime, &g.WebhookSecret, g.cacheWebhookSecret, g.ProjectId.Data)
}

// enterpriseConfig resolves the GitHub Enterprise host connection a trigger's
// GitHub installation names, against the connections listed for the project.
func (g *mqlGcpProjectCloudBuildServiceTriggerGithubEventsConfig) enterpriseConfig() (*mqlGcpProjectCloudBuildServiceGithubEnterpriseConfig, error) {
	res, err := findCloudBuildHostConfig(g.MqlRuntime, g.cacheEnterpriseConfigName, g.cacheProjectId, "githubEnterpriseConfigs",
		(*mqlGcpProjectCloudBuildService).GetGithubEnterpriseConfigs,
		func(r any) string { return r.(*mqlGcpProjectCloudBuildServiceGithubEnterpriseConfig).Name.Data })
	if err != nil {
		return nil, err
	}
	if res == nil {
		g.EnterpriseConfig.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return res.(*mqlGcpProjectCloudBuildServiceGithubEnterpriseConfig), nil
}

// bitbucketServerConfig resolves the Bitbucket Server host connection a
// trigger names, against the connections listed for the project.
func (g *mqlGcpProjectCloudBuildServiceTriggerBitbucketServerEventsConfig) bitbucketServerConfig() (*mqlGcpProjectCloudBuildServiceBitbucketServerConfig, error) {
	res, err := findCloudBuildHostConfig(g.MqlRuntime, g.cacheConfigName, g.cacheProjectId, "bitbucketServerConfigs",
		(*mqlGcpProjectCloudBuildService).GetBitbucketServerConfigs,
		func(r any) string { return r.(*mqlGcpProjectCloudBuildServiceBitbucketServerConfig).Name.Data })
	if err != nil {
		return nil, err
	}
	if res == nil {
		g.BitbucketServerConfig.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return res.(*mqlGcpProjectCloudBuildServiceBitbucketServerConfig), nil
}

// findCloudBuildHostConfig resolves a host connection name of the given kind
// (githubEnterpriseConfigs, bitbucketServerConfigs) against the connections
// list returns for the project the name points at. It returns nil when the
// name is empty, malformed, names another project by number, or matches no
// listed connection.
func findCloudBuildHostConfig(runtime *plugin.Runtime, want, projectId, kind string, list func(*mqlGcpProjectCloudBuildService) *plugin.TValue[[]any], nameOf func(any) string) (any, error) {
	if want == "" || projectId == "" {
		return nil, nil
	}
	projectNumber := projectNumberOf(runtime, projectId)
	project := projectOfResourceName(normalizeCloudBuildConfigName(want), kind, projectId, projectNumber)
	if project == "" {
		return nil, nil
	}
	obj, err := CreateResource(runtime, "gcp.project.cloudBuildService", map[string]*llx.RawData{
		"projectId": llx.StringData(project),
	})
	if err != nil {
		return nil, err
	}
	configs := list(obj.(*mqlGcpProjectCloudBuildService))
	if configs.Error != nil {
		return nil, configs.Error
	}
	for _, c := range configs.Data {
		if sameCloudBuildConfigName(nameOf(c), want, projectId, projectNumber) {
			return c, nil
		}
	}
	return nil, nil
}

// normalizeCloudBuildConfigName rewrites the location-less form of a Cloud
// Build host connection name, projects/{project}/{kind}/{id}, to the global
// location form projects/{project}/locations/global/{kind}/{id}. Any other
// name is returned unchanged.
func normalizeCloudBuildConfigName(name string) string {
	parts := strings.Split(name, "/")
	if len(parts) == 4 && parts[0] == "projects" && parts[1] != "" && parts[2] != "locations" && parts[3] != "" {
		return strings.Join([]string{"projects", parts[1], "locations", "global", parts[2], parts[3]}, "/")
	}
	return name
}

// sameCloudBuildConfigName compares two host connection names, treating the
// location-less form as the global location and the scanned project's number
// as its ID.
func sameCloudBuildConfigName(a, b, projectId string, projectNumber func() string) bool {
	return sameLocationScopedName(normalizeCloudBuildConfigName(a), normalizeCloudBuildConfigName(b), projectId, projectNumber)
}

// cloudBuildConfigLocation returns the location segment of a host connection
// name, "global" for the location-less form, and "" for a malformed name.
func cloudBuildConfigLocation(name string) string {
	parts := strings.Split(normalizeCloudBuildConfigName(name), "/")
	if len(parts) == 6 && parts[0] == "projects" && parts[2] == "locations" {
		return parts[3]
	}
	return ""
}

// bitbucketConnectedRepositories formats connected repositories as
// PROJECT_KEY/repo-slug, skipping entries without both parts.
func bitbucketConnectedRepositories(repos []*cloudbuildpb.BitbucketServerRepositoryId) []any {
	res := []any{}
	for _, r := range repos {
		if r.GetProjectKey() == "" || r.GetRepoSlug() == "" {
			continue
		}
		res = append(res, r.GetProjectKey()+"/"+r.GetRepoSlug())
	}
	return res
}

// cloudBuildSecret resolves the Secret Manager secret behind a secret version
// name, marking the field null when none is set or the secret is in another
// project than the scanned one.
func cloudBuildSecret(runtime *plugin.Runtime, field *plugin.TValue[*mqlGcpProjectSecretmanagerServiceSecret], versionName, projectId string) (*mqlGcpProjectSecretmanagerServiceSecret, error) {
	ref := parseSecretVersionName(versionName)
	if ref.secret == "" || !cesProjectIsScanned(runtime, ref.project, projectId) {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	args := map[string]*llx.RawData{
		"name":      llx.StringData(ref.secret),
		"projectId": llx.StringData(projectId),
	}
	if ref.location != "" && ref.location != "global" {
		args["location"] = llx.StringData(ref.location)
	}
	res, err := NewResource(runtime, "gcp.project.secretmanagerService.secret", args)
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectSecretmanagerServiceSecret), nil
}

// cloudBuildPeeredNetwork resolves a peered network name
// (projects/{project}/global/networks/{network}), marking the field null when
// none is set.
func cloudBuildPeeredNetwork(runtime *plugin.Runtime, field *plugin.TValue[*mqlGcpProjectComputeServiceNetwork], name string) (*mqlGcpProjectComputeServiceNetwork, error) {
	n, err := getNetworkByUrl(name, runtime)
	if err != nil {
		return nil, err
	}
	if n == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return n, nil
}
