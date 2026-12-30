// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/google/go-github/v94/github"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/github/connection"
	"go.mondoo.com/mql/types"
)

func (g *mqlGithubOrganizationCopilot) id() (string, error) {
	return g.__id, nil
}

func (g *mqlGithubOrganizationCopilotSeat) id() (string, error) {
	return g.__id, nil
}

func initGithubOrganizationCopilot(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if _, ok := args["__id"]; ok {
		return args, nil, nil
	}
	org, err := NewResource(runtime, "github.organization", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	copilot := org.(*mqlGithubOrganization).GetCopilot()
	if copilot.Error != nil {
		return nil, nil, copilot.Error
	}
	if copilot.Data == nil {
		return nil, nil, errors.New("Copilot configuration is not available for this organization (requires Copilot admin access)")
	}
	return args, copilot.Data, nil
}

func (g *mqlGithubOrganization) copilot() (*mqlGithubOrganizationCopilot, error) {
	conn := g.MqlRuntime.Connection.(*connection.GithubConnection)
	if g.Login.Error != nil {
		return nil, g.Login.Error
	}
	orgLogin := g.Login.Data

	details, err := getCopilotOrgBilling(conn.Context(), conn.Client(), orgLogin)
	if err != nil {
		switch githubResponseStatus(err) {
		case 404, 403, 401:
			log.Debug().Err(err).Msg("Copilot configuration not accessible")
			g.Copilot.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}
	if details == nil {
		g.Copilot.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	args := copilotArgs(orgLogin, details)
	res, err := CreateResource(g.MqlRuntime, "github.organization.copilot", args)
	if err != nil {
		return nil, err
	}
	return res.(*mqlGithubOrganizationCopilot), nil
}

// copilotOrgBilling is the response of GET /orgs/{org}/copilot/billing.
// go-github's CopilotOrganizationDetails still decodes copilot_chat, which the
// API no longer returns, and lacks ide_chat, platform_chat, cli and plan_type.
type copilotOrgBilling struct {
	SeatBreakdown         *github.CopilotSeatBreakdown `json:"seat_breakdown"`
	PublicCodeSuggestions string                       `json:"public_code_suggestions"`
	SeatManagementSetting string                       `json:"seat_management_setting"`
	IdeChat               *string                      `json:"ide_chat"`
	PlatformChat          *string                      `json:"platform_chat"`
	Cli                   *string                      `json:"cli"`
	PlanType              *string                      `json:"plan_type"`
	CopilotChat           *string                      `json:"copilot_chat"`
}

func getCopilotOrgBilling(ctx context.Context, client *github.Client, orgLogin string) (*copilotOrgBilling, error) {
	var details *copilotOrgBilling
	if _, err := doRawJSON(ctx, client, "orgs/"+url.PathEscape(orgLogin)+"/copilot/billing", &details); err != nil {
		return nil, err
	}
	return details, nil
}

func copilotArgs(orgLogin string, details *copilotOrgBilling) map[string]*llx.RawData {
	// copilotChat is deprecated in favor of ideChat. Older API versions sent
	// copilot_chat for the same IDE chat policy, so prefer it when present.
	copilotChat := details.CopilotChat
	if copilotChat == nil {
		copilotChat = details.IdeChat
	}

	args := map[string]*llx.RawData{
		"__id":                  llx.StringData("github.organization.copilot/" + orgLogin),
		"seatManagementSetting": llx.StringData(details.SeatManagementSetting),
		"publicCodeSuggestions": llx.StringData(details.PublicCodeSuggestions),
		"copilotChat":           llx.StringDataPtr(copilotChat),
		"ideChat":               llx.StringDataPtr(details.IdeChat),
		"platformChat":          llx.StringDataPtr(details.PlatformChat),
		"cli":                   llx.StringDataPtr(details.Cli),
		"planType":              llx.StringDataPtr(details.PlanType),
	}
	if b := details.SeatBreakdown; b != nil {
		args["seatsTotal"] = llx.IntData(int64(b.Total))
		args["seatsAddedThisCycle"] = llx.IntData(int64(b.AddedThisCycle))
		args["seatsPendingCancellation"] = llx.IntData(int64(b.PendingCancellation))
		args["seatsPendingInvitation"] = llx.IntData(int64(b.PendingInvitation))
		args["seatsActiveThisCycle"] = llx.IntData(int64(b.ActiveThisCycle))
		args["seatsInactiveThisCycle"] = llx.IntData(int64(b.InactiveThisCycle))
	} else {
		args["seatsTotal"] = llx.IntData(0)
		args["seatsAddedThisCycle"] = llx.IntData(0)
		args["seatsPendingCancellation"] = llx.IntData(0)
		args["seatsPendingInvitation"] = llx.IntData(0)
		args["seatsActiveThisCycle"] = llx.IntData(0)
		args["seatsInactiveThisCycle"] = llx.IntData(0)
	}
	return args
}

func (g *mqlGithubOrganizationCopilot) contentExclusion() (any, error) {
	conn := g.MqlRuntime.Connection.(*connection.GithubConnection)
	orgLogin, err := copilotOrgLogin(g)
	if err != nil {
		return nil, err
	}

	details, _, err := conn.Client().Copilot.GetOrganizationContentExclusionDetails(conn.Context(), orgLogin)
	if err != nil {
		switch githubResponseStatus(err) {
		case 404, 403, 401:
			log.Debug().Err(err).Msg("Copilot content exclusion not accessible")
			g.ContentExclusion.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}

	out := map[string]any{}
	for k, v := range details {
		patterns := make([]any, 0, len(v))
		for _, p := range v {
			patterns = append(patterns, p)
		}
		out[k] = patterns
	}
	return out, nil
}

func (g *mqlGithubOrganizationCopilot) seats() ([]any, error) {
	conn := g.MqlRuntime.Connection.(*connection.GithubConnection)
	orgLogin, err := copilotOrgLogin(g)
	if err != nil {
		return nil, err
	}

	listOpts := &github.ListOptions{PerPage: paginationPerPage}
	var allSeats []*github.CopilotSeatDetails
	for {
		page, resp, err := conn.Client().Copilot.ListCopilotSeats(conn.Context(), orgLogin, listOpts)
		if err != nil {
			switch githubResponseStatus(err) {
			case 404, 403, 401:
				log.Debug().Err(err).Msg("Copilot seats not accessible")
				return []any{}, nil
			}
			return nil, err
		}
		if page != nil {
			allSeats = append(allSeats, page.Seats...)
		}
		if resp == nil || resp.NextPage == 0 {
			break
		}
		listOpts.Page = resp.NextPage
	}

	res := make([]any, 0, len(allSeats))
	for _, seat := range allSeats {
		if seat == nil {
			continue
		}
		mqlSeat, err := newMqlCopilotSeat(g.MqlRuntime, orgLogin, seat)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlSeat)
	}
	return res, nil
}

func copilotOrgLogin(g *mqlGithubOrganizationCopilot) (string, error) {
	// __id format: github.organization.copilot/<orgLogin>
	if after, ok := strings.CutPrefix(g.__id, "github.organization.copilot/"); ok && after != "" {
		return after, nil
	}
	return "", errors.New("github.organization.copilot has invalid id")
}

func newMqlCopilotSeat(runtime *plugin.Runtime, orgLogin string, seat *github.CopilotSeatDetails) (plugin.Resource, error) {
	assigneeLogin := ""
	assigneeType := ""
	assigningTeamName := ""
	var userRes *mqlGithubUser

	if user, ok := seat.GetUser(); ok && user != nil {
		assigneeType = "User"
		assigneeLogin = user.GetLogin()
		ur, err := CreateResource(runtime, "github.user", map[string]*llx.RawData{
			"id":    llx.IntData(user.GetID()),
			"login": llx.StringData(user.GetLogin()),
		})
		if err != nil {
			return nil, err
		}
		userRes = ur.(*mqlGithubUser)
	} else if team, ok := seat.GetTeam(); ok && team != nil {
		assigneeType = "Team"
		assigneeLogin = team.GetSlug()
	} else if o, ok := seat.GetOrganization(); ok && o != nil {
		assigneeType = "Organization"
		assigneeLogin = o.GetLogin()
	}
	if at := seat.AssigningTeam; at != nil {
		assigningTeamName = at.GetSlug()
	}

	pending := ""
	if seat.PendingCancellationDate != nil {
		pending = *seat.PendingCancellationDate
	}

	args := map[string]*llx.RawData{
		"__id":                    llx.StringData("github.organization.copilot.seat/" + orgLogin + "/" + assigneeType + "/" + assigneeLogin),
		"assigneeLogin":           llx.StringData(assigneeLogin),
		"assigneeType":            llx.StringData(assigneeType),
		"assigningTeamName":       llx.StringData(assigningTeamName),
		"pendingCancellationDate": llx.StringData(pending),
		"lastActivityAt":          llx.TimeDataPtr(githubTimestamp(seat.LastActivityAt)),
		"lastActivityEditor":      llx.StringDataPtr(seat.LastActivityEditor),
		"createdAt":               llx.TimeDataPtr(githubTimestamp(seat.CreatedAt)),
		"updatedAt":               llx.TimeDataPtr(githubTimestamp(seat.UpdatedAt)),
		"planType":                llx.StringDataPtr(seat.PlanType),
	}
	if userRes != nil {
		args["user"] = llx.ResourceData(userRes, "github.user")
	} else {
		// Team/Org-level seats have no user; NilData sets StateIsSet|StateIsNull
		// on the field so `.user` reads as null rather than panicking.
		args["user"] = llx.NilData
	}
	return CreateResource(runtime, "github.organization.copilot.seat", args)
}

// copilotSpace is one entry of GET /orgs/{org}/copilot-spaces. go-github's
// CopilotSpace also decodes general_instructions and the text of attached
// resources, which must never reach a scan.
type copilotSpace struct {
	ID          int64             `json:"id"`
	Number      int64             `json:"number"`
	Name        string            `json:"name"`
	Description *string           `json:"description"`
	BaseRole    *string           `json:"base_role"`
	Creator     *github.User      `json:"creator"`
	CreatedAt   *github.Timestamp `json:"created_at"`
	UpdatedAt   *github.Timestamp `json:"updated_at"`
}

func getCopilotSpaces(ctx context.Context, client *github.Client, orgLogin string) ([]*copilotSpace, error) {
	return collectCursorPages(func(after string) ([]*copilotSpace, *github.Response, error) {
		query := url.Values{"per_page": {strconv.Itoa(paginationPerPage)}}
		if after != "" {
			query.Set("after", after)
		}
		var page struct {
			Spaces []*copilotSpace `json:"spaces"`
		}
		resp, err := doRawJSON(ctx, client, "orgs/"+url.PathEscape(orgLogin)+"/copilot-spaces?"+query.Encode(), &page)
		return page.Spaces, resp, err
	})
}

type mqlGithubOrganizationCopilotSpaceInternal struct {
	cacheCreator  *github.User
	cacheOrgLogin string
}

func copilotSpaceArgs(orgLogin string, space *copilotSpace) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":        llx.StringData("github.organization.copilotSpace/" + orgLogin + "/" + strconv.FormatInt(space.Number, 10)),
		"id":          llx.IntData(space.ID),
		"number":      llx.IntData(space.Number),
		"name":        llx.StringData(space.Name),
		"description": llx.StringDataPtr(space.Description),
		"baseRole":    llx.StringDataPtr(space.BaseRole),
		"createdAt":   llx.TimeDataPtr(githubTimestamp(space.CreatedAt)),
		"updatedAt":   llx.TimeDataPtr(githubTimestamp(space.UpdatedAt)),
	}
}

func (g *mqlGithubOrganization) copilotSpaces() ([]any, error) {
	conn := g.MqlRuntime.Connection.(*connection.GithubConnection)
	if g.Login.Error != nil {
		return nil, g.Login.Error
	}
	orgLogin := g.Login.Data

	spaces, err := getCopilotSpaces(conn.Context(), conn.Client(), orgLogin)
	if err != nil {
		if githubForbidden(err) {
			return nil, llx.Forbidden(err)
		}
		if githubNotAvailable(err) {
			log.Debug().Err(err).Str("org", orgLogin).Msg("Copilot Spaces are not available")
			g.CopilotSpaces.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}

	res := make([]any, 0, len(spaces))
	for _, space := range spaces {
		if space == nil {
			continue
		}
		r, err := CreateResource(g.MqlRuntime, "github.organization.copilotSpace", copilotSpaceArgs(orgLogin, space))
		if err != nil {
			return nil, err
		}
		mqlSpace := r.(*mqlGithubOrganizationCopilotSpace)
		mqlSpace.cacheCreator = space.Creator
		mqlSpace.cacheOrgLogin = orgLogin
		res = append(res, r)
	}
	return res, nil
}

func (g *mqlGithubOrganizationCopilotSpace) createdBy() (*mqlGithubUser, error) {
	return embeddedUser(g.MqlRuntime, g.cacheCreator, &g.CreatedBy)
}

// copilotSpaceResource is an entry of a Copilot Space as this provider reads
// it. The SDK type also carries the text of the content, which must never reach
// a scan, so it is not decoded.
type copilotSpaceResource struct {
	ID           *int64            `json:"id"`
	ResourceType *string           `json:"resource_type"`
	CreatedAt    *github.Timestamp `json:"created_at"`
	UpdatedAt    *github.Timestamp `json:"updated_at"`
	Metadata     struct {
		RepositoryID *int64  `json:"repository_id"`
		FilePath     *string `json:"file_path"`
		Name         *string `json:"name"`
		Number       *int    `json:"number"`
	} `json:"metadata"`
}

type mqlGithubCopilotSpaceResourceInternal struct {
	cacheRepositoryID *int64
}

type mqlGithubCopilotSpaceCollaboratorInternal struct {
	cacheOrgLogin string
	cacheUser     *github.User
	cacheTeam     *github.Team
}

func (g *mqlGithubOrganizationCopilotSpace) collaborators() ([]any, error) {
	conn := g.MqlRuntime.Connection.(*connection.GithubConnection)
	if g.Number.Error != nil {
		return nil, g.Number.Error
	}
	collaborators, _, err := conn.Client().Copilot.ListOrganizationCopilotSpaceCollaborators(conn.Context(), g.cacheOrgLogin, int(g.Number.Data))
	if err != nil {
		return unreadList(err, &g.Collaborators, "Copilot Space collaborators", g.cacheOrgLogin)
	}

	res := make([]any, 0, len(collaborators.Collaborators))
	for i, c := range collaborators.Collaborators {
		if c == nil {
			continue
		}
		r, err := CreateResource(g.MqlRuntime, "github.copilotSpaceCollaborator", map[string]*llx.RawData{
			"__id":      llx.StringData(copilotSpaceCollaboratorID(g.__id, i, c)),
			"actorType": llx.StringData(c.ActorType),
			"role":      llx.StringData(c.Role),
		})
		if err != nil {
			return nil, err
		}
		collaborator := r.(*mqlGithubCopilotSpaceCollaborator)
		collaborator.cacheOrgLogin = g.cacheOrgLogin
		collaborator.cacheUser = c.User
		collaborator.cacheTeam = c.Team
		res = append(res, r)
	}
	return res, nil
}

// copilotSpaceCollaboratorID keys a collaborator by its account. Users and
// teams are numbered separately, so the kind is part of the key.
func copilotSpaceCollaboratorID(spaceID string, index int, c *github.CopilotSpaceCollaborator) string {
	switch {
	case c.User != nil && c.User.ID != nil:
		return spaceID + "/user/" + strconv.FormatInt(*c.User.ID, 10)
	case c.Team != nil && c.Team.ID != nil:
		return spaceID + "/team/" + strconv.FormatInt(*c.Team.ID, 10)
	}
	return spaceID + "/collaborator/" + strconv.Itoa(index)
}

func (g *mqlGithubCopilotSpaceCollaborator) user() (*mqlGithubUser, error) {
	return embeddedUser(g.MqlRuntime, g.cacheUser, &g.User)
}

func (g *mqlGithubCopilotSpaceCollaborator) team() (*mqlGithubTeam, error) {
	if g.cacheTeam == nil || g.cacheTeam.ID == nil {
		g.Team.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newMqlGithubTeam(g.MqlRuntime, g.cacheTeam, organizationResource(g.MqlRuntime, g.cacheOrgLogin), false)
}

func getCopilotSpaceResources(ctx context.Context, client *github.Client, orgLogin string, number int64) ([]*copilotSpaceResource, error) {
	return collectPages(func(opts *github.ListOptions) ([]*copilotSpaceResource, *github.Response, error) {
		query := url.Values{"per_page": {strconv.Itoa(opts.PerPage)}}
		if opts.Page > 0 {
			query.Set("page", strconv.Itoa(opts.Page))
		}
		var page struct {
			Resources []*copilotSpaceResource `json:"resources"`
		}
		resp, err := doRawJSON(ctx, client, "orgs/"+url.PathEscape(orgLogin)+"/copilot-spaces/"+strconv.FormatInt(number, 10)+"/resources?"+query.Encode(), &page)
		return page.Resources, resp, err
	})
}

func (g *mqlGithubOrganizationCopilotSpace) resources() ([]any, error) {
	conn := g.MqlRuntime.Connection.(*connection.GithubConnection)
	if g.Number.Error != nil {
		return nil, g.Number.Error
	}
	resources, err := getCopilotSpaceResources(conn.Context(), conn.Client(), g.cacheOrgLogin, g.Number.Data)
	if err != nil {
		return unreadList(err, &g.Resources, "Copilot Space resources", g.cacheOrgLogin)
	}

	res := make([]any, 0, len(resources))
	for _, sr := range resources {
		if sr == nil || sr.ID == nil {
			continue
		}
		r, err := CreateResource(g.MqlRuntime, "github.copilotSpaceResource", map[string]*llx.RawData{
			"__id":         llx.StringData(g.__id + "/resource/" + strconv.FormatInt(*sr.ID, 10)),
			"id":           llx.IntDataPtr(sr.ID),
			"resourceType": llx.StringDataPtr(sr.ResourceType),
			"name":         llx.StringDataPtr(sr.Metadata.Name),
			"filePath":     llx.StringDataPtr(sr.Metadata.FilePath),
			"number":       llx.IntDataPtr(sr.Metadata.Number),
			"createdAt":    llx.TimeDataPtr(githubTime(sr.CreatedAt)),
			"updatedAt":    llx.TimeDataPtr(githubTime(sr.UpdatedAt)),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlGithubCopilotSpaceResource).cacheRepositoryID = sr.Metadata.RepositoryID
		res = append(res, r)
	}
	return res, nil
}

func (g *mqlGithubCopilotSpaceResource) repository() (*mqlGithubRepository, error) {
	return repositoryByID(g.MqlRuntime, g.cacheRepositoryID, &g.Repository)
}

// ---------- Copilot coding agent access ----------

type mqlGithubOrganizationCopilotInternal struct {
	codingAgentSetting actionsSetting[github.CopilotCodingAgentPermissions]
}

func (g *mqlGithubOrganizationCopilot) codingAgentPermissions(orgLogin string) (*github.CopilotCodingAgentPermissions, error) {
	return g.codingAgentSetting.get("copilot/coding-agent/permissions", orgLogin, func() (*github.CopilotCodingAgentPermissions, error) {
		conn := g.MqlRuntime.Connection.(*connection.GithubConnection)
		p, _, err := conn.Client().Copilot.GetOrganizationCodingAgentPermissions(conn.Context(), orgLogin)
		return p, err
	})
}

func (g *mqlGithubOrganizationCopilot) codingAgentEnabledRepositories() (string, error) {
	orgLogin, err := copilotOrgLogin(g)
	if err != nil {
		return "", err
	}
	p, err := g.codingAgentPermissions(orgLogin)
	if err != nil {
		return "", err
	}
	if p == nil {
		return optionalString(nil, &g.CodingAgentEnabledRepositories)
	}
	return optionalString(&p.EnabledRepositories, &g.CodingAgentEnabledRepositories)
}

func (g *mqlGithubOrganizationCopilot) codingAgentSelectedRepositories() ([]any, error) {
	orgLogin, err := copilotOrgLogin(g)
	if err != nil {
		return nil, err
	}
	p, err := g.codingAgentPermissions(orgLogin)
	if err != nil {
		return nil, err
	}
	if p == nil || p.EnabledRepositories != "selected" {
		g.CodingAgentSelectedRepositories.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	conn := g.MqlRuntime.Connection.(*connection.GithubConnection)
	repos, err := collectPages(func(opts *github.ListOptions) ([]*github.Repository, *github.Response, error) {
		page, resp, err := conn.Client().Copilot.ListOrganizationCodingAgentRepositories(conn.Context(), orgLogin, opts)
		if err != nil || page == nil {
			return nil, resp, err
		}
		return page.Repositories, resp, nil
	})
	if err != nil {
		return unreadList(err, &g.CodingAgentSelectedRepositories, "repositories selected for the Copilot coding agent", orgLogin)
	}
	return reposToMql(g.MqlRuntime, repos)
}

func (g *mqlGithubRepositoryCopilotCloudAgent) id() (string, error) {
	if g.__id == "" {
		return "", errors.New("github.repository.copilotCloudAgent requires __id set by the creator")
	}
	return g.__id, nil
}

func initGithubRepositoryCopilotCloudAgent(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if _, ok := args["__id"]; ok {
		return args, nil, nil
	}
	repo, err := NewResource(runtime, "github.repository", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	cfg := repo.(*mqlGithubRepository).GetCopilotCloudAgent()
	if cfg.Error != nil {
		return nil, nil, cfg.Error
	}
	if cfg.Data == nil {
		return nil, nil, errors.New("Copilot coding agent configuration is not available for this repository")
	}
	return args, cfg.Data, nil
}

func (g *mqlGithubRepository) copilotCloudAgent() (*mqlGithubRepositoryCopilotCloudAgent, error) {
	conn := g.MqlRuntime.Connection.(*connection.GithubConnection)
	ownerLogin, repoName, err := repoOwnerAndName(g)
	if err != nil {
		return nil, err
	}

	cfg, _, err := conn.Client().Copilot.GetCloudAgentConfiguration(conn.Context(), ownerLogin, repoName)
	if err != nil {
		switch githubResponseStatus(err) {
		case 404, 403, 401:
			log.Debug().Err(err).Msg("Copilot coding agent configuration not accessible")
			g.CopilotCloudAgent.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}
	if cfg == nil {
		g.CopilotCloudAgent.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	args := map[string]*llx.RawData{
		"__id":                                  llx.StringData("github.repository.copilotCloudAgent/" + ownerLogin + "/" + repoName),
		"isFirewallEnabled":                     llx.BoolData(cfg.IsFirewallEnabled),
		"isFirewallRecommendedAllowlistEnabled": llx.BoolData(cfg.IsFirewallRecommendedAllowlistEnabled),
		"customAllowlist":                       llx.ArrayData(convert.SliceAnyToInterface[string](cfg.CustomAllowlist), types.String),
		"requireActionsWorkflowApproval":        llx.BoolData(cfg.RequireActionsWorkflowApproval),
		"mcpConfiguration":                      llx.DictData(redactCopilotMcpConfig(cfg.MCPConfiguration)),
	}
	if t := cfg.EnabledTools; t != nil {
		args["codeqlEnabled"] = llx.BoolData(t.Codeql)
		args["copilotCodeReviewEnabled"] = llx.BoolData(t.CopilotCodeReview)
		args["secretScanningEnabled"] = llx.BoolData(t.SecretScanning)
		args["dependencyVulnerabilityChecksEnabled"] = llx.BoolData(t.DependencyVulnerabilityChecks)
	} else {
		args["codeqlEnabled"] = llx.BoolData(false)
		args["copilotCodeReviewEnabled"] = llx.BoolData(false)
		args["secretScanningEnabled"] = llx.BoolData(false)
		args["dependencyVulnerabilityChecksEnabled"] = llx.BoolData(false)
	}

	res, err := CreateResource(g.MqlRuntime, "github.repository.copilotCloudAgent", args)
	if err != nil {
		return nil, err
	}
	return res.(*mqlGithubRepositoryCopilotCloudAgent), nil
}

// redactedMcpValue replaces a secret value in the coding agent's MCP
// configuration. The key it belonged to is kept.
const redactedMcpValue = "<redacted>"

// mcpURLPlaceholder stands in for redactedMcpValue while a URL is re-encoded,
// since url.URL would percent-encode the angle brackets.
const mcpURLPlaceholder = "MQLREDACTEDVALUE"

// copilotSecretRefPattern matches a value that only names a Copilot
// environment secret or variable, as the coding agent's MCP configuration
// expects: COPILOT_MCP_TOKEN, $COPILOT_MCP_TOKEN, ${COPILOT_MCP_TOKEN} or
// ${{ secrets.COPILOT_MCP_TOKEN }}, optionally after an HTTP auth scheme.
var copilotSecretRefPattern = regexp.MustCompile(
	`^(?:(?i:bearer|basic|token)\s+)?` +
		`(?:\$?COPILOT_MCP_[A-Za-z0-9_]+` +
		`|\$\{COPILOT_MCP_[A-Za-z0-9_]+\}` +
		`|\$\{\{\s*(?:secrets|vars)\.COPILOT_MCP_[A-Za-z0-9_]+\s*\}\})$`)

// mcpSecretMapKeys are keys whose value maps names to secret values: the env
// variables and HTTP headers of an MCP server.
var mcpSecretMapKeys = map[string]bool{
	"env":     true,
	"headers": true,
}

// mcpSecretQueryWords mark a URL query parameter whose value is a credential
// when they appear anywhere in its name.
var mcpSecretQueryWords = []string{"token", "key", "secret", "password", "auth", "sig"}

// isMcpSecretQueryKey reports whether a URL query parameter carries a
// credential. "code" counts only as the whole name (an OAuth authorization
// code), since zip_code or country_code are not secrets.
func isMcpSecretQueryKey(name string) bool {
	lower := strings.ToLower(name)
	if lower == "code" {
		return true
	}
	for _, w := range mcpSecretQueryWords {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}

// redactCopilotMcpConfig returns a copy of the coding agent's MCP
// configuration with the values of every env and headers map replaced by
// redactedMcpValue, unless a value only names a COPILOT_MCP_ secret or
// variable. Credentials in a url are removed. Everything else is kept.
func redactCopilotMcpConfig(cfg any) any {
	return redactMcpValue("", cfg, false)
}

func redactMcpValue(key string, v any, secret bool) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			out[k] = redactMcpValue(k, e, secret || mcpSecretMapKeys[strings.ToLower(k)])
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = redactMcpValue(key, e, secret)
		}
		return out
	case string:
		if secret {
			if copilotSecretRefPattern.MatchString(strings.TrimSpace(t)) {
				return t
			}
			return redactedMcpValue
		}
		if strings.EqualFold(key, "url") {
			return redactMcpURL(t)
		}
		return t
	case nil:
		return nil
	default:
		if secret {
			return redactedMcpValue
		}
		return v
	}
}

// redactMcpURL removes the userinfo of a URL and the values of query
// parameters whose name marks a credential.
func redactMcpURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return raw
	}
	changed := false
	if u.User != nil {
		u.User = url.User(mcpURLPlaceholder)
		changed = true
	}
	if u.RawQuery != "" {
		// Rebuild the query pair by pair, so parameters that are kept retain
		// their original encoding.
		pairs := strings.Split(u.RawQuery, "&")
		queryChanged := false
		for i, pair := range pairs {
			rawKey, rawVal, ok := strings.Cut(pair, "=")
			if !ok || rawVal == "" {
				continue
			}
			key, err := url.QueryUnescape(rawKey)
			if err != nil || !isMcpSecretQueryKey(key) {
				continue
			}
			if val, err := url.QueryUnescape(rawVal); err == nil && copilotSecretRefPattern.MatchString(val) {
				continue
			}
			pairs[i] = rawKey + "=" + mcpURLPlaceholder
			queryChanged = true
		}
		if queryChanged {
			u.RawQuery = strings.Join(pairs, "&")
			changed = true
		}
	}
	if !changed {
		return raw
	}
	return strings.ReplaceAll(u.String(), mcpURLPlaceholder, redactedMcpValue)
}
