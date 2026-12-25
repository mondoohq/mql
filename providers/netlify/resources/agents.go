// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/netlify/connection"
)

// --- dev servers ----------------------------------------------------------

type devServerRecord struct {
	ID        string      `json:"id"`
	SiteID    string      `json:"site_id"`
	Branch    string      `json:"branch"`
	URL       string      `json:"url"`
	State     string      `json:"state"`
	Title     string      `json:"title"`
	CreatedAt netlifyTime `json:"created_at"`
	UpdatedAt netlifyTime `json:"updated_at"`
	LiveAt    netlifyTime `json:"live_at"`
	DoneAt    netlifyTime `json:"done_at"`
}

func (s *mqlNetlifySite) devServers() ([]any, error) {
	c := netlifyConn(s.MqlRuntime)

	records, err := connection.GetPaged[devServerRecord](context.Background(), c,
		"/sites/"+url.PathEscape(s.Id.Data)+"/dev_servers", nil)
	if err != nil {
		if connection.IsForbidden(err) || connection.IsNotFound(err) {
			// Development servers are plan-gated, and a site on a plan without
			// them answers 403 or 404 rather than with an empty list.
			s.DevServers = plugin.TValue[[]any]{State: plugin.StateIsSet | plugin.StateIsNull}
			return nil, nil
		}
		return nil, err
	}

	res := make([]any, 0, len(records))
	for i := range records {
		rec := records[i]
		server, err := CreateResource(s.MqlRuntime, "netlify.site.devServer", map[string]*llx.RawData{
			"__id":      llx.StringData(s.Id.Data + "/devServer/" + rec.ID),
			"id":        llx.StringData(rec.ID),
			"branch":    llx.StringData(rec.Branch),
			"url":       llx.StringData(rec.URL),
			"state":     llx.StringData(rec.State),
			"title":     llx.StringData(rec.Title),
			"createdAt": llx.TimeDataPtr(rec.CreatedAt.Time()),
			"updatedAt": llx.TimeDataPtr(rec.UpdatedAt.Time()),
			"liveAt":    llx.TimeDataPtr(rec.LiveAt.Time()),
			"doneAt":    llx.TimeDataPtr(rec.DoneAt.Time()),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, server)
	}
	return res, nil
}

func (d *mqlNetlifySiteDevServer) id() (string, error) {
	return d.Id.Data, d.Id.Error
}

// --- agent runners --------------------------------------------------------

// agentRunnerSessionLimit bounds the sessions read per run. Every session costs
// credits, so a run rarely has more than a handful.
const agentRunnerSessionLimit = 100

// mqlNetlifySiteAgentRunnerInternal caches the site the run works on, which its
// site reference resolves against, and the account and user that createdBy
// resolves out of the roster.
type mqlNetlifySiteAgentRunnerInternal struct {
	cacheSiteID    string
	cacheAccountID string
	cacheUser      agentUserRecord
}

// agentUserRecord is the person who started a run or a session.
type agentUserRecord struct {
	ID       string `json:"id"`
	FullName string `json:"full_name"`
	Email    string `json:"email"`
}

// agentUserArgs reports the name and address recorded on the run itself, null
// when Netlify recorded none.
func agentUserArgs(user agentUserRecord) (name, email *llx.RawData) {
	name, email = llx.NilData, llx.NilData
	if user.FullName != "" {
		name = llx.StringData(user.FullName)
	}
	if user.Email != "" {
		email = llx.StringData(user.Email)
	}
	return name, email
}

type agentRunnerRecord struct {
	ID           string      `json:"id"`
	SiteID       string      `json:"site_id"`
	State        string      `json:"state"`
	Title        string      `json:"title"`
	Branch       string      `json:"branch"`
	ResultBranch string      `json:"result_branch"`
	PrURL        string      `json:"pr_url"`
	PrBranch     string      `json:"pr_branch"`
	PrState      string      `json:"pr_state"`
	PrNumber     *int64      `json:"pr_number"`
	CurrentTask  string      `json:"current_task"`
	CreatedAt    netlifyTime `json:"created_at"`
	UpdatedAt    netlifyTime `json:"updated_at"`
	DoneAt       netlifyTime `json:"done_at"`

	User agentUserRecord `json:"user"`
}

// agentRunners lists the agent runs against the site's repository. The endpoint
// is keyed on both the account and the site, so a site whose account is not
// readable with this token cannot be asked.
func (s *mqlNetlifySite) agentRunners() ([]any, error) {
	if s.cacheAccountID == "" {
		s.AgentRunners = plugin.TValue[[]any]{State: plugin.StateIsSet | plugin.StateIsNull}
		return nil, nil
	}

	c := netlifyConn(s.MqlRuntime)

	query := url.Values{}
	query.Set("account_id", s.cacheAccountID)
	query.Set("site_id", s.Id.Data)

	records, err := connection.GetPaged[agentRunnerRecord](context.Background(), c, "/agent_runners", query)
	if err != nil {
		if connection.IsForbidden(err) || connection.IsNotFound(err) {
			// Agent runners are plan-gated, and an account on a plan without
			// them answers 403 or 404 rather than with an empty list.
			s.AgentRunners = plugin.TValue[[]any]{State: plugin.StateIsSet | plugin.StateIsNull}
			return nil, nil
		}
		return nil, err
	}

	res := make([]any, 0, len(records))
	for i := range records {
		rec := records[i]
		// The run's diff and the files attached to it are the code it wrote,
		// which belongs in the repository rather than in scan results.
		createdByName, createdByEmail := agentUserArgs(rec.User)
		runner, err := CreateResource(s.MqlRuntime, "netlify.site.agentRunner", map[string]*llx.RawData{
			"__id":           llx.StringData(s.Id.Data + "/agentRunner/" + rec.ID),
			"id":             llx.StringData(rec.ID),
			"state":          llx.StringData(rec.State),
			"title":          llx.StringData(rec.Title),
			"branch":         llx.StringData(rec.Branch),
			"resultBranch":   llx.StringData(rec.ResultBranch),
			"prUrl":          llx.StringData(rec.PrURL),
			"prBranch":       llx.StringData(rec.PrBranch),
			"prState":        llx.StringData(rec.PrState),
			"prNumber":       optionalInt(rec.PrNumber),
			"currentTask":    llx.StringData(rec.CurrentTask),
			"createdAt":      llx.TimeDataPtr(rec.CreatedAt.Time()),
			"updatedAt":      llx.TimeDataPtr(rec.UpdatedAt.Time()),
			"doneAt":         llx.TimeDataPtr(rec.DoneAt.Time()),
			"createdByName":  createdByName,
			"createdByEmail": createdByEmail,
		})
		if err != nil {
			return nil, err
		}
		mqlRunner := runner.(*mqlNetlifySiteAgentRunner)
		mqlRunner.cacheSiteID = s.Id.Data
		mqlRunner.cacheAccountID = s.cacheAccountID
		mqlRunner.cacheUser = rec.User
		res = append(res, mqlRunner)
	}
	return res, nil
}

func (r *mqlNetlifySiteAgentRunner) id() (string, error) {
	return r.Id.Data, r.Id.Error
}

func (r *mqlNetlifySiteAgentRunner) site() (*mqlNetlifySite, error) {
	return resolveSiteByID(r.MqlRuntime, r.cacheSiteID, &r.Site)
}

func (r *mqlNetlifySiteAgentRunner) createdBy() (*mqlNetlifyAccountMember, error) {
	return resolveAgentUser(r.MqlRuntime, r.cacheAccountID, r.cacheUser, &r.CreatedBy)
}

// findAgentUser picks the member behind the user recorded on a run. The recorded
// identifier names the user rather than the membership, so it is matched
// against userId. The address is only consulted when the run carries no
// identifier: an address can move to another account, an identifier cannot.
func findAgentUser(members []any, user agentUserRecord) *mqlNetlifyAccountMember {
	for _, it := range members {
		member, ok := it.(*mqlNetlifyAccountMember)
		if !ok {
			continue
		}
		if user.ID != "" {
			if member.UserId.Data == user.ID {
				return member
			}
			continue
		}
		if user.Email != "" && strings.EqualFold(member.Email.Data, user.Email) {
			return member
		}
	}
	return nil
}

// resolveAgentUser finds the user recorded on a run in the account's roster,
// which is fetched once for the whole scan. Someone who has left the account is
// not on the roster and reads as null, while a roster this token may not read is
// an error, since it answers nothing about who the user is.
func resolveAgentUser(runtime *plugin.Runtime, accountID string, user agentUserRecord, field *plugin.TValue[*mqlNetlifyAccountMember]) (*mqlNetlifyAccountMember, error) {
	if accountID == "" || (user.ID == "" && user.Email == "") {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	root, err := getNetlify(runtime)
	if err != nil {
		return nil, err
	}
	accounts := root.GetAccounts()
	if accounts.Error != nil {
		return nil, connection.Classify(accounts.Error)
	}
	account, ok := findCachedResource(accounts, netlifyAccountID, accountID)
	if !ok {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	members := account.GetMembers()
	if members.Error != nil {
		return nil, connection.Classify(members.Error)
	}
	if members.State&plugin.StateIsNull != 0 {
		return nil, llx.Forbidden(errors.New("the Netlify token cannot read the account's members, which name the user who started an agent run"))
	}

	member := findAgentUser(members.Data, user)
	if member == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return member, nil
}

// --- agent runner sessions ------------------------------------------------

// mqlNetlifySiteAgentRunnerSessionInternal caches the account and user that
// createdBy resolves out of the roster.
type mqlNetlifySiteAgentRunnerSessionInternal struct {
	cacheAccountID string
	cacheUser      agentUserRecord
}

// agentRunnerSessionRecord declares only what is reported. The endpoint also
// returns the prompt, the agent's answer and steps, the questions it asked and
// the diff it wrote. Those are conversation content and are never decoded.
type agentRunnerSessionRecord struct {
	ID          string      `json:"id"`
	State       string      `json:"state"`
	CreatedAt   netlifyTime `json:"created_at"`
	UpdatedAt   netlifyTime `json:"updated_at"`
	DoneAt      netlifyTime `json:"done_at"`
	AgentConfig struct {
		Agent *string `json:"agent"`
		Model *string `json:"model"`
	} `json:"agent_config"`
	Usage struct {
		TotalCreditsCost *float64 `json:"total_credits_cost"`
	} `json:"usage"`
	User agentUserRecord `json:"user"`
}

func agentRunnerSessionArgs(runnerID string, rec *agentRunnerSessionRecord) map[string]*llx.RawData {
	createdByName, createdByEmail := agentUserArgs(rec.User)
	return map[string]*llx.RawData{
		"__id":           llx.StringData(runnerID + "/session/" + rec.ID),
		"id":             llx.StringData(rec.ID),
		"state":          llx.StringData(rec.State),
		"agent":          optionalString(rec.AgentConfig.Agent),
		"model":          optionalString(rec.AgentConfig.Model),
		"creditsUsed":    llx.FloatDataPtr(rec.Usage.TotalCreditsCost),
		"createdAt":      llx.TimeDataPtr(rec.CreatedAt.Time()),
		"updatedAt":      llx.TimeDataPtr(rec.UpdatedAt.Time()),
		"doneAt":         llx.TimeDataPtr(rec.DoneAt.Time()),
		"createdByName":  createdByName,
		"createdByEmail": createdByEmail,
	}
}

func (r *mqlNetlifySiteAgentRunner) sessions() ([]any, error) {
	query := url.Values{}
	query.Set("order_by", "desc")

	records, err := connection.GetPagedLimit[agentRunnerSessionRecord](context.Background(), netlifyConn(r.MqlRuntime),
		"/agent_runners/"+url.PathEscape(r.Id.Data)+"/sessions", query, agentRunnerSessionLimit)
	if err != nil {
		return nil, connection.Classify(err)
	}

	res := make([]any, 0, len(records))
	for i := range records {
		session, err := CreateResource(r.MqlRuntime, "netlify.site.agentRunner.session", agentRunnerSessionArgs(r.Id.Data, &records[i]))
		if err != nil {
			return nil, err
		}
		mqlSession := session.(*mqlNetlifySiteAgentRunnerSession)
		mqlSession.cacheAccountID = r.cacheAccountID
		mqlSession.cacheUser = records[i].User
		res = append(res, mqlSession)
	}
	return res, nil
}

func (s *mqlNetlifySiteAgentRunnerSession) createdBy() (*mqlNetlifyAccountMember, error) {
	return resolveAgentUser(s.MqlRuntime, s.cacheAccountID, s.cacheUser, &s.CreatedBy)
}
