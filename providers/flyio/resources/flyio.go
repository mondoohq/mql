// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/flyio/connection"
	"go.mondoo.com/mql/types"
)

func flyConn(runtime *plugin.Runtime) *connection.FlyioConnection {
	return runtime.Connection.(*connection.FlyioConnection)
}

// parseTime reads an RFC 3339 timestamp. It returns nil for an empty value and
// for the zero time, which the Machines API reports when a host is unreachable.
func parseTime(s string) *time.Time {
	if s == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.IsZero() || t.Year() <= 1 {
		return nil
	}
	return &t
}

func (r *mqlFlyio) id() (string, error) {
	return "flyio", nil
}

func (r *mqlFlyio) apps() ([]any, error) {
	return listApps(r.MqlRuntime)
}

// --- organization ----------------------------------------------------------

type organizationRecord struct {
	ID                          string   `json:"id"`
	Name                        string   `json:"name"`
	Slug                        string   `json:"slug"`
	Type                        string   `json:"type"`
	PaidPlan                    bool     `json:"paidPlan"`
	ViewerRole                  string   `json:"viewerRole"`
	AllowAllCrossNetworkReplays bool     `json:"allowAllCrossNetworkReplays"`
	AllowedReplaySourceOrgSlugs []string `json:"allowedReplaySourceOrgSlugs"`
}

const organizationQuery = `query($slug: String!) {
  organization(slug: $slug) {
    id name slug type paidPlan viewerRole
    allowAllCrossNetworkReplays allowedReplaySourceOrgSlugs
  }
}`

func fetchOrganization(ctx context.Context, conn *connection.FlyioConnection) (*organizationRecord, error) {
	var data struct {
		Organization *organizationRecord `json:"organization"`
	}
	if err := conn.GraphQL(ctx, organizationQuery, map[string]any{"slug": conn.Org()}, &data); err != nil {
		return nil, connection.Classify(err)
	}
	if data.Organization == nil {
		return nil, fmt.Errorf("fly.io organization %q not found", conn.Org())
	}
	return data.Organization, nil
}

func organization(conn *connection.FlyioConnection) (*organizationRecord, error) {
	return connection.Memoized(conn, "organization", func() (*organizationRecord, error) {
		return fetchOrganization(context.Background(), conn)
	})
}

// initFlyioOrganization resolves `flyio.organization` to the organization the
// connection is scoped to. A slug other than that organization's is not found.
func initFlyioOrganization(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	org, err := getOrganization(runtime)
	if err != nil {
		return nil, nil, err
	}
	if v, ok := args["slug"]; ok && v != nil {
		if slug, _ := v.Value.(string); slug != "" && slug != org.Slug.Data {
			return nil, nil, fmt.Errorf("fly.io organization %q not found, the connection is scoped to %q", slug, org.Slug.Data)
		}
	}
	return nil, org, nil
}

// ResolveOrganization returns the id and slug of the organization the
// connection is scoped to. The slug a user passes is not unique across users
// (every user has a `personal` organization), so the asset's platform id is
// keyed on the id. The answer is cached for the resources.
func ResolveOrganization(conn *connection.FlyioConnection) (id string, slug string, err error) {
	rec, err := organization(conn)
	if err != nil {
		return "", "", err
	}
	if rec.ID == "" {
		return "", "", fmt.Errorf("fly.io organization %q has no id", conn.Org())
	}
	return rec.ID, rec.Slug, nil
}

func getOrganization(runtime *plugin.Runtime) (*mqlFlyioOrganization, error) {
	rec, err := organization(flyConn(runtime))
	if err != nil {
		return nil, err
	}
	res, err := CreateResource(runtime, "flyio.organization", map[string]*llx.RawData{
		"__id":                                 llx.StringData("flyio.organization/" + rec.ID),
		"id":                                   llx.StringData(rec.ID),
		"name":                                 llx.StringData(rec.Name),
		"slug":                                 llx.StringData(rec.Slug),
		"type":                                 llx.StringData(rec.Type),
		"paidPlan":                             llx.BoolData(rec.PaidPlan),
		"viewerRole":                           llx.StringData(rec.ViewerRole),
		"allowAllCrossNetworkReplays":          llx.BoolData(rec.AllowAllCrossNetworkReplays),
		"allowedReplaySourceOrganizationSlugs": llx.ArrayData(strSliceToAny(rec.AllowedReplaySourceOrgSlugs), types.String),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlFlyioOrganization), nil
}

func strSliceToAny(in []string) []any {
	out := make([]any, 0, len(in))
	for _, s := range in {
		out = append(out, s)
	}
	return out
}

func (o *mqlFlyioOrganization) apps() ([]any, error) {
	return listApps(o.MqlRuntime)
}

// --- members ---------------------------------------------------------------

type memberRecord struct {
	Role          string `json:"role"`
	JoinedAt      string `json:"joinedAt"`
	AlertsEnabled string `json:"alertsEnabled"`
	Node          *struct {
		ID    string  `json:"id"`
		Name  *string `json:"name"`
		Email string  `json:"email"`
	} `json:"node"`
}

type membersData struct {
	Organization *struct {
		Members struct {
			Edges    []memberRecord      `json:"edges"`
			PageInfo connection.PageInfo `json:"pageInfo"`
		} `json:"members"`
	} `json:"organization"`
}

const membersQuery = `query($slug: String!, $after: String) {
  organization(slug: $slug) {
    members(first: 100, after: $after) {
      edges { role joinedAt alertsEnabled node { id name email } }
      pageInfo { hasNextPage endCursor }
    }
  }
}`

func fetchMembers(ctx context.Context, conn *connection.FlyioConnection) ([]memberRecord, error) {
	return connection.GraphQLPaged(ctx, conn, membersQuery, map[string]any{"slug": conn.Org()},
		func(d *membersData) ([]memberRecord, *connection.PageInfo, error) {
			if d.Organization == nil {
				return nil, nil, fmt.Errorf("fly.io organization %q not found", conn.Org())
			}
			return d.Organization.Members.Edges, &d.Organization.Members.PageInfo, nil
		})
}

// memberIndex holds the organization's members, built once per connection,
// with a lookup by user id for the token creator references.
type memberIndex struct {
	list []*mqlFlyioOrganizationMember
	byID map[string]*mqlFlyioOrganizationMember
}

func loadMembers(runtime *plugin.Runtime) (*memberIndex, error) {
	conn := flyConn(runtime)
	return connection.Memoized(conn, "members", func() (*memberIndex, error) {
		recs, err := fetchMembers(context.Background(), conn)
		if err != nil {
			return nil, connection.Classify(err)
		}
		list, err := newMembers(runtime, recs)
		if err != nil {
			return nil, err
		}
		idx := &memberIndex{list: list, byID: make(map[string]*mqlFlyioOrganizationMember, len(list))}
		for _, m := range list {
			idx.byID[m.Id.Data] = m
		}
		return idx, nil
	})
}

func newMembers(runtime *plugin.Runtime, recs []memberRecord) ([]*mqlFlyioOrganizationMember, error) {
	conn := flyConn(runtime)
	out := make([]*mqlFlyioOrganizationMember, 0, len(recs))
	for _, rec := range recs {
		if rec.Node == nil {
			continue
		}
		res, err := CreateResource(runtime, "flyio.organization.member", map[string]*llx.RawData{
			"__id":          llx.StringData("flyio.organization.member/" + conn.Org() + "/" + rec.Node.ID),
			"id":            llx.StringData(rec.Node.ID),
			"name":          llx.StringDataPtr(rec.Node.Name),
			"email":         llx.StringData(rec.Node.Email),
			"role":          llx.StringData(rec.Role),
			"joinedAt":      llx.TimeDataPtr(parseTime(rec.JoinedAt)),
			"alertsEnabled": llx.BoolData(rec.AlertsEnabled == "ENABLED"),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res.(*mqlFlyioOrganizationMember))
	}
	return out, nil
}

func (o *mqlFlyioOrganization) members() ([]any, error) {
	idx, err := loadMembers(o.MqlRuntime)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(idx.list))
	for _, m := range idx.list {
		out = append(out, m)
	}
	return out, nil
}

// tokens lists the organization's limited-access tokens the member created.
func (m *mqlFlyioOrganizationMember) tokens() ([]any, error) {
	toks, err := organizationTokens(m.MqlRuntime)
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, t := range toks {
		if t.userID != "" && t.userID == m.Id.Data {
			out = append(out, t)
		}
	}
	return out, nil
}

type twoFactorData struct {
	Organization *struct {
		Members struct {
			Edges []struct {
				Node *struct {
					ID                  string `json:"id"`
					TwoFactorProtection *bool  `json:"twoFactorProtection"`
				} `json:"node"`
			} `json:"edges"`
			PageInfo connection.PageInfo `json:"pageInfo"`
		} `json:"members"`
	} `json:"organization"`
}

// twoFactorQuery reads the members' two-factor setting apart from the member
// list, so a principal that may not read it for other users still gets the
// list.
const twoFactorQuery = `query($slug: String!, $after: String) {
  organization(slug: $slug) {
    members(first: 100, after: $after) {
      edges { node { id twoFactorProtection } }
      pageInfo { hasNextPage endCursor }
    }
  }
}`

type twoFactorEntry struct {
	id      string
	enabled *bool
}

func fetchTwoFactor(ctx context.Context, conn *connection.FlyioConnection) (map[string]*bool, error) {
	entries, err := connection.GraphQLPaged(ctx, conn, twoFactorQuery, map[string]any{"slug": conn.Org()},
		func(d *twoFactorData) ([]twoFactorEntry, *connection.PageInfo, error) {
			if d.Organization == nil {
				return nil, nil, fmt.Errorf("fly.io organization %q not found", conn.Org())
			}
			var out []twoFactorEntry
			for _, e := range d.Organization.Members.Edges {
				if e.Node != nil {
					out = append(out, twoFactorEntry{id: e.Node.ID, enabled: e.Node.TwoFactorProtection})
				}
			}
			return out, &d.Organization.Members.PageInfo, nil
		})
	if err != nil {
		return nil, err
	}
	m := make(map[string]*bool, len(entries))
	for _, e := range entries {
		m[e.id] = e.enabled
	}
	return m, nil
}

func (m *mqlFlyioOrganizationMember) twoFactorEnabled() (bool, error) {
	conn := flyConn(m.MqlRuntime)
	byID, err := connection.Memoized(conn, "twoFactor", func() (map[string]*bool, error) {
		return fetchTwoFactor(context.Background(), conn)
	})
	if err != nil {
		return false, connection.Classify(err)
	}
	if v := byID[m.Id.Data]; v != nil {
		return *v, nil
	}
	m.TwoFactorEnabled.State = plugin.StateIsSet | plugin.StateIsNull
	return false, nil
}

// --- tokens ----------------------------------------------------------------

// tokenRecord is a limited-access token's metadata. The query never selects
// the token or tokenHeader fields, so the value cannot reach this struct.
type tokenRecord struct {
	ID            string          `json:"id"`
	Name          string          `json:"name"`
	Profile       string          `json:"profile"`
	ProfileParams json.RawMessage `json:"profileParams"`
	CreatedAt     string          `json:"createdAt"`
	ExpiresAt     string          `json:"expiresAt"`
	RevokedAt     string          `json:"revokedAt"`
	RevokedBy     *string         `json:"revokedBy"`
	User          *struct {
		ID string `json:"id"`
	} `json:"user"`
}

type tokenConnection struct {
	Nodes    []tokenRecord       `json:"nodes"`
	PageInfo connection.PageInfo `json:"pageInfo"`
}

const tokenFields = `nodes { id name profile profileParams createdAt expiresAt revokedAt revokedBy user { id } }
      pageInfo { hasNextPage endCursor }`

const orgTokensQuery = `query($slug: String!, $after: String) {
  organization(slug: $slug) {
    limitedAccessTokens(first: 100, after: $after) {
      ` + tokenFields + `
    }
  }
}`

const appTokensQuery = `query($name: String!, $after: String) {
  app(name: $name) {
    limitedAccessTokens(first: 100, after: $after) {
      ` + tokenFields + `
    }
  }
}`

type mqlFlyioTokenInternal struct {
	userID string
	appID  string
}

// profileAppID returns the app_id parameter of a token profile, such as the
// app a deploy token is limited to. Fly encodes it as a string, a number is
// accepted too.
func profileAppID(params any) string {
	m, ok := params.(map[string]any)
	if !ok {
		return ""
	}
	switch v := m["app_id"].(type) {
	case string:
		return v
	case float64:
		return strconv.FormatInt(int64(v), 10)
	}
	return ""
}

func newTokens(runtime *plugin.Runtime, recs []tokenRecord) ([]*mqlFlyioToken, error) {
	out := make([]*mqlFlyioToken, 0, len(recs))
	for i := range recs {
		rec := recs[i]
		var params any
		if len(rec.ProfileParams) > 0 && string(rec.ProfileParams) != "null" {
			if err := json.Unmarshal(rec.ProfileParams, &params); err != nil {
				return nil, fmt.Errorf("fly.io token %s: decode profileParams: %w", rec.ID, err)
			}
		}
		res, err := CreateResource(runtime, "flyio.token", map[string]*llx.RawData{
			"__id":          llx.StringData("flyio.token/" + rec.ID),
			"id":            llx.StringData(rec.ID),
			"name":          llx.StringData(rec.Name),
			"profile":       llx.StringData(rec.Profile),
			"profileParams": llx.DictData(params),
			"createdAt":     llx.TimeDataPtr(parseTime(rec.CreatedAt)),
			"expiresAt":     llx.TimeDataPtr(parseTime(rec.ExpiresAt)),
			"revokedAt":     llx.TimeDataPtr(parseTime(rec.RevokedAt)),
			"revokedBy":     llx.StringDataPtr(rec.RevokedBy),
		})
		if err != nil {
			return nil, err
		}
		tok := res.(*mqlFlyioToken)
		if rec.User != nil {
			tok.userID = rec.User.ID
		}
		tok.appID = profileAppID(params)
		out = append(out, tok)
	}
	return out, nil
}

func tokensToAny(toks []*mqlFlyioToken) []any {
	out := make([]any, 0, len(toks))
	for _, t := range toks {
		out = append(out, t)
	}
	return out
}

// organizationTokens returns the organization's limited-access tokens, read
// once per connection for the organization and for its members.
func organizationTokens(runtime *plugin.Runtime) ([]*mqlFlyioToken, error) {
	conn := flyConn(runtime)
	return connection.Memoized(conn, "organizationTokens", func() ([]*mqlFlyioToken, error) {
		recs, err := fetchOrganizationTokens(context.Background(), conn)
		if err != nil {
			return nil, connection.Classify(err)
		}
		return newTokens(runtime, recs)
	})
}

func (o *mqlFlyioOrganization) tokens() ([]any, error) {
	toks, err := organizationTokens(o.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return tokensToAny(toks), nil
}

func fetchOrganizationTokens(ctx context.Context, conn *connection.FlyioConnection) ([]tokenRecord, error) {
	return connection.GraphQLPaged(ctx, conn, orgTokensQuery, map[string]any{"slug": conn.Org()},
		func(d *struct {
			Organization *struct {
				LimitedAccessTokens tokenConnection `json:"limitedAccessTokens"`
			} `json:"organization"`
		}) ([]tokenRecord, *connection.PageInfo, error) {
			if d.Organization == nil {
				return nil, nil, fmt.Errorf("fly.io organization %q not found", conn.Org())
			}
			return d.Organization.LimitedAccessTokens.Nodes, &d.Organization.LimitedAccessTokens.PageInfo, nil
		})
}

func (t *mqlFlyioToken) createdBy() (*mqlFlyioOrganizationMember, error) {
	if t.userID != "" {
		idx, err := loadMembers(t.MqlRuntime)
		if err != nil {
			return nil, err
		}
		if m, ok := idx.byID[t.userID]; ok {
			return m, nil
		}
	}
	t.CreatedBy.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (t *mqlFlyioToken) app() (*mqlFlyioApp, error) {
	if t.appID != "" {
		idx, err := loadApps(t.MqlRuntime)
		if err != nil {
			return nil, err
		}
		if app, ok := idx.byRef[t.appID]; ok {
			return app, nil
		}
	}
	t.App.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// --- WireGuard peers -------------------------------------------------------

type wireGuardPeerRecord struct {
	ID      string  `json:"id"`
	Name    string  `json:"name"`
	Region  string  `json:"region"`
	PeerIP  string  `json:"peerip"`
	PubKey  string  `json:"pubkey"`
	Network *string `json:"network"`
}

const wireGuardPeersQuery = `query($slug: String!, $after: String) {
  organization(slug: $slug) {
    wireGuardPeers(first: 100, after: $after) {
      nodes { id name region peerip pubkey network }
      pageInfo { hasNextPage endCursor }
    }
  }
}`

func (o *mqlFlyioOrganization) wireGuardPeers() ([]any, error) {
	conn := flyConn(o.MqlRuntime)
	recs, err := connection.GraphQLPaged(context.Background(), conn, wireGuardPeersQuery, map[string]any{"slug": conn.Org()},
		func(d *struct {
			Organization *struct {
				WireGuardPeers struct {
					Nodes    []wireGuardPeerRecord `json:"nodes"`
					PageInfo connection.PageInfo   `json:"pageInfo"`
				} `json:"wireGuardPeers"`
			} `json:"organization"`
		}) ([]wireGuardPeerRecord, *connection.PageInfo, error) {
			if d.Organization == nil {
				return nil, nil, fmt.Errorf("fly.io organization %q not found", conn.Org())
			}
			return d.Organization.WireGuardPeers.Nodes, &d.Organization.WireGuardPeers.PageInfo, nil
		})
	if err != nil {
		return nil, connection.Classify(err)
	}
	out := make([]any, 0, len(recs))
	for _, rec := range recs {
		network := ""
		if rec.Network != nil {
			network = *rec.Network
		}
		res, err := CreateResource(o.MqlRuntime, "flyio.wireGuardPeer", map[string]*llx.RawData{
			"__id":      llx.StringData("flyio.wireGuardPeer/" + rec.ID),
			"id":        llx.StringData(rec.ID),
			"name":      llx.StringData(rec.Name),
			"region":    llx.StringData(rec.Region),
			"peerIp":    llx.StringData(rec.PeerIP),
			"publicKey": llx.StringData(rec.PubKey),
			"network":   llx.StringData(network),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}
