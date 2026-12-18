// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/planetscale/connection"
	"go.mondoo.com/mql/types"
)

// auditLogWindow is how far back planetscale.organization.auditLogs reads,
// and auditLogMax how many entries it reads at most.
const (
	auditLogWindow = 7 * 24 * time.Hour
	auditLogMax    = 1000
)

func conn(runtime *plugin.Runtime) *connection.PlanetscaleConnection {
	return runtime.Connection.(*connection.PlanetscaleConnection)
}

func orgPath(c *connection.PlanetscaleConnection) string {
	return "/organizations/" + url.PathEscape(c.Organization())
}

func initPlanetscaleOrganization(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	c := conn(runtime)
	var org connection.Organization
	if err := c.Get(context.Background(), orgPath(c), nil, &org); err != nil {
		return nil, nil, connection.Classify(err, "read_organization")
	}
	return organizationArgs(&org), nil, nil
}

func organizationArgs(org *connection.Organization) map[string]*llx.RawData {
	features := map[string]any{}
	for k, v := range org.Features {
		features[k] = v
	}
	return map[string]*llx.RawData{
		"id":                  llx.StringData(org.ID),
		"name":                llx.StringData(org.Name),
		"plan":                llx.StringData(org.Plan),
		"createdAt":           llx.TimeDataPtr(org.CreatedAt),
		"updatedAt":           llx.TimeDataPtr(org.UpdatedAt),
		"ssoEnabled":          llx.BoolData(org.SSO),
		"ssoDirectoryEnabled": llx.BoolData(org.SSODirectory),
		"ssoPortalUrl":        llx.StringDataPtr(org.SSOPortalURL),
		"idpManagedRoles":     llx.BoolData(org.IdpManagedRoles),
		"singleTenancy":       llx.BoolData(org.SingleTenancy),
		"managedTenancy":      llx.BoolData(org.ManagedTenancy),
		"databaseCount":       llx.IntData(org.DatabaseCount),
		"allowLlmUsage":       llx.BoolData(org.AllowLLMUsage),
		"llmUsageBlocked":     llx.BoolData(org.LLMUsageBlocked),
		"mcpAccessLevel":      llx.StringData(org.MCPAccessLevel),
		"multipleAdminsRequiredForDatabaseDeletion": llx.BoolData(org.MultipleAdminsRequiredForDatabaseDeletion),
		"features": llx.DictData(features),
	}
}

type mqlPlanetscaleOrganizationInternal struct {
	membersLock   sync.Mutex
	membersByUser map[string]*mqlPlanetscaleMember
	databasesLock sync.Mutex
	databasesByID map[string]*mqlPlanetscaleDatabase
}

func (o *mqlPlanetscaleOrganization) id() (string, error) {
	return "planetscale.organization/" + o.Name.Data, nil
}

func (o *mqlPlanetscaleOrganization) members() ([]any, error) {
	c := conn(o.MqlRuntime)
	members, err := connection.GetPaged[connection.Member](context.Background(), c, orgPath(c)+"/members", nil)
	if err != nil {
		return nil, connection.Classify(err, "read_organization")
	}
	out := make([]any, 0, len(members))
	for i := range members {
		m := &members[i]
		res, err := CreateResource(o.MqlRuntime, "planetscale.member", map[string]*llx.RawData{
			"id":                  llx.StringData(m.ID),
			"role":                llx.StringData(m.Role),
			"createdAt":           llx.TimeDataPtr(m.CreatedAt),
			"updatedAt":           llx.TimeDataPtr(m.UpdatedAt),
			"userId":              llx.StringData(m.User.ID),
			"name":                llx.StringDataPtr(m.User.Name),
			"email":               llx.StringData(m.User.Email),
			"twoFactorEnabled":    llx.BoolData(m.User.TwoFactorAuthConfigured),
			"ssoManaged":          llx.BoolDataPtr(m.User.SSO),
			"authProviderManaged": llx.BoolDataPtr(m.User.Managed),
			"directoryManaged":    llx.BoolDataPtr(m.User.DirectoryManaged),
			"emailVerified":       llx.BoolDataPtr(m.User.EmailVerified),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (o *mqlPlanetscaleOrganization) databases() ([]any, error) {
	c := conn(o.MqlRuntime)
	dbs, err := connection.GetPaged[connection.Database](context.Background(), c, orgPath(c)+"/databases", nil)
	if err != nil {
		return nil, connection.Classify(err, "read_database")
	}
	out := make([]any, 0, len(dbs))
	for i := range dbs {
		res, err := newDatabase(o.MqlRuntime, o, &dbs[i])
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (o *mqlPlanetscaleOrganization) serviceTokens() ([]any, error) {
	c := conn(o.MqlRuntime)
	tokens, err := connection.GetPaged[connection.ServiceToken](context.Background(), c, orgPath(c)+"/service-tokens", nil)
	if err != nil {
		return nil, connection.Classify(err, "read_service_tokens")
	}
	out := make([]any, 0, len(tokens))
	for i := range tokens {
		t := &tokens[i]
		res, err := CreateResource(o.MqlRuntime, "planetscale.serviceToken", map[string]*llx.RawData{
			"id":               llx.StringData(t.ID),
			"name":             llx.StringDataPtr(t.Name),
			"displayName":      llx.StringData(t.DisplayName),
			"cidrs":            llx.ArrayData(stringsToAny(t.CIDRs), types.String),
			"createdAt":        llx.TimeDataPtr(t.CreatedAt),
			"updatedAt":        llx.TimeDataPtr(t.UpdatedAt),
			"expiresAt":        llx.TimeDataPtr(t.ExpiresAt),
			"lastUsedAt":       llx.TimeDataPtr(t.LastUsedAt),
			"lastUsedIp":       llx.StringDataPtr(t.LastUsedIP),
			"lastUsedLocation": llx.StringDataPtr(t.LastUsedLocation),
			"createdByName":    llx.StringDataPtr(t.ActorDisplayName),
			"createdByType":    llx.StringDataPtr(t.ActorType),
		})
		if err != nil {
			return nil, err
		}
		token := res.(*mqlPlanetscaleServiceToken)
		token.org = o
		token.cacheCreator = userActor(t.ActorID, t.ActorType)
		// The list answer may leave service_token_accesses null; accesses()
		// then reads the token on its own.
		token.cacheAccesses = t.Accesses
		token.accessesListed = t.Accesses != nil
		out = append(out, token)
	}
	return out, nil
}

func (o *mqlPlanetscaleOrganization) auditLog() ([]any, error) {
	c := conn(o.MqlRuntime)
	entries, truncated, err := c.AuditLog(context.Background(), connection.AuditLogWindow{
		Since: time.Now().Add(-auditLogWindow),
		Max:   auditLogMax,
	})
	if err != nil {
		return nil, connection.Classify(err, "read_audit_logs")
	}
	if truncated {
		log.Warn().Str("organization", c.Organization()).Int("entries", len(entries)).
			Msgf("planetscale> the audit log of the last 7 days holds more than %d entries; only the newest %d are read", auditLogMax, auditLogMax)
	}
	out := make([]any, 0, len(entries))
	for i := range entries {
		e := &entries[i]
		res, err := CreateResource(o.MqlRuntime, "planetscale.auditLogEntry", map[string]*llx.RawData{
			"id":                   llx.StringData(e.ID),
			"action":               llx.StringData(e.Action),
			"auditAction":          llx.StringData(e.AuditAction),
			"actorId":              llx.StringDataPtr(e.ActorID),
			"actorType":            llx.StringDataPtr(e.ActorType),
			"actorName":            llx.StringData(e.ActorDisplayName),
			"auditableId":          llx.StringDataPtr(e.AuditableID),
			"auditableType":        llx.StringDataPtr(e.AuditableType),
			"auditableDisplayName": llx.StringData(e.AuditableDisplayName),
			"targetId":             llx.StringDataPtr(e.TargetID),
			"targetType":           llx.StringDataPtr(e.TargetType),
			"targetDisplayName":    llx.StringDataPtr(e.TargetDisplayName),
			"remoteIp":             llx.StringDataPtr(e.RemoteIP),
			"location":             llx.StringDataPtr(e.Location),
			"createdAt":            llx.TimeDataPtr(e.CreatedAt),
		})
		if err != nil {
			return nil, err
		}
		entry := res.(*mqlPlanetscaleAuditLogEntry)
		entry.org = o
		entry.cacheActor = userActor(e.ActorID, e.ActorType)
		out = append(out, entry)
	}
	return out, nil
}

// findDatabaseByID returns the organization's database with the given ID from
// the already-listed databases, or nil. The index is built once, on first use.
func (o *mqlPlanetscaleOrganization) findDatabaseByID(id string) (*mqlPlanetscaleDatabase, error) {
	if id == "" {
		return nil, nil
	}
	o.databasesLock.Lock()
	defer o.databasesLock.Unlock()
	if o.databasesByID == nil {
		dbs := o.GetDatabases()
		if dbs.Error != nil {
			return nil, dbs.Error
		}
		o.databasesByID = make(map[string]*mqlPlanetscaleDatabase, len(dbs.Data))
		for _, d := range dbs.Data {
			db := d.(*mqlPlanetscaleDatabase)
			o.databasesByID[db.Id.Data] = db
		}
	}
	return o.databasesByID[id], nil
}

// findMemberByUserID returns the organization's member whose user has the
// given ID from the already-listed members, or nil.
func (o *mqlPlanetscaleOrganization) findMemberByUserID(userID string) (*mqlPlanetscaleMember, error) {
	if userID == "" {
		return nil, nil
	}
	o.membersLock.Lock()
	defer o.membersLock.Unlock()
	if o.membersByUser == nil {
		members := o.GetMembers()
		if members.Error != nil {
			return nil, members.Error
		}
		o.membersByUser = make(map[string]*mqlPlanetscaleMember, len(members.Data))
		for _, x := range members.Data {
			m := x.(*mqlPlanetscaleMember)
			o.membersByUser[m.UserId.Data] = m
		}
	}
	return o.membersByUser[userID], nil
}

// creatorField resolves a createdBy() accessor from the actor of a list
// answer, and marks the field null when the actor is not a current member.
func creatorField(org *mqlPlanetscaleOrganization, actor *connection.Actor, field *plugin.TValue[*mqlPlanetscaleMember]) (*mqlPlanetscaleMember, error) {
	if org == nil || actor == nil || actor.ID == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	m, err := org.findMemberByUserID(actor.ID)
	if err != nil {
		return nil, err
	}
	if m == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return m, nil
}

// userActor returns the actor behind an actor ID and type when the actor is a
// user, the only kind that can resolve to a member. Any other actor, such as a
// service token, and an absent ID give nil.
func userActor(id, actorType *string) *connection.Actor {
	if id == nil || *id == "" || actorType == nil || !strings.EqualFold(*actorType, "User") {
		return nil
	}
	return &connection.Actor{ID: *id}
}

// actorName is the display name of an actor, or nil when the answer carried
// no actor.
func actorName(actor *connection.Actor) *string {
	if actor == nil {
		return nil
	}
	return &actor.DisplayName
}

func stringsToAny(ss []string) []any {
	out := make([]any, 0, len(ss))
	for _, s := range ss {
		out = append(out, s)
	}
	return out
}

func (m *mqlPlanetscaleMember) id() (string, error) {
	return "planetscale.member/" + m.Id.Data, nil
}

type mqlPlanetscaleAuditLogEntryInternal struct {
	org        *mqlPlanetscaleOrganization
	cacheActor *connection.Actor
}

func (e *mqlPlanetscaleAuditLogEntry) id() (string, error) {
	return "planetscale.auditLogEntry/" + e.Id.Data, nil
}

func (e *mqlPlanetscaleAuditLogEntry) actor() (*mqlPlanetscaleMember, error) {
	return creatorField(e.org, e.cacheActor, &e.Actor)
}
