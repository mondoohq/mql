// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/digitalocean/godo"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/digitalocean/connection"
)

// ----- sessions -----

func listHostedAgentSessions(ctx context.Context, svc godo.HostedAgentsService) ([]godo.HostedAgentSession, error) {
	return paginateToken(ctx, func(ctx context.Context, token string) ([]godo.HostedAgentSession, string, error) {
		page, _, err := svc.ListSessions(ctx, &godo.HostedAgentSessionListOptions{PageToken: token, PageSize: hostedAgentPageSize})
		if err != nil {
			return nil, "", err
		}
		if page == nil {
			return nil, "", nil
		}
		return page.Sessions, page.NextPageToken, nil
	})
}

// optionalBool returns null for an absent value instead of false.
func optionalBool(present, v bool) *llx.RawData {
	if !present {
		return llx.NilData
	}
	return llx.BoolData(v)
}

// hostedAgentSessionArgs maps a session to its MQL fields. The effective
// manifest, provider auth state, repository hint, sandbox id, and OpenAI
// correlation ids are left out: they carry workload content or support
// identifiers, not configuration an audit reads.
func hostedAgentSessionArgs(s *godo.HostedAgentSession) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.hostedAgentSession", s.SessionID)
	if err != nil {
		return nil, err
	}
	m := s.Mutability
	hasM := m != nil
	if m == nil {
		m = &godo.HostedAgentSessionMutability{}
	}
	pauseReason := llx.NilData
	if s.PauseReason != "" {
		pauseReason = llx.StringData(string(s.PauseReason))
	}
	originProduct, originVerified := "", llx.NilData
	if s.Origin != nil {
		originProduct = string(s.Origin.Product)
		originVerified = llx.BoolData(s.Origin.Verified)
	}
	return map[string]*llx.RawData{
		"__id":                  llx.StringData(id),
		"id":                    llx.StringData(s.SessionID),
		"name":                  llx.StringData(s.Name),
		"agentKind":             llx.StringData(string(s.AgentKind)),
		"status":                llx.StringData(string(s.Status)),
		"pauseReason":           pauseReason,
		"region":                hostedAgentRegion(s.Region),
		"keepWarm":              llx.BoolData(s.KeepWarm),
		"resumeOnTopoffEnabled": llx.BoolData(s.ResumeOnTopoff),
		"configDrifted":         llx.BoolData(s.ConfigDrifted),
		"modelMutable":          optionalBool(hasM, m.Model),
		"envMutable":            optionalBool(hasM, m.Env),
		"secretsMutable":        optionalBool(hasM, m.Secrets),
		"toolsMutable":          optionalBool(hasM, m.Tools),
		"permissionsMutable":    optionalBool(hasM, m.Permissions),
		"egressMutable":         optionalBool(hasM, m.Egress),
		"originProduct":         llx.StringData(originProduct),
		"originVerified":        originVerified,
		"createdAt":             llx.TimeDataPtr(hostedAgentTime(s.CreatedAt)),
		"lastEventAt":           llx.TimeDataPtr(hostedAgentTime(s.LastEventAt)),
	}, nil
}

// mqlDigitaloceanHostedAgentSessionInternal keeps the ids of the config,
// workspace, and parent session the session names, which the typed
// accessors resolve from the listings.
type mqlDigitaloceanHostedAgentSessionInternal struct {
	cacheConfigID        string
	cacheWorkspaceID     string
	cacheParentSessionID string
}

func (r *mqlDigitalocean) hostedAgentSessions() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	sessions, err := listHostedAgentSessions(context.Background(), conn.Client().HostedAgents)
	if err != nil {
		return nil, classifyDoError(err)
	}
	out := make([]any, 0, len(sessions))
	for i := range sessions {
		s := &sessions[i]
		args, err := hostedAgentSessionArgs(s)
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.hostedAgentSession", args)
		if err != nil {
			return nil, err
		}
		ms := res.(*mqlDigitaloceanHostedAgentSession)
		ms.cacheConfigID = s.ConfigID
		ms.cacheWorkspaceID = s.WorkspaceID
		ms.cacheParentSessionID = s.ParentSessionID
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDigitaloceanHostedAgentSession) id() (string, error) {
	return resourceID("digitalocean.hostedAgentSession", r.Id.Data)
}

// hostedAgentSessionByID resolves a session from the team's session listing,
// read once per scan.
func (r *mqlDigitalocean) hostedAgentSessionByID(id string) (*mqlDigitaloceanHostedAgentSession, error) {
	r.hostedAgentSessionIndexOnce.Do(func() {
		sessions := r.GetHostedAgentSessions()
		if sessions.Error != nil {
			r.hostedAgentSessionIndexErr = sessions.Error
			return
		}
		idx := make(map[string]*mqlDigitaloceanHostedAgentSession, len(sessions.Data))
		for _, s := range sessions.Data {
			ms := s.(*mqlDigitaloceanHostedAgentSession)
			idx[ms.Id.Data] = ms
		}
		r.hostedAgentSessionIndex = idx
	})
	if r.hostedAgentSessionIndexErr != nil {
		return nil, r.hostedAgentSessionIndexErr
	}
	return r.hostedAgentSessionIndex[id], nil
}

// hostedAgentSessionRef resolves the session an id names, or null when the id
// is empty or the listing no longer holds the session.
func hostedAgentSessionRef(runtime *plugin.Runtime, id string, target *plugin.TValue[*mqlDigitaloceanHostedAgentSession]) (*mqlDigitaloceanHostedAgentSession, error) {
	if id == "" {
		target.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	parent, err := parentDigitalocean(runtime)
	if err != nil {
		return nil, err
	}
	s, err := parent.hostedAgentSessionByID(id)
	if err != nil {
		return nil, err
	}
	if s == nil {
		target.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return s, nil
}

func (r *mqlDigitaloceanHostedAgentSession) config() (*mqlDigitaloceanHostedAgentConfig, error) {
	return hostedAgentConfigRef(r.MqlRuntime, r.cacheConfigID, &r.Config)
}

func (r *mqlDigitaloceanHostedAgentSession) parentSession() (*mqlDigitaloceanHostedAgentSession, error) {
	return hostedAgentSessionRef(r.MqlRuntime, r.cacheParentSessionID, &r.ParentSession)
}

func (r *mqlDigitaloceanHostedAgentSession) workspace() (*mqlDigitaloceanHostedAgentWorkspace, error) {
	if r.cacheWorkspaceID == "" {
		r.Workspace.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	w, err := parent.hostedAgentWorkspaceByID(r.cacheWorkspaceID)
	if err != nil {
		return nil, err
	}
	if w == nil {
		r.Workspace.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return w, nil
}

// sessions returns the sessions started from this config, filtered from the
// session listing.
func (r *mqlDigitaloceanHostedAgentConfig) sessions() ([]any, error) {
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	all := parent.GetHostedAgentSessions()
	if all.Error != nil {
		return nil, all.Error
	}
	out := []any{}
	for _, s := range all.Data {
		ms := s.(*mqlDigitaloceanHostedAgentSession)
		if ms.cacheConfigID != "" && ms.cacheConfigID == r.Id.Data {
			out = append(out, ms)
		}
	}
	return out, nil
}

func (r *mqlDigitaloceanHostedAgentTrigger) boundSession() (*mqlDigitaloceanHostedAgentSession, error) {
	return hostedAgentSessionRef(r.MqlRuntime, r.cacheBoundSessionID, &r.BoundSession)
}

// ----- templates -----

func listHostedAgentTemplates(ctx context.Context, svc godo.HostedAgentsService) ([]godo.HostedAgentTemplate, error) {
	return paginateToken(ctx, func(ctx context.Context, token string) ([]godo.HostedAgentTemplate, string, error) {
		page, _, err := svc.ListTemplates(ctx, &godo.HostedAgentTemplateListOptions{PageToken: token, PageSize: hostedAgentPageSize})
		if err != nil {
			return nil, "", err
		}
		if page == nil {
			return nil, "", nil
		}
		return page.Templates, page.NextPageToken, nil
	})
}

func hostedAgentTemplateArgs(t *godo.HostedAgentTemplate) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.hostedAgentTemplate", t.TemplateID)
	if err != nil {
		return nil, err
	}
	var base string
	var image godo.HostedAgentTemplateImageSource
	if t.Spec != nil {
		base = t.Spec.BaseTemplate
		if t.Spec.Image != nil {
			image = *t.Spec.Image
		}
	}
	return map[string]*llx.RawData{
		"__id":            llx.StringData(id),
		"id":              llx.StringData(t.TemplateID),
		"name":            llx.StringData(t.Name),
		"status":          llx.StringData(string(t.Status)),
		"baseTemplate":    llx.StringData(base),
		"imageRegistry":   llx.StringData(image.Registry),
		"imageRepository": llx.StringData(image.Repository),
		"imageTag":        llx.StringData(image.Tag),
		"imageDigest":     llx.StringData(image.Digest),
		"createdAt":       llx.TimeDataPtr(hostedAgentTime(t.CreatedAt)),
		"updatedAt":       llx.TimeDataPtr(hostedAgentTime(t.UpdatedAt)),
	}, nil
}

func (r *mqlDigitalocean) hostedAgentTemplates() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	templates, err := listHostedAgentTemplates(context.Background(), conn.Client().HostedAgents)
	if err != nil {
		return nil, classifyDoError(err)
	}
	out := make([]any, 0, len(templates))
	for i := range templates {
		args, err := hostedAgentTemplateArgs(&templates[i])
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.hostedAgentTemplate", args)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDigitaloceanHostedAgentTemplate) id() (string, error) {
	return resourceID("digitalocean.hostedAgentTemplate", r.Id.Data)
}

// ----- persistent workspaces -----

// listHostedAgentWorkspaces walks every persistent workspace. A page can be
// empty while a next token is still set, so the walk follows the token
// rather than stopping on an empty page.
func listHostedAgentWorkspaces(ctx context.Context, svc godo.HostedAgentsService) ([]godo.HostedAgentWorkspace, error) {
	return paginateToken(ctx, func(ctx context.Context, token string) ([]godo.HostedAgentWorkspace, string, error) {
		page, _, err := svc.ListWorkspaces(ctx, &godo.HostedAgentWorkspaceListOptions{PageToken: token, PageSize: hostedAgentPageSize})
		if err != nil {
			return nil, "", err
		}
		if page == nil {
			return nil, "", nil
		}
		return page.Workspaces, page.NextPageToken, nil
	})
}

func hostedAgentWorkspaceArgs(w *godo.HostedAgentWorkspace) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.hostedAgentWorkspace", w.WorkspaceID)
	if err != nil {
		return nil, err
	}
	lastSaved := llx.NilData
	if w.LastSavedAt != nil {
		lastSaved = llx.TimeDataPtr(hostedAgentTime(*w.LastSavedAt))
	}
	return map[string]*llx.RawData{
		"__id":         llx.StringData(id),
		"id":           llx.StringData(w.WorkspaceID),
		"name":         llx.StringData(w.Name),
		"state":        llx.StringData(string(w.State)),
		"sizeLimitGib": llx.IntData(int64(w.SizeLimitGiB)),
		"bytesUsed":    llx.IntData(w.BytesUsed),
		"lastSavedAt":  lastSaved,
		"createdBy":    llx.StringData(w.CreatedBy),
		"updatedBy":    llx.StringData(w.UpdatedBy),
		"createdAt":    llx.TimeDataPtr(hostedAgentTime(w.CreatedAt)),
		"updatedAt":    llx.TimeDataPtr(hostedAgentTime(w.UpdatedAt)),
	}, nil
}

// mqlDigitaloceanHostedAgentWorkspaceInternal keeps the id of the session
// that holds the workspace, which attachedSession() resolves from the
// session listing.
type mqlDigitaloceanHostedAgentWorkspaceInternal struct {
	cacheAttachedSessionID string
}

func (r *mqlDigitalocean) hostedAgentWorkspaces() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	workspaces, err := listHostedAgentWorkspaces(context.Background(), conn.Client().HostedAgents)
	if err != nil {
		return nil, classifyDoError(err)
	}
	out := make([]any, 0, len(workspaces))
	for i := range workspaces {
		args, err := hostedAgentWorkspaceArgs(&workspaces[i])
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.hostedAgentWorkspace", args)
		if err != nil {
			return nil, err
		}
		res.(*mqlDigitaloceanHostedAgentWorkspace).cacheAttachedSessionID = workspaces[i].AttachedSessionID
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDigitaloceanHostedAgentWorkspace) id() (string, error) {
	return resourceID("digitalocean.hostedAgentWorkspace", r.Id.Data)
}

// hostedAgentWorkspaceByID resolves a workspace from the team's workspace
// listing, read once per scan.
func (r *mqlDigitalocean) hostedAgentWorkspaceByID(id string) (*mqlDigitaloceanHostedAgentWorkspace, error) {
	r.hostedAgentWorkspaceIndexOnce.Do(func() {
		workspaces := r.GetHostedAgentWorkspaces()
		if workspaces.Error != nil {
			r.hostedAgentWorkspaceIndexErr = workspaces.Error
			return
		}
		idx := make(map[string]*mqlDigitaloceanHostedAgentWorkspace, len(workspaces.Data))
		for _, w := range workspaces.Data {
			mw := w.(*mqlDigitaloceanHostedAgentWorkspace)
			idx[mw.Id.Data] = mw
		}
		r.hostedAgentWorkspaceIndex = idx
	})
	if r.hostedAgentWorkspaceIndexErr != nil {
		return nil, r.hostedAgentWorkspaceIndexErr
	}
	return r.hostedAgentWorkspaceIndex[id], nil
}

func (r *mqlDigitaloceanHostedAgentWorkspace) attachedSession() (*mqlDigitaloceanHostedAgentSession, error) {
	return hostedAgentSessionRef(r.MqlRuntime, r.cacheAttachedSessionID, &r.AttachedSession)
}
