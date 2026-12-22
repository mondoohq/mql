// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/n8n/connection"
)

// mqlN8nInternal holds the project list. A project is known by ID from the
// workflows and credentials it owns even where the instance's license does not
// include the project list, so the resource carries only the ID and reads its
// other fields from here. The error is kept too: an unlicensed instance
// answers every read the same way.
type mqlN8nInternal struct {
	projectsOnce sync.Once
	projectList  []connection.Project
	projectsErr  error
}

func (r *mqlN8n) loadProjects() ([]connection.Project, error) {
	r.projectsOnce.Do(func() {
		r.projectList, r.projectsErr = n8nConnection(r.MqlRuntime).Client().Projects(context.Background())
	})
	return r.projectList, r.projectsErr
}

func (r *mqlN8n) projects() ([]any, error) {
	projects, err := r.loadProjects()
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(projects))
	for _, p := range projects {
		res, err := newProject(r.MqlRuntime, p.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func newProject(runtime *plugin.Runtime, id string) (*mqlN8nProject, error) {
	res, err := CreateResource(runtime, ResourceN8nProject, map[string]*llx.RawData{
		"id": llx.StringData(id),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlN8nProject), nil
}

// ownerProject resolves the project that owns a workflow or a credential into
// field.
func ownerProject(runtime *plugin.Runtime, id string, field *plugin.TValue[*mqlN8nProject]) (*mqlN8nProject, error) {
	if id == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newProject(runtime, id)
}

func findProject(projects []connection.Project, id string) (connection.Project, error) {
	for _, p := range projects {
		if p.ID == id {
			return p, nil
		}
	}
	return connection.Project{}, llx.NotFound(fmt.Errorf("n8n.project with id %q not found", id))
}

func (r *mqlN8nProject) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlN8nProject) record() (connection.Project, error) {
	root, err := rootResource(r.MqlRuntime)
	if err != nil {
		return connection.Project{}, err
	}
	projects, err := root.loadProjects()
	if err != nil {
		return connection.Project{}, err
	}
	return findProject(projects, r.Id.Data)
}

func (r *mqlN8nProject) name() (string, error) {
	p, err := r.record()
	return p.Name, err
}

func (r *mqlN8nProject) compute_type() (string, error) {
	p, err := r.record()
	return p.Type, err
}

func (r *mqlN8nProject) description() (string, error) {
	p, err := r.record()
	if err == nil && p.Description == "" {
		r.Description.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return p.Description, err
}

func (r *mqlN8nProject) createdAt() (*time.Time, error) {
	p, err := r.record()
	return p.CreatedAt, err
}

func (r *mqlN8nProject) updatedAt() (*time.Time, error) {
	p, err := r.record()
	return p.UpdatedAt, err
}

func (r *mqlN8nProject) createdBy() (*mqlN8nUser, error) {
	p, err := r.record()
	if err != nil {
		return nil, err
	}
	return listedUser(r.MqlRuntime, p.CreatorID, &r.CreatedBy)
}

// listedUser resolves an account ID against the instance's user list into
// field.
func listedUser(runtime *plugin.Runtime, id string, field *plugin.TValue[*mqlN8nUser]) (*mqlN8nUser, error) {
	if id == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	index, err := usersByID(runtime)
	if err != nil {
		return nil, err
	}
	user, ok := index[id]
	if !ok {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return user, nil
}

func (r *mqlN8nProject) users() ([]any, error) {
	users, err := n8nConnection(r.MqlRuntime).Client().ProjectUsers(context.Background(), r.Id.Data)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(users))
	for _, u := range users {
		res, err := newUser(r.MqlRuntime, u)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlN8nProject) members() ([]any, error) {
	members, err := n8nConnection(r.MqlRuntime).Client().ProjectMembers(context.Background(), r.Id.Data)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(members))
	for _, m := range members {
		res, err := CreateResource(r.MqlRuntime, ResourceN8nProjectMember, map[string]*llx.RawData{
			// One account is a member of many projects, with a role in each.
			"__id": llx.StringData(r.Id.Data + "/" + m.ID),
			"id":   llx.StringData(m.ID),
			"role": optString(m.Role),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlN8nProjectMember) user() (*mqlN8nUser, error) {
	return listedUser(r.MqlRuntime, r.Id.Data, &r.User)
}

func (r *mqlN8nProject) workflows() ([]any, error) {
	root, err := rootResource(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	list := root.GetWorkflows()
	if list.Error != nil {
		return nil, list.Error
	}
	return ownedWorkflows(list.Data, r.Id.Data), nil
}

func ownedWorkflows(workflows []any, projectID string) []any {
	out := []any{}
	for _, item := range workflows {
		if wf, ok := item.(*mqlN8nWorkflow); ok && wf.projectID == projectID {
			out = append(out, wf)
		}
	}
	return out
}
