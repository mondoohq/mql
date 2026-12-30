// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/sharedfilesystems/v2/sharetypes"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

const (
	// Extra specifications gophercloud names in sharetypes.ExtraSpecsOpts.
	shareTypeSpecDriverHandlesShareServers = "driver_handles_share_servers"
	shareTypeSpecSnapshotSupport           = "snapshot_support"
)

// shareTypeRecord is one share type of a list answer. gophercloud's ShareType
// reads the visibility from `os-share-type-access:is_public` only, and its
// list extraction does not apply the rename to `share_type_access:is_public`
// that its Get does. Read through it, every share type of a Manila that uses
// the new name would report as private, so the list is decoded here with both
// names.
type shareTypeRecord struct {
	ID                 string         `json:"id"`
	Name               string         `json:"name"`
	Description        *string        `json:"description"`
	IsDefault          *bool          `json:"is_default"`
	IsPublic           *bool          `json:"share_type_access:is_public"`
	LegacyIsPublic     *bool          `json:"os-share-type-access:is_public"`
	RequiredExtraSpecs map[string]any `json:"required_extra_specs"`
	ExtraSpecs         map[string]any `json:"extra_specs"`
}

// public returns the visibility of the share type under either of its two
// names, or nil when the answer carries neither.
func (r *shareTypeRecord) public() *bool {
	if r.IsPublic != nil {
		return r.IsPublic
	}
	return r.LegacyIsPublic
}

// driverHandlesShareServers reads the specification from the required extra
// specifications and, when it is not set there, from the extra ones. Manila
// can answer with no required specifications at all and still carry the value
// among the extra ones.
func (r *shareTypeRecord) driverHandlesShareServers() *bool {
	if v := specBool(r.RequiredExtraSpecs, shareTypeSpecDriverHandlesShareServers); v != nil {
		return v
	}
	return specBool(r.ExtraSpecs, shareTypeSpecDriverHandlesShareServers)
}

// specBool reads a boolean extra specification. Manila answers with a JSON
// boolean or with a string such as "True" or "false". A specification that is
// absent, or that holds anything else, is nil: it is unknown, not false.
func specBool(specs map[string]any, key string) *bool {
	switch v := specs[key].(type) {
	case bool:
		return &v
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true":
			return new(true)
		case "false":
			return new(false)
		}
	}
	return nil
}

// specStrings renders extra specifications as strings. Manila answers most of
// them as strings, and some as JSON booleans or numbers.
func specStrings(specs map[string]any) map[string]any {
	out := make(map[string]any, len(specs))
	for k, v := range specs {
		switch t := v.(type) {
		case string:
			out[k] = t
		case nil:
			out[k] = ""
		default:
			out[k] = fmt.Sprint(t)
		}
	}
	return out
}

// manilaMicroversionUnsupported reports whether err is the 406 of a Manila
// whose maximum microversion is below the one the connection asks for. The
// other Manila lists read that as "no data".
func manilaMicroversionUnsupported(err error) bool {
	var resp gophercloud.ErrUnexpectedResponseCode
	return errors.As(err, &resp) && resp.Actual == http.StatusNotAcceptable
}

// listShareTypes reads the share types the token can see. The API has no
// pagination for them.
func listShareTypes(client *gophercloud.ServiceClient) ([]shareTypeRecord, error) {
	pages, err := sharetypes.List(client, nil).AllPages(ctx())
	if err != nil {
		if manilaMicroversionUnsupported(err) {
			return nil, nil
		}
		return nil, classifyResponseError(err)
	}
	page, ok := pages.(sharetypes.ShareTypePage)
	if !ok {
		return nil, fmt.Errorf("unexpected share type list page %T", pages)
	}
	var body struct {
		ShareTypes []shareTypeRecord `json:"share_types"`
	}
	if err := page.ExtractInto(&body); err != nil {
		return nil, err
	}
	return body.ShareTypes, nil
}

// accessProjectIDs returns the distinct projects of a share type's access
// list, in the order of the answer.
func accessProjectIDs(access []sharetypes.ShareTypeAccess) []string {
	out := make([]string, 0, len(access))
	seen := make(map[string]struct{}, len(access))
	for _, a := range access {
		if a.ProjectID == "" {
			continue
		}
		if _, ok := seen[a.ProjectID]; ok {
			continue
		}
		seen[a.ProjectID] = struct{}{}
		out = append(out, a.ProjectID)
	}
	return out
}

// listShareTypeAccess reads the projects a share type is shared with. A
// refused call is an error.
func listShareTypeAccess(client *gophercloud.ServiceClient, typeID string) ([]string, error) {
	access, err := sharetypes.ShowAccess(ctx(), client, typeID).Extract()
	if err != nil {
		return nil, classifyResponseError(err)
	}
	return accessProjectIDs(access), nil
}

// listedShareType returns the share type with the given id from a share type
// list, or nil when the list does not hold it.
func listedShareType(list []any, id string) *mqlOpenstackSharedfilesystemShareType {
	for _, raw := range list {
		if t, ok := raw.(*mqlOpenstackSharedfilesystemShareType); ok && t.Id.Data == id {
			return t
		}
	}
	return nil
}

// listedShare returns the share with the given id from a share list, or nil
// when the list does not hold it.
func listedShare(list []any, id string) *mqlOpenstackSharedfilesystemShare {
	for _, raw := range list {
		if s, ok := raw.(*mqlOpenstackSharedfilesystemShare); ok && s.Id.Data == id {
			return s
		}
	}
	return nil
}

// sharesOfType returns the shares of a share list that use the share type.
func sharesOfType(list []any, typeID string) []any {
	out := []any{}
	for _, raw := range list {
		if s, ok := raw.(*mqlOpenstackSharedfilesystemShare); ok && s.ShareType.Data == typeID {
			out = append(out, s)
		}
	}
	return out
}

// ---- openstack.sharedfilesystem.shareType ----

func (r *mqlOpenstackSharedfilesystemShareType) id() (string, error) {
	return "openstack.sharedfilesystem.shareType/" + r.Id.Data, nil
}

func (o *mqlOpenstack) shareTypes() ([]any, error) {
	client, err := conn(o.MqlRuntime).SharedFileSystemClient()
	if err != nil {
		if serviceMissing(err) {
			return []any{}, nil
		}
		return nil, err
	}
	items, err := listShareTypes(client)
	if err != nil {
		return nil, err
	}

	out := make([]any, 0, len(items))
	for i := range items {
		t := &items[i]
		res, err := CreateResource(o.MqlRuntime, "openstack.sharedfilesystem.shareType", map[string]*llx.RawData{
			"__id":                      llx.StringData("openstack.sharedfilesystem.shareType/" + t.ID),
			"id":                        llx.StringData(t.ID),
			"name":                      llx.StringData(t.Name),
			"description":               llx.StringDataPtr(t.Description),
			"isPublic":                  llx.BoolDataPtr(t.public()),
			"isDefault":                 llx.BoolDataPtr(t.IsDefault),
			"requiredExtraSpecs":        llx.MapData(specStrings(t.RequiredExtraSpecs), types.String),
			"extraSpecs":                llx.MapData(specStrings(t.ExtraSpecs), types.String),
			"driverHandlesShareServers": llx.BoolDataPtr(t.driverHandlesShareServers()),
			"snapshotSupport":           llx.BoolDataPtr(specBool(t.ExtraSpecs, shareTypeSpecSnapshotSupport)),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// accessProjectIds reads the access list of a share type that is not public.
// A public share type has no access list, so it is not asked for one.
func (r *mqlOpenstackSharedfilesystemShareType) accessProjectIds() ([]any, error) {
	if !r.IsPublic.IsNull() && r.IsPublic.Data {
		return []any{}, nil
	}
	client, err := conn(r.MqlRuntime).SharedFileSystemClient()
	if err != nil {
		return nil, err
	}
	ids, err := listShareTypeAccess(client, r.Id.Data)
	if err != nil {
		return nil, err
	}
	return stringSlice(ids), nil
}

// accessProjects resolves the access list through the project list the
// connection already holds. A project the credentials cannot read is left
// out, not returned as a project with nothing but an id; accessProjectIds
// still names it. The scoped project is the one exception a token that may
// not list projects can still read, so it goes through the project lookup.
func (r *mqlOpenstackSharedfilesystemShareType) accessProjects() ([]any, error) {
	ids := r.GetAccessProjectIds()
	if ids.Error != nil {
		return nil, ids.Error
	}
	if len(ids.Data) == 0 {
		return []any{}, nil
	}
	root, err := CreateResource(r.MqlRuntime, "openstack", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	list := root.(*mqlOpenstack).GetProjects()
	scopedID := conn(r.MqlRuntime).ProjectID()

	out := make([]any, 0, len(ids.Data))
	for _, raw := range ids.Data {
		id, _ := raw.(string)
		if list.Error == nil {
			if p := listedProject(list.Data, id); p != nil {
				out = append(out, p)
				continue
			}
		}
		if id == scopedID {
			res, err := NewResource(r.MqlRuntime, "openstack.project", map[string]*llx.RawData{
				"id": llx.StringData(id),
			})
			if err != nil {
				return nil, err
			}
			out = append(out, res)
			continue
		}
		if list.Error != nil {
			// A list that could not be read says nothing about another
			// project, so the refusal is returned, not a shorter list.
			return nil, list.Error
		}
	}
	return out, nil
}

func (r *mqlOpenstackSharedfilesystemShareType) shares() ([]any, error) {
	root, err := CreateResource(r.MqlRuntime, "openstack", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	list := root.(*mqlOpenstack).GetShares()
	if list.Error != nil {
		return nil, list.Error
	}
	return sharesOfType(list.Data, r.Id.Data), nil
}

// compute_type resolves the share type through the share type list. The
// share's shareType field holds the id of the type.
func (r *mqlOpenstackSharedfilesystemShare) compute_type() (*mqlOpenstackSharedfilesystemShareType, error) {
	null := func() (*mqlOpenstackSharedfilesystemShareType, error) {
		r.Type.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if r.ShareType.Data == "" {
		return null()
	}
	root, err := CreateResource(r.MqlRuntime, "openstack", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	list := root.(*mqlOpenstack).GetShareTypes()
	if list.Error != nil {
		return nil, list.Error
	}
	if t := listedShareType(list.Data, r.ShareType.Data); t != nil {
		return t, nil
	}
	return null()
}
