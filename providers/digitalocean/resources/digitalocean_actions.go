// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strconv"

	"github.com/digitalocean/godo"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/digitalocean/connection"
)

// Action resource types the accessors resolve.
const (
	actionResourceDroplet = "droplet"
	actionResourceImage   = "image"
)

// actionArgs maps one account action. The region slug is read from the
// embedded region when the flat slug is absent.
func actionArgs(a *godo.Action) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.action", strconv.Itoa(a.ID))
	if err != nil {
		return nil, err
	}
	region := a.RegionSlug
	if region == "" && a.Region != nil {
		region = a.Region.Slug
	}
	return map[string]*llx.RawData{
		"__id":         llx.StringData(id),
		"id":           llx.IntData(int64(a.ID)),
		"type":         llx.StringData(a.Type),
		"status":       llx.StringData(a.Status),
		"startedAt":    llx.TimeDataPtr(gradientaiTime(a.StartedAt)),
		"completedAt":  llx.TimeDataPtr(gradientaiTime(a.CompletedAt)),
		"resourceType": llx.StringData(a.ResourceType),
		"resourceId":   intOrNull(int64(a.ResourceID)),
		"region":       stringOrNull(region),
	}, nil
}

func (r *mqlDigitalocean) actions() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	actions, err := paginate(context.Background(), conn.Client().Actions.List)
	if err != nil {
		return nil, classifyDoError(err)
	}
	out := make([]any, 0, len(actions))
	for i := range actions {
		args, err := actionArgs(&actions[i])
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.action", args)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDigitaloceanAction) droplet() (*mqlDigitaloceanDroplet, error) {
	if r.ResourceType.Data != actionResourceDroplet {
		r.Droplet.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return dropletRef(r.MqlRuntime, r.ResourceId.Data, &r.Droplet)
}

func (r *mqlDigitaloceanAction) image() (*mqlDigitaloceanImage, error) {
	if r.ResourceType.Data != actionResourceImage || r.ResourceId.Data == 0 {
		r.Image.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	images, err := parent.imagesByIDs([]int{int(r.ResourceId.Data)})
	if err != nil {
		return nil, err
	}
	if len(images) == 0 {
		r.Image.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return images[0].(*mqlDigitaloceanImage), nil
}
