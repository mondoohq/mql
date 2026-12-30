// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strconv"
	"strings"

	"github.com/digitalocean/godo"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/digitalocean/connection"
	"go.mondoo.com/mql/types"
)

type mqlDigitaloceanDropletAutoscalePoolInternal struct {
	templateVpcUUID   string
	templateProjectID string
	cacheTemplate     *godo.DropletAutoscaleResourceTemplate
}

func (r *mqlDigitalocean) dropletAutoscalePools() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()

	pools, err := paginate(context.Background(), client.DropletAutoscale.List)
	if err != nil {
		return nil, err
	}

	all := make([]any, 0, len(pools))
	for _, p := range pools {
		if p == nil {
			continue
		}

		var minInstances, maxInstances, targetNumberInstances, cooldownMinutes int64
		var targetCPU, targetMem float64
		if p.Config != nil {
			minInstances = int64(p.Config.MinInstances)
			maxInstances = int64(p.Config.MaxInstances)
			targetNumberInstances = int64(p.Config.TargetNumberInstances)
			cooldownMinutes = int64(p.Config.CooldownMinutes)
			targetCPU = p.Config.TargetCPUUtilization
			targetMem = p.Config.TargetMemoryUtilization
		}

		var currentCPU, currentMem float64
		if p.CurrentUtilization != nil {
			currentCPU = p.CurrentUtilization.CPU
			currentMem = p.CurrentUtilization.Memory
		}

		template := autoscaleTemplateDict(p.DropletTemplate)

		res, err := CreateResource(r.MqlRuntime, "digitalocean.dropletAutoscalePool", map[string]*llx.RawData{
			"id":                       llx.StringData(p.ID),
			"name":                     llx.StringData(p.Name),
			"status":                   llx.StringData(p.Status),
			"minInstances":             llx.IntData(minInstances),
			"maxInstances":             llx.IntData(maxInstances),
			"targetCpuUtilization":     llx.FloatData(targetCPU),
			"targetMemoryUtilization":  llx.FloatData(targetMem),
			"cooldownMinutes":          llx.IntData(cooldownMinutes),
			"targetNumberInstances":    llx.IntData(targetNumberInstances),
			"currentCpuUtilization":    llx.FloatData(currentCPU),
			"currentMemoryUtilization": llx.FloatData(currentMem),
			"dropletTemplate":          llx.DictData(template),
			"createdAt":                llx.TimeData(p.CreatedAt),
			"updatedAt":                llx.TimeData(p.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		mqlPool := res.(*mqlDigitaloceanDropletAutoscalePool)
		if t := p.DropletTemplate; t != nil {
			mqlPool.templateVpcUUID = t.VpcUUID
			mqlPool.templateProjectID = t.ProjectID
			mqlPool.cacheTemplate = t
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDigitaloceanDropletAutoscalePool) id() (string, error) {
	return "digitalocean.dropletAutoscalePool/" + r.Id.Data, nil
}

func (r *mqlDigitaloceanDropletAutoscalePool) members() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()
	ctx := context.Background()

	var dropletIDs []any
	opt := &godo.ListOptions{PerPage: 200}
	for {
		members, resp, err := client.DropletAutoscale.ListMembers(ctx, r.Id.Data, opt)
		if err != nil {
			return nil, err
		}
		for _, m := range members {
			if m != nil {
				dropletIDs = append(dropletIDs, int64(m.DropletID))
			}
		}
		if resp == nil || resp.Links == nil || resp.Links.IsLastPage() {
			break
		}
		page, err := resp.Links.CurrentPage()
		if err != nil {
			return nil, err
		}
		opt.Page = page + 1
	}

	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return parent.dropletByIDs(dropletIDs)
}

func (r *mqlDigitaloceanDropletAutoscalePool) project() (*mqlDigitaloceanProject, error) {
	return projectRef(r.MqlRuntime, r.templateProjectID, &r.Project)
}

func (r *mqlDigitaloceanDropletAutoscalePool) vpc() (*mqlDigitaloceanVpc, error) {
	return resolveVpcRef(r.MqlRuntime, &r.Vpc, r.templateVpcUUID)
}

// ----- Droplet template -----

// autoscaleTemplateArgs maps the droplet template of a pool. The user data
// script is left out: bootstrap scripts routinely carry credentials, and the
// droplet resource does not expose its user data either. Only whether the
// template has a script is reported.
func autoscaleTemplateArgs(poolID string, t *godo.DropletAutoscaleResourceTemplate) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.dropletAutoscalePool.template", poolID)
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id":             llx.StringData(id),
		"size":             llx.StringData(t.Size),
		"region":           llx.StringData(t.Region),
		"image":            llx.StringData(t.Image),
		"tags":             llx.ArrayData(toStringSlice(t.Tags), types.String),
		"ipv6":             llx.BoolData(t.IPV6),
		"publicNetworking": llx.BoolDataPtr(t.PublicNetworking),
		"withDropletAgent": llx.BoolData(t.WithDropletAgent),
		// A script of nothing but whitespace runs nothing, so it does not
		// count as configured.
		"userDataConfigured": llx.BoolData(strings.TrimSpace(t.UserData) != ""),
	}, nil
}

type mqlDigitaloceanDropletAutoscalePoolTemplateInternal struct {
	cacheTemplate *godo.DropletAutoscaleResourceTemplate
}

func (r *mqlDigitaloceanDropletAutoscalePool) template() (*mqlDigitaloceanDropletAutoscalePoolTemplate, error) {
	if r.cacheTemplate == nil {
		r.Template.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	args, err := autoscaleTemplateArgs(r.Id.Data, r.cacheTemplate)
	if err != nil {
		return nil, err
	}
	res, err := CreateResource(r.MqlRuntime, "digitalocean.dropletAutoscalePool.template", args)
	if err != nil {
		return nil, err
	}
	t := res.(*mqlDigitaloceanDropletAutoscalePoolTemplate)
	t.cacheTemplate = r.cacheTemplate
	return t, nil
}

func (r *mqlDigitaloceanDropletAutoscalePoolTemplate) dropletSize() (*mqlDigitaloceanSize, error) {
	if r.Size.Data == "" {
		r.DropletSize.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	size, err := parent.sizeBySlug(r.Size.Data)
	if err != nil {
		return nil, err
	}
	if size == nil {
		r.DropletSize.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return size, nil
}

// templateImageID returns the image id a template names, or false when it
// names a public image by slug.
func templateImageID(image string) (int, bool) {
	id, err := strconv.Atoi(image)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

func (r *mqlDigitaloceanDropletAutoscalePoolTemplate) customImage() (*mqlDigitaloceanImage, error) {
	id, ok := templateImageID(r.Image.Data)
	if !ok {
		r.CustomImage.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	images, err := parent.imagesByIDs([]int{id})
	if err != nil {
		return nil, err
	}
	if len(images) == 0 {
		r.CustomImage.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return images[0].(*mqlDigitaloceanImage), nil
}

func (r *mqlDigitaloceanDropletAutoscalePoolTemplate) sshKeys() ([]any, error) {
	if r.cacheTemplate == nil || len(r.cacheTemplate.SSHKeys) == 0 {
		return []any{}, nil
	}
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return parent.sshKeysByRef(r.cacheTemplate.SSHKeys)
}

func (r *mqlDigitaloceanDropletAutoscalePoolTemplate) vpc() (*mqlDigitaloceanVpc, error) {
	vpcID := ""
	if r.cacheTemplate != nil {
		vpcID = r.cacheTemplate.VpcUUID
	}
	return resolveVpcRef(r.MqlRuntime, &r.Vpc, vpcID)
}

func (r *mqlDigitaloceanDropletAutoscalePoolTemplate) project() (*mqlDigitaloceanProject, error) {
	projectID := ""
	if r.cacheTemplate != nil {
		projectID = r.cacheTemplate.ProjectID
	}
	return projectRef(r.MqlRuntime, projectID, &r.Project)
}

// ----- Scaling history -----

// autoscaleHistoryArgs maps one scaling event of a pool.
func autoscaleHistoryArgs(poolID string, e *godo.DropletAutoscaleHistoryEvent) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.dropletAutoscalePool.historyEvent", poolID, e.HistoryEventID)
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id":                 llx.StringData(id),
		"id":                   llx.StringData(e.HistoryEventID),
		"currentInstanceCount": llx.IntData(int64(e.CurrentInstanceCount)),
		"desiredInstanceCount": llx.IntData(int64(e.DesiredInstanceCount)),
		"reason":               llx.StringData(e.Reason),
		"status":               llx.StringData(e.Status),
		"errorReason":          stringOrNull(e.ErrorReason),
		"createdAt":            timeOrNull(e.CreatedAt),
		"updatedAt":            timeOrNull(e.UpdatedAt),
	}, nil
}

func (r *mqlDigitaloceanDropletAutoscalePool) history() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()
	events, err := paginate(context.Background(), func(c context.Context, o *godo.ListOptions) ([]*godo.DropletAutoscaleHistoryEvent, *godo.Response, error) {
		return client.DropletAutoscale.ListHistory(c, r.Id.Data, o)
	})
	if err != nil {
		return nil, classifyDoError(err)
	}
	out := make([]any, 0, len(events))
	for _, e := range events {
		if e == nil {
			continue
		}
		args, err := autoscaleHistoryArgs(r.Id.Data, e)
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.dropletAutoscalePool.historyEvent", args)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// autoscaleTemplateDict builds the deprecated dropletTemplate dict. Empty when
// the API reports no template.
func autoscaleTemplateDict(t *godo.DropletAutoscaleResourceTemplate) map[string]any {
	if t == nil {
		return map[string]any{}
	}
	tags := make([]any, len(t.Tags))
	for i, tag := range t.Tags {
		tags[i] = tag
	}
	sshKeys := make([]any, len(t.SSHKeys))
	for i, k := range t.SSHKeys {
		sshKeys[i] = k
	}
	template := map[string]any{
		"size":             t.Size,
		"region":           t.Region,
		"image":            t.Image,
		"tags":             tags,
		"sshKeys":          sshKeys,
		"vpcUuid":          t.VpcUUID,
		"projectId":        t.ProjectID,
		"ipv6":             t.IPV6,
		"withDropletAgent": t.WithDropletAgent,
		// The script itself often holds credentials, so only its presence is
		// reported, as on the template resource.
		"userDataConfigured": strings.TrimSpace(t.UserData) != "",
	}
	if t.PublicNetworking != nil {
		template["publicNetworking"] = *t.PublicNetworking
	}
	return template
}
