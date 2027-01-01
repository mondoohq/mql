// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	registry "github.com/scaleway/scaleway-sdk-go/api/registry/v1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

func (r *mqlScaleway) regions() ([]any, error) {
	regions, err := conn(r.MqlRuntime).Regions(scw.AllRegions)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(regions))
	for _, rg := range regions {
		out = append(out, string(rg))
	}
	return out, nil
}

type mqlScalewayRegistryNamespaceInternal struct {
	cacheProjectID string
}

func (r *mqlScaleway) registryNamespaces() ([]any, error) {
	api := registry.NewAPI(conn(r.MqlRuntime).Client())
	// The organization filter of ListNamespaces is deprecated. Without a
	// filter the API lists the namespaces of every project the credentials
	// can read, so the organization is checked on each namespace instead.
	org := conn(r.MqlRuntime).OrganizationID()
	namespaces, err := listAllRegions(r.MqlRuntime, api.Regions(), permRegistryReadOnly, func(rg scw.Region) ([]*registry.Namespace, error) {
		resp, err := api.ListNamespaces(&registry.ListNamespacesRequest{Region: rg}, scw.WithAllPages())
		if err != nil {
			return nil, err
		}
		return resp.Namespaces, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(namespaces))
	for _, ns := range namespaces {
		if ns == nil || (org != "" && ns.OrganizationID != org) {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.registry.namespace", namespaceArgs(ns))
		if err != nil {
			return nil, err
		}
		res.(*mqlScalewayRegistryNamespace).cacheProjectID = ns.ProjectID
		out = append(out, res)
	}
	return out, nil
}

func namespaceArgs(ns *registry.Namespace) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":          llx.StringData("scaleway.registry.namespace/" + string(ns.Region) + "/" + ns.ID),
		"id":            llx.StringData(ns.ID),
		"name":          llx.StringData(ns.Name),
		"description":   llx.StringData(ns.Description),
		"region":        llx.StringData(string(ns.Region)),
		"endpoint":      llx.StringData(ns.Endpoint),
		"isPublic":      llx.BoolData(ns.IsPublic),
		"status":        llx.StringData(enumString(ns.Status)),
		"statusMessage": llx.StringData(ns.StatusMessage),
		"sizeBytes":     llx.IntData(int64(ns.Size)),
		"imageCount":    llx.IntData(int64(ns.ImageCount)),
		"createdAt":     llx.TimeDataPtr(ns.CreatedAt),
		"updatedAt":     llx.TimeDataPtr(ns.UpdatedAt),
	}
}

func (r *mqlScalewayRegistryNamespace) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

type mqlScalewayRegistryImageInternal struct {
	cacheNamespace *mqlScalewayRegistryNamespace
}

func (r *mqlScalewayRegistryNamespace) images() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	region := scw.Region(r.Region.Data)
	byNamespace, err := rt.registryImages.get(region, func() (map[string][]*registry.Image, error) {
		api := registry.NewAPI(conn(r.MqlRuntime).Client())
		resp, err := api.ListImages(&registry.ListImagesRequest{Region: region}, scw.WithAllPages())
		if err != nil {
			return nil, err
		}
		return groupImagesByNamespace(resp.Images), nil
	})
	if err != nil {
		return nil, classifyError(err, permRegistryReadOnly)
	}
	images := byNamespace[r.Id.Data]
	out := make([]any, 0, len(images))
	for _, img := range images {
		res, err := CreateResource(r.MqlRuntime, "scaleway.registry.image", imageArgs(img, r.IsPublic.Data))
		if err != nil {
			return nil, err
		}
		res.(*mqlScalewayRegistryImage).cacheNamespace = r
		out = append(out, res)
	}
	return out, nil
}

// groupImagesByNamespace groups the images of a region by namespace id.
func groupImagesByNamespace(images []*registry.Image) map[string][]*registry.Image {
	return groupBy(images, func(img *registry.Image) string { return img.NamespaceID })
}

func imageArgs(img *registry.Image, namespacePublic bool) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":       llx.StringData("scaleway.registry.image/" + string(img.Region) + "/" + img.ID),
		"id":         llx.StringData(img.ID),
		"name":       llx.StringData(img.Name),
		"visibility": llx.StringData(imageVisibility(img.Visibility)),
		"isPublic":   llx.BoolData(imageIsPublic(img.Visibility, namespacePublic)),
		"status":     llx.StringData(enumString(img.Status)),
		"sizeBytes":  llx.IntData(int64(img.Size)),
		"tags":       llx.ArrayData(strsToAny(img.Tags), types.String),
		"createdAt":  llx.TimeDataPtr(img.CreatedAt),
		"updatedAt":  llx.TimeDataPtr(img.UpdatedAt),
	}
}

func imageVisibility(v registry.ImageVisibility) string {
	if v == registry.ImageVisibilityVisibilityUnknown {
		return ""
	}
	return string(v)
}

// imageIsPublic reports whether anyone can pull an image: its own visibility
// wins, and inherit follows the namespace.
func imageIsPublic(v registry.ImageVisibility, namespacePublic bool) bool {
	switch v {
	case registry.ImageVisibilityPublic:
		return true
	case registry.ImageVisibilityInherit:
		return namespacePublic
	}
	return false
}

func (r *mqlScalewayRegistryImage) namespace() (*mqlScalewayRegistryNamespace, error) {
	if r.cacheNamespace == nil {
		r.Namespace.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return r.cacheNamespace, nil
}

func registryNamespaceByID(runtime *plugin.Runtime, id string) (*mqlScalewayRegistryNamespace, bool, error) {
	if id == "" {
		return nil, false, nil
	}
	rt, err := root(runtime)
	if err != nil {
		return nil, false, err
	}
	namespaces := rt.GetRegistryNamespaces()
	if namespaces.Error != nil {
		return nil, false, namespaces.Error
	}
	return lookupByID(runtime, namespaces.Data, id, func(n *mqlScalewayRegistryNamespace) string { return n.Id.Data })
}
