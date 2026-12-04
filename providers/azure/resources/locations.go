// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strconv"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	subscriptions "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armsubscriptions/v2"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/azure/connection"
	"go.mondoo.com/mql/types"
)

type mqlAzureSubscriptionLocationInternal struct {
	sub               *mqlAzureSubscription
	pairedRegionNames []string
}

func (a *mqlAzureSubscriptionLocation) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscription) locations() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AzureConnection)
	ctx := context.Background()
	client, err := subscriptions.NewClient(conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}

	res := []any{}
	pager := client.NewListLocationsPager(a.SubscriptionId.Data, nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, loc := range page.Value {
			if loc == nil || loc.ID == nil {
				continue
			}
			args := locationArgs(loc)
			mqlLoc, err := CreateResource(a.MqlRuntime, ResourceAzureSubscriptionLocation, args)
			if err != nil {
				return nil, err
			}
			l := mqlLoc.(*mqlAzureSubscriptionLocation)
			l.sub = a
			l.pairedRegionNames = pairedRegionNames(loc.Metadata)
			res = append(res, l)
		}
	}
	return res, nil
}

// locationArgs maps a location record of the subscriptions API to the
// fields of azure.subscription.location.
func locationArgs(loc *subscriptions.Location) map[string]*llx.RawData {
	md := loc.Metadata
	if md == nil {
		md = &subscriptions.LocationMetadata{}
	}
	zones := map[string]any{}
	for _, m := range loc.AvailabilityZoneMappings {
		if m == nil || m.LogicalZone == nil || m.PhysicalZone == nil {
			continue
		}
		zones[*m.LogicalZone] = *m.PhysicalZone
	}
	return map[string]*llx.RawData{
		"id":                       llx.StringDataPtr(loc.ID),
		"name":                     llx.StringDataPtr(loc.Name),
		"displayName":              llx.StringDataPtr(loc.DisplayName),
		"regionalDisplayName":      llx.StringDataPtr(loc.RegionalDisplayName),
		"type":                     llx.StringDataPtr((*string)(loc.Type)),
		"regionType":               llx.StringDataPtr((*string)(md.RegionType)),
		"regionCategory":           llx.StringDataPtr((*string)(md.RegionCategory)),
		"geography":                llx.StringDataPtr(md.Geography),
		"geographyGroup":           llx.StringDataPtr(md.GeographyGroup),
		"physicalLocation":         llx.StringDataPtr(md.PhysicalLocation),
		"latitude":                 coordinateData(md.Latitude),
		"longitude":                coordinateData(md.Longitude),
		"availabilityZoneMappings": llx.MapData(zones, types.String),
	}
}

// coordinateData parses a latitude or longitude, which the API returns as a
// string. Logical locations carry none, and that stays null rather than 0,
// which is a real coordinate.
func coordinateData(s *string) *llx.RawData {
	if s == nil || strings.TrimSpace(*s) == "" {
		return llx.NilData
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(*s), 64)
	if err != nil {
		return llx.NilData
	}
	return llx.FloatData(f)
}

func pairedRegionNames(md *subscriptions.LocationMetadata) []string {
	if md == nil {
		return nil
	}
	names := []string{}
	for _, p := range md.PairedRegion {
		if p == nil || p.Name == nil || *p.Name == "" {
			continue
		}
		names = append(names, *p.Name)
	}
	return names
}

// sameLocation compares location names the way Azure does: case-insensitive
// and ignoring spaces, since some resources report "East US" for "eastus".
func sameLocation(a, b string) bool {
	norm := func(s string) string { return strings.ToLower(strings.ReplaceAll(s, " ", "")) }
	return a != "" && norm(a) == norm(b)
}

func (a *mqlAzureSubscriptionLocation) parent() (*mqlAzureSubscription, error) {
	if a.sub != nil {
		return a.sub, nil
	}
	r, err := NewResource(a.MqlRuntime, "azure.subscription", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return r.(*mqlAzureSubscription), nil
}

func (a *mqlAzureSubscriptionLocation) pairedRegions() ([]any, error) {
	if len(a.pairedRegionNames) == 0 {
		return []any{}, nil
	}
	sub, err := a.parent()
	if err != nil {
		return nil, err
	}
	locs := sub.GetLocations()
	if locs.Error != nil {
		return nil, locs.Error
	}
	res := []any{}
	for _, name := range a.pairedRegionNames {
		for _, l := range locs.Data {
			loc := l.(*mqlAzureSubscriptionLocation)
			if sameLocation(loc.Name.Data, name) {
				res = append(res, loc)
				break
			}
		}
	}
	return res, nil
}

func (a *mqlAzureSubscriptionLocation) resources() ([]any, error) {
	sub, err := a.parent()
	if err != nil {
		return nil, err
	}
	all := sub.GetResources()
	if all.Error != nil {
		return nil, all.Error
	}
	res := []any{}
	for _, r := range all.Data {
		resource := r.(*mqlAzureSubscriptionResource)
		if sameLocation(resource.Location.Data, a.Name.Data) {
			res = append(res, resource)
		}
	}
	return res, nil
}
