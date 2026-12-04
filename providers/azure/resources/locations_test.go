// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	subscriptions "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armsubscriptions/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Measured: `az account list-locations`, Azure public cloud, 2026-12-04
// (subscription ID replaced).
const eastusLocationJSON = `{
  "availabilityZoneMappings": [
    {"logicalZone": "1", "physicalZone": "eastus-az2"},
    {"logicalZone": "2", "physicalZone": "eastus-az1"},
    {"logicalZone": "3", "physicalZone": "eastus-az3"}
  ],
  "displayName": "East US",
  "id": "/subscriptions/00000000-0000-0000-0000-000000000000/locations/eastus",
  "metadata": {
    "geography": "United States",
    "geographyGroup": "US",
    "latitude": "37.3719",
    "longitude": "-79.8164",
    "pairedRegion": [
      {"id": "/subscriptions/00000000-0000-0000-0000-000000000000/locations/westus", "name": "westus"}
    ],
    "physicalLocation": "Virginia",
    "regionCategory": "Recommended",
    "regionType": "Physical"
  },
  "name": "eastus",
  "regionalDisplayName": "(US) East US",
  "type": "Region"
}`

// Measured: same listing, a logical location without coordinates or zones.
const globalLocationJSON = `{
  "displayName": "Global",
  "id": "/subscriptions/00000000-0000-0000-0000-000000000000/locations/global",
  "metadata": {"regionCategory": "Other", "regionType": "Logical"},
  "name": "global",
  "regionalDisplayName": "Global",
  "type": "Region"
}`

func decodeLocation(t *testing.T, s string) *subscriptions.Location {
	t.Helper()
	var loc subscriptions.Location
	require.NoError(t, json.Unmarshal([]byte(s), &loc))
	return &loc
}

func TestLocationArgs(t *testing.T) {
	t.Run("physical region", func(t *testing.T) {
		loc := decodeLocation(t, eastusLocationJSON)
		args := locationArgs(loc)
		assert.Equal(t, "eastus", args["name"].Value)
		assert.Equal(t, "(US) East US", args["regionalDisplayName"].Value)
		assert.Equal(t, "Region", args["type"].Value)
		assert.Equal(t, "Physical", args["regionType"].Value)
		assert.Equal(t, "Recommended", args["regionCategory"].Value)
		assert.Equal(t, "United States", args["geography"].Value)
		assert.Equal(t, "US", args["geographyGroup"].Value)
		assert.Equal(t, "Virginia", args["physicalLocation"].Value)
		assert.Equal(t, 37.3719, args["latitude"].Value)
		assert.Equal(t, -79.8164, args["longitude"].Value)
		assert.Equal(t, map[string]any{"1": "eastus-az2", "2": "eastus-az1", "3": "eastus-az3"}, args["availabilityZoneMappings"].Value)
		assert.Equal(t, []string{"westus"}, pairedRegionNames(loc.Metadata))
	})

	t.Run("logical location", func(t *testing.T) {
		loc := decodeLocation(t, globalLocationJSON)
		args := locationArgs(loc)
		assert.Equal(t, "Logical", args["regionType"].Value)
		assert.Nil(t, args["latitude"].Value)
		assert.Nil(t, args["longitude"].Value)
		assert.Nil(t, args["geography"].Value)
		assert.Equal(t, map[string]any{}, args["availabilityZoneMappings"].Value)
		assert.Empty(t, pairedRegionNames(loc.Metadata))
	})

	t.Run("no metadata", func(t *testing.T) {
		// Synthetic: a record without metadata; no listing showed this.
		args := locationArgs(&subscriptions.Location{})
		assert.Nil(t, args["regionType"].Value)
		assert.Nil(t, args["latitude"].Value)
		assert.Nil(t, pairedRegionNames(nil))
	})
}

func TestCoordinateData(t *testing.T) {
	s := func(v string) *string { return &v }
	// Measured: the coordinates of eastus above.
	assert.Equal(t, -79.8164, coordinateData(s("-79.8164")).Value)
	// Synthetic: 0 is a real coordinate and must not read as absent.
	assert.Equal(t, 0.0, coordinateData(s("0")).Value)
	// Synthetic: absent, empty and malformed values stay null.
	assert.Nil(t, coordinateData(nil).Value)
	assert.Nil(t, coordinateData(s("")).Value)
	assert.Nil(t, coordinateData(s("north")).Value)
}

func TestSameLocation(t *testing.T) {
	assert.True(t, sameLocation("eastus", "eastus"))
	// Synthetic: some resources report the display form of a location.
	assert.True(t, sameLocation("East US", "eastus"))
	assert.True(t, sameLocation("WestEurope", "westeurope"))
	assert.False(t, sameLocation("eastus2", "eastus"))
	assert.False(t, sameLocation("", ""))
}

func TestGroupResourcesByLocation(t *testing.T) {
	res := func(loc string) *mqlAzureSubscriptionResource {
		return &mqlAzureSubscriptionResource{Location: plugin.TValue[string]{Data: loc, State: plugin.StateIsSet}}
	}
	// Synthetic: names in both the short and the display form, and a
	// resource without a location.
	vm, disk, eu2, noLoc := res("eastus"), res("East US"), res("eastus2"), res("")
	got := groupResourcesByLocation([]any{vm, disk, eu2, noLoc})
	assert.Equal(t, map[string][]any{
		"eastus":  {vm, disk},
		"eastus2": {eu2},
	}, got)
	assert.Empty(t, groupResourcesByLocation(nil))
}
