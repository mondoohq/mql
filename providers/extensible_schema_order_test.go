// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package providers

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/mqlc"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
	"go.mondoo.com/mql/types"
)

const (
	testOsID      = "go.mondoo.com/mql/providers/os"
	testAoscxID   = "go.mondoo.com/mql/providers/aoscx"
	testVsphereID = "go.mondoo.com/mql/providers/vsphere"
)

// schemaWithSharedNames has four providers that define the same names, as the
// real ones do:
//   - vulnmgmt: a resource of os and of vsphere
//   - inventory: a resource of aoscx and of vsphere, which os does not have
//   - asset.purl: a field that os, aoscx and vsphere add to the asset of core
//   - asset.serial: a field that aoscx and vsphere add, which os does not have
func schemaWithSharedNames() *extensibleSchema {
	s := newExtensibleSchema()
	s.coordinator = newCoordinator()

	s.Add(testVsphereID, &resources.Schema{
		Resources: map[string]*resources.ResourceInfo{
			"vulnmgmt": {
				Id: "vulnmgmt", Name: "vulnmgmt", Provider: testVsphereID, MinProviderVersion: "9.0.1",
				Fields: map[string]*resources.Field{
					"lastAssessment": {Name: "lastAssessment", Type: string(types.String), Provider: testVsphereID},
				},
			},
			"inventory": {Id: "inventory", Name: "inventory", Provider: testVsphereID},
			"asset": {
				Id: "asset", Name: "asset", Provider: testVsphereID, IsExtension: true,
				Fields: map[string]*resources.Field{
					"purl":   {Name: "purl", Type: string(types.String), Provider: testVsphereID},
					"serial": {Name: "serial", Type: string(types.String), Provider: testVsphereID},
				},
			},
		},
		ProviderVersions: map[string]string{testVsphereID: "13.0.1"},
	})
	s.Add(testAoscxID, &resources.Schema{
		Resources: map[string]*resources.ResourceInfo{
			"inventory": {Id: "inventory", Name: "inventory", Provider: testAoscxID},
			"asset": {
				Id: "asset", Name: "asset", Provider: testAoscxID, IsExtension: true,
				Fields: map[string]*resources.Field{
					"purl":   {Name: "purl", Type: string(types.String), Provider: testAoscxID},
					"serial": {Name: "serial", Type: string(types.String), Provider: testAoscxID},
				},
			},
		},
		ProviderVersions: map[string]string{testAoscxID: "13.0.2"},
	})
	s.Add(testOsID, &resources.Schema{
		Resources: map[string]*resources.ResourceInfo{
			"vulnmgmt": {
				Id: "vulnmgmt", Name: "vulnmgmt", Provider: testOsID, MinProviderVersion: "9.0.0",
				Fields: map[string]*resources.Field{
					"lastAssessment": {Name: "lastAssessment", Type: string(types.String), Provider: testOsID},
				},
			},
			"asset": {
				Id: "asset", Name: "asset", Provider: testOsID, IsExtension: true,
				Fields: map[string]*resources.Field{
					"purl": {Name: "purl", Type: string(types.String), Provider: testOsID},
				},
			},
		},
		ProviderVersions: map[string]string{testOsID: "13.2.0"},
	})
	s.Add(BuiltinCoreID, &resources.Schema{
		Resources: map[string]*resources.ResourceInfo{
			"asset": {
				Id: "asset", Name: "asset", Provider: BuiltinCoreID,
				Fields: map[string]*resources.Field{
					"name": {Name: "name", Type: string(types.String), Provider: BuiltinCoreID},
				},
			},
		},
		ProviderVersions: map[string]string{BuiltinCoreID: "13.0.0"},
	})
	return &s
}

// The loaded schemas are a map, so each refresh reads them in another order.
// The aggregate must not depend on that order.
const refreshRounds = 50

func TestExtensibleSchema_AggregationOrder(t *testing.T) {
	s := schemaWithSharedNames()

	assert.Equal(t, []string{BuiltinCoreID, testOsID, testAoscxID, testVsphereID}, s.unsafeAggregationOrder())
}

func TestExtensibleSchema_OwnerOfASharedNameIsStable(t *testing.T) {
	s := schemaWithSharedNames()

	for range refreshRounds {
		s.unsafeRefresh()

		// os is before every provider but core, so it owns what it defines.
		vulnmgmt := s.Lookup("vulnmgmt")
		require.NotNil(t, vulnmgmt)
		require.Len(t, vulnmgmt.Others, 1)
		assert.Equal(t, testOsID, vulnmgmt.Provider)
		assert.Equal(t, testVsphereID, vulnmgmt.Others[0].Provider)

		_, purl := s.LookupField("asset", "purl")
		require.NotNil(t, purl)
		require.Len(t, purl.Others, 2)
		assert.Equal(t, testOsID, purl.Provider)
		assert.Equal(t, testAoscxID, purl.Others[0].Provider)
		assert.Equal(t, testVsphereID, purl.Others[1].Provider)

		// os does not have these two. The provider that sorts first owns them.
		inventory := s.Lookup("inventory")
		require.NotNil(t, inventory)
		require.Len(t, inventory.Others, 1)
		assert.Equal(t, testAoscxID, inventory.Provider)
		assert.Equal(t, testVsphereID, inventory.Others[0].Provider)

		_, serial := s.LookupField("asset", "serial")
		require.NotNil(t, serial)
		require.Len(t, serial.Others, 1)
		assert.Equal(t, testAoscxID, serial.Provider)
		assert.Equal(t, testVsphereID, serial.Others[0].Provider)

		// A resource that one provider defines and others extend belongs to
		// the one that defines it, in any order.
		assert.Equal(t, BuiltinCoreID, s.Lookup("asset").Provider)
	}
}

// A compiled code bundle records the provider of each name that it reads
// (provider_schemas, min_provider_versions). For a name with several owners
// it records the primary of the aggregate, so that record must be stable too.
func TestExtensibleSchema_CompileRecordsTheSameProviderEveryTime(t *testing.T) {
	s := schemaWithSharedNames()

	for range refreshRounds {
		s.unsafeRefresh()
		conf := mqlc.NewConfig(s.Schema(), mql.DefaultFeatures)

		resource, err := mqlc.Compile("vulnmgmt.lastAssessment", nil, conf)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"os": "13.2.0"}, resource.ProviderSchemas)
		assert.Equal(t, map[string]string{"os": "9.0.0"}, resource.MinProviderVersions)

		field, err := mqlc.Compile("asset.purl", nil, conf)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"core": "13.0.0", "os": "13.2.0"}, field.ProviderSchemas)
	}
}
