// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package shell

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
	"go.mondoo.com/mql/types"
)

type helpRuntime struct {
	llx.Runtime
	schema resources.ResourcesSchema
}

func (r helpRuntime) Schema() resources.ResourcesSchema { return r.schema }

func TestShellModel_help(t *testing.T) {
	instance := types.Resource("cloud.vm.instance")
	schema := &resources.Schema{Resources: map[string]*resources.ResourceInfo{
		"cloud.vm": {Id: "cloud.vm", Name: "cloud.vm", Title: "VM service", Fields: map[string]*resources.Field{
			"instances": {Name: "instances", Type: string(types.Array(instance)), Title: "List of instances"},
			"byName":    {Name: "byName", Type: string(types.Map(types.String, instance)), Title: "Instances by name"},
			"primary":   {Name: "primary", Type: string(instance), Title: "Primary instance"},
			"regions":   {Name: "regions", Type: string(types.Array(types.String)), Title: "Enabled regions"},
			"secret":    {Name: "secret", Type: string(types.String), Title: "Internal", IsPrivate: true},
		}},
		"cloud.vm.instance": {Id: "cloud.vm.instance", Name: "cloud.vm.instance", Title: "VM instance", Fields: map[string]*resources.Field{
			"region":       {Name: "region", Type: string(types.String), Title: "Region of the instance"},
			"architecture": {Name: "architecture", Type: string(types.String), Title: "CPU architecture"},
		}},
	}}
	m := &shellModel{runtime: helpRuntime{schema: schema}, theme: DefaultShellTheme}
	help := func(name string) string { return m.listResources(name) }

	const instanceDocs = "cloud.vm.instance: VM instance\n" +
		"  architecture string: CPU architecture\n" +
		"  region string: Region of the instance\n"

	t.Run("field returning a list of resources", func(t *testing.T) {
		assert.Equal(t, "cloud.vm.instances []cloud.vm.instance: List of instances\n"+instanceDocs,
			help("cloud.vm.instances"))
	})
	t.Run("field returning a map of resources", func(t *testing.T) {
		assert.Equal(t, "cloud.vm.byName map[string]cloud.vm.instance: Instances by name\n"+instanceDocs,
			help("cloud.vm.byName"))
	})
	t.Run("field returning a resource", func(t *testing.T) {
		assert.Equal(t, "cloud.vm.primary cloud.vm.instance: Primary instance\n"+instanceDocs,
			help("cloud.vm.primary"))
	})
	t.Run("field of a resource-typed field", func(t *testing.T) {
		assert.Equal(t, "cloud.vm.primary.region string: Region of the instance\n",
			help("cloud.vm.primary.region"))
	})
	t.Run("scalar list field", func(t *testing.T) {
		assert.Equal(t, "cloud.vm.regions []string: Enabled regions\n", help("cloud.vm.regions"))
	})
	t.Run("resource", func(t *testing.T) {
		assert.Equal(t, instanceDocs, help("cloud.vm.instance"))
	})
	t.Run("partial resource name", func(t *testing.T) {
		assert.Equal(t, "cloud.vm: VM service\ncloud.vm.instance: VM instance\n", help("cloud.v"))
	})
	t.Run("unknown and private names", func(t *testing.T) {
		for _, name := range []string{"nope", "cloud.vm.nope", "cloud.vm.secret", "cloud.vm.regions.nope"} {
			assert.Equal(t, "no help found for "+name, help(name))
		}
	})
}
