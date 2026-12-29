// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/terraform/connection"
	"go.mondoo.com/mql/types"
)

func TestParseCLI_RootModules(t *testing.T) {
	parse := func(args []string, roots ...string) map[string]string {
		srv := &Service{Service: plugin.NewService()}
		flags := map[string]*llx.Primitive{}
		if roots != nil {
			flags[connection.OptionRootModules] = llx.ArrayPrimitiveT(roots, llx.StringPrimitive, types.String)
		}
		res, err := srv.ParseCLI(&plugin.ParseCLIReq{Connector: "terraform", Args: args, Flags: flags})
		require.NoError(t, err)
		return res.Asset.Connections[0].Options
	}

	t.Run("each directory becomes one entry of the option", func(t *testing.T) {
		opts := parse([]string{"./infra"}, "live/prod", "live/staging")
		assert.Equal(t, "live/prod,live/staging", opts[connection.OptionRootModules])
		opts = parse([]string{"hcl", "./infra"}, "live/prod")
		assert.Equal(t, "live/prod", opts[connection.OptionRootModules])
	})

	t.Run("without the flag the option is not set", func(t *testing.T) {
		opts := parse([]string{"./infra"})
		_, ok := opts[connection.OptionRootModules]
		assert.False(t, ok)
		opts = parse([]string{"./infra"}, []string{}...)
		_, ok = opts[connection.OptionRootModules]
		assert.False(t, ok)
	})

	t.Run("plan and state scans ignore it", func(t *testing.T) {
		for _, kind := range []string{"plan", "state"} {
			opts := parse([]string{kind, "./file.json"}, "live/prod")
			_, ok := opts[connection.OptionRootModules]
			assert.False(t, ok, kind)
		}
	})
}
