// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/phpini"
	"go.mondoo.com/mql/types"
)

func (r *mqlPhpConfigs) id() (string, error) {
	return "php.configs", nil
}

func (r *mqlPhpConfigs) list() ([]any, error) {
	conn := r.MqlRuntime.Connection.(shared.Connection)
	configs := phpini.Discover(conn.FileSystem())
	out := make([]any, 0, len(configs))
	for i := range configs {
		res, err := newPhpConfig(r.MqlRuntime, &configs[i])
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// phpConfigID keeps configurations apart along each dimension they repeat
// on: one php.ini serves several SAPIs on Red Hat, and one PHP-FPM serves
// several pools.
func phpConfigID(c *phpini.Config) string {
	return "php.config/" + c.Ini + "\x00" + c.SAPI + "\x00" + c.Pool
}

func newPhpConfig(runtime *plugin.Runtime, c *phpini.Config) (plugin.Resource, error) {
	ini, err := CreateResource(runtime, "file", map[string]*llx.RawData{
		"path": llx.StringData(c.Ini),
	})
	if err != nil {
		return nil, err
	}
	files := make([]any, 0, len(c.Files))
	for _, p := range c.Files {
		f, err := CreateResource(runtime, "file", map[string]*llx.RawData{
			"path": llx.StringData(p),
		})
		if err != nil {
			return nil, err
		}
		files = append(files, f)
	}
	params := make(map[string]any, len(c.Params))
	for k, v := range c.Params {
		params[k] = v
	}

	return CreateResource(runtime, "php.config", map[string]*llx.RawData{
		"__id":                   llx.StringData(phpConfigID(c)),
		"version":                llx.StringData(c.Version),
		"sapi":                   llx.StringData(c.SAPI),
		"pool":                   llx.StringData(c.Pool),
		"file":                   llx.ResourceData(ini, "file"),
		"scanDir":                llx.StringData(c.ScanDir),
		"files":                  llx.ArrayData(files, types.Resource("file")),
		"params":                 llx.MapData(params, types.String),
		"displayErrorsEnabled":   llx.BoolData(phpini.DisplayErrors(c.Value("display_errors"))),
		"logErrorsEnabled":       llx.BoolData(phpini.Bool(c.Value("log_errors"))),
		"exposePhpEnabled":       llx.BoolData(phpini.Bool(c.Value("expose_php"))),
		"allowUrlIncludeEnabled": llx.BoolData(phpini.Bool(c.Value("allow_url_include"))),
		"allowUrlFopenEnabled":   llx.BoolData(phpini.Bool(c.Value("allow_url_fopen"))),
		"disabledFunctions":      llx.ArrayData(toAnySlice(phpini.List(c.Value("disable_functions"), ",")), types.String),
		"openBasedir":            llx.ArrayData(toAnySlice(phpini.List(c.Value("open_basedir"), ":")), types.String),
	})
}
