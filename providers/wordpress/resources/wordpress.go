// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/wordpress/connection"
)

// errNoSite is the value of every field when there is neither a recording nor
// a site address to read.
var errNoSite = errors.New("no WordPress site to read: give the site's address, or a recording")

// wordpress is a singleton whose id is its own resource name. A plugin is
// named by its file and a theme by its stylesheet, as WordPress names them,
// so a recording made inside the site and a live read use the same ids.

func (r *mqlWordpress) id() (string, error) {
	return ResourceWordpress, nil
}

func (r *mqlWordpressPlugin) id() (string, error) {
	return r.File.Data, nil
}

func (r *mqlWordpressTheme) id() (string, error) {
	return r.Stylesheet.Data, nil
}

func liveConnection(runtime *plugin.Runtime) *connection.WordpressConnection {
	if runtime.HasRecording {
		return nil
	}
	conn, _ := runtime.Connection.(*connection.WordpressConnection)
	if conn == nil || conn.Site() == nil {
		return nil
	}
	return conn
}

// fill sets every unset data field of a resource from live values, or to
// errNoSite when there are none.
func fill(name string, args map[string]*llx.RawData, fields map[string]connection.Field) map[string]*llx.RawData {
	if args == nil {
		args = map[string]*llx.RawData{}
	}
	for _, field := range connection.FieldNames(name) {
		if _, ok := args[field]; ok {
			continue
		}
		f, ok := fields[field]
		if !ok {
			args[field] = &llx.RawData{Error: errNoSite}
			continue
		}
		args[field] = rawData(f)
	}
	return args
}

func rawData(f connection.Field) *llx.RawData {
	if f.Err != nil {
		return &llx.RawData{Error: f.Err}
	}
	switch v := f.Value.(type) {
	case bool:
		return llx.BoolData(v)
	case string:
		return llx.StringData(v)
	case int64:
		return llx.IntData(v)
	}
	return &llx.RawData{Error: fmt.Errorf("unexpected value %T", f.Value)}
}

// initWordpress fills the fields from the site when there is no recording. A
// recorded value always wins: the runtime reads fields from the recording
// before it asks the provider.
func initWordpress(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if runtime.HasRecording {
		return args, nil, nil
	}
	var fields map[string]connection.Field
	if conn := liveConnection(runtime); conn != nil {
		fields = conn.Fields()
	}
	return fill(ResourceWordpress, args, fields), nil, nil
}

func (r *mqlWordpress) plugins() ([]any, error) {
	return list(r.MqlRuntime, ResourceWordpressPlugin)
}

func (r *mqlWordpress) themes() ([]any, error) {
	return list(r.MqlRuntime, ResourceWordpressTheme)
}

// errNotRecorded is a list the recording does not carry.
var errNotRecorded = errors.New("the recording has no such list")

// list creates one resource per entry the site lists. With a recording the
// runtime serves the list before it gets here, so getting here means the
// recording does not have it.
func list(runtime *plugin.Runtime, name string) ([]any, error) {
	if runtime.HasRecording {
		return nil, errNotRecorded
	}
	conn := liveConnection(runtime)
	if conn == nil {
		return nil, errNoSite
	}
	items, err := conn.List(name)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(items))
	for _, item := range items {
		res, err := CreateResource(runtime, name, fill(name, nil, item))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}
