// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"strconv"
	"sync"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/bicep/connection"
	"go.mondoo.com/mql/types"
)

func (r *mqlBicep) id() (string, error) {
	return "bicep", nil
}

func (r *mqlBicep) files() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.BicepConnection)
	bicepFiles := conn.BicepFiles()

	var mqlFiles []any
	for _, f := range bicepFiles {
		mqlF, err := newMqlBicepFile(r.MqlRuntime, f)
		if err != nil {
			return nil, err
		}
		mqlFiles = append(mqlFiles, mqlF)
	}
	return mqlFiles, nil
}

// resources flattens every file's top-level resources into a single list so
// policies can query `bicep.resources` directly, mirroring `terraform.resources`.
func (r *mqlBicep) resources() ([]any, error) {
	files, err := r.files()
	if err != nil {
		return nil, err
	}
	var out []any
	for _, f := range files {
		rs, err := f.(*mqlBicepFile).resources()
		if errors.Is(err, llx.ErrMalformedData) {
			// One unreadable file must not hide the resources of every other
			// file; its own error stays on bicep.file.resources.
			log.Warn().Err(err).Msg("skipping resources of a file that does not parse")
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, rs...)
	}
	return out, nil
}

func (r *mqlBicep) paramFiles() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.BicepConnection)
	paramFiles := conn.BicepParamFiles()

	var mqlFiles []any
	for _, f := range paramFiles {
		using, params := parseBicepParam(f.Content)

		mqlParams := make(map[string]any, len(params))
		for k, v := range params {
			mqlParams[k] = v
		}

		res, err := CreateResource(r.MqlRuntime, "bicep.paramFile", map[string]*llx.RawData{
			"__id":    llx.StringData(f.Path),
			"path":    llx.StringData(f.Path),
			"using":   llx.StringData(using),
			"params":  llx.MapData(mqlParams, types.String),
			"content": llx.StringData(f.Content),
		})
		if err != nil {
			return nil, err
		}
		mqlFiles = append(mqlFiles, res)
	}
	return mqlFiles, nil
}

// template returns the first ARM template the scan discovered. It stays the
// right answer for a direct `bicep <file>.json` connection, where the scan
// yields exactly one; a tree holding several is reached through templates.
func (r *mqlBicep) template() (*mqlBicepTemplate, error) {
	conn := r.MqlRuntime.Connection.(*connection.BicepConnection)
	tmpls := conn.ARMTemplates()
	if len(tmpls) == 0 {
		r.Template.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return newMqlBicepTemplate(r.MqlRuntime, tmpls[0].Path, tmpls[0].Template)
}

// templates returns every ARM template the scan discovered, each keyed by its
// own path so a repo with more than one has all of them audited.
func (r *mqlBicep) templates() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.BicepConnection)
	tmpls := conn.ARMTemplates()
	out := make([]any, 0, len(tmpls))
	for _, t := range tmpls {
		mqlT, err := newMqlBicepTemplate(r.MqlRuntime, t.Path, t.Template)
		if err != nil {
			return nil, err
		}
		out = append(out, mqlT)
	}
	return out, nil
}

type mqlBicepFileInternal struct {
	parseOnce sync.Once
	parsed    *parsedBicepFile

	resolverOnce   sync.Once
	cachedResolver *symbolResolver
}

func newMqlBicepFile(runtime *plugin.Runtime, f *connection.BicepFile) (*mqlBicepFile, error) {
	id := "bicep.file:" + f.Path
	// The same file is reached from bicep.files, bicep.resources, and every
	// module or import that targets it. Parsing is the expensive part, so a
	// file already in the runtime cache is returned without parsing it again.
	if cached, ok := runtime.Resources.Get("bicep.file\x00" + id); ok {
		if mqlF, ok := cached.(*mqlBicepFile); ok {
			return mqlF, nil
		}
	}
	parsed := parseBicep(f.Content)

	metadata := make(map[string]any, len(parsed.metadata))
	for k, v := range parsed.metadata {
		metadata[k] = v
	}

	res, err := CreateResource(runtime, "bicep.file", map[string]*llx.RawData{
		"__id":        llx.StringData(id),
		"path":        llx.StringData(f.Path),
		"targetScope": llx.StringData(parsed.targetScope),
		"metadata":    llx.MapData(metadata, types.String),
		"content":     llx.StringData(f.Content),
	})
	if err != nil {
		return nil, err
	}
	mqlF := res.(*mqlBicepFile)
	// CreateResource may return a cached instance for the same __id;
	// parseOnce keeps the stamp race-free under concurrent callers and
	// happens-before any subsequent reader.
	mqlF.parseOnce.Do(func() { mqlF.parsed = parsed })
	return mqlF, nil
}

// getParsed returns the parsed Bicep model, parsing on demand if the
// resource was reconstructed across a gRPC boundary (where Internal
// fields are zeroed but the public `content` field survives).
func (f *mqlBicepFile) getParsed() *parsedBicepFile {
	f.parseOnce.Do(func() {
		f.parsed = parseBicep(f.Content.Data)
	})
	return f.parsed
}

func (f *mqlBicepFile) id() (string, error) {
	return "bicep.file:" + f.Path.Data, nil
}

// resolver builds the per-file symbol table once and caches it. It's invoked
// from variables()/resources()/modules()/outputs(), so caching avoids
// rebuilding the index (and its maps) on each call. The resolver lets
// expression-tree nodes resolve a root identifier (`target`) to the
// declaration it names within this file, and is derived purely from the
// already-parsed model.
func (f *mqlBicepFile) resolver() *symbolResolver {
	f.resolverOnce.Do(func() {
		f.cachedResolver = newSymbolResolver(f.Path.Data, f.getParsed())
	})
	return f.cachedResolver
}

func (f *mqlBicepFile) parameters() ([]any, error) {
	return createMqlParameters(f.MqlRuntime, f.Path.Data, f.getParsed().parameters, f.resolver())
}

func (f *mqlBicepFile) variables() ([]any, error) {
	return createMqlVariables(f.MqlRuntime, f.Path.Data, f.getParsed().variables, f.resolver())
}

// resources fails with MalformedData when the file ends inside an open
// construct: every declaration after it was read as part of that construct, so
// the list would silently leave out resources the file declares.
func (f *mqlBicepFile) resources() ([]any, error) {
	parsed := f.getParsed()
	if parsed.malformed != nil {
		return nil, llx.MalformedData(fmt.Errorf("%s: %w", f.Path.Data, parsed.malformed))
	}
	return createMqlResources(f.MqlRuntime, f.Path.Data, parsed.resources, f.resolver())
}

func (f *mqlBicepFile) modules() ([]any, error) {
	return createMqlModules(f.MqlRuntime, f.Path.Data, f.getParsed().modules, f.resolver())
}

func (f *mqlBicepFile) outputs() ([]any, error) {
	return createMqlOutputs(f.MqlRuntime, f.Path.Data, f.getParsed().outputs, f.resolver())
}

func (f *mqlBicepFile) types() ([]any, error) {
	return createMqlTypes(f.MqlRuntime, f.Path.Data, f.getParsed().types)
}

func (f *mqlBicepFile) functions() ([]any, error) {
	return createMqlFunctions(f.MqlRuntime, f.Path.Data, f.getParsed().functions)
}

func (f *mqlBicepFile) imports() ([]any, error) {
	return createMqlImports(f.MqlRuntime, f.Path.Data, f.getParsed().imports)
}

func (f *mqlBicepFile) extensions() ([]any, error) {
	exts := f.getParsed().extensions
	out := make([]any, 0, len(exts))
	for i, ext := range exts {
		res, err := CreateResource(f.MqlRuntime, "bicep.file.extension", map[string]*llx.RawData{
			"__id":         llx.StringData("bicep.file.extension:" + f.Path.Data + ":" + strconv.Itoa(i)),
			"name":         llx.StringData(ext.name),
			"alias":        llx.StringData(ext.alias),
			"version":      llx.StringData(ext.version),
			"source":       llx.StringData(ext.source),
			"legacySyntax": llx.BoolData(ext.legacy),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// config returns the project's bicepconfig.json, or null when the scan found
// none. A file that does not parse is an error, not a null: the project has a
// configuration, it just can't be read.
func (r *mqlBicep) config() (*mqlBicepConfig, error) {
	conn := r.MqlRuntime.Connection.(*connection.BicepConnection)
	cfgFile := conn.BicepConfig()
	if cfgFile == nil {
		r.Config.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	cfg, err := parseBicepConfig([]byte(cfgFile.Content))
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("%s: %w", cfgFile.Path, err))
	}
	res, err := CreateResource(r.MqlRuntime, "bicep.config", map[string]*llx.RawData{
		"__id":                 llx.StringData("bicep.config:" + cfgFile.Path),
		"path":                 llx.StringData(cfgFile.Path),
		"moduleAliases":        llx.DictData(cfg.moduleAliases),
		"linterEnabled":        llx.BoolData(cfg.linterEnabled),
		"analyzerRules":        llx.MapData(stringMapToAny(cfg.analyzerRules), types.String),
		"experimentalFeatures": llx.MapData(boolMapToAny(cfg.experimentalFeatures), types.Bool),
		"extensions":           llx.MapData(stringMapToAny(cfg.extensions), types.String),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlBicepConfig), nil
}
