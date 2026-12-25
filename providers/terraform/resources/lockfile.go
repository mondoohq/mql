// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/terraform/connection"
	"go.mondoo.com/mql/types"
)

func (t *mqlTerraformLockFile) id() (string, error) {
	return "terraform.lockFile", nil
}

func initTerraformLockFile(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) != 0 {
		return args, nil, nil
	}

	conn := runtime.Connection.(*connection.Connection)
	lf, err := conn.LockFile()
	if err != nil {
		return nil, nil, err
	}

	// No lock file: both fields are null, so an assertion over the providers
	// fails rather than passing over an empty list nobody wrote.
	if lf == nil {
		args["path"] = llx.NilData
		args["providers"] = llx.NilData
		return args, nil, nil
	}

	providers, err := lockedProviderResources(runtime, lf, "")
	if err != nil {
		return nil, nil, err
	}
	// Inside a cloned repository the path is relative to the repository, like
	// terraform.file paths, not the temporary checkout directory.
	args["path"] = llx.StringData(conn.RepositoryPath(lf.Path))
	args["providers"] = llx.ArrayData(providers, types.Resource("terraform.lockFile.provider"))
	return args, nil, nil
}

// lockFiles lists the lock file of each configuration folder. One that exists
// but cannot be read is still listed, with the error on its providers, so it
// neither hides the others nor passes for a folder without a lock file.
func (t *mqlTerraform) lockFiles() ([]any, error) {
	conn := t.MqlRuntime.Connection.(*connection.Connection)
	found := conn.LockFiles()
	if found == nil {
		t.LockFiles.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	res := make([]any, 0, len(found))
	for _, f := range found {
		path := conn.RepositoryPath(f.Path)
		args := map[string]*llx.RawData{
			"__id": llx.StringData("terraform.lockFile/" + path),
			"path": llx.StringData(path),
		}
		if f.Err == nil {
			providers, err := lockedProviderResources(t.MqlRuntime, f.File, path)
			if err != nil {
				return nil, err
			}
			args["providers"] = llx.ArrayData(providers, types.Resource("terraform.lockFile.provider"))
		}
		r, err := CreateResource(t.MqlRuntime, "terraform.lockFile", args)
		if err != nil {
			return nil, err
		}
		if f.Err != nil {
			r.(*mqlTerraformLockFile).Providers = plugin.TValue[[]any]{Error: f.Err, State: plugin.StateIsSet}
		}
		res = append(res, r)
	}
	return res, nil
}

// lockedProviderResources creates the entries of a lock file. path is part of
// their IDs, since two folders can lock the same provider at different
// versions. It is empty for the root module's lock file, whose entries
// requiredProvider.locked shares.
func lockedProviderResources(runtime *plugin.Runtime, lf *connection.LockFile, path string) ([]any, error) {
	res := make([]any, 0, len(lf.Providers))
	for i := range lf.Providers {
		r, err := newLockedProvider(runtime, &lf.Providers[i], path)
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func newLockedProvider(runtime *plugin.Runtime, p *connection.LockedProvider, path string) (*mqlTerraformLockFileProvider, error) {
	id := "terraform.lockFile.provider/" + p.Source
	if path != "" {
		id = "terraform.lockFile.provider/" + path + "/" + p.Source
	}
	r, err := CreateResource(runtime, "terraform.lockFile.provider", map[string]*llx.RawData{
		"__id":        llx.StringData(id),
		"source":      llx.StringData(p.Source),
		"version":     llx.StringData(p.Version),
		"constraints": llx.StringDataPtr(p.Constraints),
		"hashes":      llx.ArrayData(convert.SliceAnyToInterface(p.Hashes), types.String),
	})
	if err != nil {
		return nil, err
	}
	return r.(*mqlTerraformLockFileProvider), nil
}

func (r *mqlTerraformSettingsRequiredProvider) locked() (*mqlTerraformLockFileProvider, error) {
	conn := r.MqlRuntime.Connection.(*connection.Connection)
	lf, err := conn.LockFile()
	if err != nil {
		return nil, err
	}
	p := lf.FindLockedProvider(r.Name.Data, r.Source.Data, conn.Dialect())
	if p == nil {
		r.Locked.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newLockedProvider(r.MqlRuntime, p, "")
}
