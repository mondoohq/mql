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

	providers, err := lockedProviderResources(runtime, lf)
	if err != nil {
		return nil, nil, err
	}
	// Inside a cloned repository the path is relative to the repository, like
	// terraform.file paths, not the temporary checkout directory.
	args["path"] = llx.StringData(conn.RepositoryPath(lf.Path))
	args["providers"] = llx.ArrayData(providers, types.Resource("terraform.lockFile.provider"))
	return args, nil, nil
}

func lockedProviderResources(runtime *plugin.Runtime, lf *connection.LockFile) ([]any, error) {
	res := make([]any, 0, len(lf.Providers))
	for i := range lf.Providers {
		r, err := newLockedProvider(runtime, &lf.Providers[i])
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func newLockedProvider(runtime *plugin.Runtime, p *connection.LockedProvider) (*mqlTerraformLockFileProvider, error) {
	r, err := CreateResource(runtime, "terraform.lockFile.provider", map[string]*llx.RawData{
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

// A lock file has one block per provider source, so the source is unique.
func (t *mqlTerraformLockFileProvider) id() (string, error) {
	return "terraform.lockFile.provider/" + t.Source.Data, nil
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
	return newLockedProvider(r.MqlRuntime, p)
}
