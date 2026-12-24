// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package vm_test

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	. "go.mondoo.com/mql/exec/vm"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/testutils"
)

// otherAssetRuntime answers everything it creates with target, the way a query
// reads an asset it reached through another one. It answers no field itself.
type otherAssetRuntime struct {
	llx.Runtime
	target llx.Runtime
}

func (r *otherAssetRuntime) CreateResource(name string, args map[string]*llx.Primitive) (llx.Resource, error) {
	res, err := r.target.CreateResource(name, args)
	if err != nil {
		return nil, err
	}
	return llx.BindResource(res, r.target), nil
}

func (r *otherAssetRuntime) WatchAndUpdate(res llx.Resource, field, _ string, _ func(any, error)) error {
	return errors.New("read " + res.MqlName() + "." + field + " from the asset of the query")
}

// Synthetic: the resources in a list of another asset are read from that asset.
func TestFieldOfAnotherAsset(t *testing.T) {
	target := testutils.LinuxMock()
	rt := &otherAssetRuntime{Runtime: target, target: target}
	program, err := Compile(compileBundle(t, rt, `users.where(name == "root").map(uid)`).CodeV2, rt.Schema())
	require.NoError(t, err)
	results, err := (&Machine{}).Run(program, FromRuntime(rt))
	require.NoError(t, err)
	require.Len(t, results, 1)
	require.NoError(t, results[0].Err)
	assert.Equal(t, []any{int64(0)}, results[0].Value)
}
