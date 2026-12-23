// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cmd

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/discovery"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/mqlc"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/utils/iox"
)

func assetErr(name, msg string) *discovery.AssetWithError {
	return &discovery.AssetWithError{
		Asset: &inventory.Asset{Name: name},
		Err:   errors.New(msg),
	}
}

func TestNoUsableAssetsError(t *testing.T) {
	tests := []struct {
		name        string
		connected   int
		assetErrors []*discovery.AssetWithError
		expectErr   bool
		contains    []string
	}{
		{
			// the reported case: the only asset failed, the query loop had
			// nothing to iterate, and the command exited 0
			name:        "single asset failed",
			connected:   0,
			assetErrors: []*discovery.AssetWithError{assetErr("prod-db", "no authentication method defined")},
			expectErr:   true,
			contains:    []string{"could not connect to asset prod-db", "no authentication method defined"},
		},
		{
			name:      "every asset failed",
			connected: 0,
			assetErrors: []*discovery.AssetWithError{
				assetErr("web-1", "connection refused"),
				assetErr("web-2", "connection refused"),
			},
			expectErr: true,
			contains:  []string{"any of the 2 assets", "first failure on web-1", "connection refused"},
		},
		{
			// a root asset that fails before it is named still has to produce a
			// readable message rather than a dangling "asset "
			name:        "failed asset has no name",
			connected:   0,
			assetErrors: []*discovery.AssetWithError{assetErr("", "unable to create runtime")},
			expectErr:   true,
			contains:    []string{"<unnamed asset>", "unable to create runtime"},
		},
		{
			// partial failure stays non-fatal: assets that connected were
			// queried, and --exit-1-on-failure governs query result failures
			name:        "some assets connected despite failures",
			connected:   2,
			assetErrors: []*discovery.AssetWithError{assetErr("web-3", "connection refused")},
			expectErr:   false,
		},
		{
			name:      "everything connected",
			connected: 3,
			expectErr: false,
		},
		{
			// no assets and no errors is not a failure, e.g. a discovery filter
			// that legitimately matched nothing
			name:      "nothing to do",
			connected: 0,
			expectErr: false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := noUsableAssetsError(test.connected, test.assetErrors)
			if !test.expectErr {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			for _, want := range test.contains {
				assert.Contains(t, err.Error(), want)
			}
		})
	}
}

// Synthetic: what each asset of a run can return, in every order that
// matters; no target showed this.
func TestRunSummary(t *testing.T) {
	timeout := errors.New("query timed out")
	unconnected := &assetConnectError{errors.New("cannot read layer")}
	abort := &runAbortError{errors.New("cannot compile")}
	tests := []struct {
		name      string
		outcomes  []error
		output    string
		contains  []string
		anyFailed bool
	}{
		{name: "all queried", outcomes: []error{nil, nil}, output: `["a","b"]`},
		{name: "last asset skipped", outcomes: []error{nil, mqlc.ErrRootMismatch}, output: `["a"]`},
		{name: "first asset skipped", outcomes: []error{mqlc.ErrRootMismatch, nil}, output: `["b"]`},
		{
			name: "every asset skipped", outcomes: []error{mqlc.ErrRootMismatch, mqlc.ErrRootMismatch}, output: `[]`,
			contains: []string{"does not apply to any of the 2 assets"},
		},
		{
			name: "one execution fails", outcomes: []error{timeout, nil, nil}, output: `["b","c"]`,
			contains: []string{"failed to run on 1 of 3 assets", "first failure on a", "query timed out"}, anyFailed: true,
		},
		{
			name: "the only execution fails", outcomes: []error{timeout}, output: `[]`,
			contains: []string{"failed to run: query timed out"}, anyFailed: true,
		},
		{name: "one delayed discovery fails", outcomes: []error{unconnected, nil}, output: `["b"]`, anyFailed: true},
		{
			name: "every delayed discovery fails", outcomes: []error{unconnected, unconnected}, output: `[]`,
			contains: []string{"any of the 2 assets", "cannot read layer"}, anyFailed: true,
		},
		{
			name: "no asset is queried", outcomes: []error{unconnected, mqlc.ErrRootMismatch}, output: `[]`,
			contains: []string{"could not connect to asset a", "cannot read layer"}, anyFailed: true,
		},
		{name: "a failure of every asset ends the run", outcomes: []error{abort, nil}, output: `[]`, contains: []string{"cannot compile"}},
		{name: "done after the first asset", outcomes: []error{errRunDone, nil}, output: `[]`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var assets []*discovery.TrackedAsset
			outcomes := map[string]error{}
			for i, outcome := range test.outcomes {
				name := string(rune('a' + i))
				assets = append(assets, &discovery.TrackedAsset{Asset: &inventory.Asset{Name: name}})
				outcomes[name] = outcome
			}
			var out bytes.Buffer
			array := jsonArray{out: &iox.IOWriter{Writer: &out}}
			summary := runSummary{}
			array.open()
			err := summary.run(assets, func(tracked *discovery.TrackedAsset) error {
				if err := outcomes[tracked.Asset.Name]; err != nil {
					return err
				}
				array.next()
				return array.out.WriteString(`"` + tracked.Asset.Name + `"`)
			})
			array.close()

			assert.Equal(t, test.output, out.String())
			assert.True(t, json.Valid(out.Bytes()))
			assert.Equal(t, test.anyFailed, summary.anyFailed())
			if len(test.contains) == 0 {
				assert.NoError(t, err)
			}
			for _, want := range test.contains {
				assert.ErrorContains(t, err, want)
			}
		})
	}
}

// Synthetic: single results; no target showed this.
func TestAnyResultFailed(t *testing.T) {
	result := func(data *llx.RawData) map[string]*llx.RawResult {
		return map[string]*llx.RawResult{"true": {Data: llx.BoolTrue}, "x": {Data: data}}
	}
	assert.False(t, anyResultFailed(result(llx.StringData("a"))))
	assert.False(t, anyResultFailed(result(nil)))
	assert.True(t, anyResultFailed(result(llx.BoolFalse)))
	assert.True(t, anyResultFailed(result(&llx.RawData{Error: errors.New("cannot parse the file")})))
}
