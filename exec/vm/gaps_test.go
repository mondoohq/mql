// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package vm_test

import (
	"errors"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/exec"
	. "go.mondoo.com/mql/exec/vm"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/mqlc"
	"go.mondoo.com/mql/providers-sdk/v1/testutils"
)

// partialRuntime answers one field as a provider does that could not read
// all of it: the recorded value, and a part that is missing.
type partialRuntime struct {
	llx.Runtime
	resource, field string
	gap             *llx.Error
}

func (r *partialRuntime) WatchAndUpdate(resource llx.Resource, field string, watcherUID string, callback func(res any, err error)) error {
	if resource.MqlName() != r.resource || field != r.field {
		return r.Runtime.WatchAndUpdate(resource, field, watcherUID, callback)
	}
	return r.Runtime.WatchAndUpdate(resource, field, watcherUID, func(res any, err error) {
		if err == nil {
			err = llx.Partial(r.gap)
		}
		callback(res, err)
	})
}

func gapScopes(gaps []*llx.Error) []string {
	out := make([]string, 0, len(gaps))
	for _, gap := range gaps {
		out = append(out, gap.ScopeID)
	}
	sort.Strings(out)
	return out
}

// What a provider could not read of a value is named by every result that
// was computed from the value, and by no other: the same results, and the
// same datapoints, as with the classic executor.
func TestGapsReachWhatWasComputedFromThem(t *testing.T) {
	gap := llx.Forbidden(errors.New("AccessDenied"),
		llx.WithScope(llx.ErrorScope_ERROR_SCOPE_PARTITION, "eu-west-1"))

	for _, tc := range []struct{ resource, field, query string }{
		{"users", "list", "users.list"},
		{"users", "list", "users.list.length"},
		{"users", "list", "users.list.where(name == 'root')"},
		{"users", "list", "users.list.where(name == 'nobody-has-this-name')"},
		{"users", "list", "users.list.all(uid >= 0)"},
		{"users", "list", "users.list.where(name == 'root').length == 1"},
		{"users", "list", "users.list { name }"},
		{"users", "list", "users { name }"},
		{"users", "list", "users.map(name).contains('root')"},
		{"users", "list", "users.length > 0 && sshd.config.params['Port'] == 22"},
		// what is not computed from it does not name it
		{"users", "list", "sshd.config.ciphers"},
		{"users", "list", "users.list.length\nsshd.config.ciphers.length"},
		{"users", "list", "user(uid: 0).name == 'root'"},
		// a gap on a field read inside a block or a loop
		{"sshd.config", "ciphers", "sshd.config { ciphers }"},
		{"user", "name", "users.list { name }"},
		{"user", "name", "users.list.where(name == 'root')"},
		{"user", "name", "users.all(name != '')"},
		{"user", "name", "users.map(name)"},
		// the field with the gap is not read
		{"user", "name", "users.where(uid == 0).length == 1"},
	} {
		t.Run(tc.resource+"."+tc.field+": "+tc.query, func(t *testing.T) {
			rt := &partialRuntime{Runtime: testutils.LinuxMock(), resource: tc.resource, field: tc.field, gap: gap}
			bundle, err := mqlc.Compile(tc.query, nil, mqlc.NewConfig(rt.Schema(), mql.DefaultFeatures))
			require.NoError(t, err)
			want, err := exec.ExecuteCode(rt, bundle, nil, mql.DefaultFeatures)
			require.NoError(t, err)

			program, err := CompileWith(bundle.CodeV2, rt.Schema(), Options{Datapoints: true})
			require.NoError(t, err)
			results, err := (&Machine{}).Run(program, FromRuntime(rt))
			require.NoError(t, err)
			got := program.Classic(results)

			named := 0
			for i, checksum := range program.Checksums {
				require.NotNil(t, want[checksum], "result %d", i)
				assert.Equal(t, gapScopes(want[checksum].Data.CoverageGaps), gapScopes(got[checksum].Data.CoverageGaps), "result %d", i)
				assert.NoError(t, got[checksum].Data.Error, "a partial input does not fail a result")
				assert.Equal(t, surveyValue(want[checksum].Data.Value), surveyValue(got[checksum].Data.Value), "result %d", i)
				named += len(got[checksum].Data.CoverageGaps)
			}
			clean := tc.query == "sshd.config.ciphers" || tc.query == "user(uid: 0).name == 'root'" ||
				tc.query == "users.where(uid == 0).length == 1"
			assert.Equal(t, !clean, named != 0, "whether any result names the gap")
		})
	}
}

// The gaps are not left behind for the next run of the machine.
func TestGapsAreOfOneRun(t *testing.T) {
	gap := llx.Unavailable(errors.New("connection refused"),
		llx.WithScope(llx.ErrorScope_ERROR_SCOPE_PARTITION, "europe-west1"))
	plain := testutils.LinuxMock()
	partial := &partialRuntime{Runtime: plain, resource: "users", field: "list", gap: gap}
	program, err := Compile(compileBundle(t, plain, "users.list.length").CodeV2, plain.Schema())
	require.NoError(t, err)

	machine := &Machine{}
	results, err := machine.Run(program, FromRuntime(partial))
	require.NoError(t, err)
	require.Len(t, results[0].Gaps, 1)
	assert.Equal(t, "europe-west1", results[0].Gaps[0].ScopeID)

	results, err = machine.Run(program, FromRuntime(plain))
	require.NoError(t, err)
	assert.Empty(t, results[0].Gaps)
}

// Report hands partial results over itself; it used to leave them to the
// classic executor.
func TestReportCarriesGaps(t *testing.T) {
	gap := llx.Forbidden(errors.New("AccessDenied"),
		llx.WithScope(llx.ErrorScope_ERROR_SCOPE_PARTITION, "eu-west-1"))
	rt := &partialRuntime{Runtime: testutils.LinuxMock(), resource: "users", field: "list", gap: gap}
	bundle, err := mqlc.Compile("users.list.length", nil, mqlc.NewConfig(rt.Schema(), mql.DefaultFeatures))
	require.NoError(t, err)

	sent := map[string]*llx.RawResult{}
	require.True(t, Report(bundle.CodeV2, rt, nil, func(res *llx.RawResult) { sent[res.CodeID] = res }))
	require.NotEmpty(t, sent)
	for _, entrypoint := range bundle.CodeV2.Entrypoints() {
		res := sent[bundle.CodeV2.Checksums[entrypoint]]
		require.NotNil(t, res)
		assert.Equal(t, []string{"eu-west-1"}, gapScopes(res.Data.CoverageGaps))
	}
}
