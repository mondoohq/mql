// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package llx_test

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/mqlc"
	"go.mondoo.com/mql/providers-sdk/v1/testutils"
)

// refusingRuntime answers one field of every resource of a kind with a
// refusal, as a provider does for a field the scan may not read (ADR 046).
type refusingRuntime struct {
	llx.Runtime
	resource string
	field    string
}

func (r *refusingRuntime) WatchAndUpdate(resource llx.Resource, field string, watcherUID string, callback func(res any, err error)) error {
	if resource.MqlName() != r.resource || field != r.field {
		return r.Runtime.WatchAndUpdate(resource, field, watcherUID, callback)
	}
	callback(nil, llx.Forbidden(errors.New("permission denied")))
	return nil
}

// A field read once per element keeps its kind when the block collects the
// errors of every element, so a check written over a list says why it could
// not be assessed.
func TestKindOfAFieldReadOncePerElement(t *testing.T) {
	runtime := &refusingRuntime{Runtime: testutils.LinuxMock(), resource: "user", field: "shell"}
	for _, query := range []string{
		"users.list.map(shell)",
		"users.list.map(shell).all(_ != '')",
		"users.list { shell }",
		"users.list.where(name == 'root') { shell }",
	} {
		t.Run(query, func(t *testing.T) {
			bundle, err := mqlc.Compile(query, nil, mqlc.NewConfig(runtime.Schema(), mql.Features{}))
			require.NoError(t, err)
			results := resultsOf(t, runtime, bundle)
			require.NotEmpty(t, results)
			var classified []error
			for _, res := range results {
				if res.Data.Error != nil {
					classified = append(classified, res.Data.Error)
				}
			}
			require.NotEmpty(t, classified, "the refusal is an error")
			for _, err := range classified {
				assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err), err.Error())
				detail := llx.ErrorDetailOf(err)
				require.NotNil(t, detail)
				assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, detail.Kind)
			}
		})
	}
}
