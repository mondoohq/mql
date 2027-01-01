// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"

	"github.com/linode/linodego"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// ownStackScriptsFilter is the X-Filter that limits the StackScript list to
// the ones the account owns. Without it the endpoint also returns the public
// StackScripts of every other Linode customer.
const ownStackScriptsFilter = `{"mine":true}`

func (r *mqlLinode) stackScripts() ([]any, error) {
	opts := allPages()
	opts.Filter = ownStackScriptsFilter
	scripts, err := conn(r.MqlRuntime).Client().ListStackscripts(ctx(), opts)
	if err != nil {
		return nil, classifyError(err, scopeStackScripts)
	}
	out := make([]any, 0, len(scripts))
	for i := range scripts {
		s := scripts[i]
		// The filter already asks for the account's own StackScripts. The
		// check keeps the public catalogue out even if the filter is not
		// applied.
		if !s.Mine {
			continue
		}
		// The script body (s.Script) and the UDF defaults are left out on
		// purpose: both can hold credentials.
		res, err := CreateResource(r.MqlRuntime, "linode.stackScript", map[string]*llx.RawData{
			"__id":                  llx.StringData(fmt.Sprintf("linode.stackScript/%d", s.ID)),
			"id":                    llx.IntData(s.ID),
			"label":                 llx.StringData(s.Label),
			"description":           optString(s.Description),
			"public":                llx.BoolData(s.IsPublic),
			"images":                strArrayData(s.Images),
			"deploymentCount":       llx.IntData(s.DeploymentsTotal),
			"activeDeploymentCount": llx.IntData(s.DeploymentsActive),
			"revisionNote":          optString(s.RevNote),
			"userDefinedFieldNames": strArrayData(udfNames(s.UserDefinedFields)),
			"createdByName":         optString(s.Username),
			"createdAt":             llx.TimeDataPtr(s.Created),
			"updatedAt":             llx.TimeDataPtr(s.Updated),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// udfNames returns the names of a StackScript's user-defined fields, in the
// order the script declares them. Labels, examples and defaults are dropped:
// a default can be a credential.
func udfNames(udfs *[]linodego.StackscriptUDF) []string {
	if udfs == nil {
		return nil
	}
	out := make([]string, 0, len(*udfs))
	for _, u := range *udfs {
		if u.Name != "" {
			out = append(out, u.Name)
		}
	}
	return out
}

func (r *mqlLinodeStackScript) id() (string, error) {
	return fmt.Sprintf("linode.stackScript/%d", r.Id.Data), nil
}

// createdBy resolves the creator's username against the account's user list,
// which the runtime reads once. A user deleted since is null.
func (r *mqlLinodeStackScript) createdBy() (*mqlLinodeUser, error) {
	if !r.CreatedByName.IsNull() && r.CreatedByName.Data != "" {
		rt, err := root(r.MqlRuntime)
		if err != nil {
			return nil, err
		}
		idx, err := rt.userIndex()
		if err != nil {
			return nil, err
		}
		if u, ok := idx[r.CreatedByName.Data]; ok {
			return u, nil
		}
	}
	r.CreatedBy.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
