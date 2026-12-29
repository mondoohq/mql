// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Statuses the Linode API reports for a login.
const (
	loginStatusSuccessful = "successful"
	loginStatusFailed     = "failed"
)

func (r *mqlLinode) logins() ([]any, error) {
	logins, err := conn(r.MqlRuntime).Client().ListLogins(ctx(), allPages())
	if err != nil {
		return nil, classifyError(err, scopeAccount)
	}
	out := make([]any, 0, len(logins))
	for i := range logins {
		l := logins[i]
		res, err := CreateResource(r.MqlRuntime, "linode.login", map[string]*llx.RawData{
			"__id":       llx.StringData(fmt.Sprintf("linode.login/%d", l.ID)),
			"id":         llx.IntData(l.ID),
			"username":   optString(l.Username),
			"ip":         optString(l.IP),
			"createdAt":  llx.TimeDataPtr(l.Datetime),
			"successful": loginSuccessful(l.Status),
			"restricted": llx.BoolData(l.Restricted),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// loginSuccessful turns the status of a login into a bool. Any other value,
// including an absent one, is null: the API did not say how the login ended.
func loginSuccessful(status string) *llx.RawData {
	switch status {
	case loginStatusSuccessful:
		return llx.BoolData(true)
	case loginStatusFailed:
		return llx.BoolData(false)
	}
	return llx.NilData
}

func (r *mqlLinodeLogin) id() (string, error) {
	return fmt.Sprintf("linode.login/%d", r.Id.Data), nil
}

// user resolves the login's username against the account's user list, which
// the runtime reads once. A user deleted since is null.
func (r *mqlLinodeLogin) user() (*mqlLinodeUser, error) {
	if !r.Username.IsNull() && r.Username.Data != "" {
		rt, err := root(r.MqlRuntime)
		if err != nil {
			return nil, err
		}
		idx, err := rt.userIndex()
		if err != nil {
			return nil, err
		}
		if u, ok := idx[r.Username.Data]; ok {
			return u, nil
		}
	}
	r.User.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
