// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/onepassword/connection"
)

func (r *mqlOnepassword) id() (string, error) {
	return "onepassword", nil
}

// stringArg returns a string init argument, or "".
func stringArg(args map[string]*llx.RawData, key string) string {
	a, ok := args[key]
	if !ok || a == nil {
		return ""
	}
	s, _ := a.Value.(string)
	return s
}

func getConn(runtime *plugin.Runtime) *connection.OnepasswordConnection {
	return runtime.Connection.(*connection.OnepasswordConnection)
}

// vaults lists the vaults the Connect server can read.
func (r *mqlOnepassword) vaults() ([]any, error) {
	vaults, err := getConn(r.MqlRuntime).ListVaults(context.Background())
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(vaults))
	for _, v := range vaults {
		mv, err := newMqlOnepasswordVault(r.MqlRuntime, v)
		if err != nil {
			return nil, err
		}
		res = append(res, mv)
	}
	return res, nil
}

// users lists the users of the account.
func (r *mqlOnepassword) users() ([]any, error) {
	users, err := getConn(r.MqlRuntime).ListUsers(context.Background())
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(users))
	for _, u := range users {
		mu, err := newMqlOnepasswordUser(r.MqlRuntime, u)
		if err != nil {
			return nil, err
		}
		res = append(res, mu)
	}
	return res, nil
}

// groups lists the groups managed through provisioning.
func (r *mqlOnepassword) groups() ([]any, error) {
	groups, err := getConn(r.MqlRuntime).ListScimGroups(context.Background())
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(groups))
	for _, g := range groups {
		mg, err := newMqlOnepasswordGroup(r.MqlRuntime, g)
		if err != nil {
			return nil, err
		}
		res = append(res, mg)
	}
	return res, nil
}

func (r *mqlOnepassword) auditEvents() ([]any, error) {
	return r.eventsOf("")
}

func (r *mqlOnepassword) signInAttempts() ([]any, error) {
	return r.eventsOf(connection.CategorySignIn)
}

func (r *mqlOnepassword) itemUsageEvents() ([]any, error) {
	return r.eventsOf(connection.CategoryItemUsage)
}

// eventsOf returns the audit events of one category, or all of them.
func (r *mqlOnepassword) eventsOf(category string) ([]any, error) {
	events, err := getConn(r.MqlRuntime).AuditEvents(context.Background())
	if err != nil {
		return nil, err
	}
	return newMqlOnepasswordAuditEvents(r.MqlRuntime, events.OfCategory(category))
}

func (r *mqlOnepassword) eventsWindowStartsAt() (*time.Time, error) {
	// The window is fixed when first asked for, so this is the start of the
	// window the events were read for.
	start, _ := getConn(r.MqlRuntime).EventsWindow()
	return &start, nil
}
