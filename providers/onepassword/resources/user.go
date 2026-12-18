// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/onepassword/connection"
)

type mqlOnepasswordUserInternal struct {
	cacheUser connection.User
}

func newMqlOnepasswordUser(runtime *plugin.Runtime, u connection.User) (*mqlOnepasswordUser, error) {
	args := map[string]*llx.RawData{
		"__id":        llx.StringData(u.Key()),
		"id":          llx.StringData(u.ID),
		"email":       llx.StringData(u.Email),
		"displayName": llx.StringData(u.DisplayName),
		"state":       llx.StringData(u.State),
		"suspended":   suspendedData(u.State),
		"createdAt":   llx.TimeDataPtr(u.CreatedAt),
	}
	if u.ID == "" {
		// Provisioning does not serve the 1Password UUID.
		args["id"] = llx.NilData
	}
	res, err := CreateResource(runtime, "onepassword.user", args)
	if err != nil {
		return nil, err
	}
	mu := res.(*mqlOnepasswordUser)
	mu.cacheUser = u
	return mu, nil
}

// findUser returns the user with the given 1Password UUID, or failing that
// the given email address, from the cached user list. A UUID also matches a
// provisioning ID, for provisioning that serves the UUID as its ID. It
// returns nil when nothing matches, and when no users source is configured.
func findUser(runtime *plugin.Runtime, id, email string) (*mqlOnepasswordUser, error) {
	if id == "" && email == "" {
		return nil, nil
	}
	users, err := getConn(runtime).Users(context.Background())
	if err != nil {
		var notConfigured *connection.ErrNotConfigured
		if errors.As(err, &notConfigured) {
			return nil, nil
		}
		return nil, err
	}
	u := lookupUser(users, id, email)
	if u == nil {
		return nil, nil
	}
	return newMqlOnepasswordUser(runtime, *u)
}

// lookupUser matches by 1Password UUID, then provisioning ID, then email.
func lookupUser(users *connection.UserIndex, id, email string) *connection.User {
	if id != "" {
		if u := users.ByID(id); u != nil {
			return u
		}
		if u := users.ByScimID(id); u != nil {
			return u
		}
	}
	if email != "" {
		return users.ByEmail(email)
	}
	return nil
}

func initOnepasswordUser(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	id := stringArg(args, "id")
	if id == "" {
		return nil, nil, fmt.Errorf("onepassword.user requires an id")
	}
	users, err := getConn(runtime).Users(context.Background())
	if err != nil {
		return nil, nil, err
	}
	u := lookupUser(users, id, "")
	if u == nil {
		return nil, nil, fmt.Errorf("onepassword.user with id %q not found", id)
	}
	mu, err := newMqlOnepasswordUser(runtime, *u)
	if err != nil {
		return nil, nil, err
	}
	return args, mu, nil
}

// scimId returns the user's provisioning ID.
func (u *mqlOnepasswordUser) scimId() (string, error) {
	id, err := getConn(u.MqlRuntime).ScimIDOf(context.Background(), u.cacheUser)
	if err != nil {
		return "", err
	}
	if id == "" {
		u.ScimId.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return id, nil
}

// groups returns the provisioned groups the user is a member of.
func (u *mqlOnepasswordUser) groups() ([]any, error) {
	byUser, err := getConn(u.MqlRuntime).GroupsByUser(context.Background())
	if err != nil {
		return nil, err
	}
	groups := byUser[u.cacheUser.Key()]
	res := make([]any, 0, len(groups))
	for _, g := range groups {
		mg, err := newMqlOnepasswordGroup(u.MqlRuntime, g)
		if err != nil {
			return nil, err
		}
		res = append(res, mg)
	}
	return res, nil
}

// lastSignInAt returns the user's most recent successful sign-in in the
// events window.
func (u *mqlOnepasswordUser) lastSignInAt() (*time.Time, error) {
	events, err := getConn(u.MqlRuntime).AuditEvents(context.Background())
	if err != nil {
		return nil, err
	}
	return events.SignIns.For(u.cacheUser.ID, u.cacheUser.Email), nil
}

// signInAttempts returns the user's sign-in attempts in the events window.
func (u *mqlOnepasswordUser) signInAttempts() ([]any, error) {
	events, err := getConn(u.MqlRuntime).AuditEvents(context.Background())
	if err != nil {
		return nil, err
	}
	return newMqlOnepasswordAuditEvents(u.MqlRuntime, events.SignInAttemptsOf(u.cacheUser.ID, u.cacheUser.Email))
}

// suspendedData reads a user state as a suspended flag: null when the state
// is not known.
func suspendedData(state string) *llx.RawData {
	if state == "" {
		return llx.NilData
	}
	return llx.BoolData(strings.EqualFold(state, "SUSPENDED"))
}
