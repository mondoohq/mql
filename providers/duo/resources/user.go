// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func (r *mqlDuo) users() ([]any, error) {
	users, err := cachedUsers(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(users))
	for _, u := range users {
		res, err := newMqlDuoUser(r.MqlRuntime, u)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

type mqlDuoUserInternal struct {
	cacheGroupIDs     []string
	cachePhoneIDs     []string
	cacheTokenIDs     []string
	cacheWebauthnKeys []string
}

func newMqlDuoUser(runtime *plugin.Runtime, u apiUser) (*mqlDuoUser, error) {
	res, err := CreateResource(runtime, "duo.user", map[string]*llx.RawData{
		"__id":                llx.StringData(u.UserID),
		"id":                  llx.StringData(u.UserID),
		"username":            llx.StringData(u.Username),
		"aliases":             strSliceData(u.AliasList()),
		"realName":            llx.StringDataPtr(u.Realname),
		"firstName":           llx.StringDataPtr(u.Firstname),
		"lastName":            llx.StringDataPtr(u.Lastname),
		"email":               llx.StringDataPtr(u.Email),
		"status":              llx.StringData(u.Status),
		"isEnrolled":          llx.BoolDataPtr(u.IsEnrolled.Ptr()),
		"lockoutReason":       llx.StringDataPtr(u.LockoutReason),
		"createdAt":           llx.TimeDataPtr(u.Created.Ptr()),
		"lastLoginAt":         llx.TimeDataPtr(u.LastLogin.Ptr()),
		"lastDirectorySyncAt": llx.TimeDataPtr(u.LastDirectorySync.Ptr()),
		"directoryKey":        llx.StringData(u.DirectoryKey),
		"notes":               llx.StringData(u.Notes),
	})
	if err != nil {
		return nil, err
	}
	mqlUser := res.(*mqlDuoUser)
	mqlUser.cacheGroupIDs = refIDs(u.Groups, func(r apiIDRef) string { return r.GroupID })
	mqlUser.cachePhoneIDs = refIDs(u.Phones, func(r apiIDRef) string { return r.PhoneID })
	mqlUser.cacheTokenIDs = refIDs(u.Tokens, func(r apiIDRef) string { return r.TokenID })
	for _, w := range u.WebauthnCredentials {
		mqlUser.cacheWebauthnKeys = append(mqlUser.cacheWebauthnKeys, w.Webauthnkey)
	}
	return mqlUser, nil
}

func refIDs(refs []apiIDRef, id func(apiIDRef) string) []string {
	out := make([]string, 0, len(refs))
	for _, r := range refs {
		if v := id(r); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func (r *mqlDuoUser) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlDuoUser) groups() ([]any, error) {
	return resolveGroups(r.MqlRuntime, r.cacheGroupIDs)
}

func (r *mqlDuoUser) phones() ([]any, error) {
	if len(r.cachePhoneIDs) == 0 {
		return []any{}, nil
	}
	phones, err := phonesByID(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return resolveAll(r.cachePhoneIDs, phones.get, func(p apiPhone) (plugin.Resource, error) {
		return newMqlDuoPhone(r.MqlRuntime, p)
	})
}

func (r *mqlDuoUser) hardwareTokens() ([]any, error) {
	if len(r.cacheTokenIDs) == 0 {
		return []any{}, nil
	}
	tokens, err := tokensByID(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return resolveAll(r.cacheTokenIDs, tokens.get, func(t apiToken) (plugin.Resource, error) {
		return newMqlDuoHardwareToken(r.MqlRuntime, t)
	})
}

// webauthnCredentials joins the credentials the user record names with
// those the credential list assigns to the user.
func (r *mqlDuoUser) webauthnCredentials() ([]any, error) {
	return ownedWebauthn(r.MqlRuntime, r.cacheWebauthnKeys, "user/"+r.Id.Data)
}

// ownedWebauthn resolves the credential keys a user or administrator record
// names, followed by the credentials the credential list assigns to owner.
func ownedWebauthn(runtime *plugin.Runtime, keys []string, owner string) ([]any, error) {
	byKey, err := webauthnByKey(runtime)
	if err != nil {
		return nil, err
	}
	byOwner, err := webauthnByOwner(runtime)
	if err != nil {
		return nil, err
	}
	all := append([]string{}, keys...)
	for _, c := range byOwner.get(owner) {
		all = append(all, c.Webauthnkey)
	}
	return resolveAll(all, byKey.get, func(c apiWebauthn) (plugin.Resource, error) {
		return newMqlDuoWebauthnCredential(runtime, c)
	})
}

// resolveUsers resolves user IDs against the account's user list.
func resolveUsers(runtime *plugin.Runtime, ids []string) ([]any, error) {
	if len(ids) == 0 {
		return []any{}, nil
	}
	users, err := usersByID(runtime)
	if err != nil {
		return nil, err
	}
	return resolveAll(ids, users.get, func(u apiUser) (plugin.Resource, error) {
		return newMqlDuoUser(runtime, u)
	})
}

// findUser returns the user with id from the account's user list, nil when
// the list does not hold it (a user deleted since the event).
func findUser(runtime *plugin.Runtime, id string) (*mqlDuoUser, error) {
	if id == "" {
		return nil, nil
	}
	users, err := usersByID(runtime)
	if err != nil {
		return nil, err
	}
	u, ok := users.get(id)
	if !ok {
		return nil, nil
	}
	return newMqlDuoUser(runtime, u)
}

func (r *mqlDuo) groups() ([]any, error) {
	groups, err := cachedGroups(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(groups))
	for _, g := range groups {
		res, err := newMqlDuoGroup(r.MqlRuntime, g)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func newMqlDuoGroup(runtime *plugin.Runtime, g apiGroup) (*mqlDuoGroup, error) {
	res, err := CreateResource(runtime, "duo.group", map[string]*llx.RawData{
		"__id":        llx.StringData(g.GroupID),
		"id":          llx.StringData(g.GroupID),
		"name":        llx.StringData(g.Name),
		"description": llx.StringData(g.Desc),
		"status":      llx.StringData(g.Status),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlDuoGroup), nil
}

// resolveGroups resolves group IDs against the account's group list.
func resolveGroups(runtime *plugin.Runtime, ids []string) ([]any, error) {
	if len(ids) == 0 {
		return []any{}, nil
	}
	groups, err := groupsByID(runtime)
	if err != nil {
		return nil, err
	}
	return resolveAll(ids, groups.get, func(g apiGroup) (plugin.Resource, error) {
		return newMqlDuoGroup(runtime, g)
	})
}

func (r *mqlDuoGroup) id() (string, error) {
	return r.Id.Data, nil
}

// members reads the members from the user list, where each user names their
// groups, so that it costs no request per group.
func (r *mqlDuoGroup) members() ([]any, error) {
	byGroup, err := usersByGroup(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	users := byGroup.get(r.Id.Data)
	out := make([]any, 0, len(users))
	for _, u := range users {
		res, err := newMqlDuoUser(r.MqlRuntime, u)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}
