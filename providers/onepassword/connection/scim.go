// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
)

// scimPageSize is the count requested per SCIM list page.
const scimPageSize = 100

var errScimNotConfigured = &ErrNotConfigured{
	What:  "groups",
	Flags: "1Password provisioning (--scim-url and --scim-token)",
}

// ScimMeta is the SCIM common meta attribute (RFC 7643 section 3.1).
type ScimMeta struct {
	Created      *time.Time `json:"created"`
	LastModified *time.Time `json:"lastModified"`
}

// ScimUser is a SCIM core User (RFC 7643 section 4.1) as 1Password
// provisioning serves it. 1Password documents userName (the email address),
// emails, displayName, name and active (false means suspended):
// https://support.1password.com/provisioning-other/
type ScimUser struct {
	ID          string `json:"id"`
	ExternalID  string `json:"externalId"`
	UserName    string `json:"userName"`
	DisplayName string `json:"displayName"`
	Name        struct {
		Formatted  string `json:"formatted"`
		GivenName  string `json:"givenName"`
		FamilyName string `json:"familyName"`
	} `json:"name"`
	Emails []struct {
		Value   string `json:"value"`
		Primary bool   `json:"primary"`
	} `json:"emails"`
	Active *bool    `json:"active"`
	Meta   ScimMeta `json:"meta"`
}

// ScimMember is one entry of a SCIM Group's members attribute.
type ScimMember struct {
	Value   string `json:"value"`
	Display string `json:"display"`
}

// ScimGroup is a SCIM core Group (RFC 7643 section 4.2).
type ScimGroup struct {
	ID          string       `json:"id"`
	DisplayName string       `json:"displayName"`
	Members     []ScimMember `json:"members"`
	Meta        ScimMeta     `json:"meta"`
}

type scimListResponse[T any] struct {
	TotalResults int `json:"totalResults"`
	ItemsPerPage int `json:"itemsPerPage"`
	StartIndex   int `json:"startIndex"`
	Resources    []T `json:"Resources"`
}

// Email returns the primary email address, falling back to userName.
func (u ScimUser) Email() string {
	for _, e := range u.Emails {
		if e.Primary && e.Value != "" {
			return e.Value
		}
	}
	if strings.Contains(u.UserName, "@") {
		return u.UserName
	}
	if len(u.Emails) > 0 {
		return u.Emails[0].Value
	}
	return u.UserName
}

func (u ScimUser) toUser() User {
	name := u.DisplayName
	if name == "" {
		name = u.Name.Formatted
	}
	if name == "" {
		name = strings.TrimSpace(u.Name.GivenName + " " + u.Name.FamilyName)
	}
	state := ""
	if u.Active != nil {
		state = "SUSPENDED"
		if *u.Active {
			state = "ACTIVE"
		}
	}
	return User{
		ScimID:      u.ID,
		Email:       u.Email(),
		DisplayName: name,
		State:       state,
		CreatedAt:   u.Meta.Created,
		Source:      "scim",
	}
}

// HasScim reports whether provisioning is configured.
func (c *OnepasswordConnection) HasScim() bool { return c.scim != nil }

// ListScimUsers returns every provisioned user.
func (c *OnepasswordConnection) ListScimUsers(ctx context.Context) ([]ScimUser, error) {
	if c.scim == nil {
		return nil, errScimNotConfigured
	}
	return c.scimUsers.get(func() ([]ScimUser, error) { return scimList[ScimUser](ctx, c.scim, "/Users") })
}

// ListScimGroups returns every provisioned group with its members.
func (c *OnepasswordConnection) ListScimGroups(ctx context.Context) ([]ScimGroup, error) {
	if c.scim == nil {
		return nil, errScimNotConfigured
	}
	return c.groups.get(func() ([]ScimGroup, error) { return scimList[ScimGroup](ctx, c.scim, "/Groups") })
}

// scimList walks a SCIM list endpoint with startIndex and count (RFC 7644
// section 3.4.2.4). startIndex is 1-based.
func scimList[T any](ctx context.Context, api *APIClient, path string) ([]T, error) {
	var all []T
	start := 1
	for range maxPages {
		q := url.Values{
			"startIndex": []string{strconv.Itoa(start)},
			"count":      []string{strconv.Itoa(scimPageSize)},
		}
		var resp scimListResponse[T]
		if err := api.Get(ctx, path, q, &resp); err != nil {
			return nil, Classify(err, "")
		}
		all = append(all, resp.Resources...)
		if len(all) >= resp.TotalResults {
			return all, nil
		}
		if len(resp.Resources) == 0 {
			// The server announced more results than it serves. Nothing
			// more can be read, so keep what it served and say so.
			log.Warn().Str("path", path).Int("read", len(all)).Int("totalResults", resp.TotalResults).
				Msg("1password provisioning returned an empty page before reaching totalResults")
			return all, nil
		}
		start += len(resp.Resources)
	}
	return nil, errTooManyPages("scim", path, len(all))
}

// ScimUserIndex looks provisioned users up by provisioning ID and email
// address.
type ScimUserIndex struct {
	byID    map[string]*ScimUser
	byEmail map[string]*ScimUser
}

// NewScimUserIndex indexes provisioned users. Email addresses match without
// regard to case; the first user of a duplicate email wins.
func NewScimUserIndex(users []ScimUser) *ScimUserIndex {
	ix := &ScimUserIndex{
		byID:    make(map[string]*ScimUser, len(users)),
		byEmail: make(map[string]*ScimUser, len(users)),
	}
	for i := range users {
		u := &users[i]
		ix.byID[u.ID] = u
		if e := strings.ToLower(u.Email()); e != "" {
			if _, ok := ix.byEmail[e]; !ok {
				ix.byEmail[e] = u
			}
		}
	}
	return ix
}

// ByID returns the provisioned user with the given ID, or nil.
func (ix *ScimUserIndex) ByID(id string) *ScimUser { return ix.byID[id] }

// ByEmail returns the provisioned user with the given email address, or nil.
func (ix *ScimUserIndex) ByEmail(email string) *ScimUser {
	return ix.byEmail[strings.ToLower(email)]
}

// ScimUsers returns the index of provisioned users, built once per scan.
func (c *OnepasswordConnection) ScimUsers(ctx context.Context) (*ScimUserIndex, error) {
	users, err := c.ListScimUsers(ctx)
	if err != nil {
		return nil, err
	}
	return c.scimIndex.get(func() (*ScimUserIndex, error) { return NewScimUserIndex(users), nil })
}

// MemberUsers resolves the members of a group to users. A member resolves by
// its provisioning ID when users were read from provisioning, and otherwise
// through the email address of its provisioned user. Members that resolve to
// no user are left out.
func MemberUsers(g ScimGroup, scimUsers *ScimUserIndex, users *UserIndex) []User {
	var res []User
	seen := map[string]bool{}
	for _, m := range g.Members {
		u := users.ByScimID(m.Value)
		if u == nil {
			if su := scimUsers.ByID(m.Value); su != nil {
				u = users.ByEmail(su.Email())
			}
		}
		if u == nil || seen[u.Key()] {
			continue
		}
		seen[u.Key()] = true
		res = append(res, *u)
	}
	return res
}

// GroupsByUser maps each user's Key to the provisioned groups the user is a
// direct member of, built once per scan.
func (c *OnepasswordConnection) GroupsByUser(ctx context.Context) (map[string][]ScimGroup, error) {
	groups, err := c.ListScimGroups(ctx)
	if err != nil {
		return nil, err
	}
	scimUsers, err := c.ScimUsers(ctx)
	if err != nil {
		return nil, err
	}
	users, err := c.Users(ctx)
	if err != nil {
		return nil, err
	}
	return c.groupsByUser.get(func() (map[string][]ScimGroup, error) {
		return groupsByUser(groups, scimUsers, users), nil
	})
}

func groupsByUser(groups []ScimGroup, scimUsers *ScimUserIndex, users *UserIndex) map[string][]ScimGroup {
	res := map[string][]ScimGroup{}
	for _, g := range groups {
		for _, u := range MemberUsers(g, scimUsers, users) {
			res[u.Key()] = append(res[u.Key()], g)
		}
	}
	return res
}
