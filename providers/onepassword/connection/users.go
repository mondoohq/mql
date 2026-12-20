// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// usersPageSize is the page size requested from the Users API (max 1000).
const usersPageSize = 1000

// maxPages guards every pagination walk against a server that keeps
// returning the same cursor.
var maxPages = 10000

// User is a member of the 1Password account. It is read from the Users API
// when an OAuth application and account ID are configured, and otherwise
// from provisioning (SCIM), since the Users API is not available on accounts
// that use automated provisioning.
type User struct {
	// ID is the 1Password user UUID, which the Users API serves and which
	// items and audit events name. It is empty when users are read from
	// provisioning only, since provisioning serves its own IDs.
	ID string
	// ScimID is the provisioning (SCIM) ID, empty when users are read from
	// the Users API.
	ScimID      string
	Email       string
	DisplayName string
	// State is ACTIVE or SUSPENDED (Users API). From provisioning it is
	// derived from the SCIM active attribute.
	State     string
	CreatedAt *time.Time
	// Source is "users-api" or "scim".
	Source string
}

// apiUser is a user record of the Users API.
// https://www.1password.dev/users-api/reference
type apiUser struct {
	ID          string     `json:"id"`
	Email       string     `json:"email"`
	DisplayName string     `json:"display_name"`
	State       string     `json:"state"`
	CreateTime  *time.Time `json:"create_time"`
	Path        string     `json:"path"`
}

type listUsersResponse struct {
	Results       []apiUser `json:"results"`
	NextPageToken string    `json:"next_page_token"`
}

// ListUsers returns every user of the account, active and suspended.
func (c *OnepasswordConnection) ListUsers(ctx context.Context) ([]User, error) {
	return c.users.get(func() ([]User, error) { return c.listUsers(ctx) })
}

func (c *OnepasswordConnection) listUsers(ctx context.Context) ([]User, error) {
	if c.api != nil && c.accountID != "" {
		return listAPIUsers(ctx, c.api, c.accountID)
	}
	if c.scim != nil {
		scimUsers, err := c.ListScimUsers(ctx)
		if err != nil {
			return nil, err
		}
		users := make([]User, 0, len(scimUsers))
		for _, su := range scimUsers {
			users = append(users, su.toUser())
		}
		return users, nil
	}
	if c.api != nil {
		return nil, &ErrNotConfigured{What: "users from the Users API", Flags: "the account ID (--account or OP_ACCOUNT_ID)"}
	}
	return nil, &ErrNotConfigured{
		What:  "users",
		Flags: "an OAuth application with the users.view scope and an account ID (--client-id, --client-secret, --account), or provisioning (--scim-url, --scim-token)",
	}
}

func listAPIUsers(ctx context.Context, api *APIClient, accountID string) ([]User, error) {
	path := "/v1/accounts/" + url.PathEscape(accountID) + "/users"
	q := url.Values{"max_page_size": []string{strconv.Itoa(usersPageSize)}}
	var users []User
	seen := map[string]bool{}
	for range maxPages {
		var resp listUsersResponse
		if err := api.Get(ctx, path, q, &resp); err != nil {
			return nil, Classify(err, "users.view")
		}
		for _, u := range resp.Results {
			users = append(users, User{
				ID:          u.ID,
				Email:       u.Email,
				DisplayName: u.DisplayName,
				State:       u.State,
				CreatedAt:   u.CreateTime,
				Source:      "users-api",
			})
		}
		if resp.NextPageToken == "" {
			return users, nil
		}
		if seen[resp.NextPageToken] {
			return nil, errRepeatedPageToken("api", path, len(users))
		}
		seen[resp.NextPageToken] = true
		// The page size is ignored once a page token is sent.
		q = url.Values{"page_token": []string{resp.NextPageToken}}
	}
	return nil, errTooManyPages("api", path, len(users))
}

// errRepeatedPageToken is returned when a server sends a page token it sent
// before: following it would loop, stopping would return a partial list.
func errRepeatedPageToken(api, path string, read int) error {
	return fmt.Errorf("1password %s API %s: the server repeated a page token after %d results; the list would be incomplete", api, path, read)
}

// errTooManyPages is returned when a list does not end within maxPages
// pages, rather than returning it cut short.
func errTooManyPages(api, path string, read int) error {
	return fmt.Errorf("1password %s API %s: the list did not end after %d pages (%d results); the list would be incomplete", api, path, maxPages, read)
}

// Key identifies the user within a scan: the 1Password UUID, otherwise the
// provisioning ID.
func (u User) Key() string {
	if u.ID != "" {
		return u.ID
	}
	return "scim:" + u.ScimID
}

// UserIndex looks users up by 1Password UUID, provisioning ID and email
// address.
type UserIndex struct {
	byID     map[string]*User
	byScimID map[string]*User
	byEmail  map[string]*User
}

// NewUserIndex indexes users. UUIDs and email addresses match without regard
// to case; the first user of a duplicate key wins.
func NewUserIndex(users []User) *UserIndex {
	ix := &UserIndex{
		byID:     make(map[string]*User, len(users)),
		byScimID: make(map[string]*User, len(users)),
		byEmail:  make(map[string]*User, len(users)),
	}
	put := func(m map[string]*User, k string, u *User) {
		if _, ok := m[k]; k != "" && !ok {
			m[k] = u
		}
	}
	for i := range users {
		u := &users[i]
		put(ix.byID, strings.ToLower(u.ID), u)
		put(ix.byScimID, u.ScimID, u)
		put(ix.byEmail, strings.ToLower(u.Email), u)
	}
	return ix
}

// ByID returns the user with the given 1Password UUID, or nil.
func (ix *UserIndex) ByID(id string) *User { return ix.byID[strings.ToLower(id)] }

// ByScimID returns the user with the given provisioning ID, or nil.
func (ix *UserIndex) ByScimID(id string) *User { return ix.byScimID[id] }

// ByEmail returns the user with the given email address, or nil.
func (ix *UserIndex) ByEmail(email string) *User { return ix.byEmail[strings.ToLower(email)] }

// Users returns the user index, built once per scan.
func (c *OnepasswordConnection) Users(ctx context.Context) (*UserIndex, error) {
	users, err := c.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	return c.userIndex.get(func() (*UserIndex, error) { return NewUserIndex(users), nil })
}

// ScimIDOf returns the provisioning ID of a user read from the Users API,
// matched by email address. It returns "" when provisioning is not
// configured or has no such user.
func (c *OnepasswordConnection) ScimIDOf(ctx context.Context, u User) (string, error) {
	if u.ScimID != "" || c.scim == nil || u.Email == "" {
		return u.ScimID, nil
	}
	ix, err := c.ScimUsers(ctx)
	if err != nil {
		return "", err
	}
	if su := ix.ByEmail(u.Email); su != nil {
		return su.ID, nil
	}
	return "", nil
}
