// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"net/url"

	"github.com/okta/okta-sdk-golang/v6/okta"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/okta/connection"
)

// adminUsers lists the accounts Okta reports as holding an administrator role.
func (o *mqlOkta) adminUsers() ([]any, error) {
	conn := o.MqlRuntime.Connection.(*connection.OktaConnection)

	ids, err := listOktaRoleAssigneeIDs(context.Background(), conn.Client())
	if err != nil {
		return nil, err
	}

	list := make([]any, 0, len(ids))
	for _, id := range ids {
		r, err := CreateResource(o.MqlRuntime, "okta.adminUser", map[string]*llx.RawData{
			"id": llx.StringData(id),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, r)
	}
	return list, nil
}

// listOktaRoleAssigneeIDs walks the list of users with role assignments and
// returns the id of each user once.
//
// The walk goes by cursor instead of oktaCollectPages because this endpoint
// puts the link to the next page in the body, while the SDK only follows the
// one in the response header. A walk that cannot finish is an error: a partial
// list of administrators would read as the complete one.
func listOktaRoleAssigneeIDs(ctx context.Context, client *okta.APIClient) ([]string, error) {
	ids := []string{}
	seenIDs := map[string]struct{}{}
	seenCursors := map[string]struct{}{}

	req := client.RoleAssignmentAUserAPI.ListUsersWithRoleAssignments(ctx)
	for {
		page, resp, err := req.Execute()
		if err != nil {
			return nil, oktaClassifiedError(resp, err, "okta.roles.read")
		}
		if page == nil {
			return nil, llx.MalformedData(errors.New("okta returned no list of users with role assignments"))
		}

		for i := range page.Value {
			id := oktaStr(page.Value[i].Id)
			if id == "" {
				return nil, llx.MalformedData(errors.New("okta listed a user with role assignments without an id"))
			}
			if _, ok := seenIDs[id]; ok {
				continue
			}
			seenIDs[id] = struct{}{}
			ids = append(ids, id)
		}

		next := oktaRoleAssigneesNextPage(page, resp)
		if next == "" {
			return ids, nil
		}
		cursor, err := oktaPageCursor(next)
		if err != nil {
			return nil, llx.MalformedData(err)
		}
		if _, ok := seenCursors[cursor]; ok {
			return nil, llx.MalformedData(fmt.Errorf("okta repeated the page cursor %q in the list of users with role assignments", cursor))
		}
		seenCursors[cursor] = struct{}{}
		req = req.After(cursor)
	}
}

// oktaRoleAssigneesNextPage returns the link to the next page, from the body
// or, when the body has none, from the response header the other collection
// endpoints use.
func oktaRoleAssigneesNextPage(page *okta.RoleAssignedUsers, resp *okta.APIResponse) string {
	if page.Links != nil && page.Links.Next != nil && page.Links.Next.Href != "" {
		return page.Links.Next.Href
	}
	if resp != nil && resp.Response != nil {
		return resp.NextPage()
	}
	return ""
}

// oktaPageCursor reads the cursor out of a link to the next page.
func oktaPageCursor(link string) (string, error) {
	u, err := url.Parse(link)
	if err != nil {
		return "", err
	}
	cursor := u.Query().Get("after")
	if cursor == "" {
		return "", errors.New("okta returned a link to the next page without a cursor")
	}
	return cursor, nil
}

func (o *mqlOktaAdminUser) id() (string, error) {
	return "okta.adminUser/" + o.Id.Data, o.Id.Error
}

func (o *mqlOktaAdminUser) roles() ([]any, error) {
	if o.Id.Error != nil {
		return nil, o.Id.Error
	}
	return listOktaUserRoles(o.MqlRuntime, o.Id.Data)
}

func (o *mqlOktaAdminUser) user() (*mqlOktaUser, error) {
	if o.Id.Error != nil {
		return nil, o.Id.Error
	}
	return resolveOktaUserRef(o.MqlRuntime, o.Id.Data, &o.User)
}
