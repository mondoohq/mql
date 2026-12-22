// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

type apiInvitation struct {
	ID            string             `json:"id"`
	Email         string             `json:"email"`
	AssignedRoles *[]apiAssignedRole `json:"assignedRoles"`
	CreatedAt     string             `json:"createdAt"`
	ExpireAt      string             `json:"expireAt"`
}

type mqlClickhousecloudInvitationInternal struct {
	cacheOrg           *mqlClickhousecloudOrganization
	cacheAssignedRoles *[]apiAssignedRole
}

func (r *mqlClickhousecloudOrganization) invitations() ([]any, error) {
	conn := clickhousecloudConn(r.MqlRuntime)
	var invitations []apiInvitation
	if err := conn.Get(conn.Context(), "/invitations", &invitations); err != nil {
		return nil, refusal(err)
	}

	orgID := conn.OrgID()
	list := []any{}
	for _, inv := range invitations {
		res, err := CreateResource(r.MqlRuntime, "clickhousecloud.invitation", map[string]*llx.RawData{
			"__id":      llx.StringData(orgID + "/invitation/" + inv.ID),
			"id":        llx.StringData(inv.ID),
			"email":     llx.StringData(inv.Email),
			"createdAt": timeData(inv.CreatedAt),
			"expiresAt": timeData(inv.ExpireAt),
		})
		if err != nil {
			return nil, err
		}
		invitation := res.(*mqlClickhousecloudInvitation)
		invitation.cacheOrg = r
		invitation.cacheAssignedRoles = inv.AssignedRoles
		list = append(list, invitation)
	}
	return list, nil
}

func (r *mqlClickhousecloudInvitation) assignedRoles() ([]any, error) {
	if r.cacheAssignedRoles == nil {
		r.AssignedRoles.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return r.cacheOrg.resolveRoles(*r.cacheAssignedRoles)
}
