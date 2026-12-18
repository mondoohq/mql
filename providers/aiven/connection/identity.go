// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"

	aiven "github.com/aiven/go-client-codegen"
	"github.com/aiven/go-client-codegen/handler/organization"
	"github.com/aiven/go-client-codegen/handler/user"
)

const platformIDPrefix = "//platformid.api.mondoo.app/runtime/aiven/"

// Identity names the asset a token scans.
type Identity struct {
	Name       string
	PlatformID string
}

// DetectIdentity identifies the asset a token scans. The platform ID is always
// the token's user, so it stays the same however many organizations that user
// joins or leaves. The name follows the organization when the user belongs to
// exactly one and the user otherwise; a name may change, an ID must not.
// UserInfo is also the connection's first API call, so a bad token fails here.
func DetectIdentity(ctx context.Context, client aiven.Client) (*Identity, error) {
	me, err := client.UserInfo(ctx)
	if err != nil {
		return nil, Classify(err)
	}
	if me == nil || me.UserId == "" {
		return nil, errors.New("aiven: could not identify the token's user")
	}

	// The organizations only name the asset. A token that may not list them
	// still connects and is named after its user.
	orgs, err := client.UserOrganizationsList(ctx)
	if err != nil && !IsRefused(err) {
		return nil, Classify(err)
	}
	return identityFor(me, orgs), nil
}

func identityFor(me *user.UserInfoOut, orgs []organization.OrganizationOut) *Identity {
	return &Identity{
		Name:       identityName(me, orgs),
		PlatformID: platformIDPrefix + "user/" + me.UserId,
	}
}

func identityName(me *user.UserInfoOut, orgs []organization.OrganizationOut) string {
	if len(orgs) == 1 && orgs[0].OrganizationId != "" {
		name := orgs[0].OrganizationName
		if name == "" {
			name = orgs[0].OrganizationId
		}
		return "Aiven organization " + name
	}
	name := me.User
	if name == "" {
		name = me.UserId
	}
	return "Aiven (" + name + ")"
}
