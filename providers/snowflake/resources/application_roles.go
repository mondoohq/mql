// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strings"

	"github.com/Snowflake-Labs/terraform-provider-snowflake/pkg/sdk"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/snowflake/connection"
)

type mqlSnowflakeApplicationRoleInternal struct {
	cacheOwner string
}

// roles lists the roles an installed application defines. SHOW APPLICATION
// ROLES is scoped to one application, so this runs per application rather than
// account-wide.
func (r *mqlSnowflakeApplication) roles() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.SnowflakeConnection)
	applicationName := r.Name.Data
	roles, err := conn.Client().ApplicationRoles.Show(context.Background(),
		sdk.NewShowApplicationRoleRequest().WithApplicationName(sdk.NewAccountObjectIdentifier(applicationName)))
	if err != nil {
		return nil, err
	}

	list := make([]any, 0, len(roles))
	for i := range roles {
		mqlRole, err := newMqlSnowflakeApplicationRole(r.MqlRuntime, applicationName, roles[i])
		if err != nil {
			return nil, err
		}
		list = append(list, mqlRole)
	}
	return list, nil
}

func newMqlSnowflakeApplicationRole(runtime *plugin.Runtime, applicationName string, role sdk.ApplicationRole) (*mqlSnowflakeApplicationRole, error) {
	r, err := CreateResource(runtime, "snowflake.applicationRole", map[string]*llx.RawData{
		// An application role's name is unique only within its application, so
		// the application name is part of the id.
		"__id":            llx.StringData(`"` + applicationName + `"."` + role.Name + `"`),
		"name":            llx.StringData(role.Name),
		"applicationName": llx.StringData(applicationName),
		"ownerRoleType":   llx.StringData(role.OwnerRoleType),
		"comment":         llx.StringData(role.Comment),
		"createdAt":       snowflakeTime(role.CreatedOn),
	})
	if err != nil {
		return nil, err
	}
	mqlRole := r.(*mqlSnowflakeApplicationRole)
	mqlRole.cacheOwner = role.Owner
	return mqlRole, nil
}

func (r *mqlSnowflakeApplicationRole) ownerRole() (*mqlSnowflakeRole, error) {
	return resolveOwnerRole(r.MqlRuntime, r.cacheOwner, &r.OwnerRole)
}

// cortexApplication is the application that defines the Cortex model roles.
const cortexApplication = "SNOWFLAKE"

// cortexModelRolePrefix starts the name of every Cortex model application
// role: CORTEX-MODEL-ROLE-<model> and CORTEX-MODEL-ROLE-ALL.
const cortexModelRolePrefix = "CORTEX-MODEL-ROLE-"

// grantedToApplicationRole is how SHOW GRANTS names an application role in its
// granted_to and granted_on columns.
const grantedToApplicationRole = "APPLICATION_ROLE"

// publicRoleName is the account role every user and role holds.
const publicRoleName = "PUBLIC"

// cortexModelRoles lists the Cortex model application roles of the SNOWFLAKE
// application. The SDK's request has no LIKE clause, so the roles are filtered
// here, matching the prefix case-insensitively as LIKE would.
func (r *mqlSnowflakeAccount) cortexModelRoles() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.SnowflakeConnection)
	roles, err := conn.Client().ApplicationRoles.Show(context.Background(),
		sdk.NewShowApplicationRoleRequest().WithApplicationName(sdk.NewAccountObjectIdentifier(cortexApplication)))
	if err != nil {
		return nil, err
	}

	list := []any{}
	for i := range roles {
		if !isCortexModelRole(roles[i].Name) {
			continue
		}
		mqlRole, err := newMqlSnowflakeApplicationRole(r.MqlRuntime, cortexApplication, roles[i])
		if err != nil {
			return nil, err
		}
		list = append(list, mqlRole)
	}
	return list, nil
}

func isCortexModelRole(name string) bool {
	return strings.HasPrefix(strings.ToUpper(name), cortexModelRolePrefix)
}

func applicationRoleIdentifier(application, role string) sdk.DatabaseObjectIdentifier {
	return sdk.NewDatabaseObjectIdentifier(application, role)
}

// grantsOfApplicationRole returns SHOW GRANTS OF APPLICATION ROLE: the roles
// and application roles the application role is granted to.
func (r *mqlSnowflakeAccount) grantsOfApplicationRole(application, role string) ([]snowflakeGrant, error) {
	name := applicationRoleIdentifier(application, role).FullyQualifiedName()
	return r.showGrants(r.grantCache().ofApplicationRole, name, "SHOW GRANTS OF APPLICATION ROLE "+name)
}

// grants returns SHOW GRANTS TO APPLICATION ROLE: the privileges and
// application roles granted to the application role.
func (r *mqlSnowflakeApplicationRole) grants() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.SnowflakeConnection)
	name := applicationRoleIdentifier(r.ApplicationName.Data, r.Name.Data).FullyQualifiedName()
	grants, err := showGrantsRaw(conn, "SHOW GRANTS TO APPLICATION ROLE "+name)
	if err != nil {
		return nil, err
	}
	return convertApplicationRoleGrants(r.MqlRuntime, r.ApplicationName.Data, grants)
}

// grantees returns the roles and application roles the application role is
// granted to.
func (r *mqlSnowflakeApplicationRole) grantees() ([]any, error) {
	account, err := snowflakeAccount(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	grants, err := account.grantsOfApplicationRole(r.ApplicationName.Data, r.Name.Data)
	if err != nil {
		return nil, err
	}
	return convertApplicationRoleGrants(r.MqlRuntime, r.ApplicationName.Data,
		applicationRoleGrantees(r.ApplicationName.Data, r.Name.Data, grants))
}

// applicationRoleGrantees fills in what SHOW GRANTS OF APPLICATION ROLE leaves
// out of its rows: the result has no granted_on column, and its role column
// may name the role without its application. Every row is a grant of this one
// application role, so both are set from it.
func applicationRoleGrantees(application, role string, grants []snowflakeGrant) []snowflakeGrant {
	out := make([]snowflakeGrant, len(grants))
	name := applicationRoleIdentifier(application, role).FullyQualifiedName()
	for i, g := range grants {
		g.grantedOn = grantedToApplicationRole
		g.name = name
		out[i] = g
	}
	return out
}

// convertApplicationRoleGrants builds grant resources for grants made to or of
// an application role. A grantee application role is reported by its bare
// name, and the same name can exist in another application, so the
// application leads the id.
func convertApplicationRoleGrants(runtime *plugin.Runtime, application string, grants []snowflakeGrant) ([]any, error) {
	list := make([]any, 0, len(grants))
	for i := range grants {
		mqlGrant, err := newMqlSnowflakeGrantWithID(runtime, `"`+application+`"/`+snowflakeGrantID(grants[i]), grants[i])
		if err != nil {
			return nil, err
		}
		list = append(list, mqlGrant)
	}
	return list, nil
}

// reachableFromPublic reports whether the PUBLIC role holds the application
// role, directly, through a role PUBLIC inherits, or through another
// application role that PUBLIC holds.
func (r *mqlSnowflakeApplicationRole) reachableFromPublic() (bool, error) {
	account, err := snowflakeAccount(r.MqlRuntime)
	if err != nil {
		return false, err
	}

	// PUBLIC rarely inherits other roles, so the walk below PUBLIC runs only
	// when a grantee role other than PUBLIC itself has to be checked.
	var inherited map[string]bool
	heldByPublic := func(roleName string) (bool, error) {
		if roleName == publicRoleName {
			return true, nil
		}
		if inherited == nil {
			names, err := inheritedRoles(account, []string{publicRoleName})
			if err != nil {
				return false, err
			}
			inherited = newNameSet(names...).seen
		}
		return inherited[roleName], nil
	}

	return applicationRoleReachable(account.grantsOfApplicationRole, heldByPublic,
		r.ApplicationName.Data, r.Name.Data)
}

// applicationRoleReachable walks the grantees of an application role upward
// and reports whether any account role for which held returns true holds it.
// An application role can be granted to another application role, which is
// how SNOWFLAKE.PUBLIC passes its grants on to the PUBLIC role, so grantee
// application roles are followed. A grantee application role whose row does
// not name its application belongs to the application of the role granted to
// it. The visited set stops a cycle from walking forever.
func applicationRoleReachable(
	grantees func(application, role string) ([]snowflakeGrant, error),
	held func(roleName string) (bool, error),
	application, role string,
) (bool, error) {
	type appRole struct{ application, role string }
	visited := map[appRole]bool{}
	queue := []appRole{{application, role}}

	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		if visited[current] {
			continue
		}
		visited[current] = true

		grants, err := grantees(current.application, current.role)
		if err != nil {
			return false, err
		}
		for _, g := range grants {
			switch {
			case g.grantedTo == string(sdk.ObjectTypeRole):
				ok, err := held(g.granteeName)
				if err != nil {
					return false, err
				}
				if ok {
					return true, nil
				}
			case isApplicationRoleType(g.grantedTo):
				next := appRole{application: g.granteeQualifier, role: g.granteeName}
				if next.application == "" {
					next.application = current.application
				}
				queue = append(queue, next)
			}
		}
	}
	return false, nil
}

// isApplicationRoleType accepts both spellings of the application role object
// type: SHOW GRANTS writes APPLICATION_ROLE, the SDK APPLICATION ROLE.
func isApplicationRoleType(objectType string) bool {
	return objectType == grantedToApplicationRole || objectType == string(sdk.ObjectTypeApplicationRole)
}
