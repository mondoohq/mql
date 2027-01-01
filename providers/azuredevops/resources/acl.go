// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"cmp"
	"slices"
	"strings"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/azuredevops/connection"
)

// mqlAzuredevopsBranchProtectionInternal ties a branch protection to its
// repository, whose permissions decide the permission fields.
type mqlAzuredevopsBranchProtectionInternal struct {
	repo *mqlAzuredevopsRepository
}

// permissionsKnown reports whether the lists name every grant that reaches the
// repository. A repository list that stops inheriting stands on its own. In
// every other case the project list is part of the answer, so a missing one
// leaves the grants unknown: folding nothing would read as no identity holding
// any permission.
func permissionsKnown(project, repo *connection.AccessControlList) bool {
	return chainKnown([]*connection.AccessControlList{project, repo})
}

// chainKnown is permissionsKnown for a chain of any length, outermost first.
func chainKnown(chain []*connection.AccessControlList) bool {
	if chain[0] != nil {
		return true
	}
	return slices.ContainsFunc(chain[1:], func(acl *connection.AccessControlList) bool {
		return acl != nil && !acl.InheritPermissions
	})
}

// gitPermissions is the permission bits each identity is allowed on the
// repository, folded from the project and repository lists of the Git
// repositories namespace. The organization-wide list is not read. known is
// false when the lists do not settle the answer, with no error: nothing was
// refused, the permissions are just not known.
func (r *mqlAzuredevopsRepository) gitPermissions() (perms map[string]int64, known bool, err error) {
	if r.ProjectId.Data == "" {
		return nil, false, nil
	}
	client := connectionOf(r.MqlRuntime).Client()
	project, err := client.AccessControlList(apiContext(), connection.ProjectSecurityToken(r.ProjectId.Data))
	if err != nil {
		return nil, false, err
	}
	repo, err := client.AccessControlList(apiContext(), connection.RepositorySecurityToken(r.ProjectId.Data, r.Id.Data))
	if err != nil {
		return nil, false, err
	}
	if !permissionsKnown(project, repo) {
		return nil, false, nil
	}
	return connection.EffectiveAllow([]*connection.AccessControlList{project, repo}), true, nil
}

// unknownPermissions marks a permission field as unknown: set and null, with
// no error.
func (r *mqlAzuredevopsRepository) unknownPermissions(field *plugin.TValue[bool]) (bool, error) {
	log.Warn().Msg("azure devops: the permissions of " + r.FullName.Data + " are not known, reporting them as unknown")
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return false, nil
}

// heldByAPerson reports whether an identity other than a service identity is
// allowed any of the bits.
func heldByAPerson(perms map[string]int64, bits int64) bool {
	for descriptor, allow := range perms {
		if allow&bits != 0 && !connection.IsServiceIdentity(descriptor) {
			return true
		}
	}
	return false
}

func (b *mqlAzuredevopsBranchProtection) allowForcePushesEnabled() (bool, error) {
	perms, known, err := b.repo.gitPermissions()
	if err != nil {
		return false, connection.Classify(err)
	}
	if !known {
		return b.repo.unknownPermissions(&b.AllowForcePushesEnabled)
	}
	return heldByAPerson(perms, connection.GitPermissionForcePush), nil
}

func (b *mqlAzuredevopsBranchProtection) enforceAdminsEnabled() (bool, error) {
	perms, known, err := b.repo.gitPermissions()
	if err != nil {
		return false, connection.Classify(err)
	}
	if !known {
		return b.repo.unknownPermissions(&b.EnforceAdminsEnabled)
	}
	return !heldByAPerson(perms, connection.GitPermissionPolicyExempt|connection.GitPermissionPullRequestBypassPolicy), nil
}

func (b *mqlAzuredevopsBranchProtection) blockCreations() (bool, error) {
	perms, known, err := b.repo.gitPermissions()
	if err != nil {
		return false, connection.Classify(err)
	}
	if !known {
		return b.repo.unknownPermissions(&b.BlockCreations)
	}
	group, err := connectionOf(b.MqlRuntime).Client().ProjectGroup(apiContext(), b.repo.ProjectName.Data, "Contributors")
	if err != nil {
		return false, connection.Classify(err)
	}
	if group == nil {
		log.Warn().Msg("azure devops: no Contributors group found in project " + b.repo.ProjectName.Data + ", reporting branch creation as unknown")
		b.BlockCreations.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return perms[strings.ToLower(group.Descriptor)]&connection.GitPermissionCreateBranch == 0, nil
}

// policySkippingPermissions is the bits that let an identity get around the
// policies of a branch or rewrite its history.
const policySkippingPermissions = connection.GitPermissionForcePush |
	connection.GitPermissionPolicyExempt |
	connection.GitPermissionPullRequestBypassPolicy

// privilegedIdentities names who may skip the policies of the branch or force
// push to it. Unlike the switches above it also reads the lists of the branch
// itself and of the folders it is in.
func (b *mqlAzuredevopsBranchProtection) privilegedIdentities() ([]any, error) {
	unknown := func() ([]any, error) {
		log.Warn().Msg("azure devops: the permissions of " + b.repo.FullName.Data + " are not known, reporting them as unknown")
		b.PrivilegedIdentities.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	projectID, repoID := b.repo.ProjectId.Data, b.repo.Id.Data
	if projectID == "" {
		return unknown()
	}
	client := connectionOf(b.MqlRuntime).Client()
	tokens := append([]string{connection.ProjectSecurityToken(projectID), connection.RepositorySecurityToken(projectID, repoID)},
		connection.BranchSecurityTokens(projectID, repoID, b.RefName.Data)...)
	chain := make([]*connection.AccessControlList, len(tokens))
	// asSent keeps the letter case of the descriptors for the identity lookup.
	asSent := map[string]string{}
	for i, token := range tokens {
		acl, err := client.AccessControlList(apiContext(), token)
		if err != nil {
			return nil, connection.Classify(err)
		}
		chain[i] = acl
		if acl == nil {
			continue
		}
		for key, ace := range acl.Aces {
			d := cmp.Or(ace.Descriptor, key)
			asSent[strings.ToLower(d)] = d
		}
	}
	if !chainKnown(chain) {
		return unknown()
	}

	allowed := connection.EffectiveAllow(chain)
	var descriptors []string
	for descriptor, allow := range allowed {
		if allow&policySkippingPermissions != 0 && !connection.IsServiceIdentity(descriptor) {
			descriptors = append(descriptors, descriptor)
		}
	}
	slices.Sort(descriptors)
	lookup := make([]string, len(descriptors))
	for i, descriptor := range descriptors {
		lookup[i] = asSent[descriptor]
	}
	identities, err := client.Identities(apiContext(), lookup)
	if err != nil {
		if connection.IsForbidden(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("vso.identity"))
		}
		return nil, connection.Classify(err)
	}

	out := make([]any, 0, len(descriptors))
	for _, descriptor := range descriptors {
		allow := allowed[descriptor]
		name, kind := llx.NilData, llx.NilData
		if identity, ok := identities[descriptor]; ok {
			name, kind = llx.StringData(identity.DisplayName()), llx.StringData("user")
			if identity.IsContainer {
				kind = llx.StringData("group")
			}
		}
		res, err := CreateResource(b.MqlRuntime, "azuredevops.privilegedIdentity", map[string]*llx.RawData{
			"__id":                          llx.StringData(b.__id + "/" + descriptor),
			"name":                          name,
			"type":                          kind,
			"bypassesPoliciesOnPush":        llx.BoolData(allow&connection.GitPermissionPolicyExempt != 0),
			"bypassesPoliciesOnPullRequest": llx.BoolData(allow&connection.GitPermissionPullRequestBypassPolicy != 0),
			"canForcePush":                  llx.BoolData(allow&connection.GitPermissionForcePush != 0),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}
