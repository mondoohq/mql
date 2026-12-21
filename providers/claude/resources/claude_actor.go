// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Prefixes of the tagged identifiers the API names an actor by.
const (
	userActorPrefix           = "user_"
	serviceAccountActorPrefix = "svac_"
	apiKeyActorPrefix         = "apikey_"
)

// resolveActor resolves a tagged actor id to the resource behind it, or sets
// field to null when the id names another kind of actor or nothing the
// organization still lists. The prefix is checked first, so an actor of
// another kind costs no list call and cannot fail on a list the credential may
// not read.
func resolveActor[T any](id, prefix string, field *plugin.TValue[*T], lookup func(id string) (*T, bool, error)) (*T, error) {
	if strings.HasPrefix(id, prefix) {
		found, ok, err := lookup(id)
		if err != nil {
			return nil, err
		}
		if ok {
			return found, nil
		}
	}
	field.State = plugin.StateIsNull | plugin.StateIsSet
	return nil, nil
}

func actorMember(runtime *plugin.Runtime, id string, field *plugin.TValue[*mqlClaudeOrganizationMember]) (*mqlClaudeOrganizationMember, error) {
	return resolveActor(id, userActorPrefix, field, func(id string) (*mqlClaudeOrganizationMember, bool, error) {
		return lookupMember(runtime, id)
	})
}

func actorServiceAccount(runtime *plugin.Runtime, id string, field *plugin.TValue[*mqlClaudeOrganizationServiceAccount]) (*mqlClaudeOrganizationServiceAccount, error) {
	return resolveActor(id, serviceAccountActorPrefix, field, func(id string) (*mqlClaudeOrganizationServiceAccount, bool, error) {
		return lookupOrganizationChild[*mqlClaudeOrganizationServiceAccount](runtime, id, (*mqlClaudeOrganization).GetServiceAccounts)
	})
}

func actorAPIKey(runtime *plugin.Runtime, id string, field *plugin.TValue[*mqlClaudeOrganizationApiKey]) (*mqlClaudeOrganizationApiKey, error) {
	return resolveActor(id, apiKeyActorPrefix, field, func(id string) (*mqlClaudeOrganizationApiKey, bool, error) {
		return lookupOrganizationChild[*mqlClaudeOrganizationApiKey](runtime, id, (*mqlClaudeOrganization).GetApiKeys)
	})
}

// claude.organization.serviceAccount actors

func (r *mqlClaudeOrganizationServiceAccount) createdBy() (*mqlClaudeOrganizationMember, error) {
	return actorMember(r.MqlRuntime, r.CreatedByActorId.Data, &r.CreatedBy)
}

func (r *mqlClaudeOrganizationServiceAccount) createdByServiceAccount() (*mqlClaudeOrganizationServiceAccount, error) {
	return actorServiceAccount(r.MqlRuntime, r.CreatedByActorId.Data, &r.CreatedByServiceAccount)
}

func (r *mqlClaudeOrganizationServiceAccount) updatedBy() (*mqlClaudeOrganizationMember, error) {
	return actorMember(r.MqlRuntime, r.UpdatedByActorId.Data, &r.UpdatedBy)
}

func (r *mqlClaudeOrganizationServiceAccount) updatedByServiceAccount() (*mqlClaudeOrganizationServiceAccount, error) {
	return actorServiceAccount(r.MqlRuntime, r.UpdatedByActorId.Data, &r.UpdatedByServiceAccount)
}

func (r *mqlClaudeOrganizationServiceAccount) archivedBy() (*mqlClaudeOrganizationMember, error) {
	return actorMember(r.MqlRuntime, r.ArchivedByActorId.Data, &r.ArchivedBy)
}

func (r *mqlClaudeOrganizationServiceAccount) archivedByServiceAccount() (*mqlClaudeOrganizationServiceAccount, error) {
	return actorServiceAccount(r.MqlRuntime, r.ArchivedByActorId.Data, &r.ArchivedByServiceAccount)
}

// claude.organization.federationIssuer actors

func (r *mqlClaudeOrganizationFederationIssuer) createdBy() (*mqlClaudeOrganizationMember, error) {
	return actorMember(r.MqlRuntime, r.CreatedByActorId.Data, &r.CreatedBy)
}

func (r *mqlClaudeOrganizationFederationIssuer) createdByServiceAccount() (*mqlClaudeOrganizationServiceAccount, error) {
	return actorServiceAccount(r.MqlRuntime, r.CreatedByActorId.Data, &r.CreatedByServiceAccount)
}

func (r *mqlClaudeOrganizationFederationIssuer) updatedBy() (*mqlClaudeOrganizationMember, error) {
	return actorMember(r.MqlRuntime, r.UpdatedByActorId.Data, &r.UpdatedBy)
}

func (r *mqlClaudeOrganizationFederationIssuer) updatedByServiceAccount() (*mqlClaudeOrganizationServiceAccount, error) {
	return actorServiceAccount(r.MqlRuntime, r.UpdatedByActorId.Data, &r.UpdatedByServiceAccount)
}

func (r *mqlClaudeOrganizationFederationIssuer) archivedBy() (*mqlClaudeOrganizationMember, error) {
	return actorMember(r.MqlRuntime, r.ArchivedByActorId.Data, &r.ArchivedBy)
}

func (r *mqlClaudeOrganizationFederationIssuer) archivedByServiceAccount() (*mqlClaudeOrganizationServiceAccount, error) {
	return actorServiceAccount(r.MqlRuntime, r.ArchivedByActorId.Data, &r.ArchivedByServiceAccount)
}

// claude.organization.federationRule actors

func (r *mqlClaudeOrganizationFederationRule) createdBy() (*mqlClaudeOrganizationMember, error) {
	return actorMember(r.MqlRuntime, r.CreatedByActorId.Data, &r.CreatedBy)
}

func (r *mqlClaudeOrganizationFederationRule) createdByServiceAccount() (*mqlClaudeOrganizationServiceAccount, error) {
	return actorServiceAccount(r.MqlRuntime, r.CreatedByActorId.Data, &r.CreatedByServiceAccount)
}

func (r *mqlClaudeOrganizationFederationRule) updatedBy() (*mqlClaudeOrganizationMember, error) {
	return actorMember(r.MqlRuntime, r.UpdatedByActorId.Data, &r.UpdatedBy)
}

func (r *mqlClaudeOrganizationFederationRule) updatedByServiceAccount() (*mqlClaudeOrganizationServiceAccount, error) {
	return actorServiceAccount(r.MqlRuntime, r.UpdatedByActorId.Data, &r.UpdatedByServiceAccount)
}

func (r *mqlClaudeOrganizationFederationRule) archivedBy() (*mqlClaudeOrganizationMember, error) {
	return actorMember(r.MqlRuntime, r.ArchivedByActorId.Data, &r.ArchivedBy)
}

func (r *mqlClaudeOrganizationFederationRule) archivedByServiceAccount() (*mqlClaudeOrganizationServiceAccount, error) {
	return actorServiceAccount(r.MqlRuntime, r.ArchivedByActorId.Data, &r.ArchivedByServiceAccount)
}

// claude.organization.workspace.serviceAccountMember actors

func (r *mqlClaudeOrganizationWorkspaceServiceAccountMember) createdBy() (*mqlClaudeOrganizationMember, error) {
	return actorMember(r.MqlRuntime, r.CreatedByActorId.Data, &r.CreatedBy)
}

func (r *mqlClaudeOrganizationWorkspaceServiceAccountMember) createdByServiceAccount() (*mqlClaudeOrganizationServiceAccount, error) {
	return actorServiceAccount(r.MqlRuntime, r.CreatedByActorId.Data, &r.CreatedByServiceAccount)
}
