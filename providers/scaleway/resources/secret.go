// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strconv"

	secret "github.com/scaleway/scaleway-sdk-go/api/secret/v1beta1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// Secret Manager is read through metadata calls only (ListSecrets,
// ListSecretVersions). AccessSecretVersion, which returns a value, is never
// called.

type mqlScalewaySecretInternal struct {
	cacheProjectID string
	cacheKeyID     string
}

func (r *mqlScaleway) secrets() ([]any, error) {
	c := conn(r.MqlRuntime)
	api := secret.NewAPI(c.Client())
	orgID := c.OrganizationID()
	secrets, err := listAllRegions(r.MqlRuntime, api.Regions(), permSecretManagerReadOnly, func(region scw.Region) ([]*secret.Secret, error) {
		return listSecrets(api, region, orgID)
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(secrets))
	for _, s := range secrets {
		if s == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.secret", secretArgs(s))
		if err != nil {
			return nil, err
		}
		sec := res.(*mqlScalewaySecret)
		sec.cacheProjectID = s.ProjectID
		sec.cacheKeyID = strPtr(s.KeyID)
		out = append(out, res)
	}
	return out, nil
}

// listSecrets lists every secret of a region, those scheduled for deletion
// included.
func listSecrets(api *secret.API, region scw.Region, orgID string) ([]*secret.Secret, error) {
	return listBothDeletionStates(func(s *secret.Secret) string { return s.ID }, func(scheduled bool) ([]*secret.Secret, error) {
		resp, err := api.ListSecrets(&secret.ListSecretsRequest{
			Region:               region,
			OrganizationID:       &orgID,
			ScheduledForDeletion: scheduled,
		}, scw.WithAllPages())
		if err != nil {
			return nil, err
		}
		return resp.Secrets, nil
	})
}

func secretArgs(s *secret.Secret) map[string]*llx.RawData {
	usedBy := make([]any, 0, len(s.UsedBy))
	for _, p := range s.UsedBy {
		usedBy = append(usedBy, enumString(p))
	}
	ttl, onceAccessed, action := llx.NilData, llx.NilData, llx.NilData
	ephemeral := false
	if p := s.EphemeralPolicy; p != nil {
		ephemeral = true
		if p.TimeToLive != nil {
			ttl = llx.IntData(durationSeconds(p.TimeToLive))
		}
		onceAccessed = llx.BoolDataPtr(p.ExpiresOnceAccessed)
		if p.Action != "" && p.Action != secret.EphemeralPolicyActionUnknownAction {
			action = llx.StringData(string(p.Action))
		}
	}
	return map[string]*llx.RawData{
		"__id":                       llx.StringData("scaleway.secret/" + s.ID),
		"id":                         llx.StringData(s.ID),
		"name":                       llx.StringData(s.Name),
		"path":                       llx.StringData(s.Path),
		"description":                llx.StringData(strPtr(s.Description)),
		"type":                       llx.StringData(enumString(s.Type)),
		"status":                     llx.StringData(enumString(s.Status)),
		"region":                     llx.StringData(s.Region.String()),
		"tags":                       llx.ArrayData(tagsToAny(s.Tags), types.String),
		"createdAt":                  llx.TimeDataPtr(s.CreatedAt),
		"updatedAt":                  llx.TimeDataPtr(s.UpdatedAt),
		"deletionRequestedAt":        llx.TimeDataPtr(s.DeletionRequestedAt),
		"versionCount":               llx.IntData(int64(s.VersionCount)),
		"managed":                    llx.BoolData(s.Managed),
		"protected":                  llx.BoolData(s.Protected),
		"usedBy":                     llx.ArrayData(usedBy, types.String),
		"ephemeral":                  llx.BoolData(ephemeral),
		"versionTimeToLiveSeconds":   ttl,
		"versionExpiresOnceAccessed": onceAccessed,
		"versionExpirationAction":    action,
	}
}

func (r *mqlScalewaySecret) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

func (r *mqlScalewaySecret) key() (*mqlScalewayKeyManagerKey, error) {
	if r.cacheKeyID == "" {
		r.Key.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	k, ok, err := keyByID(r.MqlRuntime, r.cacheKeyID)
	if err != nil {
		return nil, err
	}
	if !ok {
		// Null means Secret Manager's own key, so a customer key that is not
		// listed must not read as null.
		return nil, llx.NotFound(fmt.Errorf("scaleway.keyManager.key %q of secret %q was not found", r.cacheKeyID, r.Id.Data))
	}
	return k, nil
}

func (r *mqlScalewaySecret) versions() ([]any, error) {
	api := secret.NewAPI(conn(r.MqlRuntime).Client())
	resp, err := api.ListSecretVersions(&secret.ListSecretVersionsRequest{
		Region:   scw.Region(r.Region.Data),
		SecretID: r.Id.Data,
	}, scw.WithAllPages())
	if err != nil {
		return nil, classifyError(err, permSecretManagerReadOnly)
	}
	out := make([]any, 0, len(resp.Versions))
	for _, v := range resp.Versions {
		if v == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.secret.version", secretVersionArgs(r.Id.Data, v))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func secretVersionArgs(secretID string, v *secret.SecretVersion) map[string]*llx.RawData {
	expiresAt := llx.NilData
	if v.EphemeralProperties != nil {
		expiresAt = llx.TimeDataPtr(v.EphemeralProperties.ExpiresAt)
	}
	return map[string]*llx.RawData{
		"__id":        llx.StringData("scaleway.secret.version/" + secretID + "/" + strconv.FormatUint(uint64(v.Revision), 10)),
		"revision":    llx.IntData(int64(v.Revision)),
		"status":      llx.StringData(enumString(v.Status)),
		"latest":      llx.BoolData(v.Latest),
		"description": llx.StringData(strPtr(v.Description)),
		"createdAt":   llx.TimeDataPtr(v.CreatedAt),
		"updatedAt":   llx.TimeDataPtr(v.UpdatedAt),
		"deletedAt":   llx.TimeDataPtr(v.DeletedAt),
		"expiresAt":   expiresAt,
	}
}
