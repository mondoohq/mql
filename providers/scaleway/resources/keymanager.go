// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	keymanager "github.com/scaleway/scaleway-sdk-go/api/key_manager/v1alpha1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

type mqlScalewayKeyManagerKeyInternal struct {
	cacheProjectID string
}

func (r *mqlScaleway) keyManagerKeys() ([]any, error) {
	c := conn(r.MqlRuntime)
	api := keymanager.NewAPI(c.Client())
	orgID := c.OrganizationID()
	keys, err := listAllRegions(r.MqlRuntime, api.Regions(), permKeyManagerReadOnly, func(region scw.Region) ([]*keymanager.Key, error) {
		return listKeys(api, region, orgID)
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(keys))
	for _, k := range keys {
		if k == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.keyManager.key", keyArgs(k))
		if err != nil {
			return nil, err
		}
		res.(*mqlScalewayKeyManagerKey).cacheProjectID = k.ProjectID
		out = append(out, res)
	}
	return out, nil
}

// listKeys lists every key of a region, those scheduled for deletion included.
func listKeys(api *keymanager.API, region scw.Region, orgID string) ([]*keymanager.Key, error) {
	return listBothDeletionStates(func(k *keymanager.Key) string { return k.ID }, func(scheduled bool) ([]*keymanager.Key, error) {
		resp, err := api.ListKeys(&keymanager.ListKeysRequest{
			Region:               region,
			OrganizationID:       &orgID,
			ScheduledForDeletion: scheduled,
		}, scw.WithAllPages())
		if err != nil {
			return nil, err
		}
		return resp.Keys, nil
	})
}

// keyUsage names the usage a key was created for and its algorithm: exactly
// one of the usage fields is set.
func keyUsage(u *keymanager.KeyUsage) (usage, algorithm string) {
	switch {
	case u == nil:
		return "", ""
	case u.SymmetricEncryption != nil:
		return "symmetric_encryption", enumString(*u.SymmetricEncryption)
	case u.AsymmetricEncryption != nil:
		return "asymmetric_encryption", enumString(*u.AsymmetricEncryption)
	case u.AsymmetricSigning != nil:
		return "asymmetric_signing", enumString(*u.AsymmetricSigning)
	case u.KeyEncapsulation != nil:
		return "key_encapsulation", enumString(*u.KeyEncapsulation)
	}
	return "", ""
}

func keyArgs(k *keymanager.Key) map[string]*llx.RawData {
	usage, algorithm := keyUsage(k.Usage)
	period, next := llx.NilData, llx.NilData
	rotationEnabled := false
	if p := k.RotationPolicy; p != nil && p.RotationPeriod != nil && durationSeconds(p.RotationPeriod) > 0 {
		rotationEnabled = true
		period = llx.IntData(durationSeconds(p.RotationPeriod))
		next = llx.TimeDataPtr(p.NextRotationAt)
	}
	return map[string]*llx.RawData{
		"__id":                  llx.StringData("scaleway.keyManager.key/" + k.ID),
		"id":                    llx.StringData(k.ID),
		"name":                  llx.StringData(k.Name),
		"description":           llx.StringData(strPtr(k.Description)),
		"usage":                 llx.StringData(usage),
		"algorithm":             llx.StringData(algorithm),
		"state":                 llx.StringData(enumString(k.State)),
		"origin":                llx.StringData(enumString(k.Origin)),
		"protectionLevel":       llx.StringData(enumString(k.ProtectionLevel)),
		"protected":             llx.BoolData(k.Protected),
		"locked":                llx.BoolData(k.Locked),
		"region":                llx.StringData(k.Region.String()),
		"tags":                  llx.ArrayData(tagsToAny(k.Tags), types.String),
		"createdAt":             llx.TimeDataPtr(k.CreatedAt),
		"updatedAt":             llx.TimeDataPtr(k.UpdatedAt),
		"deletionRequestedAt":   llx.TimeDataPtr(k.DeletionRequestedAt),
		"rotationEnabled":       llx.BoolData(rotationEnabled),
		"rotationPeriodSeconds": period,
		"nextRotationAt":        next,
		"rotatedAt":             llx.TimeDataPtr(k.RotatedAt),
		"rotationCount":         llx.IntData(int64(k.RotationCount)),
	}
}

func (r *mqlScalewayKeyManagerKey) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

func keyByID(runtime *plugin.Runtime, id string) (*mqlScalewayKeyManagerKey, bool, error) {
	if id == "" {
		return nil, false, nil
	}
	rt, err := root(runtime)
	if err != nil {
		return nil, false, err
	}
	keys := rt.GetKeyManagerKeys()
	if keys.Error != nil {
		return nil, false, keys.Error
	}
	return lookupByID(runtime, keys.Data, id, func(k *mqlScalewayKeyManagerKey) string { return k.Id.Data })
}
