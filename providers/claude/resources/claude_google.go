// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// googleControls is one set of Google-managed data controls, read either for a
// user profile or for a Google Cloud project. The SDK serves the two through
// separate types with the same shape; both decode into this one.
type googleControls struct {
	ProjectNumber    string
	UserProfileID    string
	BucketLabelValue string
	UpdatedAt        time.Time
	// CMEKEnabled and StorageEnabled are nil when the control reports a type
	// other than enabled or disabled.
	CMEKEnabled    *bool
	CMEKRegions    []googleCMEKRegion
	RetiredKeys    []googleRetiredKey
	StorageEnabled *bool
	StorageRegions []googleStorageRegion
	RetiredBuckets []googleRetiredBucket
}

type googleCMEKRegion struct {
	Region               string
	Status               string
	ExternalKeyID        string
	EffectiveExternalKey string
	Error                string
	LastCheckedAt        time.Time
	ValidatedAt          time.Time
}

type googleRetiredKey struct {
	Region        string
	ExternalKeyID string
	ExpiresAt     time.Time
}

type googleStorageRegion struct {
	Region                       string
	Status                       string
	BucketName                   string
	BucketProjectNumber          string
	BucketProjectID              string
	BucketLocation               string
	BucketKMSKeyName             string
	EffectiveBucketName          string
	EffectiveBucketProjectNumber string
	FailedChecks                 []googleFailedCheck
	ValidatedAt                  time.Time
}

type googleFailedCheck struct {
	Check   string
	Message string
	Role    string
}

type googleRetiredBucket struct {
	Region        string
	BucketName    string
	ProjectNumber string
	ExpiresAt     time.Time
}

// controlEnabled reads the enabled/disabled discriminator of a control.
func controlEnabled(t string) *bool {
	var v bool
	switch t {
	case "enabled":
		v = true
	case "disabled":
		v = false
	default:
		return nil
	}
	return &v
}

// sortedRegions returns the union of the keys of a region's configured values
// and its statuses, in a stable order. A region can report a status with
// nothing configured, and the reverse.
func sortedRegions[A, B any](configured map[string]A, status map[string]B) []string {
	seen := map[string]struct{}{}
	for k := range configured {
		seen[k] = struct{}{}
	}
	for k := range status {
		seen[k] = struct{}{}
	}
	res := make([]string, 0, len(seen))
	for k := range seen {
		res = append(res, k)
	}
	sort.Strings(res)
	return res
}

// userProfileGoogleControls decodes the data controls of a user profile.
func userProfileGoogleControls(d anthropic.BetaGoogleManagedDataControls) googleControls {
	res := googleControls{
		UserProfileID:    d.UserProfileID,
		BucketLabelValue: d.BucketLabelValue,
		UpdatedAt:        d.UpdatedAt,
		CMEKEnabled:      controlEnabled(d.CMEK.Type),
		StorageEnabled:   controlEnabled(d.Storage.Type),
	}

	for _, region := range sortedRegions(d.CMEK.ExternalKeyIDs, d.CMEK.Status) {
		s := d.CMEK.Status[region]
		res.CMEKRegions = append(res.CMEKRegions, googleCMEKRegion{
			Region:               region,
			Status:               s.Type,
			ExternalKeyID:        d.CMEK.ExternalKeyIDs[region],
			EffectiveExternalKey: s.EffectiveExternalKeyID,
			Error:                s.Error,
			LastCheckedAt:        s.LastCheckedAt,
			ValidatedAt:          s.ValidatedAt,
		})
	}
	for _, k := range d.CMEK.RetiredKeys {
		res.RetiredKeys = append(res.RetiredKeys, googleRetiredKey{
			Region: k.Region, ExternalKeyID: k.ExternalKeyID, ExpiresAt: k.ExpiresAt,
		})
	}

	for _, region := range sortedRegions(d.Storage.Buckets, d.Storage.Status) {
		b := d.Storage.Buckets[region]
		s := d.Storage.Status[region]
		r := googleStorageRegion{
			Region:                       region,
			Status:                       s.Type,
			BucketName:                   b.BucketName,
			BucketProjectNumber:          b.ProjectNumber,
			BucketProjectID:              b.ProjectID,
			BucketLocation:               b.Location,
			BucketKMSKeyName:             b.KMSKeyName,
			EffectiveBucketName:          s.EffectiveBucket.BucketName,
			EffectiveBucketProjectNumber: s.EffectiveBucket.ProjectNumber,
			ValidatedAt:                  s.ValidatedAt,
		}
		for _, c := range s.FailedChecks {
			r.FailedChecks = append(r.FailedChecks, googleFailedCheck{
				Check: string(c.Check), Message: c.Message, Role: string(c.Role),
			})
		}
		res.StorageRegions = append(res.StorageRegions, r)
	}
	for _, b := range d.Storage.RetiredBuckets {
		res.RetiredBuckets = append(res.RetiredBuckets, googleRetiredBucket{
			Region: b.Region, BucketName: b.BucketName, ProjectNumber: b.ProjectNumber, ExpiresAt: b.ExpiresAt,
		})
	}
	return res
}

// projectGoogleControls decodes the data controls of a Google Cloud project.
func projectGoogleControls(d anthropic.BetaGoogleManagedProjectDataControls) googleControls {
	res := googleControls{
		ProjectNumber:  d.ProjectNumber,
		UpdatedAt:      d.UpdatedAt,
		CMEKEnabled:    controlEnabled(d.CMEK.Type),
		StorageEnabled: controlEnabled(d.Storage.Type),
	}

	for _, region := range sortedRegions(d.CMEK.ExternalKeyIDs, d.CMEK.Status) {
		s := d.CMEK.Status[region]
		res.CMEKRegions = append(res.CMEKRegions, googleCMEKRegion{
			Region:               region,
			Status:               s.Type,
			ExternalKeyID:        d.CMEK.ExternalKeyIDs[region],
			EffectiveExternalKey: s.EffectiveExternalKeyID,
			Error:                s.Error,
			LastCheckedAt:        s.LastCheckedAt,
			ValidatedAt:          s.ValidatedAt,
		})
	}
	for _, k := range d.CMEK.RetiredKeys {
		res.RetiredKeys = append(res.RetiredKeys, googleRetiredKey{
			Region: k.Region, ExternalKeyID: k.ExternalKeyID, ExpiresAt: k.ExpiresAt,
		})
	}

	for _, region := range sortedRegions(d.Storage.Buckets, d.Storage.Status) {
		b := d.Storage.Buckets[region]
		s := d.Storage.Status[region]
		r := googleStorageRegion{
			Region:                       region,
			Status:                       s.Type,
			BucketName:                   b.BucketName,
			BucketProjectNumber:          b.ProjectNumber,
			BucketProjectID:              b.ProjectID,
			BucketLocation:               b.Location,
			BucketKMSKeyName:             b.KMSKeyName,
			EffectiveBucketName:          s.EffectiveBucket.BucketName,
			EffectiveBucketProjectNumber: s.EffectiveBucket.ProjectNumber,
			ValidatedAt:                  s.ValidatedAt,
		}
		for _, c := range s.FailedChecks {
			r.FailedChecks = append(r.FailedChecks, googleFailedCheck{
				Check: string(c.Check), Message: c.Message, Role: string(c.Role),
			})
		}
		res.StorageRegions = append(res.StorageRegions, r)
	}
	for _, b := range d.Storage.RetiredBuckets {
		res.RetiredBuckets = append(res.RetiredBuckets, googleRetiredBucket{
			Region: b.Region, BucketName: b.BucketName, ProjectNumber: b.ProjectNumber, ExpiresAt: b.ExpiresAt,
		})
	}
	return res
}

// googleControlsID is the cache key of one set of controls. A profile id and a
// project number cannot collide, since the project key carries a prefix.
func googleControlsID(c googleControls) string {
	if c.UserProfileID != "" {
		return c.UserProfileID + "/googleDataControls"
	}
	return "google/project/" + c.ProjectNumber + "/dataControls"
}

// classifyGoogleControlsError maps a refused data controls read to its ADR 046
// kind. The API answers 400 with a code when the feature is not offered to the
// organization, or when the organization has not proved it owns the project;
// anything else goes through the Admin API classifier.
func classifyGoogleControlsError(err error, on404 notFoundMeaning) error {
	var apiErr *anthropic.Error
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusBadRequest {
		switch apiErr.ErrorCode() {
		case anthropic.ErrorCodeBetaOrganizationNotEligible, anthropic.ErrorCodeBetaOrganizationNotEnrolledInBeta:
			return llx.NotApplicable(err)
		case anthropic.ErrorCodeBetaGCPProjectNotVerified:
			return llx.NotFound(err)
		}
	}
	return classifyAdminError(err, on404)
}

type mqlClaudeGoogleDataControlsInternal struct {
	cacheUserProfileID string
}

// googleControlsArgs builds the resource arguments for one set of controls,
// creating its per-region and retired entries.
func googleControlsArgs(runtime *plugin.Runtime, c googleControls) (map[string]*llx.RawData, error) {
	id := googleControlsID(c)

	cmekRegions := make([]any, 0, len(c.CMEKRegions))
	for _, r := range c.CMEKRegions {
		res, err := CreateResource(runtime, "claude.googleDataControls.cmekRegion", map[string]*llx.RawData{
			"__id":          llx.StringData(id + "/cmek/" + r.Region),
			"region":        llx.StringData(r.Region),
			"status":        llx.StringDataPtr(nullableString(r.Status)),
			"error":         llx.StringDataPtr(nullableString(r.Error)),
			"lastCheckedAt": llx.TimeDataPtr(nullableTime(r.LastCheckedAt)),
			"validatedAt":   llx.TimeDataPtr(nullableTime(r.ValidatedAt)),
		})
		if err != nil {
			return nil, err
		}
		region := res.(*mqlClaudeGoogleDataControlsCmekRegion)
		region.cacheExternalKeyID = r.ExternalKeyID
		region.cacheEffectiveExternalKeyID = r.EffectiveExternalKey
		cmekRegions = append(cmekRegions, region)
	}

	retiredKeys := make([]any, 0, len(c.RetiredKeys))
	for _, k := range c.RetiredKeys {
		res, err := CreateResource(runtime, "claude.googleDataControls.retiredKey", map[string]*llx.RawData{
			"__id":      llx.StringData(id + "/retiredKey/" + k.Region + "/" + k.ExternalKeyID),
			"region":    llx.StringData(k.Region),
			"expiresAt": llx.TimeDataPtr(nullableTime(k.ExpiresAt)),
		})
		if err != nil {
			return nil, err
		}
		key := res.(*mqlClaudeGoogleDataControlsRetiredKey)
		key.cacheExternalKeyID = k.ExternalKeyID
		retiredKeys = append(retiredKeys, key)
	}

	storageRegions := make([]any, 0, len(c.StorageRegions))
	for _, r := range c.StorageRegions {
		regionID := id + "/storage/" + r.Region
		checks := make([]any, 0, len(r.FailedChecks))
		for i, fc := range r.FailedChecks {
			check, err := CreateResource(runtime, "claude.googleDataControls.failedCheck", map[string]*llx.RawData{
				"__id":    llx.StringData(fmt.Sprintf("%s/failedCheck/%d", regionID, i)),
				"check":   llx.StringDataPtr(nullableString(fc.Check)),
				"message": llx.StringDataPtr(nullableString(fc.Message)),
				"role":    llx.StringDataPtr(nullableString(fc.Role)),
			})
			if err != nil {
				return nil, err
			}
			checks = append(checks, check)
		}

		res, err := CreateResource(runtime, "claude.googleDataControls.storageRegion", map[string]*llx.RawData{
			"__id":                         llx.StringData(regionID),
			"region":                       llx.StringData(r.Region),
			"status":                       llx.StringDataPtr(nullableString(r.Status)),
			"bucketName":                   llx.StringDataPtr(nullableString(r.BucketName)),
			"bucketProjectNumber":          llx.StringDataPtr(nullableString(r.BucketProjectNumber)),
			"bucketProjectId":              llx.StringDataPtr(nullableString(r.BucketProjectID)),
			"bucketLocation":               llx.StringDataPtr(nullableString(r.BucketLocation)),
			"bucketKmsKeyName":             llx.StringDataPtr(nullableString(r.BucketKMSKeyName)),
			"effectiveBucketName":          llx.StringDataPtr(nullableString(r.EffectiveBucketName)),
			"effectiveBucketProjectNumber": llx.StringDataPtr(nullableString(r.EffectiveBucketProjectNumber)),
			"failedChecks":                 llx.ArrayData(checks, types.Resource("claude.googleDataControls.failedCheck")),
			"validatedAt":                  llx.TimeDataPtr(nullableTime(r.ValidatedAt)),
		})
		if err != nil {
			return nil, err
		}
		storageRegions = append(storageRegions, res)
	}

	retiredBuckets := make([]any, 0, len(c.RetiredBuckets))
	for _, b := range c.RetiredBuckets {
		res, err := CreateResource(runtime, "claude.googleDataControls.retiredBucket", map[string]*llx.RawData{
			"__id":          llx.StringData(id + "/retiredBucket/" + b.Region + "/" + b.ProjectNumber + "/" + b.BucketName),
			"region":        llx.StringData(b.Region),
			"bucketName":    llx.StringDataPtr(nullableString(b.BucketName)),
			"projectNumber": llx.StringDataPtr(nullableString(b.ProjectNumber)),
			"expiresAt":     llx.TimeDataPtr(nullableTime(b.ExpiresAt)),
		})
		if err != nil {
			return nil, err
		}
		retiredBuckets = append(retiredBuckets, res)
	}

	return map[string]*llx.RawData{
		"__id":             llx.StringData(id),
		"projectNumber":    llx.StringDataPtr(nullableString(c.ProjectNumber)),
		"bucketLabelValue": llx.StringDataPtr(nullableString(c.BucketLabelValue)),
		"updatedAt":        llx.TimeDataPtr(nullableTime(c.UpdatedAt)),
		"cmekEnabled":      llx.BoolDataPtr(c.CMEKEnabled),
		"cmekRegions":      llx.ArrayData(cmekRegions, types.Resource("claude.googleDataControls.cmekRegion")),
		"retiredKeys":      llx.ArrayData(retiredKeys, types.Resource("claude.googleDataControls.retiredKey")),
		"storageEnabled":   llx.BoolDataPtr(c.StorageEnabled),
		"storageRegions":   llx.ArrayData(storageRegions, types.Resource("claude.googleDataControls.storageRegion")),
		"retiredBuckets":   llx.ArrayData(retiredBuckets, types.Resource("claude.googleDataControls.retiredBucket")),
	}, nil
}

// initClaudeGoogleDataControls reads the controls of the Google Cloud project
// named by projectNumber, an organization endpoint that takes the admin key.
func initClaudeGoogleDataControls(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}

	raw, ok := args["projectNumber"]
	if !ok || raw == nil {
		return nil, nil, errors.New("claude.googleDataControls requires a projectNumber")
	}
	projectNumber, ok := raw.Value.(string)
	if !ok || projectNumber == "" {
		return nil, nil, errors.New("claude.googleDataControls requires a projectNumber")
	}

	client, err := adminSDKClient(runtime)
	if err != nil {
		return nil, nil, err
	}
	controls, err := client.Beta.Organization.Providers.Google.Projects.DataControls.Get(
		context.Background(), projectNumber, anthropic.BetaOrganizationProviderGoogleProjectDataControlGetParams{})
	if err != nil {
		return nil, nil, classifyGoogleControlsError(
			fmt.Errorf("reading Google data controls of project %s: %w", projectNumber, err), parentMissing)
	}
	if controls == nil {
		return nil, nil, llx.NotFound(fmt.Errorf("claude.googleDataControls for project %q not found", projectNumber))
	}

	c := projectGoogleControls(*controls)
	if c.ProjectNumber == "" {
		c.ProjectNumber = projectNumber
	}
	res, err := googleControlsArgs(runtime, c)
	if err != nil {
		return nil, nil, err
	}
	return res, nil, nil
}

func (r *mqlClaudeUserProfile) googleDataControls() (*mqlClaudeGoogleDataControls, error) {
	client := conn(r.MqlRuntime).Client()
	controls, err := client.Beta.UserProfiles.Providers.Google.DataControls.Get(
		context.Background(), r.Id.Data, anthropic.BetaUserProfileProviderGoogleDataControlGetParams{})
	if err != nil {
		// The profile was just listed, so a 404 means the endpoint is not
		// offered to this organization rather than a missing profile.
		return nil, classifyGoogleControlsError(
			fmt.Errorf("reading Google data controls of user profile %s: %w", r.Id.Data, err), endpointUnavailable)
	}
	if controls == nil {
		r.GoogleDataControls.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	c := userProfileGoogleControls(*controls)
	if c.UserProfileID == "" {
		c.UserProfileID = r.Id.Data
	}
	args, err := googleControlsArgs(r.MqlRuntime, c)
	if err != nil {
		return nil, err
	}
	res, err := CreateResource(r.MqlRuntime, "claude.googleDataControls", args)
	if err != nil {
		return nil, err
	}
	dc := res.(*mqlClaudeGoogleDataControls)
	dc.cacheUserProfileID = c.UserProfileID
	return dc, nil
}

func (r *mqlClaudeGoogleDataControls) userProfile() (*mqlClaudeUserProfile, error) {
	profile, ok, err := lookupUserProfile(r.MqlRuntime, r.cacheUserProfileID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.UserProfile.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return profile, nil
}

type mqlClaudeGoogleDataControlsCmekRegionInternal struct {
	cacheExternalKeyID          string
	cacheEffectiveExternalKeyID string
}

func (r *mqlClaudeGoogleDataControlsCmekRegion) externalKey() (*mqlClaudeOrganizationExternalKey, error) {
	key, ok, err := lookupOrganizationChild[*mqlClaudeOrganizationExternalKey](
		r.MqlRuntime, r.cacheExternalKeyID, (*mqlClaudeOrganization).GetExternalKeys)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.ExternalKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return key, nil
}

func (r *mqlClaudeGoogleDataControlsCmekRegion) effectiveExternalKey() (*mqlClaudeOrganizationExternalKey, error) {
	key, ok, err := lookupOrganizationChild[*mqlClaudeOrganizationExternalKey](
		r.MqlRuntime, r.cacheEffectiveExternalKeyID, (*mqlClaudeOrganization).GetExternalKeys)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.EffectiveExternalKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return key, nil
}

type mqlClaudeGoogleDataControlsRetiredKeyInternal struct {
	cacheExternalKeyID string
}

func (r *mqlClaudeGoogleDataControlsRetiredKey) externalKey() (*mqlClaudeOrganizationExternalKey, error) {
	key, ok, err := lookupOrganizationChild[*mqlClaudeOrganizationExternalKey](
		r.MqlRuntime, r.cacheExternalKeyID, (*mqlClaudeOrganization).GetExternalKeys)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.ExternalKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return key, nil
}
