// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/openai/openai-go/v4"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// isNotFound reports whether the API answered "this is not configured". The
// spend limit and model policy endpoints return 404 when nothing has been set,
// which is a legitimate absence rather than a failure, and the resulting fields
// have to read as null instead of zero.
func isNotFound(err error) bool {
	if err == nil {
		return false
	}
	if apiErr, ok := errors.AsType[*openai.Error](err); ok {
		return apiErr.StatusCode == 404
	}
	return false
}

// nullableInt returns a pointer to v when the API actually sent the field, and
// nil when it did not. Rate limit allowances that do not apply to a model are
// absent from the response rather than zero, so reporting them as 0 would
// invent a ceiling of zero.
func nullableInt(v int64, present bool) *int64 {
	if !present {
		return nil
	}
	return &v
}

type mqlOpenaiInternal struct {
	spendLimitFetched atomic.Bool
	spendLimitLock    sync.Mutex
	spendLimit        *openai.OrganizationSpendLimit

	profile          fetchOnce[openai.OrganizationProfile]
	apiKeySettings   fetchOnce[openai.OrganizationAPIKeySettings]
	textWatermarking fetchOnce[openai.OrganizationTextWatermarking]
}

// orgAPIKeyMaxExpiry reads the organization's API key lifetime limit. The API
// sends null when the organization does not require keys to expire, which
// decodes to 0, so the limit is read only when the field carries a value: a
// 0 there would claim keys must expire immediately.
func orgAPIKeyMaxExpiry(p *openai.OrganizationAPIKeyExpiryPolicy) *int64 {
	if p == nil {
		return nil
	}
	return nullableInt(p.MaxExpirySeconds, p.JSON.MaxExpirySeconds.Valid())
}

func (r *mqlOpenai) apiKeyMaxExpirySeconds() (int64, error) {
	client, err := adminPlaneClient(openaiConn(r.MqlRuntime), "openai.apiKeyMaxExpirySeconds")
	if err != nil {
		return 0, err
	}
	var limit *int64
	if client != nil {
		policy, err := client.Admin.Organization.APIKeyExpiryPolicy.Get(context.Background())
		if err != nil {
			return 0, classifyReportError(err, "organization API key expiry policy")
		}
		limit = orgAPIKeyMaxExpiry(policy)
	}
	if limit == nil {
		r.ApiKeyMaxExpirySeconds.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return *limit, nil
}

// fetchOnce runs a single read of an object that several fields derive from
// and hands every caller the same answer. A failed read is not remembered, so
// the next field asking tries again.
type fetchOnce[T any] struct {
	done atomic.Bool
	lock sync.Mutex
	val  *T
}

func (f *fetchOnce[T]) get(fetch func() (*T, error)) (*T, error) {
	if f.done.Load() {
		return f.val, nil
	}
	f.lock.Lock()
	defer f.lock.Unlock()
	if f.done.Load() {
		return f.val, nil
	}
	v, err := fetch()
	if err != nil {
		return nil, err
	}
	f.val = v
	f.done.Store(true)
	return v, nil
}

// isTextWatermarkingUnavailable reports the refusal the text watermarking
// endpoints give an organization that is not enabled for the feature: a 403
// with the code text_watermarking_unavailable, sent even to a valid admin key.
// That is a feature outside the organization's plan, not a missing permission.
func isTextWatermarkingUnavailable(err error) bool {
	if apiErr, ok := errors.AsType[*openai.Error](err); ok {
		return apiErr.StatusCode == 403 && apiErr.Code == "text_watermarking_unavailable"
	}
	return false
}

// classifyTextWatermarkingError gives a failed text watermarking read its
// ADR 046 kind: NotApplicable for an organization without the feature, and
// the usual refusal kinds otherwise.
func classifyTextWatermarkingError(err error, what string) error {
	wrapped := fmt.Errorf("failed to read the %s: %w", what, err)
	if isTextWatermarkingUnavailable(err) {
		return llx.NotApplicable(wrapped)
	}
	return classifyError(wrapped)
}

// fetchProfile reads the organization profile once and shares it across the
// fields derived from it. A nil result with a nil error means no admin key is
// configured.
func (r *mqlOpenai) fetchProfile() (*openai.OrganizationProfile, error) {
	return r.profile.get(func() (*openai.OrganizationProfile, error) {
		client, err := adminPlaneClient(openaiConn(r.MqlRuntime), "openai.organizationProfile")
		if err != nil || client == nil {
			return nil, err
		}
		profile, err := client.Admin.Organization.Get(context.Background())
		if err != nil {
			return nil, classifyReportError(err, "organization profile")
		}
		return profile, nil
	})
}

// profileString resolves one string field of the organization profile,
// marking it null when no profile could be read.
func (r *mqlOpenai) profileString(field *plugin.TValue[string], pick func(*openai.OrganizationProfile) string) (string, error) {
	profile, err := r.fetchProfile()
	if err != nil {
		return "", err
	}
	if profile == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return pick(profile), nil
}

func (r *mqlOpenai) organizationName() (string, error) {
	return r.profileString(&r.OrganizationName, func(p *openai.OrganizationProfile) string { return p.Name })
}

func (r *mqlOpenai) organizationTitle() (string, error) {
	return r.profileString(&r.OrganizationTitle, func(p *openai.OrganizationProfile) string { return p.Title })
}

func (r *mqlOpenai) organizationDescription() (string, error) {
	return r.profileString(&r.OrganizationDescription, func(p *openai.OrganizationProfile) string { return p.Description })
}

func (r *mqlOpenai) personalOrganization() (bool, error) {
	profile, err := r.fetchProfile()
	if err != nil {
		return false, err
	}
	if profile == nil || !profile.JSON.Personal.Valid() {
		r.PersonalOrganization.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return profile.Personal, nil
}

func (r *mqlOpenai) organizationCreatedAt() (*time.Time, error) {
	profile, err := r.fetchProfile()
	if err != nil {
		return nil, err
	}
	var ts *time.Time
	if profile != nil {
		ts = unixToNullableTime(profile.CreatedAt)
	}
	if ts == nil {
		r.OrganizationCreatedAt.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return ts, nil
}

// fetchAPIKeySettings reads the organization API key settings once and shares
// them across the key creation fields.
func (r *mqlOpenai) fetchAPIKeySettings() (*openai.OrganizationAPIKeySettings, error) {
	return r.apiKeySettings.get(func() (*openai.OrganizationAPIKeySettings, error) {
		client, err := adminPlaneClient(openaiConn(r.MqlRuntime), "openai.apiKeySettings")
		if err != nil || client == nil {
			return nil, err
		}
		settings, err := client.Admin.Organization.GetAPIKeySettings(context.Background())
		if err != nil {
			return nil, classifyReportError(err, "organization API key settings")
		}
		return settings, nil
	})
}

// apiKeyCreationAllowed reads one key creation flag. The API sends creation
// as null when the organization has no API key governance, and a flag read
// out of that null would claim creation is refused, so the field is null.
func apiKeyCreationAllowed(settings *openai.OrganizationAPIKeySettings, pick func(openai.OrganizationAPIKeySettingsCreation) (bool, bool)) (bool, bool) {
	if settings == nil || !settings.JSON.Creation.Valid() {
		return false, false
	}
	return pick(settings.Creation)
}

func (r *mqlOpenai) apiKeyCreationUserOwnedProjectKeysAllowed() (bool, error) {
	settings, err := r.fetchAPIKeySettings()
	if err != nil {
		return false, err
	}
	allowed, ok := apiKeyCreationAllowed(settings, func(c openai.OrganizationAPIKeySettingsCreation) (bool, bool) {
		return c.UserOwnedProjectKeys.Allowed, c.UserOwnedProjectKeys.JSON.Allowed.Valid()
	})
	if !ok {
		r.ApiKeyCreationUserOwnedProjectKeysAllowed.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return allowed, nil
}

func (r *mqlOpenai) apiKeyCreationServiceAccountKeysAllowed() (bool, error) {
	settings, err := r.fetchAPIKeySettings()
	if err != nil {
		return false, err
	}
	allowed, ok := apiKeyCreationAllowed(settings, func(c openai.OrganizationAPIKeySettingsCreation) (bool, bool) {
		return c.ServiceAccountKeys.Allowed, c.ServiceAccountKeys.JSON.Allowed.Valid()
	})
	if !ok {
		r.ApiKeyCreationServiceAccountKeysAllowed.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return allowed, nil
}

func (r *mqlOpenai) enabledServiceTiers() ([]any, error) {
	client, err := adminPlaneClient(openaiConn(r.MqlRuntime), "openai.enabledServiceTiers")
	if err != nil {
		return nil, err
	}
	if client == nil {
		r.EnabledServiceTiers.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	settings, err := client.Admin.Organization.GetServiceTierSettings(context.Background())
	if err != nil {
		return nil, classifyReportError(err, "organization service tier settings")
	}
	tiers, ok, err := enabledServiceTierValues(settings.EnabledTiers.RawJSON())
	if err != nil {
		return nil, fmt.Errorf("failed to read the enabled service tiers of the organization: %w", err)
	}
	if !ok {
		r.EnabledServiceTiers.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return tiers, nil
}

// fetchTextWatermarking reads the organization text watermarking selection
// once and shares it across the identifier and model fields.
func (r *mqlOpenai) fetchTextWatermarking() (*openai.OrganizationTextWatermarking, error) {
	return r.textWatermarking.get(func() (*openai.OrganizationTextWatermarking, error) {
		client, err := adminPlaneClient(openaiConn(r.MqlRuntime), "openai.textWatermarking")
		if err != nil || client == nil {
			return nil, err
		}
		tw, err := client.Admin.Organization.TextWatermarking.Get(context.Background())
		if err != nil {
			return nil, classifyTextWatermarkingError(err, "organization text watermarking")
		}
		return tw, nil
	})
}

func (r *mqlOpenai) textWatermarkingModelIds() ([]any, error) {
	tw, err := r.fetchTextWatermarking()
	if err != nil {
		return nil, err
	}
	if tw == nil {
		r.TextWatermarkingModelIds.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return convertStringSlice(tw.EnabledModelIDs), nil
}

func (r *mqlOpenai) textWatermarkingModels() ([]any, error) {
	tw, err := r.fetchTextWatermarking()
	if err != nil {
		return nil, err
	}
	if tw == nil {
		r.TextWatermarkingModels.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return modelsNamed(r.MqlRuntime, tw.EnabledModelIDs)
}

// modelsNamed resolves model identifiers against the account model list. An
// empty selection does not read the list, so a connection without a project
// key still answers it.
func modelsNamed(runtime *plugin.Runtime, ids []string) ([]any, error) {
	if len(ids) == 0 {
		return []any{}, nil
	}
	models, err := openaiModelList(runtime)
	if err != nil {
		return nil, err
	}
	return modelsWithIds(models, ids), nil
}

// fetchSpendLimit reads the organization hard spend limit once and shares it
// across the four fields derived from it. A nil result with a nil error means
// no limit is configured.
func (r *mqlOpenai) fetchSpendLimit() (*openai.OrganizationSpendLimit, error) {
	if r.spendLimitFetched.Load() {
		return r.spendLimit, nil
	}
	r.spendLimitLock.Lock()
	defer r.spendLimitLock.Unlock()
	if r.spendLimitFetched.Load() {
		return r.spendLimit, nil
	}

	conn := openaiConn(r.MqlRuntime)
	client, err := adminPlaneClient(conn, "openai.spendLimit")
	if err != nil {
		return nil, err
	}
	if client == nil {
		r.spendLimitFetched.Store(true)
		return nil, nil
	}

	limit, err := client.Admin.Organization.SpendLimit.Get(context.Background())
	if err != nil {
		if isNotFound(err) || (!plugin.StructuredErrors() && isAccessDenied(err)) {
			r.spendLimitFetched.Store(true)
			return nil, nil
		}
		return nil, classifyError(fmt.Errorf("failed to get organization spend limit: %w", err))
	}
	r.spendLimit = limit
	r.spendLimitFetched.Store(true)
	return limit, nil
}

func (r *mqlOpenai) spendLimitAmount() (int64, error) {
	limit, err := r.fetchSpendLimit()
	if err != nil {
		return 0, err
	}
	if limit == nil {
		r.SpendLimitAmount.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return limit.ThresholdAmount, nil
}

func (r *mqlOpenai) spendLimitCurrency() (string, error) {
	limit, err := r.fetchSpendLimit()
	if err != nil {
		return "", err
	}
	if limit == nil {
		r.SpendLimitCurrency.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return string(limit.Currency), nil
}

func (r *mqlOpenai) spendLimitInterval() (string, error) {
	limit, err := r.fetchSpendLimit()
	if err != nil {
		return "", err
	}
	if limit == nil {
		r.SpendLimitInterval.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return string(limit.Interval), nil
}

func (r *mqlOpenai) spendLimitEnforcement() (string, error) {
	limit, err := r.fetchSpendLimit()
	if err != nil {
		return "", err
	}
	if limit == nil {
		r.SpendLimitEnforcement.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return limit.Enforcement.Status, nil
}

func (r *mqlOpenai) dataRetentionType() (string, error) {
	conn := openaiConn(r.MqlRuntime)
	client, err := adminPlaneClient(conn, "openai.dataRetentionType")
	if err != nil {
		return "", err
	}
	if client == nil {
		r.DataRetentionType.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}

	retention, err := client.Admin.Organization.DataRetention.Get(context.Background())
	if err != nil {
		if isNotFound(err) || (!plugin.StructuredErrors() && isAccessDenied(err)) {
			r.DataRetentionType.State = plugin.StateIsSet | plugin.StateIsNull
			return "", nil
		}
		return "", classifyError(fmt.Errorf("failed to get organization data retention: %w", err))
	}
	return string(retention.Type), nil
}

// spendAlertArgs builds the resource args for an openai.spendAlert. The same
// alert shape is returned for the organization and for a project, so the scope
// prefix keeps the two apart in the resource cache.
func spendAlertArgs(scope, id string, threshold int64, currency, interval, notificationType string, recipients []string, subjectPrefix string) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                      llx.StringData(scope + "/" + id),
		"id":                        llx.StringData(id),
		"thresholdAmount":           llx.IntData(threshold),
		"currency":                  llx.StringData(currency),
		"interval":                  llx.StringData(interval),
		"notificationType":          llx.StringData(notificationType),
		"notificationRecipients":    llx.ArrayData(convertStringSlice(recipients), types.String),
		"notificationSubjectPrefix": llx.StringData(subjectPrefix),
	}
}

func (r *mqlOpenai) spendAlerts() ([]any, error) {
	conn := openaiConn(r.MqlRuntime)
	client, err := adminPlaneClient(conn, "openai.spendAlerts")
	if err != nil {
		return nil, err
	}
	if client == nil {
		return []any{}, nil
	}
	ctx := context.Background()

	iter := client.Admin.Organization.SpendAlerts.ListAutoPaging(ctx, openai.AdminOrganizationSpendAlertListParams{})
	var res []any
	for iter.Next() {
		a := iter.Current()
		mqlAlert, err := CreateResource(r.MqlRuntime, "openai.spendAlert", spendAlertArgs(
			"org", a.ID, a.ThresholdAmount, string(a.Currency), string(a.Interval),
			string(a.NotificationChannel.Type), a.NotificationChannel.Recipients, a.NotificationChannel.SubjectPrefix))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlAlert)
	}
	if err := iter.Err(); err != nil {
		if !plugin.StructuredErrors() && isAccessDenied(err) {
			return []any{}, nil
		}
		return nil, classifyError(fmt.Errorf("failed to list organization spend alerts: %w", err))
	}
	return res, nil
}

type mqlOpenaiProjectInternal struct {
	hostedToolsFetched atomic.Bool
	hostedToolsLock    sync.Mutex
	hostedTools        *openai.ProjectHostedToolPermissions

	modelPermsFetched atomic.Bool
	modelPermsLock    sync.Mutex
	modelPerms        *openai.ProjectModelPermissions

	spendLimitFetched atomic.Bool
	spendLimitLock    sync.Mutex
	spendLimit        *openai.ProjectSpendLimit

	serviceTiersFetched atomic.Bool
	serviceTiersLock    sync.Mutex
	serviceTiers        *openai.ProjectServiceTierSettings

	textWatermarking fetchOnce[openai.ProjectTextWatermarking]

	apiKeyExpiryPolicy fetchOnce[openai.ProjectAPIKeyExpiryPolicy]
}

// projectAPIKeyExpiry is the project's API key lifetime policy with every
// null the API sends kept as nil: the project's saved limit is null when it
// sets none, and the effective limit is null when keys in the project need
// not expire.
type projectAPIKeyExpiry struct {
	maxSeconds       *int64
	effectiveSeconds *int64
	effectiveSource  *string
}

func readProjectAPIKeyExpiry(p *openai.ProjectAPIKeyExpiryPolicy) projectAPIKeyExpiry {
	var res projectAPIKeyExpiry
	if p == nil {
		return res
	}
	res.maxSeconds = nullableInt(p.MaxExpirySeconds, p.JSON.MaxExpirySeconds.Valid())
	if p.JSON.EffectiveMaxExpirySeconds.Valid() {
		eff := p.EffectiveMaxExpirySeconds
		res.effectiveSeconds = nullableInt(eff.Value, eff.JSON.Value.Valid())
		res.effectiveSource = emptyToNil(eff.Source)
	}
	return res
}

// fetchAPIKeyExpiryPolicy reads the project API key expiry policy once and
// shares it across the three expiry fields. A nil result with a nil error
// means no admin key is configured.
func (r *mqlOpenaiProject) fetchAPIKeyExpiryPolicy() (*openai.ProjectAPIKeyExpiryPolicy, error) {
	return r.apiKeyExpiryPolicy.get(func() (*openai.ProjectAPIKeyExpiryPolicy, error) {
		client, err := adminPlaneClient(openaiConn(r.MqlRuntime), "openai.project.apiKeyExpiryPolicy")
		if err != nil || client == nil {
			return nil, err
		}
		policy, err := client.Admin.Organization.Projects.APIKeyExpiryPolicy.Get(context.Background(), r.Id.Data)
		if err != nil {
			return nil, classifyReportError(err, "API key expiry policy of project "+r.Id.Data)
		}
		return policy, nil
	})
}

func (r *mqlOpenaiProject) apiKeyExpiry() (projectAPIKeyExpiry, error) {
	policy, err := r.fetchAPIKeyExpiryPolicy()
	if err != nil {
		return projectAPIKeyExpiry{}, err
	}
	return readProjectAPIKeyExpiry(policy), nil
}

func (r *mqlOpenaiProject) apiKeyMaxExpirySeconds() (int64, error) {
	e, err := r.apiKeyExpiry()
	if err != nil {
		return 0, err
	}
	if e.maxSeconds == nil {
		r.ApiKeyMaxExpirySeconds.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return *e.maxSeconds, nil
}

func (r *mqlOpenaiProject) apiKeyEffectiveMaxExpirySeconds() (int64, error) {
	e, err := r.apiKeyExpiry()
	if err != nil {
		return 0, err
	}
	if e.effectiveSeconds == nil {
		r.ApiKeyEffectiveMaxExpirySeconds.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return *e.effectiveSeconds, nil
}

func (r *mqlOpenaiProject) apiKeyEffectiveMaxExpirySource() (string, error) {
	e, err := r.apiKeyExpiry()
	if err != nil {
		return "", err
	}
	if e.effectiveSource == nil {
		r.ApiKeyEffectiveMaxExpirySource.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *e.effectiveSource, nil
}

// fetchTextWatermarking reads the project text watermarking selection once
// and shares it across the identifier, model, and source fields.
func (r *mqlOpenaiProject) fetchTextWatermarking() (*openai.ProjectTextWatermarking, error) {
	return r.textWatermarking.get(func() (*openai.ProjectTextWatermarking, error) {
		client, err := adminPlaneClient(openaiConn(r.MqlRuntime), "openai.project.textWatermarking")
		if err != nil || client == nil {
			return nil, err
		}
		tw, err := client.Admin.Organization.Projects.TextWatermarking.Get(context.Background(), r.Id.Data)
		if err != nil {
			return nil, classifyTextWatermarkingError(err, "text watermarking of project "+r.Id.Data)
		}
		return tw, nil
	})
}

func (r *mqlOpenaiProject) textWatermarkingModelIds() ([]any, error) {
	tw, err := r.fetchTextWatermarking()
	if err != nil {
		return nil, err
	}
	if tw == nil {
		r.TextWatermarkingModelIds.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return convertStringSlice(tw.EnabledModelIDs), nil
}

func (r *mqlOpenaiProject) textWatermarkingModels() ([]any, error) {
	tw, err := r.fetchTextWatermarking()
	if err != nil {
		return nil, err
	}
	if tw == nil {
		r.TextWatermarkingModels.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return modelsNamed(r.MqlRuntime, tw.EnabledModelIDs)
}

func (r *mqlOpenaiProject) textWatermarkingSource() (string, error) {
	tw, err := r.fetchTextWatermarking()
	if err != nil {
		return "", err
	}
	if tw == nil || tw.Source == "" {
		r.TextWatermarkingSource.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return string(tw.Source), nil
}

// fetchServiceTierSettings reads the project service tier settings once and
// shares them across the default and enabled tier fields. A nil result with a
// nil error means the project reports no settings.
func (r *mqlOpenaiProject) fetchServiceTierSettings() (*openai.ProjectServiceTierSettings, error) {
	if r.serviceTiersFetched.Load() {
		return r.serviceTiers, nil
	}
	r.serviceTiersLock.Lock()
	defer r.serviceTiersLock.Unlock()
	if r.serviceTiersFetched.Load() {
		return r.serviceTiers, nil
	}

	conn := openaiConn(r.MqlRuntime)
	client, err := adminPlaneClient(conn, "openai.project.serviceTierSettings")
	if err != nil {
		return nil, err
	}
	if client == nil {
		r.serviceTiersFetched.Store(true)
		return nil, nil
	}

	settings, err := client.Admin.Organization.Projects.ServiceTierSettings.Get(context.Background(), r.Id.Data)
	if err != nil {
		if isNotFound(err) {
			r.serviceTiersFetched.Store(true)
			return nil, nil
		}
		return nil, classifyReportError(err, "service tier settings of project "+r.Id.Data)
	}
	r.serviceTiers = settings
	r.serviceTiersFetched.Store(true)
	return settings, nil
}

func (r *mqlOpenaiProject) defaultServiceTier() (string, error) {
	settings, err := r.fetchServiceTierSettings()
	if err != nil {
		return "", err
	}
	if settings == nil || settings.Default == "" {
		r.DefaultServiceTier.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return string(settings.Default), nil
}

func (r *mqlOpenaiProject) enabledServiceTiers() ([]any, error) {
	settings, err := r.fetchServiceTierSettings()
	if err != nil {
		return nil, err
	}
	if settings == nil {
		r.EnabledServiceTiers.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	tiers, ok, err := enabledServiceTierValues(settings.EnabledTiers.RawJSON())
	if err != nil {
		return nil, fmt.Errorf("failed to read the enabled service tiers of project %s: %w", r.Id.Data, err)
	}
	if !ok {
		r.EnabledServiceTiers.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return tiers, nil
}

// enabledServiceTierValues reads the enabled tiers, which the API sends either
// as the string "all" or as a list of tier names. The string becomes a
// one-element list, so a policy reads both shapes the same way. ok is false
// when the response carried no value.
func enabledServiceTierValues(raw string) ([]any, bool, error) {
	if raw == "" || raw == "null" {
		return nil, false, nil
	}
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return nil, false, err
	}
	switch t := v.(type) {
	case string:
		return []any{t}, true, nil
	case []any:
		res := make([]any, 0, len(t))
		for _, item := range t {
			s, ok := item.(string)
			if !ok {
				return nil, false, fmt.Errorf("unexpected service tier %v", item)
			}
			res = append(res, s)
		}
		return res, true, nil
	}
	return nil, false, fmt.Errorf("unexpected enabled service tiers %s", raw)
}

// fetchHostedToolPermissions reads the project hosted tool policy once and
// shares it across the five per-tool fields.
func (r *mqlOpenaiProject) fetchHostedToolPermissions() (*openai.ProjectHostedToolPermissions, error) {
	if r.hostedToolsFetched.Load() {
		return r.hostedTools, nil
	}
	r.hostedToolsLock.Lock()
	defer r.hostedToolsLock.Unlock()
	if r.hostedToolsFetched.Load() {
		return r.hostedTools, nil
	}

	conn := openaiConn(r.MqlRuntime)
	client, err := adminPlaneClient(conn, "openai.project.hostedToolPermissions")
	if err != nil {
		return nil, err
	}
	if client == nil {
		r.hostedToolsFetched.Store(true)
		return nil, nil
	}

	perms, err := client.Admin.Organization.Projects.HostedToolPermissions.Get(context.Background(), r.Id.Data)
	if err != nil {
		if isNotFound(err) || (!plugin.StructuredErrors() && isAccessDenied(err)) {
			r.hostedToolsFetched.Store(true)
			return nil, nil
		}
		return nil, classifyError(fmt.Errorf("failed to get hosted tool permissions for project %s: %w", r.Id.Data, err))
	}
	r.hostedTools = perms
	r.hostedToolsFetched.Store(true)
	return perms, nil
}

// hostedToolEnabled resolves one hosted tool flag, marking the field null when
// the project has no hosted tool policy to report.
func (r *mqlOpenaiProject) hostedToolEnabled(field *plugin.TValue[bool], pick func(*openai.ProjectHostedToolPermissions) bool) (bool, error) {
	perms, err := r.fetchHostedToolPermissions()
	if err != nil {
		return false, err
	}
	if perms == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return pick(perms), nil
}

func (r *mqlOpenaiProject) codeInterpreterEnabled() (bool, error) {
	return r.hostedToolEnabled(&r.CodeInterpreterEnabled, func(p *openai.ProjectHostedToolPermissions) bool {
		return p.CodeInterpreter.Enabled
	})
}

func (r *mqlOpenaiProject) fileSearchEnabled() (bool, error) {
	return r.hostedToolEnabled(&r.FileSearchEnabled, func(p *openai.ProjectHostedToolPermissions) bool {
		return p.FileSearch.Enabled
	})
}

func (r *mqlOpenaiProject) imageGenerationEnabled() (bool, error) {
	return r.hostedToolEnabled(&r.ImageGenerationEnabled, func(p *openai.ProjectHostedToolPermissions) bool {
		return p.ImageGeneration.Enabled
	})
}

func (r *mqlOpenaiProject) mcpEnabled() (bool, error) {
	return r.hostedToolEnabled(&r.McpEnabled, func(p *openai.ProjectHostedToolPermissions) bool {
		return p.Mcp.Enabled
	})
}

func (r *mqlOpenaiProject) webSearchEnabled() (bool, error) {
	return r.hostedToolEnabled(&r.WebSearchEnabled, func(p *openai.ProjectHostedToolPermissions) bool {
		return p.WebSearch.Enabled
	})
}

// fetchModelPermissions reads the project model policy once and shares it
// across the mode and model-id fields. A nil result with a nil error means no
// policy is configured, which leaves every model reachable.
func (r *mqlOpenaiProject) fetchModelPermissions() (*openai.ProjectModelPermissions, error) {
	if r.modelPermsFetched.Load() {
		return r.modelPerms, nil
	}
	r.modelPermsLock.Lock()
	defer r.modelPermsLock.Unlock()
	if r.modelPermsFetched.Load() {
		return r.modelPerms, nil
	}

	conn := openaiConn(r.MqlRuntime)
	client, err := adminPlaneClient(conn, "openai.project.modelPermissions")
	if err != nil {
		return nil, err
	}
	if client == nil {
		r.modelPermsFetched.Store(true)
		return nil, nil
	}

	perms, err := client.Admin.Organization.Projects.ModelPermissions.Get(context.Background(), r.Id.Data)
	if err != nil {
		if isNotFound(err) || (!plugin.StructuredErrors() && isAccessDenied(err)) {
			r.modelPermsFetched.Store(true)
			return nil, nil
		}
		return nil, classifyError(fmt.Errorf("failed to get model permissions for project %s: %w", r.Id.Data, err))
	}
	r.modelPerms = perms
	r.modelPermsFetched.Store(true)
	return perms, nil
}

func (r *mqlOpenaiProject) modelPermissionMode() (string, error) {
	perms, err := r.fetchModelPermissions()
	if err != nil {
		return "", err
	}
	if perms == nil {
		r.ModelPermissionMode.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return string(perms.Mode), nil
}

func (r *mqlOpenaiProject) modelPermissionModelIds() ([]any, error) {
	perms, err := r.fetchModelPermissions()
	if err != nil {
		return nil, err
	}
	if perms == nil {
		r.ModelPermissionModelIds.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return convertStringSlice(perms.ModelIDs), nil
}

func (r *mqlOpenaiProject) modelPermissionModels() ([]any, error) {
	perms, err := r.fetchModelPermissions()
	if err != nil {
		return nil, err
	}
	if perms == nil {
		r.ModelPermissionModels.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if len(perms.ModelIDs) == 0 {
		return []any{}, nil
	}
	models, err := openaiModelList(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return modelsWithIds(models, perms.ModelIDs), nil
}

// modelsWithIds picks the models named by ids out of the account model list,
// in the order of the list. An id the list does not contain is left out.
func modelsWithIds(all []any, ids []string) []any {
	res := []any{}
	for _, item := range all {
		m, ok := item.(*mqlOpenaiModel)
		if ok && slices.Contains(ids, m.Id.Data) {
			res = append(res, m)
		}
	}
	return res
}

func (r *mqlOpenaiProject) dataRetentionType() (string, error) {
	conn := openaiConn(r.MqlRuntime)
	client, err := adminPlaneClient(conn, "openai.project.dataRetentionType")
	if err != nil {
		return "", err
	}
	if client == nil {
		r.DataRetentionType.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}

	retention, err := client.Admin.Organization.Projects.DataRetention.Get(context.Background(), r.Id.Data)
	if err != nil {
		if isNotFound(err) || (!plugin.StructuredErrors() && isAccessDenied(err)) {
			r.DataRetentionType.State = plugin.StateIsSet | plugin.StateIsNull
			return "", nil
		}
		return "", classifyError(fmt.Errorf("failed to get data retention for project %s: %w", r.Id.Data, err))
	}
	return string(retention.Type), nil
}

func (r *mqlOpenaiProject) rateLimits() ([]any, error) {
	conn := openaiConn(r.MqlRuntime)
	client, err := adminPlaneClient(conn, "openai.project.rateLimits")
	if err != nil {
		return nil, err
	}
	if client == nil {
		return []any{}, nil
	}
	ctx := context.Background()

	iter := client.Admin.Organization.Projects.RateLimits.ListRateLimitsAutoPaging(ctx, r.Id.Data,
		openai.AdminOrganizationProjectRateLimitListRateLimitsParams{})
	var res []any
	for iter.Next() {
		rl := iter.Current()

		mqlRateLimit, err := CreateResource(r.MqlRuntime, "openai.project.rateLimit", map[string]*llx.RawData{
			"__id":                       llx.StringData(rl.ID),
			"id":                         llx.StringData(rl.ID),
			"model":                      llx.StringData(rl.Model),
			"maxRequestsPerMinute":       llx.IntData(rl.MaxRequestsPer1Minute),
			"maxTokensPerMinute":         llx.IntData(rl.MaxTokensPer1Minute),
			"maxImagesPerMinute":         llx.IntDataPtr(nullableInt(rl.MaxImagesPer1Minute, rl.JSON.MaxImagesPer1Minute.Valid())),
			"maxAudioMegabytesPerMinute": llx.IntDataPtr(nullableInt(rl.MaxAudioMegabytesPer1Minute, rl.JSON.MaxAudioMegabytesPer1Minute.Valid())),
			"maxRequestsPerDay":          llx.IntDataPtr(nullableInt(rl.MaxRequestsPer1Day, rl.JSON.MaxRequestsPer1Day.Valid())),
			"batchMaxInputTokensPerDay":  llx.IntDataPtr(nullableInt(rl.Batch1DayMaxInputTokens, rl.JSON.Batch1DayMaxInputTokens.Valid())),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlRateLimit)
	}
	if err := iter.Err(); err != nil {
		if !plugin.StructuredErrors() && isAccessDenied(err) {
			return []any{}, nil
		}
		return nil, classifyError(fmt.Errorf("failed to list rate limits for project %s: %w", r.Id.Data, err))
	}
	return res, nil
}

// fetchProjectSpendLimit reads the project hard spend limit once and shares it
// across the four fields derived from it. A nil result with a nil error means
// no limit is configured for the project.
func (r *mqlOpenaiProject) fetchProjectSpendLimit() (*openai.ProjectSpendLimit, error) {
	if r.spendLimitFetched.Load() {
		return r.spendLimit, nil
	}
	r.spendLimitLock.Lock()
	defer r.spendLimitLock.Unlock()
	if r.spendLimitFetched.Load() {
		return r.spendLimit, nil
	}

	conn := openaiConn(r.MqlRuntime)
	client, err := adminPlaneClient(conn, "openai.project.spendLimit")
	if err != nil {
		return nil, err
	}
	if client == nil {
		r.spendLimitFetched.Store(true)
		return nil, nil
	}

	limit, err := client.Admin.Organization.Projects.SpendLimit.Get(context.Background(), r.Id.Data)
	if err != nil {
		if isNotFound(err) || (!plugin.StructuredErrors() && isAccessDenied(err)) {
			r.spendLimitFetched.Store(true)
			return nil, nil
		}
		return nil, classifyError(fmt.Errorf("failed to get spend limit for project %s: %w", r.Id.Data, err))
	}
	r.spendLimit = limit
	r.spendLimitFetched.Store(true)
	return limit, nil
}

func (r *mqlOpenaiProject) spendLimitAmount() (int64, error) {
	limit, err := r.fetchProjectSpendLimit()
	if err != nil {
		return 0, err
	}
	if limit == nil {
		r.SpendLimitAmount.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return limit.ThresholdAmount, nil
}

func (r *mqlOpenaiProject) spendLimitCurrency() (string, error) {
	limit, err := r.fetchProjectSpendLimit()
	if err != nil {
		return "", err
	}
	if limit == nil {
		r.SpendLimitCurrency.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return string(limit.Currency), nil
}

func (r *mqlOpenaiProject) spendLimitInterval() (string, error) {
	limit, err := r.fetchProjectSpendLimit()
	if err != nil {
		return "", err
	}
	if limit == nil {
		r.SpendLimitInterval.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return string(limit.Interval), nil
}

func (r *mqlOpenaiProject) spendLimitEnforcement() (string, error) {
	limit, err := r.fetchProjectSpendLimit()
	if err != nil {
		return "", err
	}
	if limit == nil {
		r.SpendLimitEnforcement.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return limit.Enforcement.Status, nil
}

func (r *mqlOpenaiProject) spendAlerts() ([]any, error) {
	conn := openaiConn(r.MqlRuntime)
	client, err := adminPlaneClient(conn, "openai.project.spendAlerts")
	if err != nil {
		return nil, err
	}
	if client == nil {
		return []any{}, nil
	}
	ctx := context.Background()

	iter := client.Admin.Organization.Projects.SpendAlerts.ListAutoPaging(ctx, r.Id.Data,
		openai.AdminOrganizationProjectSpendAlertListParams{})
	var res []any
	for iter.Next() {
		a := iter.Current()
		mqlAlert, err := CreateResource(r.MqlRuntime, "openai.spendAlert", spendAlertArgs(
			"project/"+r.Id.Data, a.ID, a.ThresholdAmount, string(a.Currency), string(a.Interval),
			string(a.NotificationChannel.Type), a.NotificationChannel.Recipients, a.NotificationChannel.SubjectPrefix))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlAlert)
	}
	if err := iter.Err(); err != nil {
		if !plugin.StructuredErrors() && isAccessDenied(err) {
			return []any{}, nil
		}
		return nil, classifyError(fmt.Errorf("failed to list spend alerts for project %s: %w", r.Id.Data, err))
	}
	return res, nil
}
