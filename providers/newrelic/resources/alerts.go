// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/url"
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// -----------------------------------------------------------------------------
// alert policy
// -----------------------------------------------------------------------------

// mqlNewrelicAlertPolicyInternal keeps the account the policy belongs to.
type mqlNewrelicAlertPolicyInternal struct {
	cachedAccountID int
}

func newAlertPolicyResource(runtime *plugin.Runtime, policy apiAlertPolicy) (*mqlNewrelicAlertPolicy, error) {
	res, err := CreateResource(runtime, "newrelic.alertPolicy", map[string]*llx.RawData{
		"__id":               llx.StringData("alertPolicy/" + strconv.Itoa(policy.AccountID) + "/" + policy.ID),
		"id":                 llx.StringData(policy.ID),
		"name":               llx.StringData(policy.Name),
		"incidentPreference": llx.StringData(string(policy.IncidentPreference)),
	})
	if err != nil {
		return nil, err
	}

	mqlPolicy := res.(*mqlNewrelicAlertPolicy)
	mqlPolicy.cachedAccountID = policy.AccountID
	return mqlPolicy, nil
}

func (r *mqlNewrelicAlertPolicy) account() (*mqlNewrelicAccount, error) {
	account, found, err := resolveAccount(r.MqlRuntime, r.cachedAccountID)
	if err != nil {
		return nil, err
	}
	if !found {
		r.Account.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return account, nil
}

// conditions lists the conditions evaluated under the policy by filtering the
// account's condition list, which is fetched once. Asking New Relic for the
// conditions of one policy would work too, but it would cost one search per
// policy and the search filter is the kind of argument that returns a wrong
// answer rather than an error when it is off.
func (r *mqlNewrelicAlertPolicy) conditions() ([]any, error) {
	byPolicy, err := alertConditionsByPolicyID(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	conditions := byPolicy[r.Id.Data]
	res := make([]any, 0, len(conditions))
	for _, condition := range conditions {
		mqlCondition, err := newNrqlAlertConditionResource(r.MqlRuntime, *condition)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlCondition)
	}
	return res, nil
}

// initNewrelicAlertPolicy resolves a policy selected by id against the account's
// policy list.
func initNewrelicAlertPolicy(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initFromCache(runtime, args, "newrelic.alertPolicy", []string{"id"}, cachedAlertPolicies,
		func(p apiAlertPolicy, _ string) string { return p.ID },
		func(p apiAlertPolicy) (plugin.Resource, error) { return newAlertPolicyResource(runtime, p) })
}

// resolveAlertPolicy hands back the policy resource for an ID, or null when the
// policy is not in the account's policy list.
func resolveAlertPolicy(runtime *plugin.Runtime, policyID string) (*mqlNewrelicAlertPolicy, bool, error) {
	if policyID == "" {
		return nil, false, nil
	}

	byID, err := alertPoliciesByID(runtime)
	if err != nil {
		return nil, false, err
	}
	policy, ok := byID[policyID]
	if !ok {
		return nil, false, nil
	}
	mqlPolicy, err := newAlertPolicyResource(runtime, *policy)
	if err != nil {
		return nil, false, err
	}
	return mqlPolicy, true, nil
}

// -----------------------------------------------------------------------------
// alert condition
// -----------------------------------------------------------------------------

// mqlNewrelicNrqlAlertConditionInternal keeps the policy the condition runs under.
type mqlNewrelicNrqlAlertConditionInternal struct {
	cachedPolicyID string
}

// alertTermsDict renders a condition's thresholds as dicts. The shape is fixed
// across every condition type, and none of the five values is worth a resource
// of its own.
//
// New Relic can return a term with no threshold at all (the SDK types it as
// *float64). That term reports a null threshold rather than 0, because 0 is a
// meaningful threshold for some operators and the two must not read alike.
func alertTermsDict(terms []apiAlertTerm) []any {
	out := make([]any, 0, len(terms))
	for _, term := range terms {
		var threshold any
		if term.Threshold != nil {
			threshold = *term.Threshold
		}
		out = append(out, map[string]any{
			"operator":             string(term.Operator),
			"priority":             string(term.Priority),
			"threshold":            threshold,
			"thresholdDuration":    int64(term.ThresholdDuration),
			"thresholdOccurrences": string(term.ThresholdOccurrences),
		})
	}
	return out
}

// alertConditionID builds the cache key of an alert condition from the account
// it was listed under and its ID, so two accounts reporting the same condition
// ID cannot share one cached resource.
func alertConditionID(accountID int, condition apiAlertCondition) string {
	return "nrqlAlertCondition/" + strconv.Itoa(accountID) + "/" + condition.ID
}

// expirationDurationData reports the loss-of-signal window, or a typed null when
// the condition has none, so "never expires" is not read as zero seconds.
func expirationDurationData(condition apiAlertCondition) *llx.RawData {
	if condition.Expiration == nil || condition.Expiration.ExpirationDuration == nil {
		return &llx.RawData{Type: types.Int}
	}
	return llx.IntData(int64(*condition.Expiration.ExpirationDuration))
}

func newNrqlAlertConditionResource(runtime *plugin.Runtime, condition apiAlertCondition) (*mqlNewrelicNrqlAlertCondition, error) {
	// The condition record carries no account ID, and the list is read for the
	// connected account, so that account scopes the cache key the same way the
	// policy key is scoped.
	conn, err := newrelicConn(runtime)
	if err != nil {
		return nil, err
	}

	res, err := CreateResource(runtime, "newrelic.nrqlAlertCondition", map[string]*llx.RawData{
		"__id":                        llx.StringData(alertConditionID(conn.AccountID(), condition)),
		"id":                          llx.StringData(condition.ID),
		"name":                        llx.StringData(condition.Name),
		"description":                 llx.StringData(condition.Description),
		"enabled":                     llx.BoolData(condition.Enabled),
		"type":                        llx.StringData(string(condition.Type)),
		"nrql":                        llx.StringData(condition.Nrql.Query),
		"runbookUrl":                  llx.StringData(condition.RunbookURL),
		"violationTimeLimitSeconds":   llx.IntData(int64(condition.ViolationTimeLimitSeconds)),
		"terms":                       llx.ArrayData(alertTermsDict(condition.Terms), types.Dict),
		"expirationDurationSeconds":   expirationDurationData(condition),
		"openViolationOnExpiration":   llx.BoolData(condition.Expiration != nil && condition.Expiration.OpenViolationOnExpiration),
		"closeViolationsOnExpiration": llx.BoolData(condition.Expiration != nil && condition.Expiration.CloseViolationsOnExpiration),
	})
	if err != nil {
		return nil, err
	}

	mqlCondition := res.(*mqlNewrelicNrqlAlertCondition)
	mqlCondition.cachedPolicyID = condition.PolicyID
	return mqlCondition, nil
}

// initNewrelicNrqlAlertCondition resolves a condition selected by id against the
// account's condition list.
func initNewrelicNrqlAlertCondition(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initFromCache(runtime, args, "newrelic.nrqlAlertCondition", []string{"id"}, cachedAlertConditions,
		func(c apiAlertCondition, _ string) string { return c.ID },
		func(c apiAlertCondition) (plugin.Resource, error) { return newNrqlAlertConditionResource(runtime, c) })
}

func (r *mqlNewrelicNrqlAlertCondition) policy() (*mqlNewrelicAlertPolicy, error) {
	policy, found, err := resolveAlertPolicy(r.MqlRuntime, r.cachedPolicyID)
	if err != nil {
		return nil, err
	}
	if !found {
		r.Policy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return policy, nil
}

// -----------------------------------------------------------------------------
// notification destination
// -----------------------------------------------------------------------------

// mqlNewrelicNotificationDestinationInternal keeps the account the destination
// belongs to.
type mqlNewrelicNotificationDestinationInternal struct {
	cachedAccountID int
}

func newNotificationDestinationResource(runtime *plugin.Runtime, destination apiNotificationDestination) (*mqlNewrelicNotificationDestination, error) {
	scope, err := accountScope(runtime, destination.AccountID)
	if err != nil {
		return nil, err
	}

	res, err := CreateResource(runtime, "newrelic.notificationDestination", map[string]*llx.RawData{
		"__id":              llx.StringData("notificationDestination/" + scope + "/" + destination.ID),
		"id":                llx.StringData(destination.ID),
		"name":              llx.StringData(destination.Name),
		"type":              llx.StringData(destination.Type),
		"active":            llx.BoolData(destination.Active),
		"status":            llx.StringData(destination.Status),
		"authType":          llx.StringData(string(destination.AuthType)),
		"urlHost":           llx.StringData(destination.URL.Host),
		"urlScheme":         llx.StringData(destination.URL.Scheme),
		"userAuthenticated": llx.BoolData(destination.IsUserAuthenticated),
		"createdAt":         llx.TimeDataPtr(destination.CreatedAt.Time()),
		"updatedAt":         llx.TimeDataPtr(destination.UpdatedAt.Time()),
		"lastSentAt":        llx.TimeDataPtr(destination.LastSent.Time()),
	})
	if err != nil {
		return nil, err
	}

	mqlDestination := res.(*mqlNewrelicNotificationDestination)
	mqlDestination.cachedAccountID = destination.AccountID
	return mqlDestination, nil
}

// initNewrelicNotificationDestination resolves a destination selected by id
// against the account's destination list.
func initNewrelicNotificationDestination(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initFromCache(runtime, args, "newrelic.notificationDestination", []string{"id"}, cachedNotificationDestinations,
		func(d apiNotificationDestination, _ string) string { return d.ID },
		func(d apiNotificationDestination) (plugin.Resource, error) {
			return newNotificationDestinationResource(runtime, d)
		})
}

func (r *mqlNewrelicNotificationDestination) account() (*mqlNewrelicAccount, error) {
	account, found, err := resolveAccount(r.MqlRuntime, r.cachedAccountID)
	if err != nil {
		return nil, err
	}
	if !found {
		r.Account.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return account, nil
}

// urlHostScheme parses an absolute URL and returns its host (with the port when
// one is set) and its lower-cased scheme. Anything that does not parse as an
// absolute URL yields two empty strings rather than any part of the raw value.
func urlHostScheme(raw string) (host string, scheme string) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" {
		return "", ""
	}
	return u.Host, strings.ToLower(u.Scheme)
}

// resolveNotificationDestination hands back the destination resource for an ID,
// or null when the destination is not in the account's destination list.
func resolveNotificationDestination(runtime *plugin.Runtime, destinationID string) (*mqlNewrelicNotificationDestination, bool, error) {
	if destinationID == "" {
		return nil, false, nil
	}

	byID, err := notificationDestinationsByID(runtime)
	if err != nil {
		return nil, false, err
	}
	destination, ok := byID[destinationID]
	if !ok {
		return nil, false, nil
	}
	mqlDestination, err := newNotificationDestinationResource(runtime, *destination)
	if err != nil {
		return nil, false, err
	}
	return mqlDestination, true, nil
}

// channels lists the notification channels delivering to this destination,
// from the account channel list that is read once per connection. A
// destination no channel points at receives nothing.
func (r *mqlNewrelicNotificationDestination) channels() ([]any, error) {
	byDestination, err := notificationChannelsByDestinationID(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	channels := byDestination[r.Id.Data]
	res := make([]any, 0, len(channels))
	for _, channel := range channels {
		mqlChannel, err := newNotificationChannelResource(r.MqlRuntime, *channel)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlChannel)
	}
	return res, nil
}

// -----------------------------------------------------------------------------
// notification channel
// -----------------------------------------------------------------------------

// mqlNewrelicNotificationChannelInternal keeps the destination and account the
// channel points at.
type mqlNewrelicNotificationChannelInternal struct {
	cachedDestinationID string
	cachedAccountID     int
}

func newNotificationChannelResource(runtime *plugin.Runtime, channel apiNotificationChannel) (*mqlNewrelicNotificationChannel, error) {
	scope, err := accountScope(runtime, channel.AccountID)
	if err != nil {
		return nil, err
	}

	res, err := CreateResource(runtime, "newrelic.notificationChannel", map[string]*llx.RawData{
		"__id":      llx.StringData("notificationChannel/" + scope + "/" + channel.ID),
		"id":        llx.StringData(channel.ID),
		"name":      llx.StringData(channel.Name),
		"type":      llx.StringData(channel.Type),
		"product":   llx.StringData(channel.Product),
		"active":    llx.BoolData(channel.Active),
		"status":    llx.StringData(channel.Status),
		"createdAt": llx.TimeDataPtr(channel.CreatedAt.Time()),
		"updatedAt": llx.TimeDataPtr(channel.UpdatedAt.Time()),
	})
	if err != nil {
		return nil, err
	}

	mqlChannel := res.(*mqlNewrelicNotificationChannel)
	mqlChannel.cachedDestinationID = channel.DestinationID
	mqlChannel.cachedAccountID = channel.AccountID
	return mqlChannel, nil
}

// initNewrelicNotificationChannel resolves a channel selected by id against the
// account's channel list.
func initNewrelicNotificationChannel(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initFromCache(runtime, args, "newrelic.notificationChannel", []string{"id"}, cachedNotificationChannels,
		func(c apiNotificationChannel, _ string) string { return c.ID },
		func(c apiNotificationChannel) (plugin.Resource, error) {
			return newNotificationChannelResource(runtime, c)
		})
}

func (r *mqlNewrelicNotificationChannel) destination() (*mqlNewrelicNotificationDestination, error) {
	destination, found, err := resolveNotificationDestination(r.MqlRuntime, r.cachedDestinationID)
	if err != nil {
		return nil, err
	}
	if !found {
		r.Destination.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return destination, nil
}

func (r *mqlNewrelicNotificationChannel) account() (*mqlNewrelicAccount, error) {
	account, found, err := resolveAccount(r.MqlRuntime, r.cachedAccountID)
	if err != nil {
		return nil, err
	}
	if !found {
		r.Account.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return account, nil
}
