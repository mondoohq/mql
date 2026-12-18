// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"strings"

	ldapi "github.com/launchdarkly/api-client-go/v27"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// --- webhooks ---

// newWebhook creates a webhook resource. Only the host and the scheme of its
// URL are kept, since the path or the query may carry a credential of the
// receiver, and only whether it has a signing secret.
func newWebhook(runtime *plugin.Runtime, w *ldapi.Webhook) (*mqlLaunchdarklyWebhook, error) {
	host, scheme := urlParts(w.Url)
	res, err := CreateResource(runtime, "launchdarkly.webhook", map[string]*llx.RawData{
		"__id":       llx.StringData("launchdarkly.webhook/" + w.Id),
		"id":         llx.StringData(w.Id),
		"name":       llx.StringDataPtr(w.Name),
		"urlHost":    llx.StringData(host),
		"urlScheme":  llx.StringData(scheme),
		"active":     llx.BoolData(w.On),
		"signed":     llx.BoolData(webhookSigned(w.Secret)),
		"tags":       llx.ArrayData(strSlice(w.Tags), types.String),
		"statements": llx.ArrayData(statements(w.Statements), types.Dict),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlLaunchdarklyWebhook), nil
}

// webhookSigned reports whether a webhook has a signing secret.
func webhookSigned(secret *string) bool {
	return secret != nil && strings.TrimSpace(*secret) != ""
}

// webhookByID returns the webhook with the given ID, or nil when the account
// does not list one.
func webhookByID(runtime *plugin.Runtime, id string) (*mqlLaunchdarklyWebhook, error) {
	return lookup(runtime, id, "webhooksByID", (*mqlLaunchdarkly).GetWebhooks,
		func(w *mqlLaunchdarklyWebhook) []string { return []string{w.Id.Data} })
}

// initLaunchdarklyWebhook resolves a webhook by ID through the account's
// webhook listing.
func initLaunchdarklyWebhook(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	id := stringArg(args, "id")
	if id == "" {
		return nil, nil, errors.New("launchdarkly.webhook requires an id")
	}
	w, err := webhookByID(runtime, id)
	if err != nil {
		return nil, nil, err
	}
	if w == nil {
		return nil, nil, notFound("launchdarkly.webhook", "id", id)
	}
	return nil, w, nil
}

// --- Relay Proxy configurations ---

type mqlLaunchdarklyRelayProxyConfigurationInternal struct {
	cacheCreatorId string
}

// newRelayProxyConfiguration creates a Relay Proxy configuration resource.
// Neither its full key nor its display key is read.
func newRelayProxyConfiguration(runtime *plugin.Runtime, c *ldapi.RelayAutoConfigRep) (*mqlLaunchdarklyRelayProxyConfiguration, error) {
	res, err := CreateResource(runtime, "launchdarkly.relayProxyConfiguration", map[string]*llx.RawData{
		"__id":      llx.StringData("launchdarkly.relayProxyConfiguration/" + c.Id),
		"id":        llx.StringData(c.Id),
		"name":      llx.StringData(c.Name),
		"policy":    llx.ArrayData(statements(c.Policy), types.Dict),
		"createdAt": llx.TimeDataPtr(msTime(c.CreationDate)),
		"updatedAt": llx.TimeDataPtr(msTime(c.LastModified)),
	})
	if err != nil {
		return nil, err
	}
	cfg := res.(*mqlLaunchdarklyRelayProxyConfiguration)
	if c.Creator != nil {
		cfg.cacheCreatorId = c.Creator.Id
	}
	return cfg, nil
}

func (r *mqlLaunchdarklyRelayProxyConfiguration) createdBy() (*mqlLaunchdarklyMember, error) {
	m, err := memberByID(r.MqlRuntime, r.cacheCreatorId)
	if err != nil {
		return nil, err
	}
	if m == nil {
		r.CreatedBy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return m, nil
}

// relayProxyConfigurationByID returns the Relay Proxy configuration with the
// given ID, or nil when the account does not list one.
func relayProxyConfigurationByID(runtime *plugin.Runtime, id string) (*mqlLaunchdarklyRelayProxyConfiguration, error) {
	return lookup(runtime, id, "relayProxyConfigurationsByID", (*mqlLaunchdarkly).GetRelayProxyConfigurations,
		func(c *mqlLaunchdarklyRelayProxyConfiguration) []string { return []string{c.Id.Data} })
}

// initLaunchdarklyRelayProxyConfiguration resolves a Relay Proxy
// configuration by ID through the account's configuration listing.
func initLaunchdarklyRelayProxyConfiguration(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	id := stringArg(args, "id")
	if id == "" {
		return nil, nil, errors.New("launchdarkly.relayProxyConfiguration requires an id")
	}
	c, err := relayProxyConfigurationByID(runtime, id)
	if err != nil {
		return nil, nil, err
	}
	if c == nil {
		return nil, nil, notFound("launchdarkly.relayProxyConfiguration", "id", id)
	}
	return nil, c, nil
}

// --- audit log ---

type mqlLaunchdarklyAuditLogEntryInternal struct {
	cacheMemberId string
	cacheTokenId  string
}

func newAuditLogEntry(runtime *plugin.Runtime, e *ldapi.AuditLogEntryListingRep) (*mqlLaunchdarklyAuditLogEntry, error) {
	res, err := CreateResource(runtime, "launchdarkly.auditLogEntry", map[string]*llx.RawData{
		"__id":             llx.StringData("launchdarkly.auditLogEntry/" + e.Id),
		"id":               llx.StringData(e.Id),
		"createdAt":        llx.TimeDataPtr(msTime(e.Date)),
		"kind":             llx.StringData(e.Kind),
		"name":             llx.StringData(e.Name),
		"shortDescription": llx.StringData(e.ShortDescription),
		"comment":          llx.StringDataPtr(e.Comment),
		"actorEmail":       llx.StringDataPtr(auditLogActorEmail(e)),
	})
	if err != nil {
		return nil, err
	}
	entry := res.(*mqlLaunchdarklyAuditLogEntry)
	if e.Member != nil && e.Member.Id != nil {
		entry.cacheMemberId = *e.Member.Id
	}
	if e.Token != nil && e.Token.Id != nil {
		entry.cacheTokenId = *e.Token.Id
	}
	return entry, nil
}

// auditLogActorEmail returns the email address of the member who made an
// audit log change, nil when the entry names no member.
func auditLogActorEmail(e *ldapi.AuditLogEntryListingRep) *string {
	if e.Member == nil {
		return nil
	}
	return e.Member.Email
}

func (r *mqlLaunchdarklyAuditLogEntry) actor() (*mqlLaunchdarklyMember, error) {
	m, err := memberByID(r.MqlRuntime, r.cacheMemberId)
	if err != nil {
		return nil, err
	}
	if m == nil {
		r.Actor.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return m, nil
}

func (r *mqlLaunchdarklyAuditLogEntry) accessToken() (*mqlLaunchdarklyAccessToken, error) {
	t, err := accessTokenByID(r.MqlRuntime, r.cacheTokenId)
	if err != nil {
		return nil, err
	}
	if t == nil {
		r.AccessToken.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return t, nil
}
