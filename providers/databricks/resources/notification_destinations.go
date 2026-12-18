// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"sync"

	"github.com/databricks/databricks-sdk-go/service/settings"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Notification destinations. The list returns only the id, name and type; the
// configuration comes from a Get per destination, which the API answers with a
// configuration only for workspace admins. Credentials are input-only in the
// API and are never mapped: each is reported by its *_set flag.

type mqlDatabricksNotificationDestinationInternal struct {
	detailOnce sync.Once
	detail     *settings.Config
	detailErr  error
}

func (r *mqlDatabricks) notificationDestinations() ([]any, error) {
	ws, err := workspaceClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	list, err := ws.NotificationDestinations.ListAll(context.Background(), settings.ListNotificationDestinationsRequest{})
	if err != nil {
		return nil, classifyDatabricksError(err)
	}

	out := make([]any, 0, len(list))
	for i := range list {
		d := list[i]
		res, err := CreateResource(r.MqlRuntime, "databricks.notificationDestination", map[string]*llx.RawData{
			"__id":            llx.StringData("databricks.notificationDestination/" + d.Id),
			"id":              llx.StringData(d.Id),
			"displayName":     llx.StringData(d.DisplayName),
			"destinationType": llx.StringData(string(d.DestinationType)),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// configDetail reads the destination's configuration once. A response without a
// configuration (the caller is not a workspace admin) leaves it nil.
func (r *mqlDatabricksNotificationDestination) configDetail() (*settings.Config, error) {
	r.detailOnce.Do(func() {
		ws, err := workspaceClient(r.MqlRuntime)
		if err != nil {
			r.detailErr = err
			return
		}
		d, err := ws.NotificationDestinations.GetById(context.Background(), r.Id.Data)
		if err != nil {
			r.detailErr = classifyDatabricksError(err)
			return
		}
		if d != nil {
			r.detail = d.Config
		}
	})
	return r.detail, r.detailErr
}

func (r *mqlDatabricksNotificationDestination) emailAddresses() ([]any, error) {
	cfg, err := r.configDetail()
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		r.EmailAddresses.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if cfg.Email == nil {
		return []any{}, nil
	}
	return strSlice(cfg.Email.Addresses), nil
}

func (r *mqlDatabricksNotificationDestination) config() (map[string]any, error) {
	cfg, err := r.configDetail()
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		r.Config.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return notificationConfigDict(cfg), nil
}

// notificationConfigDict maps the one configuration block a destination
// carries to a dict of its non-secret values. Input-only values (URLs,
// tokens, keys, passwords, and the identifiers sent with them) are left out;
// only the API's flags saying whether each is set are kept.
func notificationConfigDict(cfg *settings.Config) map[string]any {
	switch {
	case cfg.Email != nil:
		return map[string]any{"addresses": strSlice(cfg.Email.Addresses)}
	case cfg.Slack != nil:
		c := cfg.Slack
		return map[string]any{
			"urlSet":        c.UrlSet,
			"channelIdSet":  c.ChannelIdSet,
			"oauthTokenSet": c.OauthTokenSet,
		}
	case cfg.MicrosoftTeams != nil:
		c := cfg.MicrosoftTeams
		return map[string]any{
			"urlSet":        c.UrlSet,
			"appIdSet":      c.AppIdSet,
			"authSecretSet": c.AuthSecretSet,
			"channelUrlSet": c.ChannelUrlSet,
			"tenantIdSet":   c.TenantIdSet,
		}
	case cfg.Pagerduty != nil:
		return map[string]any{"integrationKeySet": cfg.Pagerduty.IntegrationKeySet}
	case cfg.GenericWebhook != nil:
		c := cfg.GenericWebhook
		return map[string]any{
			"urlSet":      c.UrlSet,
			"usernameSet": c.UsernameSet,
			"passwordSet": c.PasswordSet,
		}
	case cfg.EventBridge != nil:
		return map[string]any{
			"eventBusArn": cfg.EventBridge.EventBusArn,
			"roleArn":     cfg.EventBridge.RoleArn,
		}
	case cfg.Asana != nil:
		c := cfg.Asana
		out := map[string]any{"personalAccessTokenSet": c.PersonalAccessTokenSet}
		if c.RuleTrigger != nil {
			out["ruleTriggerGid"] = c.RuleTrigger.RuleTriggerGid
			out["anchorTaskGid"] = c.RuleTrigger.AnchorTaskGid
		}
		if c.TaskCreation != nil {
			out["projectGid"] = c.TaskCreation.ProjectGid
		}
		return out
	case cfg.ServiceNow != nil:
		c := cfg.ServiceNow
		return map[string]any{
			"urlSet":               c.UrlSet,
			"oauthTokenUrlSet":     c.OauthTokenUrlSet,
			"oauthClientIdSet":     c.OauthClientIdSet,
			"oauthClientSecretSet": c.OauthClientSecretSet,
			"tableScope":           string(c.TableScope),
		}
	case cfg.DatabricksAppSlack != nil:
		c := cfg.DatabricksAppSlack
		return map[string]any{
			"channelIdSet": c.ChannelIdSet,
			"teamIdSet":    c.TeamIdSet,
		}
	case cfg.DatabricksAppTeams != nil:
		c := cfg.DatabricksAppTeams
		return map[string]any{
			"channelIdSet": c.ChannelIdSet,
			"teamIdSet":    c.TeamIdSet,
			"tenantIdSet":  c.TenantIdSet,
		}
	}
	return map[string]any{}
}
