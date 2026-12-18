// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1
package resources

import (
	"context"
	"encoding/json"

	cloudflare "github.com/cloudflare/cloudflare-go/v7"
	"github.com/cloudflare/cloudflare-go/v7/firewall"
	"github.com/cloudflare/cloudflare-go/v7/page_rules"
	"github.com/cloudflare/cloudflare-go/v7/rulesets"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/cloudflare/connection"
	"go.mondoo.com/mql/types"
)

func (c *mqlCloudflareZoneRuleset) id() (string, error) {
	if c.Id.Error != nil {
		return "", c.Id.Error
	}
	return c.Id.Data, nil
}

func (c *mqlCloudflareZone) rulesets() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	var result []any
	iter := conn.Cf.Rulesets.ListAutoPaging(context.TODO(), rulesets.RulesetListParams{
		ZoneID: cloudflare.F(c.Id.Data),
	})
	for iter.Next() {
		rec := iter.Current()

		res, err := NewResource(c.MqlRuntime, "cloudflare.zone.ruleset", map[string]*llx.RawData{
			"id":          llx.StringData(rec.ID),
			"name":        llx.StringData(rec.Name),
			"description": llx.StringData(rec.Description),
			"kind":        llx.StringData(string(rec.Kind)),
			"phase":       llx.StringData(string(rec.Phase)),
			"version":     llx.StringData(rec.Version),
			"updatedAt":   timeOrNil(rec.LastUpdated),
		})
		if err != nil {
			return nil, err
		}

		result = append(result, res)
	}
	if err := iter.Err(); err != nil {
		return nil, err
	}

	return result, nil
}

func (c *mqlCloudflareZonePageRule) id() (string, error) {
	if c.Id.Error != nil {
		return "", c.Id.Error
	}
	return c.Id.Data, nil
}

func (c *mqlCloudflareZone) pageRules() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	records, err := conn.Cf.PageRules.List(context.TODO(), page_rules.PageRuleListParams{
		ZoneID: cloudflare.F(c.Id.Data),
	})
	if err != nil {
		return nil, err
	}

	var result []any
	for i := range *records {
		rec := (*records)[i]

		res, err := NewResource(c.MqlRuntime, "cloudflare.zone.pageRule", map[string]*llx.RawData{
			"id":        llx.StringData(rec.ID),
			"status":    llx.StringData(string(rec.Status)),
			"priority":  llx.IntData(rec.Priority),
			"targets":   llx.ArrayData(pageRuleTargets(rec.Targets), types.String),
			"actions":   llx.ArrayData(pageRuleActions(rec.Actions), types.Dict),
			"createdAt": llx.TimeData(rec.CreatedOn),
			"updatedAt": llx.TimeData(rec.ModifiedOn),
		})
		if err != nil {
			return nil, err
		}

		result = append(result, res)
	}

	return result, nil
}

// pageRuleTargets returns the URL patterns a page rule matches.
func pageRuleTargets(targets []page_rules.Target) []any {
	res := make([]any, 0, len(targets))
	for _, t := range targets {
		res = append(res, t.Constraint.Value)
	}
	return res
}

// pageRuleActions returns each page rule action as a dict with its id and
// value. The value's shape depends on the action (a string, a number, or an
// object such as a forwarding URL), so it is decoded from the raw JSON rather
// than from the SDK's per-action union types.
func pageRuleActions(actions []page_rules.PageRuleAction) []any {
	res := make([]any, 0, len(actions))
	for _, a := range actions {
		res = append(res, map[string]any{
			"id":    string(a.ID),
			"value": pageRuleActionValue(a),
		})
	}
	return res
}

func pageRuleActionValue(a page_rules.PageRuleAction) any {
	raw := a.JSON.Value.Raw()
	if raw == "" {
		b, err := json.Marshal(a.Value)
		if err != nil {
			return nil
		}
		raw = string(b)
	}
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return nil
	}
	return v
}

// payloadLoggingKey reads the public key WAF payload logging encrypts with, at
// zone or account scope. ok is false when no key is configured or the key
// cannot be read in a way that reads as null.
func payloadLoggingKey(conn *connection.CloudflareConnection, params firewall.PayloadLoggingGetParams) (key string, ok bool, err error) {
	resp, err := conn.Cf.Firewall.PayloadLogging.Get(context.TODO(), params)
	if err != nil {
		null, err := planGatedErr(err)
		if null {
			return "", false, nil
		}
		return "", false, err
	}
	if resp == nil || resp.PublicKey == "" {
		return "", false, nil
	}
	return resp.PublicKey, true, nil
}

func (c *mqlCloudflareZone) payloadLoggingPublicKey() (string, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)
	key, ok, err := payloadLoggingKey(conn, firewall.PayloadLoggingGetParams{ZoneID: cloudflare.F(c.Id.Data)})
	if err != nil {
		return "", err
	}
	if !ok {
		c.PayloadLoggingPublicKey.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return key, nil
}

func (c *mqlCloudflareAccount) payloadLoggingPublicKey() (string, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)
	key, ok, err := payloadLoggingKey(conn, firewall.PayloadLoggingGetParams{AccountID: cloudflare.F(c.Id.Data)})
	if err != nil {
		return "", err
	}
	if !ok {
		c.PayloadLoggingPublicKey.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return key, nil
}
