// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/url"
	"strings"

	"github.com/digitalocean/godo"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/digitalocean/connection"
	"go.mondoo.com/mql/types"
)

// ----- notification channels -----

// splitEmailRecipients splits an email channel's recipient list, which the
// API keeps as one string separated by commas, semicolons, or spaces.
func splitEmailRecipients(to string) []any {
	out := []any{}
	for _, addr := range strings.FieldsFunc(to, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n'
	}) {
		out = append(out, addr)
	}
	return out
}

// webhookScheme returns the lower-cased scheme of a webhook URL, or "" when
// the URL has none. Only the scheme leaves this function: the rest of the URL
// can carry a path or query token that authenticates deliveries.
func webhookScheme(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Scheme)
}

// notificationChannelArgs maps a notification channel to its MQL fields.
// Slack webhook URLs, webhook URLs, headers, and credentials are never
// surfaced; for a webhook only the URL scheme and whether a signature or
// authentication is configured are reported. The API masks the credential
// values on read, so presence of the block is what is reported.
func notificationChannelArgs(c *godo.NotificationChannel) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.insights.notificationChannel", c.ID)
	if err != nil {
		return nil, err
	}
	emailTo := []any{}
	if c.Email != nil {
		emailTo = splitEmailRecipients(c.Email.To)
	}
	slackChannel := ""
	if c.Slack != nil {
		slackChannel = c.Slack.Channel
	}
	scheme := ""
	hasSignature, hasAuth := llx.NilData, llx.NilData
	if c.Webhook != nil {
		scheme = webhookScheme(c.Webhook.URL)
		hasSignature = llx.BoolData(c.Webhook.Signature != nil)
		hasAuth = llx.BoolData(c.Webhook.BasicAuth != nil || c.Webhook.BearerToken != nil)
	}
	ruleCount := llx.NilData
	if c.Usage != nil {
		ruleCount = llx.IntData(int64(c.Usage.RuleCount))
	}
	return map[string]*llx.RawData{
		"__id":                llx.StringData(id),
		"id":                  llx.StringData(c.ID),
		"name":                llx.StringData(c.Name),
		"type":                llx.StringData(c.ChannelType),
		"emailTo":             llx.ArrayData(emailTo, types.String),
		"slackChannel":        llx.StringData(slackChannel),
		"webhookScheme":       llx.StringData(scheme),
		"webhookHasSignature": hasSignature,
		"webhookHasAuth":      hasAuth,
		"ruleCount":           ruleCount,
		"createdAt":           llx.TimeDataPtr(timePtr(c.CreatedAt)),
		"updatedAt":           llx.TimeDataPtr(timePtr(c.UpdatedAt)),
	}, nil
}

func (r *mqlDigitalocean) insightsNotificationChannels() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()
	channels, err := paginate(context.Background(), client.Insights.ListNotificationChannels)
	if err != nil {
		return nil, classifyDoError(err)
	}
	out := make([]any, 0, len(channels))
	for i := range channels {
		args, err := notificationChannelArgs(&channels[i])
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.insights.notificationChannel", args)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDigitaloceanInsightsNotificationChannel) id() (string, error) {
	return resourceID("digitalocean.insights.notificationChannel", r.Id.Data)
}

// insightsChannelByID resolves a notification channel from the account's
// channel listing, read once per scan.
func (r *mqlDigitalocean) insightsChannelByID(id string) (*mqlDigitaloceanInsightsNotificationChannel, error) {
	r.insightsChannelIndexOnce.Do(func() {
		channels := r.GetInsightsNotificationChannels()
		if channels.Error != nil {
			r.insightsChannelIndexErr = channels.Error
			return
		}
		idx := make(map[string]*mqlDigitaloceanInsightsNotificationChannel, len(channels.Data))
		for _, c := range channels.Data {
			mc := c.(*mqlDigitaloceanInsightsNotificationChannel)
			idx[mc.Id.Data] = mc
		}
		r.insightsChannelIndex = idx
	})
	if r.insightsChannelIndexErr != nil {
		return nil, r.insightsChannelIndexErr
	}
	return r.insightsChannelIndex[id], nil
}

// ----- alert rules -----

// listInsightsAlertRules walks every alert rule. The endpoint takes its own
// options type, so the shared page cursor is copied into it.
func listInsightsAlertRules(ctx context.Context, svc godo.InsightsService) ([]godo.AlertRule, error) {
	return paginate(ctx, func(ctx context.Context, opt *godo.ListOptions) ([]godo.AlertRule, *godo.Response, error) {
		return svc.ListAlertRules(ctx, &godo.AlertRuleListOptions{Page: opt.Page, PerPage: opt.PerPage})
	})
}

// alertRuleChannelIDs returns the ids of the channels an alert rule
// notifies, in order and without duplicates.
func alertRuleChannelIDs(rule *godo.AlertRule) []string {
	if rule.Spec.NotificationChannels == nil {
		return nil
	}
	seen := map[string]struct{}{}
	var out []string
	for _, b := range *rule.Spec.NotificationChannels {
		if b.NotificationChannelID == "" {
			continue
		}
		if _, ok := seen[b.NotificationChannelID]; ok {
			continue
		}
		seen[b.NotificationChannelID] = struct{}{}
		out = append(out, b.NotificationChannelID)
	}
	return out
}

func alertRuleArgs(rule *godo.AlertRule) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.insights.alertRule", rule.ID)
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id":            llx.StringData(id),
		"id":              llx.StringData(rule.ID),
		"name":            llx.StringData(rule.Spec.Name),
		"status":          llx.StringData(rule.Status),
		"metric":          llx.StringData(rule.Spec.Query.Metric),
		"reAlertDuration": llx.StringData(rule.Spec.ReAlertDuration),
		"createdAt":       llx.TimeDataPtr(timePtr(rule.CreatedAt)),
		"updatedAt":       llx.TimeDataPtr(timePtr(rule.UpdatedAt)),
	}, nil
}

// mqlDigitaloceanInsightsAlertRuleInternal keeps the ids of the channels the
// rule notifies, which channels() resolves from the channel listing.
type mqlDigitaloceanInsightsAlertRuleInternal struct {
	cacheChannelIDs []string
}

func (r *mqlDigitalocean) insightsAlertRules() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	rules, err := listInsightsAlertRules(context.Background(), conn.Client().Insights)
	if err != nil {
		return nil, classifyDoError(err)
	}
	out := make([]any, 0, len(rules))
	for i := range rules {
		args, err := alertRuleArgs(&rules[i])
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.insights.alertRule", args)
		if err != nil {
			return nil, err
		}
		res.(*mqlDigitaloceanInsightsAlertRule).cacheChannelIDs = alertRuleChannelIDs(&rules[i])
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDigitaloceanInsightsAlertRule) id() (string, error) {
	return resourceID("digitalocean.insights.alertRule", r.Id.Data)
}

// channels resolves the rule's channels. A binding to a channel the listing
// does not hold (deleted since) is skipped rather than reported as a
// channel with no fields.
func (r *mqlDigitaloceanInsightsAlertRule) channels() ([]any, error) {
	out := []any{}
	if len(r.cacheChannelIDs) == 0 {
		return out, nil
	}
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	for _, id := range r.cacheChannelIDs {
		c, err := parent.insightsChannelByID(id)
		if err != nil {
			return nil, err
		}
		if c != nil {
			out = append(out, c)
		}
	}
	return out, nil
}

// insightsAlertRuleByID resolves an alert rule from the account's rule
// listing, read once per scan.
func (r *mqlDigitalocean) insightsAlertRuleByID(id string) (*mqlDigitaloceanInsightsAlertRule, error) {
	r.insightsAlertRuleIndexOnce.Do(func() {
		rules := r.GetInsightsAlertRules()
		if rules.Error != nil {
			r.insightsAlertRuleIndexErr = rules.Error
			return
		}
		idx := make(map[string]*mqlDigitaloceanInsightsAlertRule, len(rules.Data))
		for _, rule := range rules.Data {
			mr := rule.(*mqlDigitaloceanInsightsAlertRule)
			idx[mr.Id.Data] = mr
		}
		r.insightsAlertRuleIndex = idx
	})
	if r.insightsAlertRuleIndexErr != nil {
		return nil, r.insightsAlertRuleIndexErr
	}
	return r.insightsAlertRuleIndex[id], nil
}

// ----- URN references -----

// urnDropletRef resolves the droplet a "do:droplet:<id>" URN names, or null
// for a URN of another kind or a droplet the listing does not hold.
func urnDropletRef(runtime *plugin.Runtime, urn string, target *plugin.TValue[*mqlDigitaloceanDroplet]) (*mqlDigitaloceanDroplet, error) {
	kind, _ := urnTarget(urn)
	id, ok := parseDropletID(urn)
	if kind != "droplet" || !ok {
		target.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return dropletRef(runtime, id, target)
}

// urnDatabaseRef resolves the managed database a "do:dbaas:<uuid>" URN
// names, or null for a URN of another kind or a cluster no longer listed.
func urnDatabaseRef(runtime *plugin.Runtime, urn string, target *plugin.TValue[*mqlDigitaloceanDatabase]) (*mqlDigitaloceanDatabase, error) {
	kind, id := urnTarget(urn)
	if kind != "dbaas" {
		id = ""
	}
	return databaseClusterRef(runtime, id, target)
}

// urnKubernetesClusterRef resolves the cluster a "do:kubernetes:<uuid>" URN
// names, or null for a URN of another kind or a cluster no longer listed.
func urnKubernetesClusterRef(runtime *plugin.Runtime, urn string, target *plugin.TValue[*mqlDigitaloceanKubernetesCluster]) (*mqlDigitaloceanKubernetesCluster, error) {
	kind, id := urnTarget(urn)
	if kind != "kubernetes" || id == "" {
		target.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	parent, err := parentDigitalocean(runtime)
	if err != nil {
		return nil, err
	}
	c, err := parent.kubernetesClusterByID(id)
	if err != nil {
		return nil, err
	}
	if c == nil {
		target.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return c, nil
}

// ----- telemetry enablement -----

// insightsResourceTotal returns the total a resources page reports, or -1
// when the response carries no pagination block.
func insightsResourceTotal(p *godo.InsightsResourcesPagination) int {
	if p == nil {
		return -1
	}
	return p.Total
}

// listInsightsResources walks every resource with recorded signal
// enablement. The endpoint reports its size in the body and sets no links.
func listInsightsResources(ctx context.Context, svc godo.InsightsService) ([]godo.InsightsResource, error) {
	return paginateOffset(ctx, listPerPage,
		func(res godo.InsightsResource) string { return res.ResourceURN },
		func(ctx context.Context, page int) ([]godo.InsightsResource, int, error) {
			list, _, err := svc.ListResources(ctx, &godo.InsightsResourceListOptions{Page: page, PerPage: listPerPage})
			if err != nil {
				return nil, 0, err
			}
			if list == nil {
				return nil, -1, nil
			}
			return list.Resources, insightsResourceTotal(list.Pagination), nil
		})
}

// signalState returns a signal's enablement and the time it last changed,
// both null when no enablement was ever recorded for the signal.
func signalState(s *godo.InsightsResourceSignalState) (enabled, changedAt *llx.RawData) {
	if s == nil {
		return llx.NilData, llx.NilData
	}
	t := s.EffectiveAt
	return llx.BoolData(s.Enabled), llx.TimeDataPtr(optionalTime(&t))
}

func insightsResourceArgs(res *godo.InsightsResource) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.insights.resource", res.ResourceURN)
	if err != nil {
		return nil, err
	}
	metrics, metricsAt := signalState(res.Metrics)
	logs, logsAt := signalState(res.Logs)
	traces, tracesAt := signalState(res.Traces)
	return map[string]*llx.RawData{
		"__id":             llx.StringData(id),
		"resourceUrn":      llx.StringData(res.ResourceURN),
		"productType":      llx.StringData(res.ProductType),
		"region":           llx.StringData(res.Region),
		"metricsEnabled":   metrics,
		"metricsChangedAt": metricsAt,
		"logsEnabled":      logs,
		"logsChangedAt":    logsAt,
		"tracesEnabled":    traces,
		"tracesChangedAt":  tracesAt,
	}, nil
}

func (r *mqlDigitalocean) insightsResources() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	resources, err := listInsightsResources(context.Background(), conn.Client().Insights)
	if err != nil {
		return nil, classifyDoError(err)
	}
	out := make([]any, 0, len(resources))
	for i := range resources {
		args, err := insightsResourceArgs(&resources[i])
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.insights.resource", args)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDigitaloceanInsightsResource) id() (string, error) {
	return resourceID("digitalocean.insights.resource", r.ResourceUrn.Data)
}

func (r *mqlDigitaloceanInsightsResource) droplet() (*mqlDigitaloceanDroplet, error) {
	return urnDropletRef(r.MqlRuntime, r.ResourceUrn.Data, &r.Droplet)
}

func (r *mqlDigitaloceanInsightsResource) database() (*mqlDigitaloceanDatabase, error) {
	return urnDatabaseRef(r.MqlRuntime, r.ResourceUrn.Data, &r.Database)
}

func (r *mqlDigitaloceanInsightsResource) kubernetesCluster() (*mqlDigitaloceanKubernetesCluster, error) {
	return urnKubernetesClusterRef(r.MqlRuntime, r.ResourceUrn.Data, &r.KubernetesCluster)
}

// ----- alert instances -----

// listInsightsAlertInstances walks every alert instance. The listing is
// append-only and ordered newest first, so a firing between two page reads
// shifts an instance onto the next page as well; repeats are dropped so each
// instance is reported once.
func listInsightsAlertInstances(ctx context.Context, svc godo.InsightsService) ([]godo.AlertInstance, error) {
	all, err := paginate(ctx, func(ctx context.Context, opt *godo.ListOptions) ([]godo.AlertInstance, *godo.Response, error) {
		return svc.ListAlertInstances(ctx, &godo.AlertInstanceListOptions{Page: opt.Page, PerPage: opt.PerPage})
	})
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(all))
	out := make([]godo.AlertInstance, 0, len(all))
	for _, a := range all {
		if _, ok := seen[a.ID]; ok {
			continue
		}
		seen[a.ID] = struct{}{}
		out = append(out, a)
	}
	return out, nil
}

func alertInstanceArgs(a *godo.AlertInstance) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.insights.alertInstance", a.ID)
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id":            llx.StringData(id),
		"id":              llx.StringData(a.ID),
		"severity":        llx.StringData(a.Severity),
		"status":          llx.StringData(a.Status),
		"resourceUrn":     llx.StringData(a.ResourceURN),
		"value":           llx.FloatData(a.Value),
		"triggeredAt":     llx.TimeDataPtr(timePtr(a.TriggeredAt)),
		"lastTriggeredAt": llx.TimeDataPtr(timePtr(a.LastTriggeredAt)),
		"resolvedAt":      llx.TimeDataPtr(optionalTime(a.ResolvedAt)),
		"lastNotifiedAt":  llx.TimeDataPtr(optionalTime(a.LastNotifiedAt)),
	}, nil
}

// mqlDigitaloceanInsightsAlertInstanceInternal keeps the id of the rule that
// fired, which rule() resolves from the rule listing.
type mqlDigitaloceanInsightsAlertInstanceInternal struct {
	cacheRuleID string
}

func (r *mqlDigitalocean) insightsAlertInstances() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	instances, err := listInsightsAlertInstances(context.Background(), conn.Client().Insights)
	if err != nil {
		return nil, classifyDoError(err)
	}
	out := make([]any, 0, len(instances))
	for i := range instances {
		args, err := alertInstanceArgs(&instances[i])
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.insights.alertInstance", args)
		if err != nil {
			return nil, err
		}
		res.(*mqlDigitaloceanInsightsAlertInstance).cacheRuleID = instances[i].RuleID
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDigitaloceanInsightsAlertInstance) id() (string, error) {
	return resourceID("digitalocean.insights.alertInstance", r.Id.Data)
}

// rule resolves the rule that fired. A rule the listing does not hold
// (deleted since) reads as null rather than as a rule with no fields.
func (r *mqlDigitaloceanInsightsAlertInstance) rule() (*mqlDigitaloceanInsightsAlertRule, error) {
	if r.cacheRuleID == "" {
		r.Rule.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	rule, err := parent.insightsAlertRuleByID(r.cacheRuleID)
	if err != nil {
		return nil, err
	}
	if rule == nil {
		r.Rule.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return rule, nil
}

func (r *mqlDigitaloceanInsightsAlertInstance) droplet() (*mqlDigitaloceanDroplet, error) {
	return urnDropletRef(r.MqlRuntime, r.ResourceUrn.Data, &r.Droplet)
}

func (r *mqlDigitaloceanInsightsAlertInstance) database() (*mqlDigitaloceanDatabase, error) {
	return urnDatabaseRef(r.MqlRuntime, r.ResourceUrn.Data, &r.Database)
}

func (r *mqlDigitaloceanInsightsAlertInstance) kubernetesCluster() (*mqlDigitaloceanKubernetesCluster, error) {
	return urnKubernetesClusterRef(r.MqlRuntime, r.ResourceUrn.Data, &r.KubernetesCluster)
}
