// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/pagerduty/connection"
)

// serviceRecord is a service as GET /services?include[]=integrations returns
// it. The settings blocks are kept raw and exposed as dicts.
type serviceRecord struct {
	ID                               string              `json:"id"`
	Name                             string              `json:"name"`
	Description                      *string             `json:"description"`
	Status                           string              `json:"status"`
	HTMLURL                          string              `json:"html_url"`
	CreatedAt                        *string             `json:"created_at"`
	LastIncidentTimestamp            *string             `json:"last_incident_timestamp"`
	AutoResolveTimeout               *int64              `json:"auto_resolve_timeout"`
	AcknowledgementTimeout           *int64              `json:"acknowledgement_timeout"`
	AlertCreation                    *string             `json:"alert_creation"`
	AlertGroupingParameters          json.RawMessage     `json:"alert_grouping_parameters"`
	AutoPauseNotificationsParameters *autoPauseRecord    `json:"auto_pause_notifications_parameters"`
	IncidentUrgencyRule              json.RawMessage     `json:"incident_urgency_rule"`
	SupportHours                     json.RawMessage     `json:"support_hours"`
	EscalationPolicy                 *ref                `json:"escalation_policy"`
	Teams                            []ref               `json:"teams"`
	Integrations                     []integrationRecord `json:"integrations"`
}

type autoPauseRecord struct {
	Enabled *bool  `json:"enabled"`
	Timeout *int64 `json:"timeout"`
}

// integrationRecord is a service integration. It deliberately has no field
// for integration_key or integration_email: both route events to the service
// and are never decoded.
type integrationRecord struct {
	ID                    string  `json:"id"`
	Type                  string  `json:"type"`
	Name                  *string `json:"name"`
	Summary               string  `json:"summary"`
	HTMLURL               string  `json:"html_url"`
	CreatedAt             *string `json:"created_at"`
	Vendor                *ref    `json:"vendor"`
	EmailFilterMode       *string `json:"email_filter_mode"`
	EmailIncidentCreation *string `json:"email_incident_creation"`
	Service               *ref    `json:"service"`
}

type mqlPagerdutyServiceInternal struct {
	policyID           string
	teamIDs            []string
	integrationRecords []integrationRecord
}

type mqlPagerdutyServiceIntegrationInternal struct {
	serviceID string
}

// rawDict decodes a raw JSON object into a dict. null and absent are null.
func rawDict(raw json.RawMessage) (*llx.RawData, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return llx.NilData, nil
	}
	var v map[string]any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return llx.DictData(v), nil
}

func newService(runtime *plugin.Runtime, rec serviceRecord) (*mqlPagerdutyService, error) {
	grouping, err := rawDict(rec.AlertGroupingParameters)
	if err != nil {
		return nil, err
	}
	urgency, err := rawDict(rec.IncidentUrgencyRule)
	if err != nil {
		return nil, err
	}
	support, err := rawDict(rec.SupportHours)
	if err != nil {
		return nil, err
	}
	pauseEnabled, pauseTimeout := llx.NilData, llx.NilData
	if p := rec.AutoPauseNotificationsParameters; p != nil {
		pauseEnabled = llx.BoolDataPtr(p.Enabled)
		pauseTimeout = llx.IntDataPtr(p.Timeout)
	}
	res, err := CreateResource(runtime, "pagerduty.service", map[string]*llx.RawData{
		"__id":                                 llx.StringData(rec.ID),
		"id":                                   llx.StringData(rec.ID),
		"name":                                 llx.StringData(rec.Name),
		"description":                          llx.StringDataPtr(rec.Description),
		"status":                               llx.StringData(rec.Status),
		"htmlUrl":                              llx.StringData(rec.HTMLURL),
		"createdAt":                            llx.TimeDataPtr(parseTime(rec.CreatedAt)),
		"lastIncidentAt":                       llx.TimeDataPtr(parseTime(rec.LastIncidentTimestamp)),
		"autoResolveTimeoutSeconds":            llx.IntDataPtr(rec.AutoResolveTimeout),
		"acknowledgementTimeoutSeconds":        llx.IntDataPtr(rec.AcknowledgementTimeout),
		"alertCreation":                        llx.StringDataPtr(rec.AlertCreation),
		"alertGroupingParameters":              grouping,
		"autoPauseNotificationsEnabled":        pauseEnabled,
		"autoPauseNotificationsTimeoutSeconds": pauseTimeout,
		"incidentUrgencyRule":                  urgency,
		"supportHours":                         support,
	})
	if err != nil {
		return nil, err
	}
	s := res.(*mqlPagerdutyService)
	s.policyID = refID(rec.EscalationPolicy)
	s.teamIDs = refIDs(rec.Teams)
	s.integrationRecords = rec.Integrations
	return s, nil
}

func (r *mqlPagerduty) services() ([]any, error) {
	q := url.Values{"include[]": {"integrations"}}
	recs, err := connection.ListAll[serviceRecord](context.Background(), client(r.MqlRuntime), "/services", "services", q)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		s, err := newService(r.MqlRuntime, rec)
		if err != nil {
			return nil, err
		}
		res = append(res, s)
	}
	return res, nil
}

func (s *mqlPagerdutyService) escalationPolicy() (*mqlPagerdutyEscalationPolicy, error) {
	p, ok, err := singleRef[*mqlPagerdutyEscalationPolicy](s.MqlRuntime, s.policyID, policiesByID)
	if err != nil {
		return nil, err
	}
	if !ok {
		s.EscalationPolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return p, nil
}

func (s *mqlPagerdutyService) teams() ([]any, error) {
	return teamsByID(s.MqlRuntime, s.teamIDs)
}

func (s *mqlPagerdutyService) integrations() ([]any, error) {
	res := make([]any, 0, len(s.integrationRecords))
	for _, rec := range s.integrationRecords {
		name := rec.Name
		if name == nil && rec.Summary != "" {
			name = &rec.Summary
		}
		var vendorName *string
		if rec.Vendor != nil && rec.Vendor.Summary != "" {
			vendorName = &rec.Vendor.Summary
		}
		created, err := CreateResource(s.MqlRuntime, "pagerduty.service.integration", map[string]*llx.RawData{
			"__id":                  llx.StringData(rec.ID),
			"id":                    llx.StringData(rec.ID),
			"name":                  llx.StringDataPtr(name),
			"type":                  llx.StringData(strings.TrimSuffix(rec.Type, "_reference")),
			"vendorName":            llx.StringDataPtr(vendorName),
			"htmlUrl":               llx.StringData(rec.HTMLURL),
			"createdAt":             llx.TimeDataPtr(parseTime(rec.CreatedAt)),
			"emailFilterMode":       llx.StringDataPtr(rec.EmailFilterMode),
			"emailIncidentCreation": llx.StringDataPtr(rec.EmailIncidentCreation),
		})
		if err != nil {
			return nil, err
		}
		i := created.(*mqlPagerdutyServiceIntegration)
		i.serviceID = s.Id.Data
		res = append(res, i)
	}
	return res, nil
}

func (i *mqlPagerdutyServiceIntegration) service() (*mqlPagerdutyService, error) {
	s, ok, err := singleRef[*mqlPagerdutyService](i.MqlRuntime, i.serviceID, servicesByID)
	if err != nil {
		return nil, err
	}
	if !ok {
		i.Service.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return s, nil
}
