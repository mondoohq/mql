// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"net/url"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/digicert/connection"
	"go.mondoo.com/mql/types"
)

type validationRecord struct {
	Type           string    `json:"type"`
	Name           string    `json:"name"`
	Status         string    `json:"status"`
	ValidatedUntil timestamp `json:"validated_until"`
}

type domainRecord struct {
	ID                  int64              `json:"id"`
	IsActive            bool               `json:"is_active"`
	Name                string             `json:"name"`
	BaseDomain          string             `json:"base_domain"`
	DateCreated         timestamp          `json:"date_created"`
	DCVApprovalDatetime timestamp          `json:"dcv_approval_datetime"`
	Organization        idRef              `json:"organization"`
	Validations         []validationRecord `json:"validations"`
	DCVMethod           string             `json:"dcv_method"`
	DCVApprovalMethod   string             `json:"dcv_approval_method"`
	DCVExpiration       struct {
		EV timestamp `json:"ev"`
		OV timestamp `json:"ov"`
	} `json:"dcv_expiration"`
}

func (d domainRecord) validationDicts() []any {
	out := make([]any, 0, len(d.Validations))
	for _, v := range d.Validations {
		entry := map[string]any{
			"type":           v.Type,
			"name":           v.Name,
			"status":         v.Status,
			"validatedUntil": nil,
		}
		if t := v.ValidatedUntil.Time(); t != nil {
			entry["validatedUntil"] = t.UTC().Format(time.RFC3339)
		}
		out = append(out, entry)
	}
	return out
}

type mqlDigicertDomainInternal struct {
	cacheOrganizationID int64
}

func (r *mqlDigicert) domains() ([]any, error) {
	// Without this parameter the reuse dates are plain days in US Mountain
	// Time; with it they are UTC timestamps.
	query := url.Values{"include_dcv_expiration_time": {"true"}}
	recs, err := connection.GetPaged[domainRecord](context.Background(), conn(r.MqlRuntime), "/domain", query, "domains")
	if err != nil {
		return nil, connection.Classify(err)
	}
	out := make([]any, 0, len(recs))
	for _, rec := range recs {
		res, err := CreateResource(r.MqlRuntime, "digicert.domain", map[string]*llx.RawData{
			"id":                llx.IntData(rec.ID),
			"name":              llx.StringData(rec.Name),
			"baseDomain":        llx.StringData(rec.BaseDomain),
			"active":            llx.BoolData(rec.IsActive),
			"dcvMethod":         llx.StringData(rec.DCVMethod),
			"dcvApprovalMethod": llx.StringData(rec.DCVApprovalMethod),
			"dcvApprovedAt":     llx.TimeDataPtr(rec.DCVApprovalDatetime.Time()),
			"ovExpiresAt":       llx.TimeDataPtr(rec.DCVExpiration.OV.Time()),
			"evExpiresAt":       llx.TimeDataPtr(rec.DCVExpiration.EV.Time()),
			"validations":       llx.ArrayData(rec.validationDicts(), types.Dict),
			"createdAt":         llx.TimeDataPtr(rec.DateCreated.Time()),
		})
		if err != nil {
			return nil, err
		}
		domain := res.(*mqlDigicertDomain)
		domain.cacheOrganizationID = rec.Organization.ID
		out = append(out, domain)
	}
	return out, nil
}

func (r *mqlDigicertDomain) id() (string, error) {
	return fmt.Sprintf("digicert.domain/%d", r.Id.Data), nil
}

func (r *mqlDigicertDomain) organization() (*mqlDigicertOrganization, error) {
	org, err := organizationByID(r.MqlRuntime, r.cacheOrganizationID)
	if err != nil {
		return nil, err
	}
	if org == nil {
		r.Organization.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return org, nil
}
