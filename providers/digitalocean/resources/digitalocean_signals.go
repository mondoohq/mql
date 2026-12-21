// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/digitalocean/godo"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/digitalocean/connection"
	"go.mondoo.com/mql/types"
)

// signalsPageSize is the largest page the Signals list endpoints accept.
const signalsPageSize = 100

// signalsNextCursor returns the cursor of the next Signals page, or "" on the
// last one. A page that says more follow but names no cursor would end the
// walk early, so it is reported as an error rather than as a complete list.
func signalsNextCursor(p godo.SignalsPageInfo) (string, error) {
	if !p.HasNextPage {
		return "", nil
	}
	if p.EndCursor == "" {
		return "", errors.New("signals pagination reported another page without a cursor")
	}
	return p.EndCursor, nil
}

// unixTime converts a Signals timestamp (Unix seconds, UTC) to a time, or
// nil when it is absent or zero.
func unixTime(sec *int64) *time.Time {
	if sec == nil || *sec == 0 {
		return nil
	}
	t := time.Unix(*sec, 0).UTC()
	return &t
}

// signalsEnvironmentID returns the hosted agent config a Signals job names.
// environment_id is the current key; agent_id is the deprecated alias older
// jobs carry instead.
func signalsEnvironmentID(environmentID, agentID string) string {
	if id := strings.TrimSpace(environmentID); id != "" {
		return id
	}
	return strings.TrimSpace(agentID)
}

// ----- exports -----

func listSignalsExports(ctx context.Context, svc godo.SignalsService) ([]godo.SignalsExportJob, error) {
	return paginateToken(ctx, func(ctx context.Context, cursor string) ([]godo.SignalsExportJob, string, error) {
		opts := &godo.SignalsListExportsOptions{}
		opts.Limit = signalsPageSize
		opts.After = cursor
		page, _, err := svc.ListExports(ctx, opts)
		if err != nil {
			return nil, "", err
		}
		if page == nil {
			return nil, "", nil
		}
		jobs := make([]godo.SignalsExportJob, 0, len(page.Edges))
		for _, e := range page.Edges {
			jobs = append(jobs, e.Node)
		}
		next, err := signalsNextCursor(page.PageInfo)
		return jobs, next, err
	})
}

// signalsExportArgs maps an export job to its MQL fields. The error message
// is left out: it is free text that may echo request content.
func signalsExportArgs(j *godo.SignalsExportJob) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.signals.export", j.ExportID)
	if err != nil {
		return nil, err
	}
	concerning := llx.NilData
	if j.Filters.Concerning != nil {
		concerning = llx.BoolData(*j.Filters.Concerning)
	}
	created := j.CreatedAt
	return map[string]*llx.RawData{
		"__id":                 llx.StringData(id),
		"id":                   llx.StringData(j.ExportID),
		"status":               llx.StringData(j.Status),
		"environmentId":        llx.StringData(signalsEnvironmentID(j.EnvironmentID, j.AgentID)),
		"filterSessionIds":     llx.ArrayData(toAnySlice(j.Filters.SessionIDs), types.String),
		"filterSignalTypes":    llx.ArrayData(toAnySlice(j.Filters.SignalType), types.String),
		"filterSignalCategory": llx.StringData(j.Filters.SignalCategory),
		"filterSignalLayer":    llx.StringData(j.Filters.SignalLayer),
		"filterConcerning":     concerning,
		"filterStartAt":        llx.TimeDataPtr(unixTime(j.Filters.StartTime)),
		"filterEndAt":          llx.TimeDataPtr(unixTime(j.Filters.EndTime)),
		"createdAt":            llx.TimeDataPtr(unixTime(&created)),
		"completedAt":          llx.TimeDataPtr(unixTime(j.CompletedAt)),
		"expiresAt":            llx.TimeDataPtr(unixTime(j.ExpiresAt)),
	}, nil
}

func (r *mqlDigitalocean) signalsExports() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	jobs, err := listSignalsExports(context.Background(), conn.Client().Signals)
	if err != nil {
		return nil, classifyDoError(err)
	}
	out := make([]any, 0, len(jobs))
	for i := range jobs {
		args, err := signalsExportArgs(&jobs[i])
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.signals.export", args)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDigitaloceanSignalsExport) id() (string, error) {
	return resourceID("digitalocean.signals.export", r.Id.Data)
}

func (r *mqlDigitaloceanSignalsExport) hostedAgentConfig() (*mqlDigitaloceanHostedAgentConfig, error) {
	return hostedAgentConfigRef(r.MqlRuntime, r.EnvironmentId.Data, &r.HostedAgentConfig)
}

// ----- deletions -----

func listSignalsDeletions(ctx context.Context, svc godo.SignalsService) ([]godo.SignalsDeletionJob, error) {
	return paginateToken(ctx, func(ctx context.Context, cursor string) ([]godo.SignalsDeletionJob, string, error) {
		opts := &godo.SignalsListDeletionsOptions{}
		opts.Limit = signalsPageSize
		opts.After = cursor
		page, _, err := svc.ListDeletions(ctx, opts)
		if err != nil {
			return nil, "", err
		}
		if page == nil {
			return nil, "", nil
		}
		jobs := make([]godo.SignalsDeletionJob, 0, len(page.Edges))
		for _, e := range page.Edges {
			jobs = append(jobs, e.Node)
		}
		next, err := signalsNextCursor(page.PageInfo)
		return jobs, next, err
	})
}

// signalsDeletionArgs maps a deletion job to its MQL fields. The error
// message is left out, as for exports.
func signalsDeletionArgs(j *godo.SignalsDeletionJob) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.signals.deletion", j.DeletionID)
	if err != nil {
		return nil, err
	}
	created := j.CreatedAt
	return map[string]*llx.RawData{
		"__id":          llx.StringData(id),
		"id":            llx.StringData(j.DeletionID),
		"type":          llx.StringData(j.Type),
		"status":        llx.StringData(j.Status),
		"environmentId": llx.StringData(signalsEnvironmentID(j.EnvironmentID, j.AgentID)),
		"createdAt":     llx.TimeDataPtr(unixTime(&created)),
		"startedAt":     llx.TimeDataPtr(unixTime(j.StartedAt)),
		"completedAt":   llx.TimeDataPtr(unixTime(j.CompletedAt)),
	}, nil
}

func (r *mqlDigitalocean) signalsDeletions() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	jobs, err := listSignalsDeletions(context.Background(), conn.Client().Signals)
	if err != nil {
		return nil, classifyDoError(err)
	}
	out := make([]any, 0, len(jobs))
	for i := range jobs {
		args, err := signalsDeletionArgs(&jobs[i])
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.signals.deletion", args)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDigitaloceanSignalsDeletion) id() (string, error) {
	return resourceID("digitalocean.signals.deletion", r.Id.Data)
}

func (r *mqlDigitaloceanSignalsDeletion) hostedAgentConfig() (*mqlDigitaloceanHostedAgentConfig, error) {
	return hostedAgentConfigRef(r.MqlRuntime, r.EnvironmentId.Data, &r.HostedAgentConfig)
}
