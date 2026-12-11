// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"sort"
	"sync"

	"github.com/digitalocean/godo"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/digitalocean/connection"
	"go.mondoo.com/mql/types"
)

// The check state feeds regionStates and previousOutage, so it is read at
// most once per check.
type mqlDigitaloceanUptimeCheckInternal struct {
	stateOnce  sync.Once
	stateValue *godo.UptimeCheckState
	stateErr   error
}

// ----- Alerts -----

// uptimeAlertArgs maps one uptime check alert. Slack destinations are
// reported by channel only: the webhook URL lets anyone holding it post to
// the channel.
func uptimeAlertArgs(checkID string, a *godo.UptimeAlert) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.uptimeCheck.alert", checkID, a.ID)
	if err != nil {
		return nil, err
	}
	emails := []any{}
	channels := []any{}
	if a.Notifications != nil {
		emails = toStringSlice(a.Notifications.Email)
		for _, s := range a.Notifications.Slack {
			if s.Channel != "" {
				channels = append(channels, s.Channel)
			}
		}
	}
	return map[string]*llx.RawData{
		"__id":          llx.StringData(id),
		"id":            llx.StringData(a.ID),
		"name":          llx.StringData(a.Name),
		"type":          llx.StringData(a.Type),
		"threshold":     intOrNull(int64(a.Threshold)),
		"comparison":    stringOrNull(string(a.Comparison)),
		"period":        stringOrNull(a.Period),
		"emails":        llx.ArrayData(emails, types.String),
		"slackChannels": llx.ArrayData(channels, types.String),
	}, nil
}

func (r *mqlDigitaloceanUptimeCheck) alerts() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()
	alerts, err := paginate(context.Background(), func(c context.Context, o *godo.ListOptions) ([]godo.UptimeAlert, *godo.Response, error) {
		return client.UptimeChecks.ListAlerts(c, r.Id.Data, o)
	})
	if err != nil {
		return nil, classifyDoError(err)
	}
	out := make([]any, 0, len(alerts))
	for i := range alerts {
		args, err := uptimeAlertArgs(r.Id.Data, &alerts[i])
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.uptimeCheck.alert", args)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// ----- State -----

func (r *mqlDigitaloceanUptimeCheck) fetchState() (*godo.UptimeCheckState, error) {
	r.stateOnce.Do(func() {
		conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
		r.stateValue, _, r.stateErr = conn.Client().UptimeChecks.GetState(context.Background(), r.Id.Data)
		if r.stateErr != nil {
			r.stateErr = classifyDoError(r.stateErr)
		}
	})
	return r.stateValue, r.stateErr
}

// uptimeRegionStateArgs maps the status of a check in one region.
func uptimeRegionStateArgs(checkID, region string, st godo.UptimeRegion) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.uptimeCheck.regionState", checkID, region)
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id":                      llx.StringData(id),
		"region":                    llx.StringData(region),
		"status":                    llx.StringData(st.Status),
		"statusChangedAt":           llx.TimeDataPtr(parseDoTime(st.StatusChangedAt)),
		"thirtyDayUptimePercentage": llx.FloatData(float64(st.ThirtyDayUptimePercentage)),
	}, nil
}

// uptimeRegions returns the regions of a check state in a stable order.
func uptimeRegions(st *godo.UptimeCheckState) []string {
	if st == nil {
		return nil
	}
	out := make([]string, 0, len(st.Regions))
	for region := range st.Regions {
		if region != "" {
			out = append(out, region)
		}
	}
	sort.Strings(out)
	return out
}

func (r *mqlDigitaloceanUptimeCheck) regionStates() ([]any, error) {
	st, err := r.fetchState()
	if err != nil {
		return nil, err
	}
	regions := uptimeRegions(st)
	out := make([]any, 0, len(regions))
	for _, region := range regions {
		args, err := uptimeRegionStateArgs(r.Id.Data, region, st.Regions[region])
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.uptimeCheck.regionState", args)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// uptimeOutageArgs maps the most recent outage. A check that never saw its
// target down reports an outage with no region and no start, which is no
// outage at all; the second return is false then.
func uptimeOutageArgs(checkID string, o godo.UptimePreviousOutage) (map[string]*llx.RawData, bool, error) {
	if o.Region == "" && o.StartedAt == "" {
		return nil, false, nil
	}
	id, err := resourceID("digitalocean.uptimeCheck.outage", checkID)
	if err != nil {
		return nil, false, err
	}
	return map[string]*llx.RawData{
		"__id":            llx.StringData(id),
		"region":          llx.StringData(o.Region),
		"startedAt":       llx.TimeDataPtr(parseDoTime(o.StartedAt)),
		"endedAt":         llx.TimeDataPtr(parseDoTime(o.EndedAt)),
		"durationSeconds": llx.IntData(int64(o.DurationSeconds)),
	}, true, nil
}

func (r *mqlDigitaloceanUptimeCheck) previousOutage() (*mqlDigitaloceanUptimeCheckOutage, error) {
	st, err := r.fetchState()
	if err != nil {
		return nil, err
	}
	if st == nil {
		r.PreviousOutage.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	args, ok, err := uptimeOutageArgs(r.Id.Data, st.PreviousOutage)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.PreviousOutage.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(r.MqlRuntime, "digitalocean.uptimeCheck.outage", args)
	if err != nil {
		return nil, err
	}
	return res.(*mqlDigitaloceanUptimeCheckOutage), nil
}
