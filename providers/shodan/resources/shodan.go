// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"sort"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/shodan/connection"
	"go.mondoo.com/mql/types"
)

func (r *mqlShodan) id() (string, error) {
	return "shodan", nil
}

func (r *mqlShodan) alerts() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.ShodanConnection)
	client := conn.Client()
	if client == nil {
		return nil, errors.New("cannot retrieve new data while using a mock connection")
	}

	ctx, status := connection.WithStatus(context.Background())
	alerts, err := client.ListAlerts(ctx)
	if err != nil {
		return nil, connection.APIError(*status, err)
	}

	res := make([]any, 0, len(alerts))
	for _, alert := range alerts {
		triggers := make([]string, 0, len(alert.Triggers))
		for name := range alert.Triggers {
			triggers = append(triggers, name)
		}
		sort.Strings(triggers)

		alertResource, err := CreateResource(r.MqlRuntime, "shodan.alert", map[string]*llx.RawData{
			"id":        llx.StringData(alert.Id),
			"name":      llx.StringData(alert.Name),
			"networks":  llx.ArrayData(convert.SliceAnyToInterface(alert.Filter.IP), types.String),
			"triggers":  llx.ArrayData(convert.SliceAnyToInterface(triggers), types.String),
			"createdAt": optionalShodanTime(alert.Created),
			"expiresAt": optionalShodanTime(alert.Expiration),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, alertResource)
	}
	return res, nil
}

func (r *mqlShodanAlert) id() (string, error) {
	return "shodan.alert/" + r.Id.Data, nil
}

func initShodanProfile(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	conn := runtime.Connection.(*connection.ShodanConnection)
	client := conn.Client()
	if client == nil {
		return nil, nil, errors.New("cannot retrieve new data while using a mock connection")
	}

	ctx, status := connection.WithStatus(context.Background())
	profile, err := client.AccountProfile(ctx)
	if err != nil {
		return nil, nil, connection.APIError(*status, err)
	}

	args["member"] = llx.BoolData(profile.Member)
	args["credits"] = llx.IntData(profile.Credits)
	args["displayName"] = llx.StringData(profile.DisplayName)
	// Shodan account timestamps come back without a timezone, so use the shared
	// parser (which also accepts RFC3339) rather than a strict RFC3339 parse
	// that would silently leave createdAt null.
	args["createdAt"] = optionalShodanTime(profile.Created)

	return args, nil, nil
}

func (r *mqlShodanProfile) id() (string, error) {
	return "shodan/profile", nil
}

func initShodanApiPlan(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	conn := runtime.Connection.(*connection.ShodanConnection)
	client := conn.Client()
	if client == nil {
		return nil, nil, errors.New("cannot retrieve new data while using a mock connection")
	}

	ctx, status := connection.WithStatus(context.Background())
	apiInfo, err := client.ApiInfo(ctx)
	if err != nil {
		return nil, nil, connection.APIError(*status, err)
	}

	args["scanCredits"] = llx.IntData(apiInfo.ScanCredits)
	args["scanCreditsLimit"] = usageLimit(apiInfo.UsageLimits, "scan_credits")
	args["queryCredits"] = llx.IntData(apiInfo.QueryCredits)
	args["queryCreditsLimit"] = usageLimit(apiInfo.UsageLimits, "query_credits")
	args["plan"] = llx.StringData(apiInfo.Plan)
	args["unlocked"] = llx.BoolData(apiInfo.Unlocked)
	args["unlockedLeft"] = llx.IntData(apiInfo.UnlockedLeft)
	args["telnet"] = llx.BoolData(apiInfo.Telnet)
	args["monitoredIps"] = llx.IntData(apiInfo.MonitoredIps)
	args["monitoredIpsLimit"] = usageLimit(apiInfo.UsageLimits, "monitored_ips")

	return args, nil, nil
}

// usageLimit returns one entry of the plan's usage limits, or null when Shodan
// doesn't report it.
func usageLimit(limits map[string]int, name string) *llx.RawData {
	limit, ok := limits[name]
	if !ok {
		return llx.NilData
	}
	return llx.IntData(limit)
}

func (r *mqlShodanApiPlan) id() (string, error) {
	return "shodan/api-plan", nil
}
