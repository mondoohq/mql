// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net"
	"net/url"
	"strconv"
	"strings"

	sasclient "github.com/alibabacloud-go/sas-20181203/v12/client"
	"github.com/alibabacloud-go/tea/tea"
	"github.com/rs/zerolog/log"

	"go.mondoo.com/mql/llx"
)

// agentInstances lists the hosted AI agent (SasClaw) instances. The API returns
// every instance of the center in one response and only echoes the paging
// parameters, so there is a single call. The response also carries the
// instance's API key and chat token; neither is read.
func (r *mqlAlicloudSas) agentInstances() ([]any, error) {
	client, ok, err := r.sasClient()
	if err != nil {
		return nil, err
	}
	if !ok {
		return []any{}, nil
	}

	resp, err := client.ListUserClawInstance(&sasclient.ListUserClawInstanceRequest{})
	if err != nil {
		return nil, classifyAlicloudError(err, "yundun-sas:ListUserClawInstance")
	}
	if resp == nil || resp.Body == nil {
		return []any{}, nil
	}

	res := []any{}
	for _, inst := range resp.Body.Instances {
		if inst == nil || tea.StringValue(inst.ClawId) == "" {
			log.Debug().Msg("alicloud> skipping Security Center agent instance with no id")
			continue
		}
		resource, err := CreateResource(r.MqlRuntime, "alicloud.sas.agentInstance", sasAgentInstanceArgs(inst))
		if err != nil {
			return nil, err
		}
		res = append(res, resource)
	}
	return res, nil
}

func (r *mqlAlicloudSasAgentInstance) id() (string, error) {
	return "alicloud.sas.agentInstance/" + r.Id.Data, nil
}

// sasAgentInstanceArgs maps a ListUserClawInstance entry onto the resource
// fields. ApiKey, ApiKeyMasked and Token are credentials and are deliberately
// not mapped.
func sasAgentInstanceArgs(inst *sasclient.ListUserClawInstanceResponseBodyInstances) map[string]*llx.RawData {
	scheme, host, port := splitAccessAddress(tea.StringValue(inst.Url))
	whitelist := strings.TrimSpace(tea.StringValue(inst.WhiteIp))
	status := tea.StringValue(inst.Status)

	return map[string]*llx.RawData{
		"__id":              llx.StringData("alicloud.sas.agentInstance/" + tea.StringValue(inst.ClawId)),
		"id":                llx.StringDataPtr(inst.ClawId),
		"name":              llx.StringDataPtr(inst.Name),
		"description":       llx.StringDataPtr(inst.Description),
		"regionId":          llx.StringDataPtr(inst.RegionId),
		"status":            llx.StringData(status),
		"model":             llx.StringDataPtr(inst.Model),
		"specLabel":         llx.StringDataPtr(inst.SpecLabel),
		"createdAt":         llx.TimeDataPtr(sasEpochString(inst.CreateTime)),
		"urlHost":           llx.StringData(host),
		"urlPort":           llx.IntDataPtr(port),
		"urlScheme":         llx.StringData(scheme),
		"allowedSourceCidr": llx.StringData(whitelist),
		"isPublic":          llx.BoolDataPtr(sasAgentInstancePublic(status, whitelist)),
	}
}

// sasAgentInstancePublic reports whether a running agent instance admits the
// internet. An empty whitelist is nil: the API does not document what the
// security group admits then, and guessing either way would make a check
// pass or fail on an assumption. The whitelist may hold several entries
// separated by commas.
func sasAgentInstancePublic(status, whitelist string) *bool {
	if whitelist == "" {
		return nil
	}
	if !strings.EqualFold(strings.TrimSpace(status), "RUNNING") {
		return new(false)
	}
	entries := []string{}
	for _, e := range strings.Split(whitelist, ",") {
		if e = strings.TrimSpace(e); e != "" {
			entries = append(entries, e)
		}
	}
	return new(whitelistAdmitsInternet(entries))
}

// splitAccessAddress splits an access address into scheme, host and port. The
// address is usually host:port without a scheme, for example 1.2.3.4:8000; a
// full URL is read too. Any user information in a URL is dropped. A port that
// is absent or not a number is nil.
func splitAccessAddress(addr string) (scheme, host string, port *int64) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", "", nil
	}
	hostport := addr
	if strings.Contains(addr, "://") {
		u, err := url.Parse(addr)
		if err != nil {
			return "", "", nil
		}
		scheme = u.Scheme
		hostport = u.Host
	}
	h, p, err := net.SplitHostPort(hostport)
	if err != nil {
		// no port, or a bare IPv6 address
		return scheme, strings.Trim(hostport, "[]"), nil
	}
	if n, err := strconv.ParseInt(p, 10, 64); err == nil {
		port = &n
	}
	return scheme, h, port
}
