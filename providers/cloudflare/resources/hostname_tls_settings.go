// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"sort"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/cloudflare/connection"
	"go.mondoo.com/mql/types"
)

// Setting IDs of the per-hostname TLS settings endpoint,
// zones/{zone_id}/hostnames/settings/{setting_id}.
const (
	hostnameTLSSettingCiphers       = "ciphers"
	hostnameTLSSettingMinTLSVersion = "min_tls_version"
	hostnameTLSSettingHTTP2         = "http2"
)

var hostnameTLSSettingIDs = []string{
	hostnameTLSSettingMinTLSVersion,
	hostnameTLSSettingCiphers,
	hostnameTLSSettingHTTP2,
}

// hostnameTLSSettingRecord is one entry of a per-hostname TLS settings list.
// The value is a string for min_tls_version and http2 and a list of cipher
// names for ciphers, so it is kept raw and decoded per setting.
type hostnameTLSSettingRecord struct {
	Hostname string          `json:"hostname"`
	Value    json.RawMessage `json:"value"`
}

// hostnameTLSOverrides collects the settings one hostname overrides. A nil
// field is a setting the hostname does not override.
type hostnameTLSOverrides struct {
	hostname      string
	minTLSVersion *string
	ciphers       []string
	http2         *string
}

// mergeHostnameTLSSettings combines the per-setting lists, keyed by setting
// ID, into one entry per hostname, sorted by hostname. A record whose value
// does not decode for its setting is skipped, so it reads as not overridden.
func mergeHostnameTLSSettings(bySetting map[string][]hostnameTLSSettingRecord) []*hostnameTLSOverrides {
	byHost := map[string]*hostnameTLSOverrides{}
	get := func(host string) *hostnameTLSOverrides {
		o, ok := byHost[host]
		if !ok {
			o = &hostnameTLSOverrides{hostname: host}
			byHost[host] = o
		}
		return o
	}

	for setting, records := range bySetting {
		for _, rec := range records {
			if rec.Hostname == "" {
				continue
			}
			switch setting {
			case hostnameTLSSettingCiphers:
				var v []string
				if err := json.Unmarshal(rec.Value, &v); err != nil || v == nil {
					continue
				}
				get(rec.Hostname).ciphers = v
			case hostnameTLSSettingMinTLSVersion, hostnameTLSSettingHTTP2:
				var v *string
				if err := json.Unmarshal(rec.Value, &v); err != nil || v == nil {
					continue
				}
				o := get(rec.Hostname)
				if setting == hostnameTLSSettingHTTP2 {
					o.http2 = v
				} else {
					o.minTLSVersion = v
				}
			}
		}
	}

	out := make([]*hostnameTLSOverrides, 0, len(byHost))
	for _, o := range byHost {
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].hostname < out[j].hostname })
	return out
}

func (o *hostnameTLSOverrides) args(zoneID string) map[string]*llx.RawData {
	ciphers := llx.NilData
	if o.ciphers != nil {
		ciphers = llx.ArrayData(convert.SliceAnyToInterface(o.ciphers), types.String)
	}
	return map[string]*llx.RawData{
		"__id":          llx.StringData("cloudflare.zone.hostnameTlsSetting/" + zoneID + "/" + o.hostname),
		"hostname":      llx.StringData(o.hostname),
		"minTlsVersion": llx.StringDataPtr(o.minTLSVersion),
		"ciphers":       ciphers,
		"http2":         llx.StringDataPtr(o.http2),
	}
}

func (c *mqlCloudflareZone) hostnameTlsSettings() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)
	zoneID := c.Id.Data

	bySetting := make(map[string][]hostnameTLSSettingRecord, len(hostnameTLSSettingIDs))
	for _, setting := range hostnameTLSSettingIDs {
		// The endpoint pages at 50 entries by default, so walk every page.
		records, err := cfGetPaged[hostnameTLSSettingRecord](conn, fmt.Sprintf("zones/%s/hostnames/settings/%s", zoneID, setting))
		if err != nil {
			// Per-hostname TLS settings are a plan-gated feature, so a zone
			// without it reads as having no overrides.
			return degradedList(err)
		}
		bySetting[setting] = records
	}

	merged := mergeHostnameTLSSettings(bySetting)
	result := make([]any, 0, len(merged))
	for _, o := range merged {
		res, err := CreateResource(c.MqlRuntime, "cloudflare.zone.hostnameTlsSetting", o.args(zoneID))
		if err != nil {
			return nil, err
		}
		result = append(result, res)
	}
	return result, nil
}
