// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/resources/solarisadmin"
	"go.mondoo.com/mql/types"
)

type mqlSolarisIpsInternal struct {
	lock            sync.Mutex
	cacheProperties map[string]string
}

func (s *mqlSolarisIps) id() (string, error) {
	return "solaris.ips", nil
}

func (s *mqlSolarisIps) run(command string) (string, error) {
	if err := requireSolaris(s.MqlRuntime, "solaris.ips"); err != nil {
		return "", err
	}
	return runSolarisCommand(s.MqlRuntime, command)
}

// imageProperties runs `pkg property` once; it feeds three fields.
func (s *mqlSolarisIps) imageProperties() (map[string]string, error) {
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.cacheProperties != nil {
		return s.cacheProperties, nil
	}
	out, err := s.run("pkg property -H")
	if err != nil {
		return nil, err
	}
	props, err := solarisadmin.ParseIpsProperties(out)
	if err != nil {
		return nil, llx.MalformedData(err)
	}
	s.cacheProperties = props
	return props, nil
}

func (s *mqlSolarisIps) properties() (map[string]any, error) {
	props, err := s.imageProperties()
	if err != nil {
		return nil, err
	}
	res := make(map[string]any, len(props))
	for k, v := range props {
		res[k] = v
	}
	return res, nil
}

func (s *mqlSolarisIps) signaturePolicy() (string, error) {
	props, err := s.imageProperties()
	if err != nil {
		return "", err
	}
	v, ok := props["signature-policy"]
	if !ok {
		s.SignaturePolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return v, nil
}

func (s *mqlSolarisIps) signatureRequiredNames() ([]any, error) {
	props, err := s.imageProperties()
	if err != nil {
		return nil, err
	}
	v, ok := props["signature-required-names"]
	if !ok {
		return []any{}, nil
	}
	names, err := solarisadmin.ParsePythonList(v)
	if err != nil {
		return nil, llx.MalformedData(err)
	}
	return stringsToAny(names), nil
}

func (s *mqlSolarisIps) publishers() ([]any, error) {
	out, err := s.run("pkg publisher -H -F tsv")
	if err != nil {
		return nil, err
	}
	pubs, err := solarisadmin.ParseIpsPublishers(out)
	if err != nil {
		return nil, llx.MalformedData(err)
	}

	res := make([]any, 0, len(pubs))
	for _, p := range pubs {
		proxies := make(map[string]any, len(p.Proxies))
		for k, v := range p.Proxies {
			proxies[k] = v
		}
		r, err := CreateResource(s.MqlRuntime, "solaris.ips.publisher", map[string]*llx.RawData{
			"__id":            llx.StringData("solaris.ips.publisher/" + p.Name),
			"name":            llx.StringData(p.Name),
			"enabled":         llx.BoolData(p.Enabled),
			"sticky":          llx.BoolData(p.Sticky),
			"syspub":          llx.BoolData(p.Syspub),
			"origins":         llx.ArrayData(stringsToAny(p.Origins), types.String),
			"disabledOrigins": llx.ArrayData(stringsToAny(p.DisabledOrigins), types.String),
			"mirrors":         llx.ArrayData(stringsToAny(p.Mirrors), types.String),
			"proxies":         llx.MapData(proxies, types.String),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}
