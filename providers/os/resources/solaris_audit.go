// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/os/resources/solarisadmin"
	"go.mondoo.com/mql/types"
)

type mqlSolarisAuditInternal struct {
	lock     sync.Mutex
	flags    *solarisadmin.AuditSetting
	naflags  *solarisadmin.AuditSetting
	policies *solarisadmin.AuditSetting
}

func (a *mqlSolarisAudit) id() (string, error) {
	return "solaris.audit", nil
}

func (a *mqlSolarisAudit) run(command string) (string, error) {
	if err := requireSolaris(a.MqlRuntime, "solaris.audit"); err != nil {
		return "", err
	}
	return runSolarisCommand(a.MqlRuntime, command)
}

// setting runs one auditconfig -get option once and caches its active and
// configured values, which feed two fields each.
func (a *mqlSolarisAudit) setting(cache **solarisadmin.AuditSetting, command string, parse func(string) (solarisadmin.AuditSetting, error)) (*solarisadmin.AuditSetting, error) {
	a.lock.Lock()
	defer a.lock.Unlock()
	if *cache != nil {
		return *cache, nil
	}
	out, err := a.run(command)
	if err != nil {
		return nil, err
	}
	s, err := parse(out)
	if err != nil {
		return nil, llx.MalformedData(err)
	}
	*cache = &s
	return *cache, nil
}

func (a *mqlSolarisAudit) condition() (string, error) {
	out, err := a.run("auditconfig -getcond")
	if err != nil {
		return "", err
	}
	c, err := solarisadmin.ParseAuditCondition(out)
	if err != nil {
		return "", llx.MalformedData(err)
	}
	return c, nil
}

func (a *mqlSolarisAudit) flagsSetting() (*solarisadmin.AuditSetting, error) {
	return a.setting(&a.flags, "auditconfig -getflags", solarisadmin.ParseAuditFlags)
}

func (a *mqlSolarisAudit) naflagsSetting() (*solarisadmin.AuditSetting, error) {
	return a.setting(&a.naflags, "auditconfig -getnaflags", solarisadmin.ParseAuditFlags)
}

func (a *mqlSolarisAudit) policySetting() (*solarisadmin.AuditSetting, error) {
	return a.setting(&a.policies, "auditconfig -getpolicy", solarisadmin.ParseAuditPolicy)
}

func (a *mqlSolarisAudit) activeFlags() ([]any, error) {
	s, err := a.flagsSetting()
	if err != nil {
		return nil, err
	}
	return stringsToAny(s.Active), nil
}

func (a *mqlSolarisAudit) configuredFlags() ([]any, error) {
	s, err := a.flagsSetting()
	if err != nil {
		return nil, err
	}
	return stringsToAny(s.Configured), nil
}

func (a *mqlSolarisAudit) activeNonAttributableFlags() ([]any, error) {
	s, err := a.naflagsSetting()
	if err != nil {
		return nil, err
	}
	return stringsToAny(s.Active), nil
}

func (a *mqlSolarisAudit) configuredNonAttributableFlags() ([]any, error) {
	s, err := a.naflagsSetting()
	if err != nil {
		return nil, err
	}
	return stringsToAny(s.Configured), nil
}

func (a *mqlSolarisAudit) activePolicies() ([]any, error) {
	s, err := a.policySetting()
	if err != nil {
		return nil, err
	}
	return stringsToAny(s.Active), nil
}

func (a *mqlSolarisAudit) configuredPolicies() ([]any, error) {
	s, err := a.policySetting()
	if err != nil {
		return nil, err
	}
	return stringsToAny(s.Configured), nil
}

func (a *mqlSolarisAudit) plugins() ([]any, error) {
	out, err := a.run("auditconfig -getplugin")
	if err != nil {
		return nil, err
	}
	plugins, err := solarisadmin.ParseAuditPlugins(out)
	if err != nil {
		return nil, llx.MalformedData(err)
	}
	res := make([]any, 0, len(plugins))
	for _, p := range plugins {
		attrs := make(map[string]any, len(p.Attributes))
		for k, v := range p.Attributes {
			attrs[k] = v
		}
		r, err := CreateResource(a.MqlRuntime, "solaris.audit.plugin", map[string]*llx.RawData{
			"__id":       llx.StringData("solaris.audit.plugin/" + p.Name),
			"name":       llx.StringData(p.Name),
			"active":     llx.BoolData(p.Active),
			"attributes": llx.MapData(attrs, types.String),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}
