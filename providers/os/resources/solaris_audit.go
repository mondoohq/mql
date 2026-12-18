// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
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
	classes  []solarisadmin.AuditClass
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

// auditClassFiles are the audit_class(5) files in the order the audit
// system searches them. Releases before Solaris 11.4 have only the first.
var auditClassFiles = []string{"/etc/security/audit_class", "/etc/security/audit_class.system"}

// auditClasses reads the audit class definitions once.
func (a *mqlSolarisAudit) auditClasses() ([]solarisadmin.AuditClass, error) {
	a.lock.Lock()
	defer a.lock.Unlock()
	if a.classes != nil {
		return a.classes, nil
	}
	if err := requireSolaris(a.MqlRuntime, "solaris.audit"); err != nil {
		return nil, err
	}
	files := [][]solarisadmin.AuditClass{}
	for _, path := range auditClassFiles {
		f, err := CreateResource(a.MqlRuntime, "file", map[string]*llx.RawData{
			"path": llx.StringData(path),
		})
		if err != nil {
			return nil, err
		}
		file := f.(*mqlFile)
		exists := file.GetExists()
		if exists.Error != nil {
			return nil, exists.Error
		}
		if !exists.Data {
			continue
		}
		content := file.GetContent()
		if content.Error != nil {
			return nil, content.Error
		}
		classes, err := solarisadmin.ParseAuditClass(content.Data)
		if err != nil {
			return nil, llx.MalformedData(err)
		}
		files = append(files, classes)
	}
	if len(files) == 0 {
		return nil, llx.NotFound(errors.New("neither /etc/security/audit_class nor /etc/security/audit_class.system exists"))
	}
	a.classes = solarisadmin.MergeAuditClasses(files...)
	return a.classes, nil
}

// classesInMask resolves one mask of an auditconfig setting into class names.
func (a *mqlSolarisAudit) classesInMask(setting func() (*solarisadmin.AuditSetting, error), mask func(*solarisadmin.AuditSetting) uint64) ([]any, error) {
	s, err := setting()
	if err != nil {
		return nil, err
	}
	classes, err := a.auditClasses()
	if err != nil {
		return nil, err
	}
	return stringsToAny(solarisadmin.AuditClassesInMask(classes, mask(s))), nil
}

func (a *mqlSolarisAudit) activeSuccessClasses() ([]any, error) {
	return a.classesInMask(a.flagsSetting, func(s *solarisadmin.AuditSetting) uint64 { return s.ActiveSuccess })
}

func (a *mqlSolarisAudit) activeFailureClasses() ([]any, error) {
	return a.classesInMask(a.flagsSetting, func(s *solarisadmin.AuditSetting) uint64 { return s.ActiveFailure })
}

func (a *mqlSolarisAudit) configuredSuccessClasses() ([]any, error) {
	return a.classesInMask(a.flagsSetting, func(s *solarisadmin.AuditSetting) uint64 { return s.ConfiguredSuccess })
}

func (a *mqlSolarisAudit) configuredFailureClasses() ([]any, error) {
	return a.classesInMask(a.flagsSetting, func(s *solarisadmin.AuditSetting) uint64 { return s.ConfiguredFailure })
}

func (a *mqlSolarisAudit) activeNonAttributableSuccessClasses() ([]any, error) {
	return a.classesInMask(a.naflagsSetting, func(s *solarisadmin.AuditSetting) uint64 { return s.ActiveSuccess })
}

func (a *mqlSolarisAudit) activeNonAttributableFailureClasses() ([]any, error) {
	return a.classesInMask(a.naflagsSetting, func(s *solarisadmin.AuditSetting) uint64 { return s.ActiveFailure })
}

func (a *mqlSolarisAudit) configuredNonAttributableSuccessClasses() ([]any, error) {
	return a.classesInMask(a.naflagsSetting, func(s *solarisadmin.AuditSetting) uint64 { return s.ConfiguredSuccess })
}

func (a *mqlSolarisAudit) configuredNonAttributableFailureClasses() ([]any, error) {
	return a.classesInMask(a.naflagsSetting, func(s *solarisadmin.AuditSetting) uint64 { return s.ConfiguredFailure })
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
