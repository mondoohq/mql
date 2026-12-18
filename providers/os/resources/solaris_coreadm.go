// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sync"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/resources/solarisadmin"
)

type mqlSolarisCoreadmInternal struct {
	loadOnce sync.Once
	report   map[string]string
	loadErr  error
}

func (c *mqlSolarisCoreadm) id() (string, error) {
	return "solaris.coreadm", nil
}

// load runs coreadm once; fields are computed concurrently.
func (c *mqlSolarisCoreadm) load() (map[string]string, error) {
	c.loadOnce.Do(func() {
		if err := requireSolaris(c.MqlRuntime, "solaris.coreadm"); err != nil {
			c.loadErr = err
			return
		}
		out, err := runSolarisCommand(c.MqlRuntime, "coreadm")
		if err != nil {
			c.loadErr = err
			return
		}
		c.report = solarisadmin.ParseCoreadm(out)
	})
	return c.report, c.loadErr
}

func (c *mqlSolarisCoreadm) str(tv *plugin.TValue[string], label string) (string, error) {
	s, err := c.load()
	if err != nil {
		return "", err
	}
	v, ok := s[label]
	if !ok {
		tv.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return v, nil
}

func (c *mqlSolarisCoreadm) enabled(tv *plugin.TValue[bool], label string) (bool, error) {
	s, err := c.load()
	if err != nil {
		return false, err
	}
	if b, ok := solarisadmin.CoreadmEnabled(s[label]); ok {
		return b, nil
	}
	tv.State = plugin.StateIsSet | plugin.StateIsNull
	return false, nil
}

func (c *mqlSolarisCoreadm) globalPattern() (string, error) {
	return c.str(&c.GlobalPattern, "global core file pattern")
}

func (c *mqlSolarisCoreadm) globalContent() (string, error) {
	return c.str(&c.GlobalContent, "global core file content")
}

func (c *mqlSolarisCoreadm) initPattern() (string, error) {
	return c.str(&c.InitPattern, "init core file pattern")
}

func (c *mqlSolarisCoreadm) initContent() (string, error) {
	return c.str(&c.InitContent, "init core file content")
}

func (c *mqlSolarisCoreadm) kernelZonePattern() (string, error) {
	return c.str(&c.KernelZonePattern, "kernel zone core file pattern")
}

func (c *mqlSolarisCoreadm) retentionPolicy() (string, error) {
	return c.str(&c.RetentionPolicy, "retention policy")
}

func (c *mqlSolarisCoreadm) globalEnabled() (bool, error) {
	return c.enabled(&c.GlobalEnabled, "global core dumps")
}

func (c *mqlSolarisCoreadm) processEnabled() (bool, error) {
	return c.enabled(&c.ProcessEnabled, "per-process core dumps")
}

func (c *mqlSolarisCoreadm) globalSetidEnabled() (bool, error) {
	return c.enabled(&c.GlobalSetidEnabled, "global setid core dumps")
}

func (c *mqlSolarisCoreadm) processSetidEnabled() (bool, error) {
	return c.enabled(&c.ProcessSetidEnabled, "per-process setid core dumps")
}

func (c *mqlSolarisCoreadm) loggingEnabled() (bool, error) {
	return c.enabled(&c.LoggingEnabled, "global core dump logging")
}

func (c *mqlSolarisCoreadm) kernelZoneEnabled() (bool, error) {
	return c.enabled(&c.KernelZoneEnabled, "kernel zone core dumps")
}

func (c *mqlSolarisCoreadm) diagnosticEnabled() (bool, error) {
	return c.enabled(&c.DiagnosticEnabled, "diagnostic core dumps")
}

func (c *mqlSolarisCoreadm) settings() (map[string]any, error) {
	s, err := c.load()
	if err != nil {
		return nil, err
	}
	res := make(map[string]any, len(s))
	for k, v := range s {
		res[k] = v
	}
	return res, nil
}
