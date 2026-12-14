// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/resources/solarisadmin"
)

const (
	solarisDefaultPasswdFile = "/etc/default/passwd"
	solarisDefaultLoginFile  = "/etc/default/login"
	solarisPolicyConfFile    = "/etc/security/policy.conf"
)

// solarisDefaultsFile loads one KEY=value file once for a resource whose
// fields are computed concurrently.
type solarisDefaultsFile struct {
	once   sync.Once
	parsed *solarisadmin.Defaults
	err    error
}

func (f *solarisDefaultsFile) load(runtime *plugin.Runtime, resource, path string, foldCase bool) (*solarisadmin.Defaults, error) {
	f.once.Do(func() {
		if err := requireSolaris(runtime, resource); err != nil {
			f.err = err
			return
		}
		f.parsed, f.err = readSolarisDefaults(runtime, path, foldCase)
	})
	return f.parsed, f.err
}

func solarisDefaultsFileResource(runtime *plugin.Runtime, resource, path string) (*mqlFile, error) {
	if err := requireSolaris(runtime, resource); err != nil {
		return nil, err
	}
	f, err := CreateResource(runtime, "file", map[string]*llx.RawData{
		"path": llx.StringData(path),
	})
	if err != nil {
		return nil, err
	}
	return f.(*mqlFile), nil
}

func solarisDefaultsMap(d *solarisadmin.Defaults) map[string]any {
	m := d.Map()
	res := make(map[string]any, len(m))
	for k, v := range m {
		res[k] = v
	}
	return res
}

// defaultsString is a string setting, null when the file does not set it.
func defaultsString(d *solarisadmin.Defaults, tv *plugin.TValue[string], key string) string {
	v, ok := d.Get(key)
	if !ok {
		tv.State = plugin.StateIsSet | plugin.StateIsNull
		return ""
	}
	return strings.TrimSpace(v)
}

// defaultsInt is an integer setting, null when unset or not a number.
func defaultsInt(d *solarisadmin.Defaults, tv *plugin.TValue[int64], key string) int64 {
	if v, ok := d.Get(key); ok {
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
			return n
		}
	}
	tv.State = plugin.StateIsSet | plugin.StateIsNull
	return 0
}

// defaultsBool is a YES or NO setting, in any case; null when unset or
// any other value.
func defaultsBool(d *solarisadmin.Defaults, tv *plugin.TValue[bool], key string) bool {
	if v, ok := d.Get(key); ok {
		switch strings.ToUpper(strings.TrimSpace(v)) {
		case "YES":
			return true
		case "NO":
			return false
		}
	}
	tv.State = plugin.StateIsSet | plugin.StateIsNull
	return false
}

// defaultsList is a comma-separated setting, null when unset.
func defaultsList(d *solarisadmin.Defaults, tv *plugin.TValue[[]any], key string) []any {
	v, ok := d.Get(key)
	if !ok {
		tv.State = plugin.StateIsSet | plugin.StateIsNull
		return nil
	}
	return stringsToAny(solarisadmin.SplitList(v))
}

// solaris.security.defaultPasswd

type mqlSolarisSecurityDefaultPasswdInternal struct {
	defaults solarisDefaultsFile
}

func (p *mqlSolarisSecurityDefaultPasswd) id() (string, error) {
	return "solaris.security.defaultPasswd", nil
}

func (p *mqlSolarisSecurityDefaultPasswd) load() (*solarisadmin.Defaults, error) {
	return p.defaults.load(p.MqlRuntime, "solaris.security.defaultPasswd", solarisDefaultPasswdFile, false)
}

func (p *mqlSolarisSecurityDefaultPasswd) file() (*mqlFile, error) {
	return solarisDefaultsFileResource(p.MqlRuntime, "solaris.security.defaultPasswd", solarisDefaultPasswdFile)
}

func (p *mqlSolarisSecurityDefaultPasswd) settings() (map[string]any, error) {
	d, err := p.load()
	if err != nil {
		return nil, err
	}
	return solarisDefaultsMap(d), nil
}

func (p *mqlSolarisSecurityDefaultPasswd) intSetting(tv *plugin.TValue[int64], key string) (int64, error) {
	d, err := p.load()
	if err != nil {
		return 0, err
	}
	return defaultsInt(d, tv, key), nil
}

func (p *mqlSolarisSecurityDefaultPasswd) maxweeks() (int64, error) {
	return p.intSetting(&p.Maxweeks, "MAXWEEKS")
}

func (p *mqlSolarisSecurityDefaultPasswd) minweeks() (int64, error) {
	return p.intSetting(&p.Minweeks, "MINWEEKS")
}

func (p *mqlSolarisSecurityDefaultPasswd) warnweeks() (int64, error) {
	return p.intSetting(&p.Warnweeks, "WARNWEEKS")
}

func (p *mqlSolarisSecurityDefaultPasswd) maxdays() (int64, error) {
	return p.intSetting(&p.Maxdays, "MAXDAYS")
}

func (p *mqlSolarisSecurityDefaultPasswd) mindays() (int64, error) {
	return p.intSetting(&p.Mindays, "MINDAYS")
}

func (p *mqlSolarisSecurityDefaultPasswd) warndays() (int64, error) {
	return p.intSetting(&p.Warndays, "WARNDAYS")
}

func (p *mqlSolarisSecurityDefaultPasswd) passlength() (int64, error) {
	return p.intSetting(&p.Passlength, "PASSLENGTH")
}

func (p *mqlSolarisSecurityDefaultPasswd) history() (int64, error) {
	return p.intSetting(&p.History, "HISTORY")
}

func (p *mqlSolarisSecurityDefaultPasswd) mindiff() (int64, error) {
	return p.intSetting(&p.Mindiff, "MINDIFF")
}

func (p *mqlSolarisSecurityDefaultPasswd) minalpha() (int64, error) {
	return p.intSetting(&p.Minalpha, "MINALPHA")
}

func (p *mqlSolarisSecurityDefaultPasswd) minnonalpha() (int64, error) {
	return p.intSetting(&p.Minnonalpha, "MINNONALPHA")
}

func (p *mqlSolarisSecurityDefaultPasswd) minupper() (int64, error) {
	return p.intSetting(&p.Minupper, "MINUPPER")
}

func (p *mqlSolarisSecurityDefaultPasswd) minlower() (int64, error) {
	return p.intSetting(&p.Minlower, "MINLOWER")
}

func (p *mqlSolarisSecurityDefaultPasswd) mindigit() (int64, error) {
	return p.intSetting(&p.Mindigit, "MINDIGIT")
}

func (p *mqlSolarisSecurityDefaultPasswd) minspecial() (int64, error) {
	return p.intSetting(&p.Minspecial, "MINSPECIAL")
}

func (p *mqlSolarisSecurityDefaultPasswd) maxrepeats() (int64, error) {
	return p.intSetting(&p.Maxrepeats, "MAXREPEATS")
}

func (p *mqlSolarisSecurityDefaultPasswd) whitespace() (bool, error) {
	d, err := p.load()
	if err != nil {
		return false, err
	}
	return defaultsBool(d, &p.Whitespace, "WHITESPACE"), nil
}

func (p *mqlSolarisSecurityDefaultPasswd) namecheck() (bool, error) {
	d, err := p.load()
	if err != nil {
		return false, err
	}
	return defaultsBool(d, &p.Namecheck, "NAMECHECK"), nil
}

func (p *mqlSolarisSecurityDefaultPasswd) dictionlist() ([]any, error) {
	d, err := p.load()
	if err != nil {
		return nil, err
	}
	return defaultsList(d, &p.Dictionlist, "DICTIONLIST"), nil
}

func (p *mqlSolarisSecurityDefaultPasswd) dictiondbdir() (string, error) {
	d, err := p.load()
	if err != nil {
		return "", err
	}
	return defaultsString(d, &p.Dictiondbdir, "DICTIONDBDIR"), nil
}

// solaris.security.defaultLogin

type mqlSolarisSecurityDefaultLoginInternal struct {
	defaults solarisDefaultsFile
}

func (l *mqlSolarisSecurityDefaultLogin) id() (string, error) {
	return "solaris.security.defaultLogin", nil
}

func (l *mqlSolarisSecurityDefaultLogin) load() (*solarisadmin.Defaults, error) {
	return l.defaults.load(l.MqlRuntime, "solaris.security.defaultLogin", solarisDefaultLoginFile, false)
}

func (l *mqlSolarisSecurityDefaultLogin) file() (*mqlFile, error) {
	return solarisDefaultsFileResource(l.MqlRuntime, "solaris.security.defaultLogin", solarisDefaultLoginFile)
}

func (l *mqlSolarisSecurityDefaultLogin) settings() (map[string]any, error) {
	d, err := l.load()
	if err != nil {
		return nil, err
	}
	return solarisDefaultsMap(d), nil
}

func (l *mqlSolarisSecurityDefaultLogin) strSetting(tv *plugin.TValue[string], key string) (string, error) {
	d, err := l.load()
	if err != nil {
		return "", err
	}
	return defaultsString(d, tv, key), nil
}

func (l *mqlSolarisSecurityDefaultLogin) intSetting(tv *plugin.TValue[int64], key string) (int64, error) {
	d, err := l.load()
	if err != nil {
		return 0, err
	}
	return defaultsInt(d, tv, key), nil
}

func (l *mqlSolarisSecurityDefaultLogin) boolSetting(tv *plugin.TValue[bool], key string) (bool, error) {
	d, err := l.load()
	if err != nil {
		return false, err
	}
	return defaultsBool(d, tv, key), nil
}

func (l *mqlSolarisSecurityDefaultLogin) console() (string, error) {
	return l.strSetting(&l.Console, "CONSOLE")
}

func (l *mqlSolarisSecurityDefaultLogin) passreq() (bool, error) {
	return l.boolSetting(&l.Passreq, "PASSREQ")
}

func (l *mqlSolarisSecurityDefaultLogin) altshell() (bool, error) {
	return l.boolSetting(&l.Altshell, "ALTSHELL")
}

func (l *mqlSolarisSecurityDefaultLogin) path() (string, error) {
	return l.strSetting(&l.Path, "PATH")
}

func (l *mqlSolarisSecurityDefaultLogin) supath() (string, error) {
	return l.strSetting(&l.Supath, "SUPATH")
}

func (l *mqlSolarisSecurityDefaultLogin) timeout() (int64, error) {
	return l.intSetting(&l.Timeout, "TIMEOUT")
}

func (l *mqlSolarisSecurityDefaultLogin) umask() (string, error) {
	return l.strSetting(&l.Umask, "UMASK")
}

func (l *mqlSolarisSecurityDefaultLogin) syslog() (bool, error) {
	return l.boolSetting(&l.Syslog, "SYSLOG")
}

func (l *mqlSolarisSecurityDefaultLogin) syslogFailedLogins() (int64, error) {
	return l.intSetting(&l.SyslogFailedLogins, "SYSLOG_FAILED_LOGINS")
}

func (l *mqlSolarisSecurityDefaultLogin) retries() (int64, error) {
	return l.intSetting(&l.Retries, "RETRIES")
}

func (l *mqlSolarisSecurityDefaultLogin) sleeptime() (int64, error) {
	return l.intSetting(&l.Sleeptime, "SLEEPTIME")
}

func (l *mqlSolarisSecurityDefaultLogin) disabletime() (int64, error) {
	return l.intSetting(&l.Disabletime, "DISABLETIME")
}

// solaris.security.policyConf

type mqlSolarisSecurityPolicyConfInternal struct {
	defaults solarisDefaultsFile
}

func (c *mqlSolarisSecurityPolicyConf) id() (string, error) {
	return "solaris.security.policyConf", nil
}

// load reads policy.conf, whose keys compare case-insensitively.
func (c *mqlSolarisSecurityPolicyConf) load() (*solarisadmin.Defaults, error) {
	return c.defaults.load(c.MqlRuntime, "solaris.security.policyConf", solarisPolicyConfFile, true)
}

func (c *mqlSolarisSecurityPolicyConf) file() (*mqlFile, error) {
	return solarisDefaultsFileResource(c.MqlRuntime, "solaris.security.policyConf", solarisPolicyConfFile)
}

func (c *mqlSolarisSecurityPolicyConf) settings() (map[string]any, error) {
	d, err := c.load()
	if err != nil {
		return nil, err
	}
	return solarisDefaultsMap(d), nil
}

func (c *mqlSolarisSecurityPolicyConf) listSetting(tv *plugin.TValue[[]any], key string) ([]any, error) {
	d, err := c.load()
	if err != nil {
		return nil, err
	}
	return defaultsList(d, tv, key), nil
}

func (c *mqlSolarisSecurityPolicyConf) strSetting(tv *plugin.TValue[string], key string) (string, error) {
	d, err := c.load()
	if err != nil {
		return "", err
	}
	return defaultsString(d, tv, key), nil
}

func (c *mqlSolarisSecurityPolicyConf) authsGranted() ([]any, error) {
	return c.listSetting(&c.AuthsGranted, "AUTHS_GRANTED")
}

func (c *mqlSolarisSecurityPolicyConf) profsGranted() ([]any, error) {
	return c.listSetting(&c.ProfsGranted, "PROFS_GRANTED")
}

func (c *mqlSolarisSecurityPolicyConf) consoleUser() ([]any, error) {
	return c.listSetting(&c.ConsoleUser, "CONSOLE_USER")
}

func (c *mqlSolarisSecurityPolicyConf) privDefault() ([]any, error) {
	return c.listSetting(&c.PrivDefault, "PRIV_DEFAULT")
}

func (c *mqlSolarisSecurityPolicyConf) privLimit() ([]any, error) {
	return c.listSetting(&c.PrivLimit, "PRIV_LIMIT")
}

func (c *mqlSolarisSecurityPolicyConf) lockAfterRetries() (bool, error) {
	d, err := c.load()
	if err != nil {
		return false, err
	}
	return defaultsBool(d, &c.LockAfterRetries, "LOCK_AFTER_RETRIES"), nil
}

func (c *mqlSolarisSecurityPolicyConf) unlockAfter() (string, error) {
	return c.strSetting(&c.UnlockAfter, "UNLOCK_AFTER")
}

func (c *mqlSolarisSecurityPolicyConf) cryptDefault() (string, error) {
	return c.strSetting(&c.CryptDefault, "CRYPT_DEFAULT")
}

func (c *mqlSolarisSecurityPolicyConf) cryptAlgorithmsAllow() ([]any, error) {
	return c.listSetting(&c.CryptAlgorithmsAllow, "CRYPT_ALGORITHMS_ALLOW")
}

func (c *mqlSolarisSecurityPolicyConf) cryptAlgorithmsDeprecate() ([]any, error) {
	return c.listSetting(&c.CryptAlgorithmsDeprecate, "CRYPT_ALGORITHMS_DEPRECATE")
}
