// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

const (
	ufwConfPath     = "/etc/ufw/ufw.conf"
	ufwDefaultsPath = "/etc/default/ufw"
)

// ufwRulesDirs are where ufw keeps user.rules and user6.rules, the rules added
// with the ufw command. Debian and Ubuntu build ufw with its state in /etc/ufw;
// the Fedora and EPEL packages keep it in /var/lib/ufw and ship no rules files
// in /etc/ufw. ufw 0.34 on Ubuntu 14.04 keeps them in /lib/ufw. That comes last,
// because a system upgraded from there can still have its old files in /lib/ufw
// while ufw reads /etc/ufw. state_dir in ufw's common.py does not tell the two
// apart: Ubuntu 24.04 also sets it to /lib/ufw.
var ufwRulesDirs = []string{"/etc/ufw", "/var/lib/ufw", "/lib/ufw"}

type mqlUfwInternal struct {
	fetched          bool
	cacheStatus      string // from ufw.conf, status() asks ufw where it can
	cacheBinary      string
	cacheDefIncoming string
	cacheDefOutgoing string
	cacheDefRouted   string
	cacheLogging     string
	cacheIPv6        *bool
	cacheDefApp      *string
	lock             sync.Mutex
}

func (u *mqlUfw) id() (string, error) {
	return "ufw", nil
}

func (u *mqlUfw) getFs() (afero.Afero, error) {
	conn, ok := u.MqlRuntime.Connection.(shared.Connection)
	if !ok || !conn.Capabilities().Has(shared.Capability_File) {
		return afero.Afero{}, fmt.Errorf("ufw requires file system capability")
	}
	return afero.Afero{Fs: conn.FileSystem()}, nil
}

func (u *mqlUfw) fetchStatus() error {
	if u.fetched {
		return nil
	}
	u.lock.Lock()
	defer u.lock.Unlock()
	if u.fetched {
		return nil
	}

	afs, err := u.getFs()
	if err != nil {
		return err
	}

	st, err := readUfwState(afs)
	if err != nil {
		return err
	}

	u.cacheStatus = st.status
	u.cacheBinary = st.binary
	u.cacheLogging = st.logging
	u.cacheDefIncoming = st.defIncoming
	u.cacheDefOutgoing = st.defOutgoing
	u.cacheDefRouted = st.defRouted
	u.cacheIPv6 = st.ipv6
	u.cacheDefApp = st.defApplication
	u.fetched = true
	return nil
}

// ufwBinaryPaths are where ufw installs its command: the distribution
// packages use /usr/sbin (/sbin/ufw is the same file on usrmerged systems),
// and `python3 setup.py install` from the upstream tarball uses
// /usr/local/sbin.
var ufwBinaryPaths = []string{"/usr/sbin/ufw", "/sbin/ufw", "/usr/local/sbin/ufw"}

// ufwInitPaths are where ufw installs ufw-init, the script its systemd unit
// runs to load the rules at boot. The upstream tarball and the Debian, Ubuntu
// and SUSE packages use /lib/ufw; Fedora and EPEL use /usr/libexec/ufw.
// Removing the package deletes it along with the command.
var ufwInitPaths = []string{"/lib/ufw/ufw-init", "/usr/lib/ufw/ufw-init", "/usr/libexec/ufw/ufw-init"}

// ufwFirstExisting returns the first of paths that exists, or "".
func ufwFirstExisting(afs afero.Afero, paths []string) (string, error) {
	for _, p := range paths {
		ok, err := afs.Exists(p)
		if err != nil {
			return "", err
		}
		if ok {
			return p, nil
		}
	}
	return "", nil
}

type ufwState struct {
	// binary is the ufw command that was found. It is empty when ufw is not
	// installed, or when only ufw-init was found.
	binary      string
	status      string
	logging     string
	defIncoming string
	defOutgoing string
	defRouted   string
	// ipv6 is IPV6=yes from /etc/default/ufw, nil when that file is missing.
	ipv6 *bool
	// defApplication is DEFAULT_APPLICATION_POLICY, nil when it is not set.
	defApplication *string
}

// readUfwState reads the UFW configuration. Removing the ufw package without
// purging it (dpkg state "rc") deletes the ufw command and ufw-init and
// unloads its rules but keeps /etc/ufw/ufw.conf, often with ENABLED=yes, so
// the configuration alone is not proof that UFW is installed. UFW reads as
// installed when either the command or ufw-init is present.
func readUfwState(afs afero.Afero) (ufwState, error) {
	var st ufwState

	// Read /etc/ufw/ufw.conf for ENABLED and LOGLEVEL
	confData, err := afs.ReadFile(ufwConfPath)
	if err != nil {
		if os.IsNotExist(err) {
			st.status = "not installed"
			return st, nil
		}
		return st, err
	}

	st.binary, err = ufwFirstExisting(afs, ufwBinaryPaths)
	if err != nil {
		return st, err
	}
	if st.binary == "" {
		initScript, err := ufwFirstExisting(afs, ufwInitPaths)
		if err != nil {
			return st, err
		}
		if initScript == "" {
			st.status = "not installed"
			return st, nil
		}
	}

	conf := parseUfwKeyValue(string(confData))
	if strings.EqualFold(conf["ENABLED"], "yes") {
		st.status = "active"
	} else {
		st.status = "inactive"
	}
	st.logging = strings.ToLower(conf["LOGLEVEL"])

	// Read /etc/default/ufw for default policies
	defaultsData, err := afs.ReadFile(ufwDefaultsPath)
	if err != nil && !os.IsNotExist(err) {
		return st, err
	}
	if err == nil {
		defaults := parseUfwKeyValue(string(defaultsData))
		st.defIncoming = ufwPolicyName(defaults["DEFAULT_INPUT_POLICY"])
		st.defOutgoing = ufwPolicyName(defaults["DEFAULT_OUTPUT_POLICY"])
		st.defRouted = ufwPolicyName(defaults["DEFAULT_FORWARD_POLICY"])
		// ufw filters IPv6 only for IPV6=yes; a missing key reads as no
		ipv6 := strings.EqualFold(defaults["IPV6"], "yes")
		st.ipv6 = &ipv6
		if v, ok := defaults["DEFAULT_APPLICATION_POLICY"]; ok {
			name := ufwPolicyName(v)
			st.defApplication = &name
		}
	}
	return st, nil
}

// runtimeStatus asks the installed ufw command whether the firewall is loaded.
func (u *mqlUfw) runtimeStatus(binary string) (string, error) {
	o, err := CreateResource(u.MqlRuntime, "command", map[string]*llx.RawData{
		"command": llx.StringData(ufwStatusCommand(binary)),
	})
	if err != nil {
		return "", err
	}
	cmd := o.(*mqlCommand)
	exit := cmd.GetExitcode()
	if exit.Error != nil {
		return "", exit.Error
	}
	return parseUfwStatus(exit.Data, cmd.GetStdout().Data, cmd.GetStderr().Data)
}

// ufwStatusCommand runs ufw status in the C locale. ufw translates through
// Python's gettext, which reads LANGUAGE before LC_ALL, so LC_ALL=C alone
// still prints "Status: Inaktiv" under LANGUAGE=de. gettext skips an empty
// LANGUAGE. binary is unquoted because it is always one of ufwBinaryPaths.
func ufwStatusCommand(binary string) string {
	return "env LANGUAGE= LC_ALL=C LANG=C " + binary + " status"
}

// parseUfwStatus reads the first line of `ufw status`, which ufw derives
// from whether its ufw-user-input chain is loaded, not from ufw.conf.
// ufw refuses to answer anyone but root.
func parseUfwStatus(exitcode int64, stdout, stderr string) (string, error) {
	if exitcode != 0 {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = strings.TrimSpace(stdout)
		}
		err := fmt.Errorf("cannot determine whether ufw is active: %s", msg)
		if strings.Contains(msg, "You need to be root") {
			return "", llx.Forbidden(err)
		}
		return "", err
	}
	first, _, _ := strings.Cut(strings.TrimSpace(stdout), "\n")
	switch strings.TrimSpace(first) {
	case "Status: active":
		return "active", nil
	case "Status: inactive":
		return "inactive", nil
	}
	return "", fmt.Errorf("cannot determine whether ufw is active: unexpected ufw status output %q", first)
}

func (u *mqlUfw) status() (string, error) {
	if err := u.fetchStatus(); err != nil {
		return "", err
	}
	if u.cacheStatus == "not installed" {
		return u.cacheStatus, nil
	}

	// ENABLED=yes in ufw.conf says ufw should start at boot, not that it is
	// running: the Fedora and EPEL packages ship ENABLED=yes on a firewall
	// that was never enabled, and `systemctl stop ufw` unloads the rules
	// without touching the file. Where commands run, ask ufw itself, which
	// checks that its chains are loaded. Image and other offline scans keep
	// the configured state.
	conn, ok := u.MqlRuntime.Connection.(shared.Connection)
	if !ok || !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return u.cacheStatus, nil
	}
	if u.cacheBinary == "" {
		// ufw-init is installed but the ufw command is somewhere else, such
		// as a tarball installed with another prefix
		return ufwStatusFromUnit(u.cacheStatus, fmt.Errorf("cannot determine whether ufw is active: no ufw command in %s", strings.Join(ufwBinaryPaths, ", ")), u.unitState)
	}
	status, err := u.runtimeStatus(u.cacheBinary)
	if err != nil {
		// v13 answered from ufw.conf when ufw refused a non-root caller.
		// ENABLED=yes alone is not an answer, so only keep a value where
		// the systemd unit backs it. Any other failure, such as output that
		// cannot be read, is an error.
		if !plugin.StructuredErrors() {
			return ufwStatusWithoutUfw(u.cacheStatus, err, u.unitState)
		}
		return "", err
	}
	return status, nil
}

// unitState runs `systemctl is-active ufw`, which any user may run.
func (u *mqlUfw) unitState() (string, int64, error) {
	o, err := CreateResource(u.MqlRuntime, "command", map[string]*llx.RawData{
		"command": llx.StringData("systemctl is-active ufw.service"),
	})
	if err != nil {
		return "", 0, err
	}
	cmd := o.(*mqlCommand)
	exit := cmd.GetExitcode()
	if exit.Error != nil {
		return "", 0, exit.Error
	}
	return cmd.GetStdout().Data, exit.Data, nil
}

// ufwStatusWithoutUfw answers ufw.status when ufw itself refused to, through
// ufwStatusFromUnit. Any ufwErr that is not a refusal is returned as is.
func ufwStatusWithoutUfw(confStatus string, ufwErr error, unitState func() (string, int64, error)) (string, error) {
	if !errors.Is(ufwErr, llx.ErrForbidden) {
		return "", ufwErr
	}
	return ufwStatusFromUnit(confStatus, ufwErr, unitState)
}

// ufwStatusFromUnit answers ufw.status without asking ufw, from the
// configured state (confStatus, read from ENABLED in ufw.conf) and the output of `systemctl is-active ufw` (unitState). ENABLED=no means
// `ufw disable` ran, which also unloads the chains. ENABLED=yes reads active
// only while the unit that loads the chains at boot is running:
// `systemctl stop ufw` unloads them without touching ufw.conf, and the
// Fedora and EPEL packages ship ENABLED=yes on a unit that was never
// started. An inactive unit does not prove the reverse, since `ufw enable`
// loads the chains without starting the unit, so every other case returns
// ufwErr, the reason ufw could not be asked.
func ufwStatusFromUnit(confStatus string, ufwErr error, unitState func() (string, int64, error)) (string, error) {
	if confStatus == "inactive" {
		return "inactive", nil
	}
	if confStatus != "active" {
		return "", ufwErr
	}
	stdout, exit, err := unitState()
	if err == nil && exit == 0 && strings.TrimSpace(stdout) == "active" {
		return "active", nil
	}
	return "", ufwErr
}

func (u *mqlUfw) defaultIncoming() (string, error) {
	if err := u.fetchStatus(); err != nil {
		return "", err
	}
	return u.cacheDefIncoming, nil
}

func (u *mqlUfw) defaultOutgoing() (string, error) {
	if err := u.fetchStatus(); err != nil {
		return "", err
	}
	return u.cacheDefOutgoing, nil
}

func (u *mqlUfw) defaultRouted() (string, error) {
	if err := u.fetchStatus(); err != nil {
		return "", err
	}
	return u.cacheDefRouted, nil
}

func (u *mqlUfw) logging() (string, error) {
	if err := u.fetchStatus(); err != nil {
		return "", err
	}
	return u.cacheLogging, nil
}

func (u *mqlUfw) ipv6() (bool, error) {
	if err := u.fetchStatus(); err != nil {
		return false, err
	}
	if u.cacheIPv6 == nil {
		u.Ipv6.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *u.cacheIPv6, nil
}

func (u *mqlUfw) defaultApplicationPolicy() (string, error) {
	if err := u.fetchStatus(); err != nil {
		return "", err
	}
	if u.cacheDefApp == nil {
		u.DefaultApplicationPolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *u.cacheDefApp, nil
}

func (u *mqlUfw) rules() ([]any, error) {
	if err := u.fetchStatus(); err != nil {
		return nil, err
	}
	if u.cacheStatus == "not installed" {
		return []any{}, nil
	}

	afs, err := u.getFs()
	if err != nil {
		return nil, err
	}

	parsed, err := readUfwRules(afs)
	if err != nil {
		return nil, err
	}

	rules := make([]any, 0, len(parsed))
	for _, t := range parsed {
		res, err := createUfwRuleResource(u.MqlRuntime, t)
		if err != nil {
			return nil, err
		}
		rules = append(rules, res)
	}
	return rules, nil
}

// ufwRulesDir returns the first of ufwRulesDirs that holds a rules file, or ""
// when none does. ufw keeps both files in one directory, so a file missing
// there is never taken from another one, where it would be a leftover.
func ufwRulesDir(afs afero.Afero) (string, error) {
	for _, dir := range ufwRulesDirs {
		p, err := ufwFirstExisting(afs, []string{dir + "/user.rules", dir + "/user6.rules"})
		if err != nil {
			return "", err
		}
		if p != "" {
			return dir, nil
		}
	}
	return "", nil
}

// readUfwRules parses the IPv4 rules, then the IPv6 rules, numbered in that
// order.
func readUfwRules(afs afero.Afero) ([]ufwParsedRule, error) {
	dir, err := ufwRulesDir(afs)
	if err != nil || dir == "" {
		return nil, err
	}

	var rules []ufwParsedRule
	num := int64(1)
	for _, f := range []struct {
		name string
		ipv6 bool
	}{{"user.rules", false}, {"user6.rules", true}} {
		data, err := afs.ReadFile(dir + "/" + f.name)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, t := range parseUfwTuples(string(data)) {
			t.number = num
			t.ipv6 = f.ipv6
			rules = append(rules, t)
			num++
		}
	}
	return rules, nil
}

const ufwAppsDir = "/etc/ufw/applications.d"

func (u *mqlUfw) applications() ([]any, error) {
	if err := u.fetchStatus(); err != nil {
		return nil, err
	}
	if u.cacheStatus == "not installed" {
		return []any{}, nil
	}

	afs, err := u.getFs()
	if err != nil {
		return nil, err
	}

	entries, err := afs.ReadDir(ufwAppsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []any{}, nil
		}
		return nil, err
	}

	var apps []any
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := afs.ReadFile(ufwAppsDir + "/" + entry.Name())
		if err != nil {
			continue
		}
		parsed := parseUfwApplications(string(data))
		for _, app := range parsed {
			res, err := CreateResource(u.MqlRuntime, "ufw.application", map[string]*llx.RawData{
				"name":        llx.StringData(app.name),
				"title":       llx.StringData(app.title),
				"description": llx.StringData(app.description),
				"ports":       llx.StringData(app.ports),
			})
			if err != nil {
				return nil, err
			}
			apps = append(apps, res)
		}
	}
	return apps, nil
}

func (a *mqlUfwApplication) id() (string, error) {
	return "ufw/application/" + a.Name.Data, nil
}

type ufwParsedApp struct {
	name        string
	title       string
	description string
	ports       string
}

// parseUfwApplications parses a UFW application profile file (INI-like format).
//
// Example:
//
//	[Nginx Full]
//	title=Web Server (Nginx, HTTP + HTTPS)
//	description=Small, but very powerful and efficient web server
//	ports=80,443/tcp
func parseUfwApplications(data string) []ufwParsedApp {
	var apps []ufwParsedApp
	var current *ufwParsedApp

	for line := range strings.SplitSeq(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			if current != nil {
				apps = append(apps, *current)
			}
			current = &ufwParsedApp{
				name: line[1 : len(line)-1],
			}
			continue
		}
		if current == nil {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "title":
			current.title = strings.TrimSpace(val)
		case "description":
			current.description = strings.TrimSpace(val)
		case "ports":
			current.ports = strings.TrimSpace(val)
		}
	}
	if current != nil {
		apps = append(apps, *current)
	}
	return apps
}

func createUfwRuleResource(runtime *plugin.Runtime, rule ufwParsedRule) (plugin.Resource, error) {
	res, err := CreateResource(runtime, "ufw.rule", map[string]*llx.RawData{
		"number":       llx.IntData(rule.number),
		"action":       llx.StringData(rule.action),
		"direction":    llx.StringData(rule.direction),
		"protocol":     llx.StringData(rule.protocol),
		"port":         llx.StringData(rule.port),
		"interface":    llx.StringData(rule.iface),
		"from":         llx.StringData(rule.from),
		"to":           llx.StringData(rule.to),
		"ipv6":         llx.BoolData(rule.ipv6),
		"raw":          llx.StringData(rule.raw),
		"sourcePort":   llx.StringData(rule.sourcePort),
		"inInterface":  llx.StringData(rule.inIface),
		"outInterface": llx.StringData(rule.outIface),
		"logging":      llx.StringData(rule.logType),
		"comment":      llx.StringData(rule.comment),
	})
	if err != nil {
		return nil, err
	}
	r := res.(*mqlUfwRule)
	r.dapp = rule.dapp
	r.sapp = rule.sapp
	return r, nil
}

type mqlUfwRuleInternal struct {
	dapp string
	sapp string
}

func (r *mqlUfwRule) application() (*mqlUfwApplication, error) {
	app, err := r.findApplication(r.dapp)
	if err != nil {
		return nil, err
	}
	if app == nil {
		r.Application.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return app, nil
}

func (r *mqlUfwRule) sourceApplication() (*mqlUfwApplication, error) {
	app, err := r.findApplication(r.sapp)
	if err != nil {
		return nil, err
	}
	if app == nil {
		r.SourceApplication.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return app, nil
}

// findApplication returns the profile with the given name from
// ufw.applications, or nil when name is empty or no profile has it. ufw
// stores the profile's own name in the rule, so the match is exact.
func (r *mqlUfwRule) findApplication(name string) (*mqlUfwApplication, error) {
	if name == "" {
		return nil, nil
	}
	o, err := CreateResource(r.MqlRuntime, "ufw", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	apps := o.(*mqlUfw).GetApplications()
	if apps.Error != nil {
		return nil, apps.Error
	}
	for _, a := range apps.Data {
		app := a.(*mqlUfwApplication)
		if app.Name.Data == name {
			return app, nil
		}
	}
	return nil, nil
}

func (r *mqlUfwRule) id() (string, error) {
	// Use the raw tuple line as the ID so that caching is stable even if
	// rules are reordered or new rules are inserted between invocations.
	return "ufw/rule/" + r.Raw.Data, nil
}

// parseUfwKeyValue parses a simple KEY=VALUE config file (with optional quotes).
// Lines starting with # are comments.
func parseUfwKeyValue(data string) map[string]string {
	result := map[string]string{}
	for line := range strings.SplitSeq(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		val = strings.Trim(strings.TrimSpace(val), "\"'")
		result[strings.TrimSpace(key)] = val
	}
	return result
}

// ufwPolicyName translates iptables policy names from /etc/default/ufw
// to UFW-style names that users expect (e.g., DROP -> deny, ACCEPT -> allow).
func ufwPolicyName(raw string) string {
	switch strings.ToLower(raw) {
	case "drop":
		return "deny"
	case "accept":
		return "allow"
	default:
		return strings.ToLower(raw)
	}
}

type ufwParsedRule struct {
	number    int64
	action    string
	direction string
	protocol  string
	port      string
	iface     string
	from      string
	to        string
	ipv6      bool
	raw       string
	// sourcePort is the source port, "any" when the rule names none
	sourcePort string
	inIface    string
	outIface   string
	// logType is "log", "log-all", or empty
	logType string
	comment string
	// dapp and sapp are the destination and source application profiles
	dapp string
	sapp string
}

// parseUfwTuples parses UFW tuple comments from a user.rules or user6.rules file.
//
// Tuple format:
//
//	### tuple ### ACTION PROTOCOL DPORT DST SPORT SRC DIRECTION
//	### tuple ### ACTION PROTOCOL DPORT DST SPORT SRC DAPP SAPP DIRECTION
//
// Direction is always the last field and may include an interface: "in", "out", "in_eth0".
// Routed rules prefix the action with "route:" and may name both interfaces
// ("in_eth0!out_eth1"). A rule with a comment ends in "comment=<hex>".
//
// Examples:
//
//	### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in
//	### tuple ### deny tcp 3306 0.0.0.0/0 any 0.0.0.0/0 in
//	### tuple ### allow tcp 443 0.0.0.0/0 any 10.0.0.0/8 in_eth0
//	### tuple ### limit tcp 22 0.0.0.0/0 any 0.0.0.0/0 in
//	### tuple ### allow tcp 8080 0.0.0.0/0 any 0.0.0.0/0 in_ens5 comment=77656220616c74
//	### tuple ### route:allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 in_ens5!out_lo
func parseUfwTuples(data string) []ufwParsedRule {
	var rules []ufwParsedRule
	for line := range strings.SplitSeq(data, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "### tuple ###") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line, "### tuple ###"))
		fields := strings.Fields(rest)
		if len(fields) < 7 {
			continue
		}

		rule := ufwParsedRule{raw: line}

		// A rule added with `comment '...'` carries a trailing
		// "comment=<hex>" field after the direction.
		if hexComment, ok := strings.CutPrefix(fields[len(fields)-1], "comment="); ok {
			rule.comment = ufwDecodeComment(hexComment)
			fields = fields[:len(fields)-1]
			if len(fields) < 7 {
				continue
			}
		}

		// Action is first field. Routed rules are prefixed with "route:",
		// and logging rules carry a _log or _log-all suffix.
		action, routed := strings.CutPrefix(fields[0], "route:")
		if i := strings.Index(action, "_log"); i != -1 {
			rule.logType = action[i+1:]
			action = action[:i]
		}
		rule.action = strings.ToUpper(action)

		rule.protocol = fields[1]
		rule.port = fields[2]
		rule.to = fields[3]
		rule.sourcePort = fields[4]
		rule.from = fields[5]
		// Rules that name an application profile carry the destination and
		// source profile before the direction, "-" for none, with spaces
		// written as %20.
		if len(fields) == 9 {
			rule.dapp = ufwAppName(fields[6])
			rule.sapp = ufwAppName(fields[7])
		}

		// Direction is always the last field: "in", "out", "in_eth0", or
		// for routed rules with both interfaces "in_eth0!out_eth1".
		dirField := fields[len(fields)-1]
		inPart, outPart, _ := strings.Cut(dirField, "!")
		dir, iface, hasIface := strings.Cut(inPart, "_")
		rule.direction = strings.ToUpper(dir)
		if hasIface {
			rule.iface = iface
		} else if _, outIface, ok := strings.Cut(outPart, "_"); ok {
			rule.iface = outIface
		}
		for part := range strings.SplitSeq(dirField, "!") {
			if v, ok := strings.CutPrefix(part, "in_"); ok {
				rule.inIface = v
			} else if v, ok := strings.CutPrefix(part, "out_"); ok {
				rule.outIface = v
			}
		}
		if routed {
			rule.direction = "FWD"
		}

		rules = append(rules, rule)
	}
	return rules
}

// ufwAppName decodes an application profile name from a tuple: "-" is no
// profile, and ufw writes spaces as %20.
func ufwAppName(field string) string {
	if field == "-" {
		return ""
	}
	return strings.ReplaceAll(field, "%20", " ")
}

// ufwDecodeComment decodes the hex comment of a tuple the way ufw does: an
// odd trailing digit is dropped and invalid UTF-8 is replaced. A value that
// is not hex is returned as is.
func ufwDecodeComment(h string) string {
	if len(h)%2 == 1 {
		h = h[:len(h)-1]
	}
	b, err := hex.DecodeString(h)
	if err != nil {
		return h
	}
	return strings.ToValidUTF8(string(b), "\uFFFD")
}
