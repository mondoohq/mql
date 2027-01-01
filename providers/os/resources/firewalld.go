// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strconv"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/types"
)

// initFirewalldZone resolves `firewalld.zone("name")` lookups by name against
// the zones exposed by the firewalld resource. When the resource is being
// constructed from the firewalld.zones() accessor (i.e. all fields populated),
// we fall through and let the default factory handle it.
func initFirewalldZone(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) != 1 {
		return args, nil, nil
	}
	nameArg, ok := args["name"]
	if !ok {
		return args, nil, nil
	}
	name, ok := nameArg.Value.(string)
	if !ok || name == "" {
		return args, nil, nil
	}

	o, err := CreateResource(runtime, "firewalld", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	fw := o.(*mqlFirewalld)
	zones := fw.GetZones()
	if zones.Error != nil {
		return nil, nil, zones.Error
	}

	for _, z := range zones.Data {
		zone, ok := z.(*mqlFirewalldZone)
		if !ok {
			continue
		}
		if zone.Name.Data == name {
			return nil, zone, nil
		}
	}

	return nil, nil, fmt.Errorf("firewalld zone %q not found", name)
}

// initFirewalldPolicy resolves `firewalld.policy("name")` lookups by name
// against the policies exposed by the firewalld resource.
func initFirewalldPolicy(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) != 1 {
		return args, nil, nil
	}
	nameArg, ok := args["name"]
	if !ok {
		return args, nil, nil
	}
	name, ok := nameArg.Value.(string)
	if !ok || name == "" {
		return args, nil, nil
	}

	o, err := CreateResource(runtime, "firewalld", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	policies := o.(*mqlFirewalld).GetPolicies()
	if policies.Error != nil {
		return nil, nil, policies.Error
	}
	for _, p := range policies.Data {
		if policy, ok := p.(*mqlFirewalldPolicy); ok && policy.Name.Data == name {
			return nil, policy, nil
		}
	}
	return nil, nil, fmt.Errorf("firewalld policy %q not found", name)
}

type mqlFirewalldInternal struct {
	fetched bool
	// cacheStatus is "running" whenever the daemon answers queries, which
	// includes the FAILED state; status() reports that one as "failed".
	cacheStatus  string
	cacheFailed  bool
	cacheDefault string
	lock         sync.Mutex
}

func (f *mqlFirewalld) id() (string, error) {
	return "firewalld", nil
}

func (z *mqlFirewalldZone) id() (string, error) {
	return "firewalld/zone/" + z.Name.Data, nil
}

func (p *mqlFirewalldPolicy) id() (string, error) {
	return "firewalld/policy/" + p.Name.Data, nil
}

func (r *mqlFirewalldRichrule) id() (string, error) {
	return "firewalld/richrule/" + r.Rule.Data, nil
}

// fetchStatus lazily loads the firewalld status and default zone.
func (f *mqlFirewalld) fetchStatus() error {
	if f.fetched {
		return nil
	}
	f.lock.Lock()
	defer f.lock.Unlock()
	if f.fetched {
		return nil
	}

	conn, ok := f.MqlRuntime.Connection.(shared.Connection)
	if !ok || !conn.Capabilities().Has(shared.Capability_RunCommand) {
		f.cacheStatus = "not installed"
		f.fetched = true
		return nil
	}

	// Check if firewalld is running
	o, err := CreateResource(f.MqlRuntime, "command", map[string]*llx.RawData{
		"command": llx.StringData("firewall-cmd --state"),
	})
	if err != nil {
		f.cacheStatus = "not installed"
		f.fetched = true
		return nil
	}
	cmd := o.(*mqlCommand)
	run, err := commandResult(cmd)
	if err != nil {
		// A command that never ran is not evidence that firewalld is absent.
		return fmt.Errorf("cannot determine firewalld state: %w", err)
	}
	state := strings.TrimSpace(run.stdout)
	if run.exitcode != 0 && isCommandNotFound(run.exitcode, run.stderr) {
		f.cacheStatus = "not installed"
		f.fetched = true
		return nil
	}
	if run.exitcode != 0 {
		// A refused question is not an answer. firewall-cmd exits non-zero both
		// when the firewall is genuinely stopped and when polkit declines to
		// answer an unprivileged caller. Recording the second as "not running"
		// turns a missing permission into a clean bill of health: zones() below
		// returns nothing whenever the status is not "running", so every zone
		// and every rule silently disappears from the scan and an exposure
		// check finds nothing to object to.
		if stderr := strings.TrimSpace(run.stderr); isFirewalldAuthzError(stderr) {
			return fmt.Errorf("cannot determine firewalld state: %s", stderr)
		}
		// FAILED (exit 251) is a daemon that is up but could not apply its
		// ruleset. It still answers queries, so its default zone and zones
		// are read as for a running firewall.
		f.cacheFailed = isFirewalldFailedState(run.stderr)
		// firewalld 0.4 has no FAILED state: a daemon that could not apply
		// its ruleset stays in INIT, and --state says "not running" (exit
		// 252) although the daemon is up, answers queries and has loaded
		// part of its rules. Ask the daemon itself before believing it.
		if !f.cacheFailed && run.exitcode == firewalldNotRunningExit {
			answers, err := f.daemonAnswers()
			if err != nil {
				return err
			}
			f.cacheFailed = answers
		}
		if f.cacheFailed {
			state = "running"
		}
	}
	if state != "running" {
		f.cacheStatus = "not running"
		f.fetched = true
		return nil
	}
	f.cacheStatus = "running"

	// Get default zone
	o, err = CreateResource(f.MqlRuntime, "command", map[string]*llx.RawData{
		"command": llx.StringData("firewall-cmd --get-default-zone"),
	})
	if err != nil {
		return err
	}
	cmd = o.(*mqlCommand)
	defaultZone, err := commandOutput(cmd, "firewall-cmd --get-default-zone")
	if err != nil {
		return err
	}
	f.cacheDefault = strings.TrimSpace(defaultZone)

	f.fetched = true
	return nil
}

// isFirewalldAuthzError reports whether firewall-cmd failed because it was not
// permitted to answer, rather than because the firewall is stopped. polkit
// refuses an unprivileged caller with "Authorization failed" on a host where
// firewalld is running perfectly well.
func isFirewalldAuthzError(stderr string) bool {
	if stderr == "" {
		return false
	}
	s := strings.ToLower(stderr)
	for _, marker := range []string{
		"authorization failed",
		"not authorized",
		"not_authorized",
		"polkit",
		"permission denied",
		"access denied",
	} {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return false
}

// firewalldNotRunningExit is firewall-cmd's NOT_RUNNING exit code.
const firewalldNotRunningExit = 252

// isFirewalldFailedState reports whether firewall-cmd --state answered
// "failed", which it prints on stderr with exit code 251.
func isFirewalldFailedState(stderr string) bool {
	return stripFirewalldColor(stderr) == "failed"
}

// daemonAnswers reports whether the firewalld daemon answers a query even
// though firewall-cmd --state called it not running.
func (f *mqlFirewalld) daemonAnswers() (bool, error) {
	o, err := CreateResource(f.MqlRuntime, "command", map[string]*llx.RawData{
		"command": llx.StringData("firewall-cmd --get-default-zone"),
	})
	if err != nil {
		return false, err
	}
	cmd := o.(*mqlCommand)
	exit := cmd.GetExitcode()
	if exit.Error != nil {
		return false, exit.Error
	}
	stderr := cmd.GetStderr().Data
	if exit.Data != 0 && isFirewalldAuthzError(stderr) {
		return false, fmt.Errorf("cannot determine firewalld state: %s", strings.TrimSpace(stderr))
	}
	return firewalldDefaultZoneAnswered(exit.Data, cmd.GetStdout().Data), nil
}

// firewalldDefaultZoneAnswered reports whether firewall-cmd --get-default-zone
// got an answer from the daemon. A stopped daemon makes it print "FirewallD is
// not running" and exit 252.
func firewalldDefaultZoneAnswered(exitcode int64, stdout string) bool {
	return exitcode == 0 && stripFirewalldColor(stdout) != ""
}

// stripFirewalldColor trims the ANSI color codes firewall-cmd wraps its
// warnings in when it writes to a terminal (an SSH session with a pty), and
// surrounding space.
func stripFirewalldColor(s string) string {
	s = strings.ReplaceAll(s, "\x1b[91m", "")
	s = strings.ReplaceAll(s, "\x1b[00m", "")
	return strings.TrimSpace(s)
}

func (f *mqlFirewalld) status() (string, error) {
	if err := f.fetchStatus(); err != nil {
		return "", err
	}
	if f.cacheFailed {
		return "failed", nil
	}
	return f.cacheStatus, nil
}

func (f *mqlFirewalld) defaultZone() (string, error) {
	if err := f.fetchStatus(); err != nil {
		return "", err
	}
	return f.cacheDefault, nil
}

func (f *mqlFirewalld) zones() ([]any, error) {
	if err := f.fetchStatus(); err != nil {
		return nil, err
	}
	if f.cacheStatus == "not installed" {
		// No firewalld has no zones, which is measured.
		return []any{}, nil
	}
	if f.cacheStatus != "running" {
		// firewall-cmd can only enumerate zones through a running daemon, so a
		// stopped firewalld leaves the zone set unread. Returning an empty list
		// would make `firewalld.zones.all(...)` and `.none(...)` pass
		// vacuously on exactly the host whose firewall is off.
		f.Zones.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	o, err := CreateResource(f.MqlRuntime, "command", map[string]*llx.RawData{
		"command": llx.StringData("firewall-cmd --list-all-zones"),
	})
	if err != nil {
		return nil, err
	}
	cmd := o.(*mqlCommand)
	stdout, err := commandOutput(cmd, "firewall-cmd --list-all-zones")
	if err != nil {
		return nil, err
	}

	zones := parseFirewalldZones(stdout)

	var res []any
	for _, z := range zones {
		richRules, err := f.newRichRules(z.richRules)
		if err != nil {
			return nil, err
		}

		zone, err := CreateResource(f.MqlRuntime, "firewalld.zone", map[string]*llx.RawData{
			"name":               llx.StringData(z.name),
			"target":             llx.StringData(z.target),
			"icmpBlockInversion": llx.BoolData(z.icmpBlockInversion),
			"active":             llx.BoolData(z.active),
			"interfaces":         llx.ArrayData(stringsToAny(z.interfaces), types.String),
			"sources":            llx.ArrayData(stringsToAny(z.sources), types.String),
			"services":           llx.ArrayData(stringsToAny(z.services), types.String),
			"ports":              llx.ArrayData(stringsToAny(z.ports), types.String),
			"masquerade":         llx.BoolData(z.masquerade),
			"forwardPorts":       llx.ArrayData(stringsToAny(z.forwardPorts), types.String),
			"sourcePorts":        llx.ArrayData(stringsToAny(z.sourcePorts), types.String),
			"icmpBlocks":         llx.ArrayData(stringsToAny(z.icmpBlocks), types.String),
			"richRules":          llx.ArrayData(richRules, types.Resource("firewalld.richrule")),
			"protocols":          llx.ArrayData(stringsToAny(z.protocols), types.String),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, zone)
	}
	return res, nil
}

// newRichRules creates a firewalld.richrule resource for each rich rule.
func (f *mqlFirewalld) newRichRules(rules []string) ([]any, error) {
	var res []any
	for _, rr := range rules {
		parsed := parseFirewalldRichRule(rr)
		r, err := CreateResource(f.MqlRuntime, "firewalld.richrule", map[string]*llx.RawData{
			"family":              llx.StringData(parsed.family),
			"rule":                llx.StringData(rr),
			"source":              llx.StringData(parsed.source),
			"sourceInverted":      llx.BoolData(parsed.sourceInverted),
			"destination":         llx.StringData(parsed.destination),
			"destinationInverted": llx.BoolData(parsed.destinationInverted),
			"action":              llx.StringData(parsed.action),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func (f *mqlFirewalld) policies() ([]any, error) {
	if err := f.fetchStatus(); err != nil {
		return nil, err
	}
	if f.cacheStatus != "running" {
		return nil, nil
	}

	o, err := CreateResource(f.MqlRuntime, "command", map[string]*llx.RawData{
		"command": llx.StringData("firewall-cmd --list-all-policies"),
	})
	if err != nil {
		return nil, err
	}
	cmd := o.(*mqlCommand)
	exit := cmd.GetExitcode()
	if exit.Error != nil {
		return nil, exit.Error
	}
	if exit.Data != 0 {
		stderr := cmd.GetStderr().Data
		if err := firewalldPoliciesError(exit.Data, stderr); err != nil {
			return nil, err
		}
		return nil, nil
	}

	var res []any
	for _, p := range parseFirewalldPolicies(cmd.GetStdout().Data) {
		richRules, err := f.newRichRules(p.richRules)
		if err != nil {
			return nil, err
		}
		policy, err := CreateResource(f.MqlRuntime, "firewalld.policy", map[string]*llx.RawData{
			"name":         llx.StringData(p.name),
			"active":       llx.BoolData(p.active),
			"disabled":     llx.BoolData(p.disabled),
			"priority":     llx.IntData(p.priority),
			"target":       llx.StringData(p.target),
			"ingressZones": llx.ArrayData(stringsToAny(p.ingressZones), types.String),
			"egressZones":  llx.ArrayData(stringsToAny(p.egressZones), types.String),
			"services":     llx.ArrayData(stringsToAny(p.services), types.String),
			"ports":        llx.ArrayData(stringsToAny(p.ports), types.String),
			"protocols":    llx.ArrayData(stringsToAny(p.protocols), types.String),
			"masquerade":   llx.BoolData(p.masquerade),
			"forwardPorts": llx.ArrayData(stringsToAny(p.forwardPorts), types.String),
			"sourcePorts":  llx.ArrayData(stringsToAny(p.sourcePorts), types.String),
			"icmpBlocks":   llx.ArrayData(stringsToAny(p.icmpBlocks), types.String),
			"richRules":    llx.ArrayData(richRules, types.Resource("firewalld.richrule")),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, policy)
	}
	return res, nil
}

// firewalldPoliciesError classifies a failed `firewall-cmd --list-all-policies`.
// It returns nil when the firewalld release has no policies (before 0.9), whose
// argument parser rejects the option with exit code 2.
func firewalldPoliciesError(exitcode int64, stderr string) error {
	msg := strings.TrimSpace(stderr)
	if strings.Contains(msg, "unrecognized arguments: --list-all-policies") {
		return nil
	}
	err := fmt.Errorf("firewall-cmd --list-all-policies failed (exit %d): %s", exitcode, msg)
	if isFirewalldAuthzError(msg) {
		return llx.Forbidden(err)
	}
	return err
}

// parseFirewalldPolicies parses the output of `firewall-cmd --list-all-policies`.
// A policy block has the layout of a zone block with the keys disable (2.x),
// priority, ingress-zones and egress-zones instead of the zone's interfaces and
// sources. A disabled policy is headed "name (disabled)", an enabled policy
// that is in effect "name (active)".
func parseFirewalldPolicies(output string) []parsedZone {
	return parseFirewalldZones(output)
}

// stringsToAny converts a string slice to []any for llx.ArrayData.
func stringsToAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// parsedZone holds the parsed output of a single zone block from firewall-cmd --list-all-zones.
type parsedZone struct {
	name               string
	target             string
	icmpBlockInversion bool
	active             bool
	interfaces         []string
	sources            []string
	services           []string
	ports              []string
	masquerade         bool
	forwardPorts       []string
	sourcePorts        []string
	icmpBlocks         []string
	richRules          []string
	protocols          []string
	// Policy keys; zone blocks do not carry them.
	disabled     bool
	priority     int64
	ingressZones []string
	egressZones  []string
}

// parseFirewalldZones parses the output of `firewall-cmd --list-all-zones`.
//
// Example format:
//
//	public (active)
//	  target: default
//	  icmp-block-inversion: no
//	  interfaces: eth0
//	  sources:
//	  services: cockpit dhcpv6-client ssh
//	  ports: 8080/tcp
//	  protocols:
//	  forward: yes
//	  masquerade: no
//	  forward-ports:
//	    port=2022:proto=tcp:toport=22:toaddr=
//	  source-ports:
//	  icmp-blocks:
//	  rich rules:
//	    rule family="ipv4" source address="10.0.0.0/8" accept
//
// Rich rules are always listed one per line below their key. Forward ports
// are too since firewalld 0.9; older releases print them space-separated on
// the key's line.
func parseFirewalldZones(output string) []parsedZone {
	var zones []parsedZone
	var current *parsedZone
	inRichRules := false
	inForwardPorts := false

	for line := range strings.SplitSeq(output, "\n") {
		// Zone header: starts at column 0, non-empty, not indented
		if len(line) > 0 && line[0] != ' ' && line[0] != '\t' {
			if current != nil {
				zones = append(zones, *current)
			}
			z := parsedZone{}
			header := strings.TrimSpace(line)
			// Parse "public (active)" or "dmz"
			if idx := strings.Index(header, " ("); idx != -1 {
				z.name = header[:idx]
				z.active = strings.Contains(header[idx:], "active")
			} else {
				z.name = header
			}
			current = &z
			inRichRules = false
			inForwardPorts = false
			continue
		}

		if current == nil {
			continue
		}

		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		// Rich rules continuation: indented lines after "rich rules:" header
		if inRichRules {
			if strings.HasPrefix(trimmed, "rule ") {
				current.richRules = append(current.richRules, trimmed)
				continue
			}
			// If it doesn't start with "rule ", it's a new key
			inRichRules = false
		}
		if inForwardPorts {
			if strings.HasPrefix(trimmed, "port=") {
				current.forwardPorts = append(current.forwardPorts, trimmed)
				continue
			}
			inForwardPorts = false
		}

		// key: value pairs
		key, value, found := strings.Cut(trimmed, ": ")
		if !found {
			// Handle "rich rules:" with no value on same line
			switch strings.TrimSuffix(trimmed, ":") {
			case "rich rules":
				inRichRules = true
			case "forward-ports":
				inForwardPorts = true
			}
			// Also handle lines like "key:" with no value
			continue
		}
		value = strings.TrimSpace(value)

		switch key {
		case "target":
			current.target = value
		case "icmp-block-inversion":
			current.icmpBlockInversion = value == "yes"
		case "interfaces":
			current.interfaces = splitNonEmpty(value)
		case "sources":
			current.sources = splitNonEmpty(value)
		case "services":
			current.services = splitNonEmpty(value)
		case "ports":
			current.ports = splitNonEmpty(value)
		case "protocols":
			current.protocols = splitNonEmpty(value)
		case "masquerade":
			current.masquerade = value == "yes"
		case "forward-ports":
			current.forwardPorts = splitNonEmpty(value)
			inForwardPorts = true
		case "source-ports":
			current.sourcePorts = splitNonEmpty(value)
		case "icmp-blocks":
			current.icmpBlocks = splitNonEmpty(value)
		case "disable":
			current.disabled = value == "yes"
		case "priority":
			if n, err := strconv.ParseInt(value, 10, 64); err == nil {
				current.priority = n
			}
		case "ingress-zones":
			current.ingressZones = splitNonEmpty(value)
		case "egress-zones":
			current.egressZones = splitNonEmpty(value)
		case "rich rules":
			inRichRules = true
			// Value on the same line as "rich rules:" is unusual but handle it
			if value != "" && strings.HasPrefix(value, "rule ") {
				current.richRules = append(current.richRules, value)
			}
		}
	}
	if current != nil {
		zones = append(zones, *current)
	}
	return zones
}

// splitNonEmpty splits a space-separated string and returns nil for empty input.
func splitNonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Fields(s)
}

// parsedRichRule holds the parsed components of a firewalld rich rule.
type parsedRichRule struct {
	family              string
	source              string
	sourceInverted      bool
	destination         string
	destinationInverted bool
	action              string
}

// parseFirewalldRichRule extracts structured fields from a rich rule string.
// Example: `rule family="ipv4" source address="10.0.0.0/8" accept`
// Example: `rule family="ipv4" source NOT address="127.0.0.1" destination NOT address="127.0.0.1" drop`
func parseFirewalldRichRule(rule string) parsedRichRule {
	var rr parsedRichRule

	// Extract family
	if _, after, ok := strings.Cut(rule, `family="`); ok {
		if val, _, ok := strings.Cut(after, `"`); ok {
			rr.family = val
		}
	}

	// Extract source address — prefer the NOT-inverted form so `source NOT address="..."`
	// isn't misread as a plain source match via a short-circuit on `address="..."`.
	// firewalld 0.6 (RHEL 7) prints an inverted destination as `destination not`.
	rr.source, rr.sourceInverted = richRuleAddress(rule, "source")
	rr.destination, rr.destinationInverted = richRuleAddress(rule, "destination")

	// Extract action. The action element follows the match elements and may
	// carry its own options (`reject type="icmp-host-prohibited"`, `accept
	// limit value="2/m"`), so it is not always the last token. A rule with a
	// log element and no action reports "log".
	hasLog := false
	for _, tok := range richRuleTokens(rule) {
		switch tok {
		case "accept", "reject", "drop", "mark":
			rr.action = tok
		case "log":
			hasLog = true
		}
	}
	if rr.action == "" && hasLog {
		rr.action = "log"
	}

	return rr
}

// richRuleAddress returns the address of a rich rule's source or destination
// element and whether it is inverted with NOT.
func richRuleAddress(rule, element string) (string, bool) {
	for _, inv := range []struct {
		prefix   string
		inverted bool
	}{
		{element + ` NOT address="`, true},
		{element + ` not address="`, true},
		{element + ` address="`, false},
	} {
		if _, after, ok := strings.Cut(rule, inv.prefix); ok {
			if val, _, ok := strings.Cut(after, `"`); ok {
				return val, inv.inverted
			}
		}
	}
	return "", false
}

// richRuleTokens splits a rich rule on spaces outside double quotes, so a
// keyword inside a value such as `prefix="drop "` is not read as a token.
func richRuleTokens(rule string) []string {
	var tokens []string
	var cur strings.Builder
	inQuote := false
	for _, r := range rule {
		switch {
		case r == '"':
			inQuote = !inQuote
			cur.WriteRune(r)
		case r == ' ' && !inQuote:
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}
