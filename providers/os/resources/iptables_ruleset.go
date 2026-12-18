// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"regexp"
	"slices"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// Rules files the iptables services restore at boot, in the order they are
// tried: iptables-services on Red Hat, iptables-persistent on Debian, and
// the iptables package on Arch.
var (
	iptablesRulesFiles  = []string{"/etc/sysconfig/iptables", "/etc/iptables/rules.v4", "/etc/iptables/iptables.rules"}
	ip6tablesRulesFiles = []string{"/etc/sysconfig/ip6tables", "/etc/iptables/rules.v6", "/etc/iptables/ip6tables.rules"}
)

// reChainCounters matches the `[pkts:bytes]` counters at the end of a
// `:CHAIN POLICY [pkts:bytes]` line.
var reChainCounters = regexp.MustCompile(`\s+\[\d+:\d+\]$`)

// normalizeIptablesSave turns iptables-save output, or a rules file in its
// format, into the lines that define the ruleset: comments and blank lines
// are dropped, and so are packet and byte counters, which iptables-save
// prints on chain lines even without -c (with real values on the legacy
// backend) and before each rule with -c.
func normalizeIptablesSave(content string) []string {
	res := []string{}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch {
		case strings.HasPrefix(line, ":"):
			line = reChainCounters.ReplaceAllString(line, "")
		case strings.HasPrefix(line, "["):
			line = reCounterPrefix.ReplaceAllString(line, "")
		}
		res = append(res, line)
	}
	return res
}

// loadedRuleset is the normalized ruleset from a loaded iptables-save dump.
// The dump is unavailable when iptables-save printed nothing, which it does
// both for a kernel with no tables loaded and, on old versions, for a scan
// without root. Only root's empty output is an empty ruleset.
func loadedRuleset(runtime *plugin.Runtime, binary string, dump *SavedDump, available bool, err error) ([]any, error) {
	if err != nil {
		return nil, err
	}
	if available && dump != nil {
		return llx.TArr2Raw(normalizeIptablesSave(dump.Raw)), nil
	}

	raw, err := CreateResource(runtime, "command", map[string]*llx.RawData{
		"command": llx.StringData(rulesetRootCheckCmd(binary)),
	})
	if err != nil {
		return nil, err
	}
	cmd := raw.(*mqlCommand)
	exit := cmd.GetExitcode()
	if exit.Error != nil {
		return nil, exit.Error
	}
	switch {
	case exit.Data == 0 && strings.TrimSpace(cmd.GetStdout().Data) == "":
		return []any{}, nil
	case exit.Data == rulesetNotRootExit:
		return nil, llx.Forbidden(errors.New("cannot read the loaded ruleset: " + binary + "-save needs root"))
	}
	return nil, errors.New("cannot read the loaded ruleset: " + binary + "-save is not installed or failed: " + strings.TrimSpace(cmd.GetStderr().Data))
}

// rulesetNotRootExit is the exit code rulesetRootCheckCmd uses for a scan
// that does not run as root.
const rulesetNotRootExit = 77

func rulesetRootCheckCmd(binary string) string {
	return `[ "$(id -u)" = 0 ] || exit 77; ` + binary + "-save"
}

func (i *mqlIptables) ruleset() ([]any, error) {
	dump, available, err := i.loadDump()
	return loadedRuleset(i.MqlRuntime, "iptables", dump, available, err)
}

func (i *mqlIp6tables) ruleset() ([]any, error) {
	dump, available, err := i.loadDump()
	return loadedRuleset(i.MqlRuntime, "ip6tables", dump, available, err)
}

// firstExistingFile returns the first of paths that exists on the asset, or
// "" when none does.
func firstExistingFile(runtime *plugin.Runtime, paths []string) string {
	fs := runtime.Connection.(shared.Connection).FileSystem()
	for _, p := range paths {
		st, err := fs.Stat(p)
		if err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

func (i *mqlIptables) savedRules() (*mqlIptablesRulesFile, error) {
	path := firstExistingFile(i.MqlRuntime, iptablesRulesFiles)
	if path == "" {
		i.SavedRules.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(i.MqlRuntime, "iptables.rulesFile", map[string]*llx.RawData{"path": llx.StringData(path)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlIptablesRulesFile), nil
}

func (i *mqlIp6tables) savedRules() (*mqlIp6tablesRulesFile, error) {
	path := firstExistingFile(i.MqlRuntime, ip6tablesRulesFiles)
	if path == "" {
		i.SavedRules.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(i.MqlRuntime, "ip6tables.rulesFile", map[string]*llx.RawData{"path": llx.StringData(path)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlIp6tablesRulesFile), nil
}

// rulesFileContent reads a rules file through the file resource. It reports
// false when the file does not exist.
func rulesFileContent(runtime *plugin.Runtime, path string) (*mqlFile, string, bool, error) {
	raw, err := CreateResource(runtime, "file", map[string]*llx.RawData{"path": llx.StringData(path)})
	if err != nil {
		return nil, "", false, err
	}
	f := raw.(*mqlFile)
	exists := f.GetExists()
	if exists.Error != nil {
		return f, "", false, exists.Error
	}
	if !exists.Data {
		return f, "", false, nil
	}
	content := f.GetContent()
	if content.Error != nil {
		return f, "", false, content.Error
	}
	return f, content.Data, true, nil
}

// rulesetsEqual compares a rules file's ruleset with the loaded one.
func rulesetsEqual(saved, loaded *plugin.TValue[[]any]) (bool, error) {
	if saved.Error != nil {
		return false, saved.Error
	}
	if saved.IsNull() {
		return false, nil
	}
	if loaded.Error != nil {
		return false, loaded.Error
	}
	return slices.Equal(saved.Data, loaded.Data), nil
}

func (r *mqlIptablesRulesFile) id() (string, error) {
	return "iptables.rulesFile:" + r.Path.Data, nil
}

func (r *mqlIptablesRulesFile) file() (*mqlFile, error) {
	f, _, _, err := rulesFileContent(r.MqlRuntime, r.Path.Data)
	return f, err
}

func (r *mqlIptablesRulesFile) ruleset() ([]any, error) {
	_, content, exists, err := rulesFileContent(r.MqlRuntime, r.Path.Data)
	if err != nil {
		return nil, err
	}
	if !exists {
		r.Ruleset.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return llx.TArr2Raw(normalizeIptablesSave(content)), nil
}

func (r *mqlIptablesRulesFile) matchesLoaded() (bool, error) {
	raw, err := CreateResource(r.MqlRuntime, "iptables", map[string]*llx.RawData{})
	if err != nil {
		return false, err
	}
	return rulesetsEqual(r.GetRuleset(), raw.(*mqlIptables).GetRuleset())
}

func (r *mqlIp6tablesRulesFile) id() (string, error) {
	return "ip6tables.rulesFile:" + r.Path.Data, nil
}

func (r *mqlIp6tablesRulesFile) file() (*mqlFile, error) {
	f, _, _, err := rulesFileContent(r.MqlRuntime, r.Path.Data)
	return f, err
}

func (r *mqlIp6tablesRulesFile) ruleset() ([]any, error) {
	_, content, exists, err := rulesFileContent(r.MqlRuntime, r.Path.Data)
	if err != nil {
		return nil, err
	}
	if !exists {
		r.Ruleset.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return llx.TArr2Raw(normalizeIptablesSave(content)), nil
}

func (r *mqlIp6tablesRulesFile) matchesLoaded() (bool, error) {
	raw, err := CreateResource(r.MqlRuntime, "ip6tables", map[string]*llx.RawData{})
	if err != nil {
		return false, err
	}
	return rulesetsEqual(r.GetRuleset(), raw.(*mqlIp6tables).GetRuleset())
}
