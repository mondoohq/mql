// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/powershell"
	"go.mondoo.com/mql/providers/os/resources/windows"
	"go.mondoo.com/mql/types"
)

// mqlWindowsFirewallInternal holds the filter collections of every rule. They
// are fetched together by one script, on the first read of a field that needs
// them, and shared by all rules.
type mqlWindowsFirewallInternal struct {
	filtersOnce   sync.Once
	filters       map[string]*windows.WindowsFirewallRuleFilters
	failedFilters map[string]windows.WindowsFirewallFilterError
	filtersErr    error
}

func (w *mqlWindowsFirewallProfile) id() (string, error) {
	return w.InstanceID.Data, nil
}

func (w *mqlWindowsFirewallRule) id() (string, error) {
	return w.InstanceID.Data, nil
}

func (w *mqlWindowsFirewall) settings() (map[string]any, error) {
	conn := w.MqlRuntime.Connection.(shared.Connection)

	// query firewall profiles
	encodedCmd := powershell.Encode(windows.FIREWALL_SETTINGS)
	executedCmd, err := conn.RunCommand(encodedCmd)
	if err != nil {
		return nil, err
	}

	if executedCmd.ExitStatus != 0 {
		stderr, err := io.ReadAll(executedCmd.Stderr)
		if err != nil {
			return nil, err
		}
		return nil, errors.New("failed to retrieve computer info: " + string(stderr))
	}

	fwSettings, err := windows.ParseWindowsFirewallSettings(executedCmd.Stdout)
	if err != nil {
		return nil, err
	}
	return convert.JsonToDict(fwSettings)
}

func (w *mqlWindowsFirewall) profiles() ([]any, error) {
	conn := w.MqlRuntime.Connection.(shared.Connection)

	// query firewall profiles
	encodedCmd := powershell.Encode(windows.FIREWALL_PROFILES)
	executedCmd, err := conn.RunCommand(encodedCmd)
	if err != nil {
		return nil, err
	}

	if executedCmd.ExitStatus != 0 {
		stderr, err := io.ReadAll(executedCmd.Stderr)
		if err != nil {
			return nil, err
		}
		return nil, errors.New("failed to retrieve firewall profiles: " + string(stderr))
	}

	fwProfiles, err := windows.ParseWindowsFirewallProfiles(executedCmd.Stdout)
	if err != nil {
		return nil, err
	}

	// convert firewall profiles to MQL resource
	mqlFwProfiles := make([]any, len(fwProfiles))
	for i, p := range fwProfiles {

		mqlFwProfile, err := CreateResource(w.MqlRuntime, "windows.firewall.profile", map[string]*llx.RawData{
			"instanceID":                      llx.StringData(p.InstanceID),
			"name":                            llx.StringData(p.Name),
			"enabled":                         llx.IntData(p.Enabled),
			"defaultInboundAction":            llx.IntData(p.DefaultInboundAction),
			"defaultOutboundAction":           llx.IntData(p.DefaultOutboundAction),
			"allowInboundRules":               llx.IntData(p.AllowInboundRules),
			"allowLocalFirewallRules":         llx.IntData(p.AllowLocalFirewallRules),
			"allowLocalIPsecRules":            llx.IntData(p.AllowLocalIPsecRules),
			"allowUserApps":                   llx.IntData(p.AllowUserApps),
			"allowUserPorts":                  llx.IntData(p.AllowUserPorts),
			"allowUnicastResponseToMulticast": llx.IntData(p.AllowUnicastResponseToMulticast),
			"notifyOnListen":                  llx.IntData(p.NotifyOnListen),
			"enableStealthModeForIPsec":       llx.IntData(p.EnableStealthModeForIPsec),
			"logMaxSizeKilobytes":             llx.IntData(p.LogMaxSizeKilobytes),
			"logAllowed":                      llx.IntData(p.LogAllowed),
			"logBlocked":                      llx.IntData(p.LogBlocked),
			"logIgnored":                      llx.IntData(p.LogIgnored),
			"logFileName":                     llx.StringData(p.LogFileName),
		})
		if err != nil {
			return nil, err
		}

		mqlFwProfiles[i] = mqlFwProfile
	}

	return mqlFwProfiles, nil
}

// runPowershell runs a PowerShell script on the target and returns its
// stdout, turning a non-zero exit into an error that carries stderr.
func runPowershell(conn shared.Connection, script string, what string) (io.Reader, error) {
	executedCmd, err := conn.RunCommand(powershell.Encode(script))
	if err != nil {
		return nil, err
	}

	if executedCmd.ExitStatus != 0 {
		stderr, err := io.ReadAll(executedCmd.Stderr)
		if err != nil {
			return nil, err
		}
		return nil, errors.New("failed to retrieve " + what + ": " + string(stderr))
	}

	return executedCmd.Stdout, nil
}

// stringListData converts a decoded PowerShell string list into MQL data.
// An absent value is reported as null rather than as an empty list, so a
// condition that was never read cannot be mistaken for a rule that matches
// nothing.
func stringListData(values []string, present bool) *llx.RawData {
	if !present {
		return llx.NilData
	}
	list := make([]any, len(values))
	for i := range values {
		list[i] = values[i]
	}
	return llx.ArrayData(list, types.String)
}

// firewallFilterError turns a filter collection the host failed to return
// into the error its conditions report. A refusal (a standard user on
// Windows Server reading the port, address or interface type filters) is
// Forbidden; any other failure is returned unclassified. Without structured
// errors the conditions stay null, as they always have.
func firewallFilterError(failed map[string]windows.WindowsFirewallFilterError, filter string) error {
	f, ok := failed[filter]
	if !ok || !plugin.StructuredErrors() {
		return nil
	}
	err := fmt.Errorf("could not read the firewall rule %s filters: %s", filter, strings.TrimSpace(string(f.Message)))
	if f.Denied {
		return llx.Forbidden(err)
	}
	return err
}

func (w *mqlWindowsFirewall) rules() ([]any, error) {
	conn := w.MqlRuntime.Connection.(shared.Connection)

	// query firewall rules
	stdout, err := runPowershell(conn, windows.FIREWALL_RULES, "firewall rules")
	if err != nil {
		return nil, err
	}

	fwRules, err := windows.ParseWindowsFirewallRules(stdout)
	if err != nil {
		return nil, err
	}

	// convert firewall rules to MQL resource
	mqlFwRules := make([]any, len(fwRules))
	for i, r := range fwRules {
		mqlFwRule, err := CreateResource(w.MqlRuntime, "windows.firewall.rule", map[string]*llx.RawData{
			"instanceID":            llx.StringData(r.InstanceID),
			"name":                  llx.StringData(r.Name),
			"displayName":           llx.StringData(r.DisplayName),
			"description":           llx.StringData(r.Description),
			"displayGroup":          llx.StringData(r.DisplayGroup),
			"enabled":               llx.IntData(r.Enabled),
			"direction":             llx.IntData(r.Direction),
			"action":                llx.IntData(r.Action),
			"edgeTraversalPolicy":   llx.IntData(r.EdgeTraversalPolicy),
			"looseSourceMapping":    llx.BoolData(r.LooseSourceMapping),
			"localOnlyMapping":      llx.BoolData(r.LocalOnlyMapping),
			"primaryStatus":         llx.IntData(r.PrimaryStatus),
			"status":                llx.StringData(r.Status),
			"enforcementStatus":     llx.StringData(r.EnforcementStatus),
			"policyStoreSource":     llx.StringData(r.PolicyStoreSource),
			"policyStoreSourceType": llx.IntData(r.PolicyStoreSourceType),
			"profiles":              stringListData(r.Profiles, len(r.Profiles) > 0),
		})
		if err != nil {
			return nil, err
		}

		mqlFwRules[i] = mqlFwRule
	}

	return mqlFwRules, nil
}

// ruleFilters returns the conditions of every rule, keyed by InstanceID, and
// the filter collections the host failed to return. The conditions live in
// separate filter objects, and reading them takes about as long as listing the
// rules, so the script runs only once a query reads one of them. It runs at
// most once, also when it fails: a retry per rule would repeat a slow failure
// several hundred times.
func (w *mqlWindowsFirewall) ruleFilters() (map[string]*windows.WindowsFirewallRuleFilters, map[string]windows.WindowsFirewallFilterError, error) {
	w.filtersOnce.Do(func() {
		conn := w.MqlRuntime.Connection.(shared.Connection)
		stdout, err := runPowershell(conn, windows.FIREWALL_RULE_FILTERS, "firewall rule filters")
		if err != nil {
			w.filtersErr = err
			return
		}
		w.filters, w.failedFilters, w.filtersErr = windows.ParseWindowsFirewallRuleFilters(stdout)
	})
	return w.filters, w.failedFilters, w.filtersErr
}

// filters returns the conditions of this rule, or the error of the named
// filter collection when the host failed to return it. A rule with no filter
// objects gets an empty set, in which every filter is nil.
func (r *mqlWindowsFirewallRule) filters(collection string) (*windows.WindowsFirewallRuleFilters, error) {
	// windows.firewall has no id, so this is the one instance of the asset.
	fw, err := CreateResource(r.MqlRuntime, "windows.firewall", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	all, failed, err := fw.(*mqlWindowsFirewall).ruleFilters()
	if err != nil {
		return nil, err
	}
	if err := firewallFilterError(failed, collection); err != nil {
		return nil, err
	}
	if f := all[r.InstanceID.Data]; f != nil {
		return f, nil
	}
	return &windows.WindowsFirewallRuleFilters{}, nil
}

// firewallCondition reads one condition from its filter, or sets the field to
// null when the host reported no filter of that kind for the rule. Reporting
// "" for an absent application filter would state as fact that the rule is
// scoped to no program.
func firewallCondition[F, T any](field *plugin.TValue[T], filter *F, err error, read func(*F) T) (T, error) {
	var zero T
	if err != nil {
		return zero, err
	}
	if filter == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return zero, nil
	}
	return read(filter), nil
}

func (r *mqlWindowsFirewallRule) portFilter() (*windows.WindowsFirewallPortFilter, error) {
	f, err := r.filters(windows.FirewallPortFilter)
	if err != nil {
		return nil, err
	}
	return f.Port, nil
}

func (r *mqlWindowsFirewallRule) addressFilter() (*windows.WindowsFirewallAddressFilter, error) {
	f, err := r.filters(windows.FirewallAddressFilter)
	if err != nil {
		return nil, err
	}
	return f.Address, nil
}

func (r *mqlWindowsFirewallRule) securityFilter() (*windows.WindowsFirewallSecurityFilter, error) {
	f, err := r.filters(windows.FirewallSecurityFilter)
	if err != nil {
		return nil, err
	}
	return f.Security, nil
}

func (r *mqlWindowsFirewallRule) protocol() (string, error) {
	filter, err := r.portFilter()
	return firewallCondition(&r.Protocol, filter, err, func(f *windows.WindowsFirewallPortFilter) string {
		return string(f.Protocol)
	})
}

func (r *mqlWindowsFirewallRule) localPorts() ([]any, error) {
	filter, err := r.portFilter()
	return firewallCondition(&r.LocalPorts, filter, err, func(f *windows.WindowsFirewallPortFilter) []any {
		return convert.SliceAnyToInterface(f.LocalPort)
	})
}

func (r *mqlWindowsFirewallRule) remotePorts() ([]any, error) {
	filter, err := r.portFilter()
	return firewallCondition(&r.RemotePorts, filter, err, func(f *windows.WindowsFirewallPortFilter) []any {
		return convert.SliceAnyToInterface(f.RemotePort)
	})
}

func (r *mqlWindowsFirewallRule) icmpTypes() ([]any, error) {
	filter, err := r.portFilter()
	return firewallCondition(&r.IcmpTypes, filter, err, func(f *windows.WindowsFirewallPortFilter) []any {
		return convert.SliceAnyToInterface(f.IcmpType)
	})
}

func (r *mqlWindowsFirewallRule) localAddresses() ([]any, error) {
	filter, err := r.addressFilter()
	return firewallCondition(&r.LocalAddresses, filter, err, func(f *windows.WindowsFirewallAddressFilter) []any {
		return convert.SliceAnyToInterface(f.LocalAddress)
	})
}

func (r *mqlWindowsFirewallRule) remoteAddresses() ([]any, error) {
	filter, err := r.addressFilter()
	return firewallCondition(&r.RemoteAddresses, filter, err, func(f *windows.WindowsFirewallAddressFilter) []any {
		return convert.SliceAnyToInterface(f.RemoteAddress)
	})
}

func (r *mqlWindowsFirewallRule) program() (string, error) {
	f, err := r.filters(windows.FirewallApplicationFilter)
	if err != nil {
		return "", err
	}
	return firewallCondition(&r.Program, f.Application, nil, func(f *windows.WindowsFirewallApplicationFilter) string {
		return string(f.Program)
	})
}

func (r *mqlWindowsFirewallRule) serviceName() (string, error) {
	f, err := r.filters(windows.FirewallServiceFilter)
	if err != nil {
		return "", err
	}
	return firewallCondition(&r.ServiceName, f.Service, nil, func(f *windows.WindowsFirewallServiceFilter) string {
		return string(f.Service)
	})
}

func (r *mqlWindowsFirewallRule) interfaceTypes() ([]any, error) {
	f, err := r.filters(windows.FirewallInterfaceTypeFilter)
	if err != nil {
		return nil, err
	}
	return firewallCondition(&r.InterfaceTypes, f.InterfaceType, nil, func(f *windows.WindowsFirewallInterfaceTypeFilter) []any {
		return convert.SliceAnyToInterface(f.InterfaceType)
	})
}

func (r *mqlWindowsFirewallRule) authorizedUsers() (string, error) {
	filter, err := r.securityFilter()
	return firewallCondition(&r.AuthorizedUsers, filter, err, func(f *windows.WindowsFirewallSecurityFilter) string {
		return string(f.RemoteUser)
	})
}

func (r *mqlWindowsFirewallRule) authorizedComputers() (string, error) {
	filter, err := r.securityFilter()
	return firewallCondition(&r.AuthorizedComputers, filter, err, func(f *windows.WindowsFirewallSecurityFilter) string {
		return string(f.RemoteMachine)
	})
}
