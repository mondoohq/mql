// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"regexp"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/resources/solarisadmin"
	"go.mondoo.com/mql/types"
)

// validIpadmName matches a protocol or property name as ipadm prints them,
// such as tcp or _conn_req_max_q. Names go into a command line.
var validIpadmName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]*$`)

func (s *mqlSolarisIpadm) id() (string, error) {
	return "solaris.ipadm", nil
}

func ipadmPropertyArgs(p solarisadmin.IpadmProperty) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"protocol":   llx.StringData(p.Protocol),
		"name":       llx.StringData(p.Name),
		"current":    llx.StringDataPtr(p.Current),
		"persistent": llx.StringDataPtr(p.Persistent),
		"default":    llx.StringDataPtr(p.Default),
		"possible":   llx.ArrayData(stringsToAny(p.Possible), types.String),
	}
}

func (s *mqlSolarisIpadm) protocolProperties() ([]any, error) {
	if err := requireSolaris(s.MqlRuntime, "solaris.ipadm"); err != nil {
		return nil, err
	}
	out, err := runSolarisCommand(s.MqlRuntime, "ipadm show-prop -c -o "+solarisadmin.ShowPropFields)
	if err != nil {
		return nil, err
	}
	props, err := solarisadmin.ParseShowProp(out)
	if err != nil {
		return nil, llx.MalformedData(err)
	}
	res := make([]any, 0, len(props))
	for _, p := range props {
		args := ipadmPropertyArgs(p)
		args["exists"] = llx.BoolTrue
		r, err := CreateResource(s.MqlRuntime, "solaris.ipadm.property", args)
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func (s *mqlSolarisIpadm) interfaceProperties() ([]any, error) {
	if err := requireSolaris(s.MqlRuntime, "solaris.ipadm"); err != nil {
		return nil, err
	}
	out, err := runSolarisCommand(s.MqlRuntime, "ipadm show-ifprop -c -o "+solarisadmin.ShowIfpropFields)
	if err != nil {
		return nil, err
	}
	props, err := solarisadmin.ParseShowIfprop(out)
	if err != nil {
		return nil, llx.MalformedData(err)
	}
	res := make([]any, 0, len(props))
	for _, p := range props {
		args := ipadmPropertyArgs(p)
		args["interface"] = llx.StringData(p.Interface)
		r, err := CreateResource(s.MqlRuntime, "solaris.ipadm.interfaceProperty", args)
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func (p *mqlSolarisIpadmProperty) id() (string, error) {
	return "solaris.ipadm.property/" + p.Protocol.Data + "/" + p.Name.Data, nil
}

// initSolarisIpadmProperty reads one property with `ipadm show-prop -p`,
// which also answers for private properties the full list leaves out.
func initSolarisIpadmProperty(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	protocol, err := ipadmNameArg(args, "protocol")
	if err != nil {
		return nil, nil, err
	}
	name, err := ipadmNameArg(args, "name")
	if err != nil {
		return nil, nil, err
	}
	if err := requireSolaris(runtime, "solaris.ipadm.property"); err != nil {
		return nil, nil, err
	}
	command := fmt.Sprintf("ipadm show-prop -c -o %s -p %s %s", solarisadmin.ShowPropFields, name, protocol)
	res, err := execSolarisCommand(runtime, command)
	if err != nil {
		return nil, nil, err
	}
	if solarisadmin.IpadmUnknownProperty(res.stderr) {
		return ipadmMissingProperty(protocol, name), nil, nil
	}
	if res.exit != 0 {
		return nil, nil, solarisCommandError(command, res.exit, res.stderr)
	}
	out := res.stdout
	props, err := solarisadmin.ParseShowProp(out)
	if err != nil {
		return nil, nil, llx.MalformedData(err)
	}
	for _, p := range props {
		if p.Name == name {
			return ipadmRequestedProperty(p, protocol, name), nil, nil
		}
	}
	// ipadm accepts some names as aliases and prints the property under
	// another name, such as _send_redirects as send-redirects. -p names one
	// property, so a single row is the one asked for.
	if len(props) == 1 {
		return ipadmRequestedProperty(props[0], protocol, name), nil, nil
	}
	return nil, nil, fmt.Errorf("solaris.ipadm.property %s of protocol %s not found", name, protocol)
}

// ipadmRequestedProperty keeps the protocol and name asked for, so the id
// matches the request.
func ipadmRequestedProperty(p solarisadmin.IpadmProperty, protocol, name string) map[string]*llx.RawData {
	p.Protocol = protocol
	p.Name = name
	args := ipadmPropertyArgs(p)
	args["exists"] = llx.BoolTrue
	return args
}

// ipadmMissingProperty is a property this Solaris release does not know.
func ipadmMissingProperty(protocol, name string) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"protocol":   llx.StringData(protocol),
		"name":       llx.StringData(name),
		"exists":     llx.BoolFalse,
		"current":    llx.NilData,
		"persistent": llx.NilData,
		"default":    llx.NilData,
		"possible":   llx.ArrayData([]any{}, types.String),
	}
}

func ipadmNameArg(args map[string]*llx.RawData, key string) (string, error) {
	raw := args[key]
	if raw == nil {
		return "", errors.New("solaris.ipadm.property requires a " + key)
	}
	v, ok := raw.Value.(string)
	if !ok || !validIpadmName.MatchString(v) {
		return "", fmt.Errorf("solaris.ipadm.property: invalid %s %q", key, raw.Value)
	}
	return v, nil
}

func (p *mqlSolarisIpadmInterfaceProperty) id() (string, error) {
	return "solaris.ipadm.interfaceProperty/" + p.Interface.Data + "/" + p.Protocol.Data + "/" + p.Name.Data, nil
}
