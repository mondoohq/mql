// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/plist"
	"go.mondoo.com/mql/types"
)

// alfPlistLocations holds the ALF preferences file, which is where the
// firewall settings were stored through macOS 14. macOS 15 and later neither
// write nor read it; a copy left by an upgrade keeps the pre-upgrade values.
//
// /usr/libexec/ApplicationFirewall/com.apple.alf.plist is deliberately NOT
// listed. That file is the factory-default template the OS ships with, not
// live state: it is owned by root inside a SIP-protected directory and always
// reads globalstate 0 / stealthenabled 0. Recent macOS releases no longer
// write /Library/Preferences/com.apple.alf.plist at all, so treating the
// template as a fallback reported the firewall as disabled with stealth mode
// off on every such machine, whatever the firewall was actually doing.
// macos.firewall reads the live state from socketfilterfw instead.
var alfPlistLocations = []string{
	"/Library/Preferences/com.apple.alf.plist",
}

func initMacosAlf(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	conn := runtime.Connection.(shared.Connection)

	if args == nil {
		args = map[string]*llx.RawData{}
	}

	var plistLocation string
	fs := conn.FileSystem()
	for _, loc := range alfPlistLocations {
		log.Debug().Str("location", loc).Msg("Checking for ALF configuration")
		s, err := fs.Stat(loc)
		if err == nil && !s.IsDir() {
			log.Debug().Str("location", loc).Msg("Found ALF configuration")
			plistLocation = loc
			break
		}
	}

	if plistLocation == "" {
		return nil, nil, errors.New("ALF configuration not found")
	}

	f, err := fs.Open(plistLocation)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	alfConfig, err := plist.Decode(f)
	if err != nil {
		return nil, nil, err
	}

	for arg, key := range map[string]string{
		"allowDownloadSignedEnabled": "allowdownloadsignedenabled",
		"allowSignedEnabled":         "allowsignedenabled",
		"firewallUnload":             "firewallunload",
		"globalState":                "globalstate",
		"loggingEnabled":             "loggingenabled",
		"loggingOption":              "loggingoption",
		"stealthEnabled":             "stealthenabled",
	} {
		args[arg] = alfIntArg(alfConfig, key)
	}
	args["version"] = alfStringArg(alfConfig, "version")
	args["exceptions"] = alfSliceArg(alfConfig, "exceptions", types.Dict)
	args["applications"] = alfSliceArg(alfConfig, "applications", types.Dict)
	args["explicitAuths"] = alfExplicitAuthsArg(alfConfig)

	return args, nil, nil
}

// The preferences file is not guaranteed to carry every key, so each field is
// read on its own: a missing key is a null field, a key of an unexpected type
// is an error on that field. Neither may take down the provider.

func alfIntArg(config plist.Data, key string) *llx.RawData {
	v, ok := config[key]
	if !ok {
		return &llx.RawData{Type: types.Int}
	}
	f, ok := v.(float64)
	if !ok {
		return &llx.RawData{Type: types.Int, Error: fmt.Errorf("ALF config key %q is not a number", key)}
	}
	return llx.IntData(int64(f))
}

func alfStringArg(config plist.Data, key string) *llx.RawData {
	v, ok := config[key]
	if !ok {
		return &llx.RawData{Type: types.String}
	}
	s, ok := v.(string)
	if !ok {
		return &llx.RawData{Type: types.String, Error: fmt.Errorf("ALF config key %q is not a string", key)}
	}
	return llx.StringData(s)
}

func alfSliceArg(config plist.Data, key string, elem types.Type) *llx.RawData {
	typ := types.Array(elem)
	v, ok := config[key]
	if !ok {
		return &llx.RawData{Type: typ}
	}
	list, ok := v.([]any)
	if !ok {
		return &llx.RawData{Type: typ, Error: fmt.Errorf("ALF config key %q is not an array", key)}
	}
	return llx.ArrayData(list, elem)
}

// alfExplicitAuthsArg lists the id of each explicitauths entry. An entry that
// is not a dict with a string id is skipped.
func alfExplicitAuthsArg(config plist.Data) *llx.RawData {
	raw := alfSliceArg(config, "explicitauths", types.Dict)
	list, ok := raw.Value.([]any)
	if !ok {
		raw.Type = types.Array(types.String)
		return raw
	}
	ids := []any{}
	for _, e := range list {
		entry, ok := e.(map[string]any)
		if !ok {
			continue
		}
		if id, ok := entry["id"].(string); ok {
			ids = append(ids, id)
		}
	}
	return llx.ArrayData(ids, types.String)
}
