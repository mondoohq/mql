// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package resources

import (
	"strings"

	"github.com/rs/zerolog/log"
	winres "go.mondoo.com/mql/providers/os/resources/windows"
	"golang.org/x/sys/windows"
)

// lookupAccountSids resolves names through LookupAccountName, the API
// NTAccount.Translate wraps, so a local scan spawns no PowerShell for endpoint
// protection to score. Unresolvable names are dropped, as on the PowerShell path.
func lookupAccountSids(names []string) (map[string]string, bool) {
	res := make(map[string]string, len(names))
	var byName map[string]string
	for _, name := range names {
		sid, _, _, err := windows.LookupSID("", name)
		if err == nil {
			res[name] = sid.String()
			continue
		}
		if byName == nil {
			byName = untranslatableSidNames()
		}
		if sid, ok := byName[strings.ToLower(name)]; ok {
			res[name] = sid
			continue
		}
		log.Debug().Str("account", name).Err(err).Msg("could not resolve account name to a SID")
	}
	return res, true
}

// untranslatableSidNames maps the lower-cased DOMAIN\name of each
// UntranslatableNameSids entry, as this host translates it, to the SID.
func untranslatableSidNames() map[string]string {
	res := map[string]string{}
	for _, s := range winres.UntranslatableNameSids {
		sid, err := windows.StringToSid(s)
		if err != nil {
			continue
		}
		account, domain, _, err := sid.LookupAccount("")
		if err != nil {
			continue
		}
		name := account
		if domain != "" {
			name = domain + `\` + account
		}
		res[strings.ToLower(name)] = s
	}
	return res
}
