// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cloudcreds

import (
	"encoding/json"
	"sort"
)

// dockerAuth declares only the secret keys of an `auths` entry, for
// presence. `auth` holds the base64 of user name and password and is never
// decoded. username and email are not declared.
type dockerAuth struct {
	Auth          present `json:"auth"`
	Password      present `json:"password"`
	IdentityToken present `json:"identitytoken"`
	RegistryToken present `json:"registrytoken"`
}

type dockerConfig struct {
	Auths       map[string]dockerAuth `json:"auths"`
	CredHelpers map[string]present    `json:"credHelpers"`
}

// ParseDockerConfig reads `~/.docker/config.json`. One entry per registry
// in `auths` or `credHelpers`, with the registry, without any user
// information, as name and server. hasSecret is true for an `auth`,
// `password`, `identitytoken` or `registrytoken` value, and false for a
// registry whose credential is in a credential helper or store.
func ParseDockerConfig(data []byte) ([]Entry, error) {
	var c dockerConfig
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, jsonError(KindDockerConfig, err)
	}

	// sorted, so that the position of a registry whose name is not kept is
	// stable
	raw := make([]string, 0, len(c.Auths)+len(c.CredHelpers))
	for server := range c.Auths {
		raw = append(raw, server)
	}
	for server := range c.CredHelpers {
		if _, ok := c.Auths[server]; !ok {
			raw = append(raw, server)
		}
	}
	sort.Strings(raw)

	byKey := map[string]*Entry{}
	keys := []string{}
	for i, server := range raw {
		name := endpoint(server)
		key := entryKey("registry/", name, i)
		e := byKey[key]
		if e == nil {
			e = &Entry{Kind: KindDockerConfig, Key: key, Name: name, Server: name}
			byKey[key] = e
			keys = append(keys, key)
		}
		a := c.Auths[server]
		e.HasSecret = e.HasSecret || bool(a.Auth) || bool(a.Password) || bool(a.IdentityToken) || bool(a.RegistryToken)
	}

	sort.Strings(keys)
	res := make([]Entry, 0, len(keys))
	for _, k := range keys {
		res = append(res, *byKey[k])
	}
	return res, nil
}
