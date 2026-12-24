// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package macos

import (
	"fmt"
	"io"
	"strings"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/plist"
)

const (
	currentHostDomains           = "defaults -currentHost domains"
	currentHostDomainPreferences = "defaults -currentHost export %s -"
	userDomains                  = "defaults domains"
	userDomainPreferences        = "defaults export %s -"
)

func NewPreferences(c shared.Connection) *Preferences {
	return &Preferences{
		connection: c,
	}
}

type Preferences struct {
	connection shared.Connection
}

func (p *Preferences) UserPreferences() (map[string]map[string]any, error) {
	return p.preferences(userDomains, userDomainPreferences)
}

func (p *Preferences) UserHostPreferences() (map[string]map[string]any, error) {
	return p.preferences(currentHostDomains, currentHostDomainPreferences)
}

func (p *Preferences) preferences(domainCmd string, preferencesCmd string) (map[string]map[string]any, error) {
	c, err := p.connection.RunCommand(domainCmd)
	if err != nil {
		return nil, err
	}

	domains, err := ParseDomains(c.Stdout)
	if err != nil {
		return nil, err
	}

	res := map[string]map[string]any{}

	for i := range domains {
		domain := domains[i]

		// defaults reads a leading dash as an option and has no "--" to end them
		if domain == "" || strings.HasPrefix(domain, "-") {
			log.Debug().Str("domain", domain).Msg("defaults cannot export this macOS preferences domain, skipping it")
			continue
		}

		c, err := p.connection.RunCommand(fmt.Sprintf(preferencesCmd, shared.ShellEscape(domain)))
		if err != nil {
			return nil, err
		}

		data, err := ParsePreferences(c.Stdout)
		if err != nil {
			// One domain macOS wrote in a form we cannot decode must not
			// hide the preferences of every other domain.
			log.Warn().Err(err).Str("domain", domain).Msg("cannot parse macOS preferences domain, skipping it")
			continue
		}

		res[domain] = data
	}

	return res, nil
}

func ParseDomains(r io.Reader) ([]string, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}

	res := strings.Split(string(data), ",")

	for i := range res {
		res[i] = strings.TrimSpace(res[i])
	}
	return res, nil
}

func ParsePreferences(input io.Reader) (map[string]any, error) {
	decoder, err := plist.NewDecoder(input)
	if err != nil {
		return nil, err
	}

	var data map[string]any
	err = decoder.Decode(&data)
	if err != nil {
		return nil, err
	}
	plist.StringifyWideDates(data)
	return data, nil
}
