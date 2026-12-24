// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package export

import (
	"slices"
	"strings"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/utils/urlx"
)

// withoutSecretOptions removes the connection options that hold a credential,
// on the asset and on its related assets at any depth. Several providers pass
// the value of a flag such as --token in the options instead of in the
// connection's credentials. URLs in the remaining options lose their user
// information. It changes the given asset, so the caller passes a clone.
func withoutSecretOptions(a *inventory.Asset) *inventory.Asset {
	if a == nil {
		return nil
	}
	for _, conn := range a.Connections {
		for key, value := range conn.GetOptions() {
			if isSecretOption(key, value) {
				delete(conn.Options, key)
				log.Debug().Str("asset", a.GetName()).Str("option", key).Msg("left a credential out of the written asset")
				continue
			}
			conn.Options[key] = urlx.WithoutUserinfo(value)
		}
	}
	for _, related := range a.RelatedAssets {
		withoutSecretOptions(related)
	}
	return a
}

// secretWords are the words of an option name that say its value is a
// credential.
var secretWords = []string{"token", "secret", "password", "passwd", "passphrase", "totp"}

// describingWords end the name of an option that says something about a
// credential, or where it is, and does not hold it: identity-token-file.
var describingWords = []string{"file", "path", "name", "type", "url"}

// plainKeyOptions are the options that end in "key" and hold a public value or
// the path of a key file.
var plainKeyOptions = []string{"public-key", "client-key", "tls-key"}

// isSecretOption reports whether a connection option holds a credential. The
// options carry no such mark themselves, so the name decides. Provider options
// are named after their flags: words in lower case, joined with dashes.
func isSecretOption(key, value string) bool {
	if strings.Contains(value, "PRIVATE KEY-----") {
		return true
	}
	name := strings.ReplaceAll(strings.ToLower(key), "_", "-")
	words := strings.Split(name, "-")
	last := words[len(words)-1]
	if slices.Contains(describingWords, last) {
		return false
	}
	for _, word := range words {
		if slices.Contains(secretWords, word) {
			return true
		}
	}
	// api-key, access-key, private-key, but not access-key-id
	return len(words) > 1 && last == "key" && !slices.Contains(plainKeyOptions, name)
}
