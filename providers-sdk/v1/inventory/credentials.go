// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package inventory

import "go.mondoo.com/mql/providers-sdk/v1/vault"

// PasswordSecret returns the secret of the first password credential whose
// User is user, or "" if there is none. Providers use it to read API keys that
// were handed over as credentials, so the keys stay out of the connection
// options, which are not treated as secret. A credential with an empty secret
// does not count.
func (cfg *Config) PasswordSecret(user string) string {
	for _, cred := range cfg.GetCredentials() {
		if cred.GetType() == vault.CredentialType_password && cred.GetUser() == user && len(cred.GetSecret()) > 0 {
			return string(cred.GetSecret())
		}
	}
	return ""
}
