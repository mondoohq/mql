// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"os"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
)

const (
	// EnvAuthToken is the token variable the Netlify CLI reads.
	EnvAuthToken = "NETLIFY_AUTH_TOKEN"
	// EnvAPIToken is the token variable the Netlify Terraform provider reads.
	EnvAPIToken = "NETLIFY_API_TOKEN"
	// EnvDeprecatedToken is a name only this provider reads. It is removed in Mondoo 16.
	EnvDeprecatedToken = "NETLIFY_TOKEN"
)

var deprecatedTokenWarning sync.Once

// TokenFromEnv returns the token from the environment, or the empty string.
// It logs a deprecation warning once per process when the token comes from
// NETLIFY_TOKEN.
func TokenFromEnv() string {
	token, name := tokenFromEnv(os.Getenv)
	if name == EnvDeprecatedToken {
		deprecatedTokenWarning.Do(func() {
			log.Warn().Msgf("%s is deprecated and will be removed in Mondoo 16, use %s instead", EnvDeprecatedToken, EnvAuthToken)
		})
	}
	if name != "" {
		log.Debug().Str("source", name).Msg("netlify> using token from environment")
	}
	return token
}

// tokenFromEnv returns the first non-empty token variable and its name.
func tokenFromEnv(getenv func(string) string) (string, string) {
	for _, name := range []string{EnvAuthToken, EnvAPIToken, EnvDeprecatedToken} {
		if token := strings.TrimSpace(getenv(name)); token != "" {
			return token, name
		}
	}
	return "", ""
}
