// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package auth

import (
	"bytes"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/logger"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func TestAuthOptionLogsNoCredential(t *testing.T) {
	var out bytes.Buffer
	prevLog, prevLevel, prevOut := log.Logger, zerolog.GlobalLevel(), logger.LogOutputWriter
	t.Cleanup(func() {
		log.Logger, logger.LogOutputWriter = prevLog, prevOut
		zerolog.SetGlobalLevel(prevLevel)
	})
	log.Logger, logger.LogOutputWriter = zerolog.New(&out), &out
	zerolog.SetGlobalLevel(zerolog.DebugLevel)

	for _, typ := range []vault.CredentialType{
		vault.CredentialType_password,
		vault.CredentialType_bearer,
		vault.CredentialType_private_key, // not used for registries
	} {
		out.Reset()
		AuthOption("registry.example.com/app", []*vault.Credential{{
			Type: typ, User: "user", Secret: []byte("dummy-value"), Password: "dummy-value",
		}})
		assert.NotEmpty(t, out.String())
		assert.NotContains(t, out.String(), "dummy-value")
		assert.NotContains(t, out.String(), "ZHVtbXktdmFsdWU", "base64 of the value")
	}
	assert.Contains(t, out.String(), `"type":"private_key"`)
}
