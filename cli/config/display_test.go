// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"bytes"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
)

func TestDisplayUsedConfig_MissingFile(t *testing.T) {
	prevLogger, prevPath, prevLoaded := log.Logger, UserProvidedPath, LoadedConfig
	t.Cleanup(func() { log.Logger, UserProvidedPath, LoadedConfig = prevLogger, prevPath, prevLoaded })
	var buf bytes.Buffer
	log.Logger = zerolog.New(&buf).Level(zerolog.InfoLevel)
	UserProvidedPath = "/tmp/does-not-exist/mondoo.yml"
	LoadedConfig = false

	DisplayUsedConfigForLogin()
	assert.Empty(t, buf.String(), "login creates the file, so a missing one is not worth a warning")

	DisplayUsedConfig()
	assert.Contains(t, buf.String(), `"level":"warn"`)
	assert.Contains(t, buf.String(), "could not load configuration file /tmp/does-not-exist/mondoo.yml")
}

// Synthetic: a configuration from the AWS parameter store has no local file.
func TestDisplayUsedConfig_Remote(t *testing.T) {
	prevLogger, prevPath, prevSource, prevLoaded := log.Logger, Path, Source, LoadedConfig
	t.Cleanup(func() { log.Logger, Path, Source, LoadedConfig = prevLogger, prevPath, prevSource, prevLoaded })
	viper.Reset()
	t.Cleanup(viper.Reset)
	var buf bytes.Buffer
	log.Logger = zerolog.New(&buf)
	Path = "aws-ssm-ps://region/us-east-1/parameter/mondoo"
	Source = "--config"
	LoadedConfig = true

	DisplayUsedConfig()
	assert.Contains(t, buf.String(), "loaded configuration from "+Path+" (set by --config)")
}

func TestDescribeSource(t *testing.T) {
	assert.Equal(t, "(set by --config)", describeSource("--config"))
	assert.Equal(t, "(set by $MONDOO_CONFIG_PATH)", describeSource("$MONDOO_CONFIG_PATH"))
	assert.Equal(t, "(default location)", describeSource("default"))
}
