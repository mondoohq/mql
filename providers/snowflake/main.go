// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"io"
	"log"
	"os"

	gosnowflake "github.com/snowflakedb/gosnowflake/v2"
	"go.mondoo.com/mql/cli/prof"
	"go.mondoo.com/mql/logger"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/snowflake/provider"
)

func main() {
	// Set environment variables to control the behavior of the provider
	// This is required for the snowflake api that is used by the provider
	os.Setenv("SF_TF_NO_INSTRUMENTED_SQL", "1")
	os.Setenv("SF_TF_GOSNOWFLAKE_LOG_LEVEL", "error")
	// The following line changes the log level to debug
	_ = gosnowflake.GetLogger().SetLogLevel("error")
	log.SetOutput(io.Discard)
	logger.CliCompactLogger(logger.LogOutputWriter)
	// MONDOO_PROVIDER_PROF exposes the pprof endpoints of this provider process.
	prof.InitProfilerFor("MONDOO_PROVIDER_PROF")
	plugin.Start(os.Args, provider.Init())
}
