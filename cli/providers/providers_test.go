// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package providers

import (
	"os"
	"os/exec"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// A provider flag whose shorthand collides with an already-registered flag
// (e.g. -f for the global output-format) must not panic the CLI. The
// colliding shorthand is dropped and the long flag stays usable.
func TestAttachFlag_ShorthandCollisionDoesNotPanic(t *testing.T) {
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.StringP("output-format", "f", "json", "global output format")

	require.NotPanics(t, func() {
		attachFlag(flags, plugin.Flag{
			Long:  "values",
			Short: "f",
			Type:  plugin.FlagType_List,
			Desc:  "provider flag that reuses -f",
		})
	})

	// long flag is registered, shorthand still belongs to the original owner
	assert.NotNil(t, flags.Lookup("values"), "long flag should be attached")
	assert.Equal(t, "output-format", flags.ShorthandLookup("f").Name, "shorthand should remain with the original flag")
}

// A non-colliding shorthand is preserved.
func TestAttachFlag_FreeShorthandPreserved(t *testing.T) {
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)

	attachFlag(flags, plugin.Flag{
		Long:  "namespace",
		Short: "n",
		Type:  plugin.FlagType_String,
		Desc:  "release namespace",
	})

	f := flags.Lookup("namespace")
	require.NotNil(t, f)
	assert.Equal(t, "n", f.Shorthand, "free shorthand should be preserved")
}

// Measured: the flag sets of the weaviate, clickhousecloud and mysqldb
// connectors in providers/<p>/config/config.go on main, 2026-12-26.
func TestAskFlagTarget(t *testing.T) {
	weaviate := []plugin.Flag{
		{Long: "host"},
		{Long: "api-key", Option: plugin.FlagOption_Password},
		{Long: "ask-api-key", Option: plugin.FlagOption_AskInput},
	}
	clickhouseCloud := []plugin.Flag{
		{Long: "organization-id"},
		{Long: "api-key"},
		{Long: "api-secret", Option: plugin.FlagOption_Password},
		{Long: "ask-secret", Option: plugin.FlagOption_AskInput},
	}

	target, ok := askFlagTarget(weaviate, "ask-api-key")
	require.True(t, ok)
	assert.Equal(t, "api-key", target, "the flag named like the prompt flag wins")

	target, ok = askFlagTarget(clickhouseCloud, "ask-secret")
	require.True(t, ok)
	assert.Equal(t, "api-secret", target, "no --secret flag, so the only password flag is set")

	// Synthetic: two password flags and no flag named like the prompt; no
	// target shows this today.
	_, ok = askFlagTarget([]plugin.Flag{
		{Long: "password", Option: plugin.FlagOption_Password},
		{Long: "token", Option: plugin.FlagOption_Password},
		{Long: "ask-secret", Option: plugin.FlagOption_AskInput},
	}, "ask-secret")
	assert.False(t, ok, "an ambiguous prompt flag fills in nothing")
}

func TestMarkFlagsRequiredRecordsPromptTargets(t *testing.T) {
	cmd := &cobra.Command{Use: "clickhousecloud"}
	markFlagsRequired(cmd, []plugin.Flag{
		{Long: "api-secret", Option: plugin.FlagOption_Password},
		{Long: "ask-secret", Option: plugin.FlagOption_AskInput},
		{Long: "ask-pass"},
	})
	assert.Equal(t, "ask-secret=api-secret", cmd.Annotations["ask-flags"])

	// Synthetic: a prompt flag with no target is left out, not recorded.
	cmd = &cobra.Command{Use: "x"}
	markFlagsRequired(cmd, []plugin.Flag{{Long: "ask-thing", Option: plugin.FlagOption_AskInput}})
	assert.Empty(t, cmd.Annotations["ask-flags"])
}

// Arguments that the provider rejects must end the command with exit code 1,
// after the error and the help. The command exits the process, so it runs in a
// child process. The sbom provider is always builtin and rejects an unknown
// format while it parses the arguments.
func TestInvalidConnectorArgsExitCode(t *testing.T) {
	if os.Getenv("TEST_INVALID_CONNECTOR_ARGS") == "1" {
		existing, err := providers.ListActive()
		require.NoError(t, err)
		root := &cobra.Command{Use: "run"}
		attachProvidersToCmd(existing, &Command{
			Command: root,
			Run:     func(*cobra.Command, *providers.Runtime, *plugin.ParseCLIRes) { os.Exit(3) },
		})
		root.SetArgs([]string{"sbom", "file.json", "--format", "bogus"})
		require.NoError(t, root.Execute())
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestInvalidConnectorArgsExitCode$")
	cmd.Env = append(os.Environ(), "TEST_INVALID_CONNECTOR_ARGS=1", "MONDOO_AUTO_UPDATE=false", "PROVIDERS_PATH="+t.TempDir())
	out, err := cmd.CombinedOutput()

	var exitErr *exec.ExitError
	require.ErrorAs(t, err, &exitErr, string(out))
	assert.Equal(t, 1, exitErr.ExitCode())
	assert.Contains(t, string(out), "bogus")
	assert.Contains(t, string(out), "Usage:")
}
