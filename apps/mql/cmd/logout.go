// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cmd

import (
	"context"
	"os"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"go.mondoo.com/mql/cli/config"
	cli_errors "go.mondoo.com/mql/cli/errors"
	"go.mondoo.com/mql/providers"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	rangerUtils "go.mondoo.com/mql/utils/ranger"
)

func init() {
	rootCmd.AddCommand(LogoutCmd)
	LogoutCmd.Flags().Bool("force", false, "Force the logout without confirmation")
	LogoutCmd.Flags().Bool("insecure", false, "Allow revoking a login session over unencrypted http to a non-loopback server")
}

var LogoutCmd = &cobra.Command{
	Use:     "logout",
	Aliases: []string{"unregister"},
	Short:   "Log out from Mondoo Platform",
	Long: `
Unregisters a client that was registered with a registration token and
revokes its credential, so it cannot be used again.

A service account credential is not a registered client. Revoke it by
deleting the service account in Mondoo Platform.
`,
	PreRun: func(cmd *cobra.Command, args []string) {
		_ = viper.BindPFlag("force", cmd.Flags().Lookup("force"))
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		defer providers.Coordinator.Shutdown()
		var err error

		// its perfectly fine not to have a config here, therefore we ignore errors
		opts, optsErr := config.Read()
		if optsErr != nil {
			return errors.Wrap(optsErr, "could not load configuration")
		}

		// print the used config to the user
		config.DisplayUsedConfig()

		// A short-lived interactive login session has no registered client to
		// unregister: revoke it and drop the credential.
		if opts.IsOAuthSession() {
			insecure, _ := cmd.Flags().GetBool("insecure")
			return logoutSession(opts, insecure)
		}

		// check valid client authentication
		serviceAccount := opts.GetServiceCredential()
		if serviceAccount == nil {
			return cli_errors.NewCommandError(errors.Wrap(err, "could not initialize client authentication"), ConfigurationErrorCode)
		}

		// Logout unregisters the client that agent_mrn names. Without one the
		// config holds a plain service account credential (or an SSH or WIF
		// one, or a client that already logged out): there is no registration
		// to revoke, and the platform answers an empty MRN with "agent mrn is
		// invalid".
		if opts.AgentMrn == "" {
			cmd.SilenceUsage = true
			cmd.SilenceErrors = true
			log.Error().Str("credential", serviceAccount.Mrn).Msgf("nothing to log out: the configuration names no registered client (agent_mrn is empty). Logout revokes registered clients only. To revoke a service account, delete it in Mondoo Platform; to replace the credential, run `%s login --token`", cmd.Root().Name())
			return cli_errors.NewCommandError(nil, ConfigurationErrorCode)
		}

		plugins := rangerUtils.DefaultRangerPlugins(opts.GetFeatures(), nil)
		certAuth, err := upstream.NewServiceAccountRangerPlugin(serviceAccount)
		if err != nil {
			log.Error().Err(err).Msg("could not initialize client authentication")
			return cli_errors.NewCommandError(nil, ConfigurationErrorCode)
		}
		plugins = append(plugins, certAuth)

		httpClient, err := opts.GetHttpClient()
		if err != nil {
			return cli_errors.NewCommandError(errors.Wrap(err, "error while creating Mondoo API client"), 1)
		}
		client, err := upstream.NewAgentManagerClient(opts.UpstreamApiEndpoint(), httpClient, plugins...)
		if err != nil {
			log.Error().Err(err).Msg("could not initialize connection to Mondoo Platform")
			return cli_errors.NewCommandError(nil, ConfigurationErrorCode)
		}

		if !viper.GetBool("force") {
			log.Info().Msg("are you sure you want to revoke client access to Mondoo Platform? Use --force if you are sure")
			return cli_errors.NewCommandError(errors.New("--force is required to logout"), ConfigurationErrorCode)
		}

		// A failure from here on is not a usage error: don't print the help
		// text. The root command logs the returned error, so cobra must not
		// print it too.
		cmd.SilenceUsage = true
		cmd.SilenceErrors = true

		agentMrn := opts.AgentMrn
		if err := unregisterClient(context.Background(), client, opts, viper.ConfigFileUsed()); err != nil {
			return cli_errors.NewCommandError(errors.Wrapf(err, "could not log out client %s", agentMrn), 1)
		}

		log.Info().Msgf("Bye bye, space cat. Client %s unregistered successfully", agentMrn)
		return nil
	},
}

// agentUnregisterer is the part of the AgentManager API that logout uses.
type agentUnregisterer interface {
	PingPong(ctx context.Context, in *upstream.Ping) (*upstream.Pong, error)
	UnRegisterAgent(ctx context.Context, in *upstream.Mrn) (*upstream.Confirmation, error)
}

// unregisterClient revokes the registered client opts.AgentMrn on the
// platform, then removes agent_mrn from the config file at path. The file is
// rewritten only after the platform confirms: a client that is still
// registered keeps its agent_mrn, so logout can be run again.
func unregisterClient(ctx context.Context, client agentUnregisterer, opts *config.Config, path string) error {
	if _, err := client.PingPong(ctx, &upstream.Ping{}); err != nil {
		return errors.Wrap(err, "communication with Mondoo Platform failed")
	}
	log.Info().Msgf("client %s authenticated successfully", opts.ServiceAccountMrn)

	if _, err := client.UnRegisterAgent(ctx, &upstream.Mrn{Mrn: opts.AgentMrn}); err != nil {
		return errors.Wrap(err, "failed to unregister client")
	}

	// The client is unregistered. Remove it from the config if there is a
	// file; a config from MONDOO_CONFIG_BASE64 has none. The private key and
	// certificate stay: the platform has revoked them.
	if _, err := os.Stat(path); err != nil {
		return nil
	}
	log.Debug().Str("path", path).Msg("remove client information from config")

	opts.AgentMrn = ""

	// Preserve the on-disk serialization format: a config loaded from
	// JSON must be written back as JSON, not silently converted to YAML.
	// The file holds credentials, so it is written with group and other
	// permissions removed and is never widened.
	data, marshalErr := config.MarshalConfig(path, opts)
	if marshalErr != nil {
		// Don't write on a marshal failure; a nil payload would truncate
		// the existing config file.
		log.Error().Err(marshalErr).Msg("could not update Mondoo config")
	} else if writeErr := config.WritePrivateFile(path, data); writeErr != nil {
		log.Error().Err(writeErr).Msg("could not update Mondoo config")
	}
	return nil
}

// logoutSession revokes an interactive login session on the server (best
// effort) and removes its credential from the config.
func logoutSession(opts *config.Config, insecure bool) error {
	// The session is the user's own: name them, not a client.
	who := opts.Authentication.UserEmail
	if who == "" {
		who = opts.ServiceAccountMrn
	}

	// Revocation goes to the login server the session came from.
	issuer := sessionIssuer(opts)
	httpClient, err := opts.GetHttpClient()
	if err != nil {
		log.Warn().Err(err).Msg("could not create http client, the session is only removed locally")
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		// The revocation endpoint must use https, or http to a loopback
		// server, unless --insecure is set.
		err = revokeSession(insecure)(ctx, httpClient, issuer, opts.Token)
		cancel()
		if err != nil {
			log.Warn().Err(err).Msg("could not revoke the session on the server, it expires on its own")
		} else {
			log.Debug().Str("user", who).Msg("session revoked")
		}
	}

	path := viper.ConfigFileUsed()
	if fi, err := os.Stat(path); err == nil {
		opts.ClearCredentials()
		data, marshalErr := config.MarshalConfig(path, opts)
		if marshalErr != nil {
			log.Error().Err(marshalErr).Msg("could not update Mondoo config")
			return cli_errors.ExitCode1WithoutError
		}
		if writeErr := os.WriteFile(path, data, fi.Mode()); writeErr != nil {
			log.Error().Err(writeErr).Msg("could not update Mondoo config")
			return cli_errors.ExitCode1WithoutError
		}
	}

	log.Info().Msgf("Logged out. The login session of %s is removed", who)
	return nil
}
