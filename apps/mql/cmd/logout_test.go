// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cmd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"gopkg.in/yaml.v3"

	"go.mondoo.com/mql/cli/config"
	cli_errors "go.mondoo.com/mql/cli/errors"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
)

const (
	logoutAgentMrn = "//agents.api.mondoo.app/spaces/test-space/agents/a1"
	logoutSaMrn    = "//agents.api.mondoo.app/spaces/test-space/serviceaccounts/sa1"
)

type fakeAgentManager struct {
	pingErr       error
	unregisterErr error
	unregistered  []string
}

func (f *fakeAgentManager) PingPong(context.Context, *upstream.Ping) (*upstream.Pong, error) {
	return &upstream.Pong{}, f.pingErr
}

func (f *fakeAgentManager) UnRegisterAgent(_ context.Context, in *upstream.Mrn) (*upstream.Confirmation, error) {
	f.unregistered = append(f.unregistered, in.Mrn)
	return &upstream.Confirmation{}, f.unregisterErr
}

// writeLogoutConfig writes a registered-client config and returns its path
// and the bytes written.
func writeLogoutConfig(t *testing.T) (string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mondoo.yml")
	data := []byte("agent_mrn: " + logoutAgentMrn + "\n" +
		"mrn: " + logoutSaMrn + "\n" +
		"space_mrn: //captain.api.mondoo.app/spaces/test-space\n" +
		"private_key: key\n" +
		"certificate: cert\n")
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return path, data
}

func logoutOpts() *config.Config {
	opts := &config.Config{}
	opts.AgentMrn = logoutAgentMrn
	opts.ServiceAccountMrn = logoutSaMrn
	opts.PrivateKey = "key"
	opts.Certificate = "cert"
	return opts
}

// A client the platform cannot be reached for, or refuses to unregister, is
// still registered: logout must fail and keep agent_mrn so it can be retried.
func TestUnregisterClient_FailureKeepsConfig(t *testing.T) {
	for name, tc := range map[string]struct {
		fake             *fakeAgentManager
		wantUnregistered []string
	}{
		"platform unreachable": {
			fake: &fakeAgentManager{pingErr: errors.New("connection refused")},
		},
		"unregister rejected": {
			fake:             &fakeAgentManager{unregisterErr: status.Error(codes.InvalidArgument, "agent mrn is invalid")},
			wantUnregistered: []string{logoutAgentMrn},
		},
	} {
		t.Run(name, func(t *testing.T) {
			path, before := writeLogoutConfig(t)

			err := unregisterClient(context.Background(), tc.fake, logoutOpts(), path)
			require.Error(t, err)
			assert.Equal(t, tc.wantUnregistered, tc.fake.unregistered)

			after, readErr := os.ReadFile(path)
			require.NoError(t, readErr)
			assert.Equal(t, string(before), string(after), "the config of a client that is still registered must not change")
		})
	}
}

func TestUnregisterClient_RemovesAgentMrn(t *testing.T) {
	path, _ := writeLogoutConfig(t)
	fake := &fakeAgentManager{}

	require.NoError(t, unregisterClient(context.Background(), fake, logoutOpts(), path))
	assert.Equal(t, []string{logoutAgentMrn}, fake.unregistered)

	after, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.NotContains(t, string(after), "agent_mrn")
	assert.Contains(t, string(after), logoutSaMrn)
}

// Each failure exits with its own code and leaves the config as it was.
//   - No agent_mrn: the config holds a service account credential, not a
//     registered client. Logout must stop without asking the platform to
//     unregister an empty MRN.
//   - The platform answers with an error: the client is still registered, and
//     the error must reach the caller.
func TestLogoutCmd_Failures(t *testing.T) {
	for name, tc := range map[string]struct {
		agentMrn     string
		wantExitCode int
		wantRequests bool
		wantErr      string
	}{
		"no registered client": {
			wantExitCode: ConfigurationErrorCode,
		},
		"platform error": {
			agentMrn:     logoutAgentMrn,
			wantExitCode: 1,
			wantRequests: true,
			wantErr:      "could not log out client " + logoutAgentMrn,
		},
	} {
		t.Run(name, func(t *testing.T) {
			var requests atomic.Int32
			endpoint := httptestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				w.WriteHeader(http.StatusInternalServerError)
			}))

			// A key that parses, so that the command gets as far as the
			// platform unless it stops at the missing agent_mrn.
			key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			require.NoError(t, err)
			der, err := x509.MarshalPKCS8PrivateKey(key)
			require.NoError(t, err)

			settings := map[string]string{
				"api_endpoint": endpoint,
				"mrn":          logoutSaMrn,
				"space_mrn":    "//captain.api.mondoo.app/spaces/test-space",
				"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
				"certificate":  "cert",
			}
			if tc.agentMrn != "" {
				settings["agent_mrn"] = tc.agentMrn
			}
			path := filepath.Join(t.TempDir(), "mondoo.yml")
			before, err := yaml.Marshal(settings)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(path, before, 0o600))

			// RunE is called directly, so PreRun does not bind --force:
			// viper.Set stands in for it, and viper.Reset clears it and the
			// config afterwards. LogoutCmd is package-level, so the flags RunE
			// sets on it are reset too. Not t.Parallel() for the same reason.
			viper.Reset()
			t.Cleanup(viper.Reset)
			viper.SetConfigFile(path)
			require.NoError(t, viper.ReadInConfig())
			viper.Set("force", true)
			t.Cleanup(func() {
				LogoutCmd.SilenceUsage = false
				LogoutCmd.SilenceErrors = false
			})

			err = LogoutCmd.RunE(LogoutCmd, nil)

			var cmdErr *cli_errors.CommandError
			require.ErrorAs(t, err, &cmdErr)
			assert.Equal(t, tc.wantExitCode, cmdErr.ExitCode())
			assert.Equal(t, tc.wantRequests, requests.Load() > 0, "requests to the platform")
			if tc.wantErr != "" {
				assert.Contains(t, cmdErr.Error(), tc.wantErr)
			}

			after, readErr := os.ReadFile(path)
			require.NoError(t, readErr)
			assert.Equal(t, string(before), string(after), "the config must not change")
		})
	}
}
