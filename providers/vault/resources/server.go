// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strings"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/vault/connection"
	"go.mondoo.com/mql/types"
)

// serverConfig is the sanitized configuration of the server, read once for
// all the fields that come from it.
func (r *mqlVault) serverConfig() (*connection.ServerConfig, error) {
	return r.config.get(func() (*connection.ServerConfig, error) {
		return vaultClient(r.MqlRuntime).ServerConfig(context.Background())
	})
}

func (r *mqlVault) listeners() ([]any, error) {
	cfg, err := r.serverConfig()
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(cfg.Listeners))
	for i := range cfg.Listeners {
		l, err := newListener(r.MqlRuntime, &cfg.Listeners[i])
		if err != nil {
			return nil, err
		}
		res = append(res, l)
	}
	return res, nil
}

func newListener(runtime *plugin.Runtime, l *connection.Listener) (plugin.Resource, error) {
	tlsDisabled, err := l.TLSDisabled()
	if err != nil {
		return nil, err
	}
	minVersion, err := l.TLSMinVersion()
	if err != nil {
		return nil, err
	}
	requireClientCert, err := l.Bool("tls_require_and_verify_client_cert")
	if err != nil {
		return nil, err
	}
	disableClientCerts, err := l.Bool("tls_disable_client_certs")
	if err != nil {
		return nil, err
	}
	return CreateResource(runtime, ResourceVaultListener, map[string]*llx.RawData{
		// One address takes one listener, so type and address identify it.
		"__id":                          llx.StringData("vault.listener/" + l.Type + "/" + l.Address()),
		"type":                          llx.StringData(l.Type),
		"address":                       llx.StringData(l.Address()),
		"tlsDisabled":                   llx.BoolData(tlsDisabled),
		"tlsMinVersion":                 llx.StringData(minVersion),
		"tlsMaxVersion":                 llx.StringData(l.String("tls_max_version")),
		"tlsCipherSuites":               llx.ArrayData(stringList(l.List("tls_cipher_suites")), types.String),
		"tlsCertFile":                   llx.StringData(l.String("tls_cert_file")),
		"tlsRequireAndVerifyClientCert": llx.BoolData(requireClientCert),
		"tlsDisableClientCerts":         llx.BoolData(disableClientCerts),
		"xForwardedForAuthorizedAddrs":  llx.ArrayData(stringList(l.List("x_forwarded_for_authorized_addrs")), types.String),
		"options":                       llx.MapData(stringMap(l.Options()), types.String),
	})
}

func (r *mqlVault) rawStorageEndpoint() (bool, error) {
	cfg, err := r.serverConfig()
	if err != nil {
		return false, err
	}
	return cfg.RawStorageEndpoint, nil
}

func (r *mqlVault) uiEnabled() (bool, error) {
	cfg, err := r.serverConfig()
	if err != nil {
		return false, err
	}
	return cfg.EnableUI, nil
}

func (r *mqlVault) introspectionEndpoint() (bool, error) {
	cfg, err := r.serverConfig()
	if err != nil {
		return false, err
	}
	return cfg.IntrospectionEndpoint, nil
}

func (r *mqlVault) mlockDisabled() (bool, error) {
	cfg, err := r.serverConfig()
	if err != nil {
		return false, err
	}
	if cfg.DisableMlock == nil {
		r.MlockDisabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *cfg.DisableMlock, nil
}

func (r *mqlVault) logLevel() (string, error) {
	cfg, err := r.serverConfig()
	if err != nil {
		return "", err
	}
	return strings.ToLower(cfg.LogLevel), nil
}

func (r *mqlVault) defaultLeaseTtlSeconds() (int64, error) {
	cfg, err := r.serverConfig()
	if err != nil {
		return 0, err
	}
	return int64(cfg.DefaultLeaseTTL), nil
}

func (r *mqlVault) maxLeaseTtlSeconds() (int64, error) {
	cfg, err := r.serverConfig()
	if err != nil {
		return 0, err
	}
	return int64(cfg.MaxLeaseTTL), nil
}

func (r *mqlVault) keyStatus() (*connection.KeyStatus, error) {
	return r.key.get(func() (*connection.KeyStatus, error) {
		return vaultClient(r.MqlRuntime).KeyStatus(context.Background())
	})
}

func (r *mqlVault) encryptionKeyTerm() (int64, error) {
	k, err := r.keyStatus()
	if err != nil {
		return 0, err
	}
	return k.Term, nil
}

func (r *mqlVault) encryptionKeyInstalledAt() (*time.Time, error) {
	k, err := r.keyStatus()
	if err != nil {
		return nil, err
	}
	t := parseTime(k.InstallTime)
	if t == nil {
		r.EncryptionKeyInstalledAt.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return t, nil
}

func (r *mqlVault) encryptionKeyEncryptions() (int64, error) {
	k, err := r.keyStatus()
	if err != nil {
		return 0, err
	}
	if k.Encryptions == nil {
		r.EncryptionKeyEncryptions.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return *k.Encryptions, nil
}

func (r *mqlVault) rotateConfig() (*connection.RotateConfig, error) {
	return r.rotate.get(func() (*connection.RotateConfig, error) {
		return vaultClient(r.MqlRuntime).RotateConfig(context.Background())
	})
}

func (r *mqlVault) encryptionKeyAutoRotate() (bool, error) {
	c, err := r.rotateConfig()
	if err != nil {
		return false, err
	}
	return c.Enabled, nil
}

func (r *mqlVault) encryptionKeyRotationIntervalSeconds() (int64, error) {
	c, err := r.rotateConfig()
	if err != nil {
		return 0, err
	}
	return int64(c.Interval), nil
}

func (r *mqlVault) encryptionKeyRotationMaxOperations() (int64, error) {
	c, err := r.rotateConfig()
	if err != nil {
		return 0, err
	}
	return c.MaxOperations, nil
}
