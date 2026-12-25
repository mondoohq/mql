// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sync"

	"k8s.io/client-go/rest"
)

// DiscoveryCache shares one Discovery, and the API clients it holds, between
// the connections of a scan that talk to the same cluster as the same identity.
type DiscoveryCache struct {
	mx    sync.Mutex
	cache map[string]*Discovery
}

func NewDiscoveryCache() *DiscoveryCache {
	return &DiscoveryCache{
		cache: make(map[string]*Discovery),
	}
}

// Get returns the Discovery for key, building it from the config newConfig
// returns on first use. newConfig is where the caller authenticates, so that
// this too happens once.
// key must name both the cluster and the credential (see CredentialKey): a
// Discovery holds clients authenticated as one identity, so two identities
// sharing an API server URL must not share one.
func (d *DiscoveryCache) Get(key string, newConfig func() (*rest.Config, error)) (*Discovery, error) {
	d.mx.Lock()
	defer d.mx.Unlock()
	if d.cache[key] != nil {
		return d.cache[key], nil
	}

	config, err := newConfig()
	if err != nil {
		return nil, err
	}
	discovery, err := NewDiscovery(config)
	if err != nil {
		return nil, err
	}

	d.cache[key] = discovery

	return discovery, nil
}

// CredentialKey identifies the cluster and the credential of config, and how the
// server is trusted (CA, skipped verification) and reached. Call it
// on the config as the kubeconfig describes it, before a credential plugin is
// replaced by a minted token: the plugin's command and arguments name the
// identity, while each minted token differs. extra carries what the config does
// not show: options that change the identity (the kubelogin flow), and the proxy
// URL, which the config holds only as a function.
//
// Secrets are hashed, never kept in the key.
func CredentialKey(config *rest.Config, extra ...string) string {
	id := struct {
		ServerName      string
		Insecure        bool
		CAFile          string
		CAData          []byte
		Username        string
		Password        string
		BearerToken     string
		BearerTokenFile string
		CertFile        string
		CertData        []byte
		KeyFile         string
		KeyData         []byte
		Exec            any
		AuthProvider    any
		Impersonate     rest.ImpersonationConfig
		Extra           []string
	}{
		ServerName:      config.ServerName,
		Insecure:        config.Insecure,
		CAFile:          config.CAFile,
		CAData:          config.CAData,
		Username:        config.Username,
		Password:        config.Password,
		BearerToken:     config.BearerToken,
		BearerTokenFile: config.BearerTokenFile,
		CertFile:        config.CertFile,
		CertData:        config.CertData,
		KeyFile:         config.KeyFile,
		KeyData:         config.KeyData,
		Impersonate:     config.Impersonate,
		Extra:           extra,
	}
	if e := config.ExecProvider; e != nil {
		id.Exec = struct {
			Command string
			Args    []string
			Env     any
		}{e.Command, e.Args, e.Env}
	}
	if a := config.AuthProvider; a != nil {
		id.AuthProvider = a
	}
	// Strings, byte slices and string maps always marshal, and json.Marshal
	// sorts map keys, so equal configs give equal keys.
	raw, _ := json.Marshal(id)
	sum := sha256.Sum256(raw)
	return config.Host + "|" + hex.EncodeToString(sum[:])
}
