// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// ServerConfig is the answer of sys/config/state/sanitized: the server's
// configuration file without its secrets. Only the settings the provider
// exposes are decoded.
type ServerConfig struct {
	Listeners             []Listener `json:"listeners"`
	RawStorageEndpoint    bool       `json:"raw_storage_endpoint"`
	EnableUI              bool       `json:"enable_ui"`
	IntrospectionEndpoint bool       `json:"introspection_endpoint"`
	// DisableMlock is nil on OpenBao, which removed memory locking.
	DisableMlock    *bool   `json:"disable_mlock"`
	LogLevel        string  `json:"log_level"`
	DefaultLeaseTTL Seconds `json:"default_lease_ttl"`
	MaxLeaseTTL     Seconds `json:"max_lease_ttl"`
}

// Listener is one listener block of the server configuration. Vault returns
// its settings as they were written in the file, so a flag can be a boolean
// (tls_disable = true), a string ("true", "1") or a number. Settings keeps
// them as they came; the methods read them the way Vault does.
type Listener struct {
	Type     string         `json:"type"`
	Settings map[string]any `json:"config"`
}

// ServerConfig reads sys/config/state/sanitized.
func (c *Client) ServerConfig(ctx context.Context) (*ServerConfig, error) {
	var res ServerConfig
	if err := c.Read(ctx, "sys/config/state/sanitized", &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// Address is the address the listener binds to, or the socket path of a
// unix listener.
func (l *Listener) Address() string {
	return l.String("address")
}

// String is a setting as text. A setting written as a list is joined with
// commas, the form Vault accepts for the same setting in a string.
func (l *Listener) String(key string) string {
	switch v := l.Settings[key].(type) {
	case nil:
		return ""
	case string:
		return v
	case []any:
		parts := make([]string, 0, len(v))
		for _, p := range v {
			parts = append(parts, fmt.Sprint(p))
		}
		return strings.Join(parts, ",")
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	default:
		return fmt.Sprint(v)
	}
}

// Bool reads a flag of the listener the way Vault's configuration parser
// does (strconv.ParseBool on its text). An absent flag is false, the default
// of every flag the provider reads. A value Vault would refuse to start with
// is an error, never a guess.
func (l *Listener) Bool(key string) (bool, error) {
	switch v := l.Settings[key].(type) {
	case nil:
		return false, nil
	case bool:
		return v, nil
	case float64:
		return v != 0, nil
	}
	s := strings.TrimSpace(l.String(key))
	if s == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(s)
	if err != nil {
		return false, fmt.Errorf("cannot read %s = %q of listener %s as a boolean", key, s, l.Address())
	}
	return b, nil
}

// List reads a setting that holds a list. Vault accepts a comma-separated
// string or a list for these.
func (l *Listener) List(key string) []string {
	res := []string{}
	switch v := l.Settings[key].(type) {
	case nil:
	case []any:
		for _, p := range v {
			if s := strings.TrimSpace(fmt.Sprint(p)); s != "" {
				res = append(res, s)
			}
		}
	default:
		for _, p := range strings.Split(l.String(key), ",") {
			if s := strings.TrimSpace(p); s != "" {
				res = append(res, s)
			}
		}
	}
	return res
}

// DefaultTLSMinVersion is the minimum TLS version of a listener whose
// configuration sets none, in Vault and in OpenBao.
const DefaultTLSMinVersion = "tls12"

// TLSDisabled reports whether the listener serves plain HTTP. A unix socket
// listener never serves TLS.
func (l *Listener) TLSDisabled() (bool, error) {
	if l.Type == "unix" {
		return true, nil
	}
	return l.Bool("tls_disable")
}

// TLSMinVersion is the lowest TLS version the listener accepts: the
// configured one, Vault's default when none is configured, and empty when
// the listener serves no TLS.
func (l *Listener) TLSMinVersion() (string, error) {
	disabled, err := l.TLSDisabled()
	if err != nil || disabled {
		return "", err
	}
	if v := l.String("tls_min_version"); v != "" {
		return v, nil
	}
	return DefaultTLSMinVersion, nil
}

// Options are the scalar settings of the listener as text, for settings the
// provider has no field for. Nested blocks (telemetry, profiling) are left
// out, since they have no single text form.
func (l *Listener) Options() map[string]string {
	res := map[string]string{}
	for k, v := range l.Settings {
		switch v.(type) {
		case map[string]any, []map[string]any:
			continue
		}
		res[k] = l.String(k)
	}
	return res
}

// KeyStatus is the answer of sys/key-status: the key that encrypts the
// storage.
type KeyStatus struct {
	Term        int64  `json:"term"`
	InstallTime string `json:"install_time"`
	Encryptions *int64 `json:"encryptions"`
}

// KeyStatus reads sys/key-status.
func (c *Client) KeyStatus(ctx context.Context) (*KeyStatus, error) {
	var res KeyStatus
	if err := c.Read(ctx, "sys/key-status", &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// RotateConfig is the answer of sys/rotate/config: when the encryption key
// is rotated automatically.
type RotateConfig struct {
	Enabled       bool    `json:"enabled"`
	Interval      Seconds `json:"interval"`
	MaxOperations int64   `json:"max_operations"`
}

// RotateConfig reads sys/rotate/config.
func (c *Client) RotateConfig(ctx context.Context) (*RotateConfig, error) {
	var res RotateConfig
	if err := c.Read(ctx, "sys/rotate/config", &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// TransitKey is the answer of <mount>/keys/<name>. It carries no key
// material: the keys field holds the creation time of each version, and for
// an asymmetric key its public key and certificate chain.
type TransitKey struct {
	Name                 string   `json:"name"`
	Type                 string   `json:"type"`
	Exportable           bool     `json:"exportable"`
	AllowPlaintextBackup bool     `json:"allow_plaintext_backup"`
	DeletionAllowed      bool     `json:"deletion_allowed"`
	Derived              bool     `json:"derived"`
	ConvergentEncryption bool     `json:"convergent_encryption"`
	ImportedKey          bool     `json:"imported_key"`
	AutoRotatePeriod     Seconds  `json:"auto_rotate_period"`
	LatestVersion        int64    `json:"latest_version"`
	MinDecryptionVersion int64    `json:"min_decryption_version"`
	MinEncryptionVersion int64    `json:"min_encryption_version"`
	MinAvailableVersion  int64    `json:"min_available_version"`
	SupportsEncryption   bool     `json:"supports_encryption"`
	SupportsDecryption   bool     `json:"supports_decryption"`
	SupportsSigning      bool     `json:"supports_signing"`
	SupportsDerivation   bool     `json:"supports_derivation"`
	KeySize              int64    `json:"key_size"`
	KeyUsages            []string `json:"key_usages"`
	LatestVersionType    string   `json:"latest_version_type"`
	// ParameterSet, HybridKeyTypePQC and HybridKeyTypeEC are sent for the
	// ml-dsa, slh-dsa and hybrid keys of Vault Enterprise.
	ParameterSet     string `json:"parameter_set"`
	HybridKeyTypePQC string `json:"hybrid_key_type_pqc"`
	HybridKeyTypeEC  string `json:"hybrid_key_type_ec"`
	// Versions is every version still stored, by version number.
	Versions map[string]TransitKeyVersion `json:"keys"`
}

// TransitKeyVersion is one entry of the keys field of a transit key: a Unix
// time for a symmetric key, an object for an asymmetric one.
type TransitKeyVersion struct {
	Unix         int64
	CreationTime string
	// Name is the algorithm of an asymmetric version, for example P-256.
	Name string
	// PublicKey is PEM for RSA and ECDSA, base64 for ed25519.
	PublicKey        string
	CertificateChain string
}

func (v *TransitKeyVersion) UnmarshalJSON(data []byte) error {
	var n json.Number
	if err := json.Unmarshal(data, &n); err == nil {
		v.Unix, err = n.Int64()
		return err
	}
	var obj struct {
		CreationTime     string `json:"creation_time"`
		Name             string `json:"name"`
		PublicKey        string `json:"public_key"`
		CertificateChain string `json:"certificate_chain"`
	}
	if err := json.Unmarshal(data, &obj); err != nil {
		return err
	}
	v.CreationTime = obj.CreationTime
	v.Name = obj.Name
	v.PublicKey = obj.PublicKey
	v.CertificateChain = obj.CertificateChain
	return nil
}

// NumberedTransitKeyVersion is a version of a transit key with its number.
type NumberedTransitKeyVersion struct {
	Number int64
	TransitKeyVersion
}

// VersionList is the versions of the key ordered by number. An entry whose
// number is not an integer is left out.
func (k *TransitKey) VersionList() []NumberedTransitKeyVersion {
	res := make([]NumberedTransitKeyVersion, 0, len(k.Versions))
	for num, v := range k.Versions {
		n, err := strconv.ParseInt(num, 10, 64)
		if err != nil {
			continue
		}
		res = append(res, NumberedTransitKeyVersion{Number: n, TransitKeyVersion: v})
	}
	sort.Slice(res, func(i, j int) bool { return res[i].Number < res[j].Number })
	return res
}

// LatestVersionCreated is the creation time of the latest version, as Unix
// seconds or as RFC 3339 text, whichever the server sent. Both are empty
// when the version is not in the list.
func (k *TransitKey) LatestVersionCreated() (int64, string) {
	v, ok := k.Versions[strconv.FormatInt(k.LatestVersion, 10)]
	if !ok {
		return 0, ""
	}
	return v.Unix, v.CreationTime
}

// TransitKeyNames lists the keys of a transit engine.
func (c *Client) TransitKeyNames(ctx context.Context, mount string) ([]string, error) {
	names, err := c.listMount(ctx, mount, "keys")
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	return names, nil
}

// TransitKey reads one key of a transit engine.
func (c *Client) TransitKey(ctx context.Context, mount, name string) (*TransitKey, error) {
	var res TransitKey
	if err := c.readMount(ctx, mount, "keys/"+url.PathEscape(name), &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// KVConfig is the answer of <mount>/config of a KV version 2 engine.
type KVConfig struct {
	MaxVersions        int64   `json:"max_versions"`
	CasRequired        bool    `json:"cas_required"`
	DeleteVersionAfter Seconds `json:"delete_version_after"`
}

// KVConfig reads the settings of a KV version 2 engine.
func (c *Client) KVConfig(ctx context.Context, mount string) (*KVConfig, error) {
	var res KVConfig
	if err := c.readMount(ctx, mount, "config", &res); err != nil {
		return nil, err
	}
	return &res, nil
}
