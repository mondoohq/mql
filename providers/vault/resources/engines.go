// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/vault/connection"
	"go.mondoo.com/mql/types"
)

// engineID builds the cache id of an engine of the given resource type, or
// of an object below it, the same way pkiID does for PKI engines.
func engineID(resource, mount string, parts ...string) string {
	id := resource + "/" + strings.Trim(mount, "/")
	for _, part := range parts {
		id += "/" + part
	}
	return id
}

// mountsOfType returns the secrets engines of one type.
func mountsOfType(runtime *plugin.Runtime, typ string) ([]connection.Mount, error) {
	mounts, err := vaultConnection(runtime).SecretsEngines()
	if err != nil {
		return nil, err
	}
	res := []connection.Mount{}
	for _, m := range mounts {
		if m.Type == typ {
			res = append(res, m)
		}
	}
	return res, nil
}

// secretsEngineAt returns the secrets engine mounted at path.
func secretsEngineAt(runtime *plugin.Runtime, path string) (*mqlVaultSecretsEngine, error) {
	mounts, err := vaultConnection(runtime).SecretsEngines()
	if err != nil {
		return nil, err
	}
	for i := range mounts {
		if mounts[i].Path == path {
			return newSecretsEngine(runtime, &mounts[i])
		}
	}
	return nil, fmt.Errorf("vault.secretsEngine with path %q not found", path)
}

// firstError returns the error of the first key, in the order of keys, whose
// request failed.
func firstError[T any](keys []string, results map[string]fetchResult[T]) error {
	for _, k := range keys {
		if err := results[k].err; err != nil {
			return err
		}
	}
	return nil
}

func (r *mqlVault) transitEngines() ([]any, error) {
	mounts, err := mountsOfType(r.MqlRuntime, "transit")
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(mounts))
	for _, m := range mounts {
		t, err := CreateResource(r.MqlRuntime, ResourceVaultTransit, map[string]*llx.RawData{
			"__id": llx.StringData(engineID("vault.transit", m.Path)),
			"path": llx.StringData(m.Path),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, t)
	}
	return res, nil
}

func (r *mqlVaultTransit) secretsEngine() (*mqlVaultSecretsEngine, error) {
	return secretsEngineAt(r.MqlRuntime, r.Path.Data)
}

func (r *mqlVaultTransit) keys() ([]any, error) {
	client := vaultClient(r.MqlRuntime)
	ctx := context.Background()
	names, err := client.TransitKeyNames(ctx, r.Path.Data)
	if err != nil {
		return nil, err
	}
	records := fetchAll(names, fetchWorkers, func(name string) (*connection.TransitKey, error) {
		return client.TransitKey(ctx, r.Path.Data, name)
	})
	if err := firstError(names, records); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(names))
	for _, name := range names {
		k := records[name].rec
		k.Name = name
		key, err := CreateResource(r.MqlRuntime, ResourceVaultTransitKey, map[string]*llx.RawData{
			"__id":                    llx.StringData(engineID("vault.transit", r.Path.Data, "keys", name)),
			"name":                    llx.StringData(name),
			"type":                    llx.StringData(k.Type),
			"exportable":              llx.BoolData(k.Exportable),
			"allowPlaintextBackup":    llx.BoolData(k.AllowPlaintextBackup),
			"deletionAllowed":         llx.BoolData(k.DeletionAllowed),
			"derived":                 llx.BoolData(k.Derived),
			"convergentEncryption":    llx.BoolData(k.ConvergentEncryption),
			"importedKey":             llx.BoolData(k.ImportedKey),
			"autoRotatePeriodSeconds": llx.IntData(int64(k.AutoRotatePeriod)),
			"latestVersion":           llx.IntData(k.LatestVersion),
			"latestVersionCreatedAt":  llx.TimeDataPtr(latestVersionCreatedAt(k)),
			"minDecryptionVersion":    llx.IntData(k.MinDecryptionVersion),
			"minEncryptionVersion":    llx.IntData(k.MinEncryptionVersion),
			"minAvailableVersion":     llx.IntData(k.MinAvailableVersion),
			"supportsEncryption":      llx.BoolData(k.SupportsEncryption),
			"supportsDecryption":      llx.BoolData(k.SupportsDecryption),
			"supportsSigning":         llx.BoolData(k.SupportsSigning),
			"supportsDerivation":      llx.BoolData(k.SupportsDerivation),
			"keyUsages":               llx.ArrayData(stringList(k.KeyUsages), types.String),
			"keySize":                 llx.IntData(k.KeySize),
			"latestVersionType":       llx.StringData(k.LatestVersionType),
			"parameterSet":            llx.StringData(k.ParameterSet),
			"hybridKeyTypePqc":        llx.StringData(k.HybridKeyTypePQC),
			"hybridKeyTypeEc":         llx.StringData(k.HybridKeyTypeEC),
		})
		if err != nil {
			return nil, err
		}
		mqlKey := key.(*mqlVaultTransitKey)
		mqlKey.mount = r.Path.Data
		mqlKey.record = k
		res = append(res, mqlKey)
	}
	return res, nil
}

type mqlVaultTransitKeyInternal struct {
	mount  string
	record *connection.TransitKey
}

func initVaultTransitKeyVersion(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return nil, nil, errNotStandalone("vault.transit.key.version", "transitEngines { keys { versions } }")
}

func (r *mqlVaultTransitKey) versions() ([]any, error) {
	if r.record == nil {
		return nil, errNotStandalone("vault.transit.key", "transitEngines { keys }")
	}
	versions := r.record.VersionList()
	res := make([]any, 0, len(versions))
	for _, v := range versions {
		num := strconv.FormatInt(v.Number, 10)
		version, err := CreateResource(r.MqlRuntime, ResourceVaultTransitKeyVersion, map[string]*llx.RawData{
			"__id":      llx.StringData(engineID("vault.transit", r.mount, "keys", r.Name.Data, "versions", num)),
			"version":   llx.IntData(v.Number),
			"name":      llx.StringData(v.Name),
			"createdAt": llx.TimeDataPtr(versionCreatedAt(v.Unix, v.CreationTime)),
			"publicKey": llx.StringData(v.PublicKey),
		})
		if err != nil {
			return nil, err
		}
		mqlVersion := version.(*mqlVaultTransitKeyVersion)
		mqlVersion.certificateChain = v.CertificateChain
		res = append(res, mqlVersion)
	}
	return res, nil
}

type mqlVaultTransitKeyVersionInternal struct {
	certificateChain string
}

func (r *mqlVaultTransitKeyVersion) certificates() ([]any, error) {
	return certificateResources(r.MqlRuntime, r.certificateChain)
}

// latestVersionCreatedAt is the creation time of the latest version of a
// transit key, nil when the server did not send it.
func latestVersionCreatedAt(k *connection.TransitKey) *time.Time {
	return versionCreatedAt(k.LatestVersionCreated())
}

// versionCreatedAt is the creation time of a transit key version, which the
// server sends as Unix seconds for a symmetric key and as RFC 3339 text for
// an asymmetric one. Nil when it sent neither.
func versionCreatedAt(unix int64, text string) *time.Time {
	if text != "" {
		return parseTime(text)
	}
	if unix == 0 {
		return nil
	}
	t := time.Unix(unix, 0).UTC()
	return &t
}

// kvVersion is the version of a KV engine from the options of its mount.
// Vault mounts version 1 when no version option is set.
func kvVersion(m *connection.Mount) int64 {
	if v, err := strconv.ParseInt(strings.TrimSpace(m.Options["version"]), 10, 64); err == nil && v > 0 {
		return v
	}
	return 1
}

type mqlVaultKvInternal struct {
	config once[*connection.KVConfig]
}

func (r *mqlVault) kvEngines() ([]any, error) {
	mounts, err := mountsOfType(r.MqlRuntime, "kv")
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(mounts))
	for i := range mounts {
		kv, err := CreateResource(r.MqlRuntime, ResourceVaultKv, map[string]*llx.RawData{
			"__id":    llx.StringData(engineID("vault.kv", mounts[i].Path)),
			"path":    llx.StringData(mounts[i].Path),
			"version": llx.IntData(kvVersion(&mounts[i])),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, kv)
	}
	return res, nil
}

func (r *mqlVaultKv) secretsEngine() (*mqlVaultSecretsEngine, error) {
	return secretsEngineAt(r.MqlRuntime, r.Path.Data)
}

// kvConfig is the configuration of a version 2 engine. ok is false for
// version 1, which has none.
func (r *mqlVaultKv) kvConfig() (*connection.KVConfig, bool, error) {
	if r.Version.Data < 2 {
		return nil, false, nil
	}
	c, err := r.config.get(func() (*connection.KVConfig, error) {
		return vaultClient(r.MqlRuntime).KVConfig(context.Background(), r.Path.Data)
	})
	return c, err == nil, err
}

func (r *mqlVaultKv) maxVersions() (int64, error) {
	c, ok, err := r.kvConfig()
	if !ok {
		r.MaxVersions.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, err
	}
	return c.MaxVersions, nil
}

func (r *mqlVaultKv) casRequired() (bool, error) {
	c, ok, err := r.kvConfig()
	if !ok {
		r.CasRequired.State = plugin.StateIsSet | plugin.StateIsNull
		return false, err
	}
	return c.CasRequired, nil
}

func (r *mqlVaultKv) deleteVersionAfterSeconds() (int64, error) {
	c, ok, err := r.kvConfig()
	if !ok {
		r.DeleteVersionAfterSeconds.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, err
	}
	return int64(c.DeleteVersionAfter), nil
}
