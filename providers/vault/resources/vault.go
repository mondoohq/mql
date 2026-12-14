// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strconv"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/vault/connection"
	"go.mondoo.com/mql/types"
)

func vaultConnection(runtime *plugin.Runtime) *connection.VaultConnection {
	return runtime.Connection.(*connection.VaultConnection)
}

func vaultClient(runtime *plugin.Runtime) *connection.Client {
	return vaultConnection(runtime).Client()
}

// once memoizes one fetch per resource, so several fields that come from the
// same API record cost one request. Only a successful result is kept.
type once[T any] struct {
	mu      sync.Mutex
	value   T
	fetched bool
}

func (o *once[T]) get(fetch func() (T, error)) (T, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.fetched {
		return o.value, nil
	}
	value, err := fetch()
	if err != nil {
		var zero T
		return zero, err
	}
	o.value, o.fetched = value, true
	return value, nil
}

func stringList(values []string) []any {
	res := make([]any, 0, len(values))
	for _, v := range values {
		res = append(res, v)
	}
	return res
}

func stringMap(values map[string]string) map[string]any {
	res := make(map[string]any, len(values))
	for k, v := range values {
		res[k] = v
	}
	return res
}

// parseTime reads an RFC 3339 time of the Vault API. An empty or unreadable
// value is nil, which the caller reports as null.
func parseTime(value string) *time.Time {
	if value == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return nil
	}
	return &t
}

type mqlVaultInternal struct {
	seal   once[*connection.SealStatus]
	config once[*connection.ServerConfig]
	key    once[*connection.KeyStatus]
	rotate once[*connection.RotateConfig]
}

func initVault(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	conn := vaultConnection(runtime)
	health := conn.Health()
	args["address"] = llx.StringData(conn.Client().Address())
	args["namespace"] = llx.StringData(conn.Client().Namespace())
	args["version"] = llx.StringData(health.Version)
	args["enterprise"] = llx.BoolData(health.Enterprise)
	args["clusterName"] = llx.StringData(health.ClusterName)
	args["clusterId"] = llx.StringData(health.ClusterID)
	args["initialized"] = llx.BoolData(health.Initialized)
	args["sealed"] = llx.BoolData(health.Sealed)
	args["standby"] = llx.BoolData(health.Standby || health.PerformanceStandby)
	args["replicationPerformanceMode"] = llx.StringData(health.ReplicationPerformanceMode)
	args["replicationDrMode"] = llx.StringData(health.ReplicationDRMode)
	return args, nil, nil
}

func (r *mqlVault) id() (string, error) {
	return "vault", nil
}

func (r *mqlVault) sealStatus() (*connection.SealStatus, error) {
	return r.seal.get(func() (*connection.SealStatus, error) {
		return vaultClient(r.MqlRuntime).SealStatus(context.Background())
	})
}

func (r *mqlVault) sealType() (string, error) {
	s, err := r.sealStatus()
	if err != nil {
		return "", err
	}
	return s.Type, nil
}

func (r *mqlVault) sealThreshold() (int64, error) {
	s, err := r.sealStatus()
	if err != nil {
		return 0, err
	}
	return s.Threshold, nil
}

func (r *mqlVault) sealShares() (int64, error) {
	s, err := r.sealStatus()
	if err != nil {
		return 0, err
	}
	return s.Shares, nil
}

func (r *mqlVault) recoverySeal() (bool, error) {
	s, err := r.sealStatus()
	if err != nil {
		return false, err
	}
	return s.RecoverySeal, nil
}

func (r *mqlVault) storageType() (string, error) {
	s, err := r.sealStatus()
	if err != nil {
		return "", err
	}
	return s.StorageType, nil
}

func (r *mqlVault) buildDate() (*time.Time, error) {
	s, err := r.sealStatus()
	if err != nil {
		return nil, err
	}
	t := parseTime(s.BuildDate)
	if t == nil {
		r.BuildDate.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return t, nil
}

func (r *mqlVault) secretsEngines() ([]any, error) {
	mounts, err := vaultConnection(r.MqlRuntime).SecretsEngines()
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(mounts))
	for i := range mounts {
		engine, err := newSecretsEngine(r.MqlRuntime, &mounts[i])
		if err != nil {
			return nil, err
		}
		res = append(res, engine)
	}
	return res, nil
}

func newSecretsEngine(runtime *plugin.Runtime, m *connection.Mount) (*mqlVaultSecretsEngine, error) {
	res, err := CreateResource(runtime, ResourceVaultSecretsEngine, map[string]*llx.RawData{
		"__id":                   llx.StringData("vault.secretsEngine/" + m.Path),
		"path":                   llx.StringData(m.Path),
		"type":                   llx.StringData(m.Type),
		"description":            llx.StringData(m.Description),
		"accessor":               llx.StringData(m.Accessor),
		"uuid":                   llx.StringData(m.UUID),
		"local":                  llx.BoolData(m.Local),
		"sealWrap":               llx.BoolData(m.SealWrap),
		"externalEntropyAccess":  llx.BoolData(m.ExternalEntropyAccess),
		"defaultLeaseTtlSeconds": llx.IntData(int64(m.Config.DefaultLeaseTTL)),
		"maxLeaseTtlSeconds":     llx.IntData(int64(m.Config.MaxLeaseTTL)),
		"forceNoCache":           llx.BoolData(m.Config.ForceNoCache),
		"options":                llx.MapData(stringMap(m.Options), types.String),
		"pluginVersion":          llx.StringData(m.PluginVersion),
		"runningPluginVersion":   llx.StringData(m.RunningPluginVersion),
		"deprecationStatus":      llx.StringData(m.DeprecationStatus),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlVaultSecretsEngine), nil
}

func (r *mqlVault) authMethods() ([]any, error) {
	mounts, err := vaultConnection(r.MqlRuntime).AuthMethods()
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(mounts))
	for i := range mounts {
		method, err := newAuthMethod(r.MqlRuntime, &mounts[i])
		if err != nil {
			return nil, err
		}
		res = append(res, method)
	}
	return res, nil
}

func newAuthMethod(runtime *plugin.Runtime, m *connection.Mount) (*mqlVaultAuthMethod, error) {
	res, err := CreateResource(runtime, ResourceVaultAuthMethod, map[string]*llx.RawData{
		"__id":                   llx.StringData("vault.authMethod/" + m.Path),
		"path":                   llx.StringData(m.Path),
		"type":                   llx.StringData(m.Type),
		"description":            llx.StringData(m.Description),
		"accessor":               llx.StringData(m.Accessor),
		"uuid":                   llx.StringData(m.UUID),
		"local":                  llx.BoolData(m.Local),
		"sealWrap":               llx.BoolData(m.SealWrap),
		"defaultLeaseTtlSeconds": llx.IntData(int64(m.Config.DefaultLeaseTTL)),
		"maxLeaseTtlSeconds":     llx.IntData(int64(m.Config.MaxLeaseTTL)),
		"tokenType":              llx.StringData(m.Config.TokenType),
		"options":                llx.MapData(stringMap(m.Options), types.String),
		"runningPluginVersion":   llx.StringData(m.RunningPluginVersion),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlVaultAuthMethod), nil
}

func (r *mqlVault) auditDevices() ([]any, error) {
	devices, err := vaultClient(r.MqlRuntime).AuditDevices(context.Background())
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(devices))
	for _, d := range devices {
		device, err := CreateResource(r.MqlRuntime, ResourceVaultAuditDevice, map[string]*llx.RawData{
			"__id":        llx.StringData("vault.auditDevice/" + d.Path),
			"path":        llx.StringData(d.Path),
			"type":        llx.StringData(d.Type),
			"description": llx.StringData(d.Description),
			"local":       llx.BoolData(d.Local),
			"options":     llx.MapData(stringMap(d.Options), types.String),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, device)
	}
	return res, nil
}

func (r *mqlVault) policies() ([]any, error) {
	names, err := vaultConnection(r.MqlRuntime).PolicyNames()
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(names))
	for _, name := range names {
		policy, err := newPolicy(r.MqlRuntime, name)
		if err != nil {
			return nil, err
		}
		res = append(res, policy)
	}
	return res, nil
}

func newPolicy(runtime *plugin.Runtime, name string) (plugin.Resource, error) {
	return CreateResource(runtime, ResourceVaultPolicy, map[string]*llx.RawData{
		"__id": llx.StringData("vault.policy/" + name),
		"name": llx.StringData(name),
	})
}

func (r *mqlVaultPolicy) rules() (string, error) {
	return vaultClient(r.MqlRuntime).PolicyRules(context.Background(), r.Name.Data)
}

func (r *mqlVaultPolicy) paths() ([]any, error) {
	rules := r.GetRules()
	if rules.Error != nil {
		return nil, rules.Error
	}
	parsed, err := connection.ParsePolicy(r.Name.Data, rules.Data)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(parsed))
	for i, p := range parsed {
		// Two blocks may name the same path, so the position keeps them apart.
		path, err := CreateResource(r.MqlRuntime, ResourceVaultPolicyPath, map[string]*llx.RawData{
			"__id":                  llx.StringData("vault.policy/" + r.Name.Data + "/path/" + strconv.Itoa(i)),
			"path":                  llx.StringData(p.Path),
			"capabilities":          llx.ArrayData(stringList(p.Capabilities), types.String),
			"requiredParameters":    llx.ArrayData(stringList(p.RequiredParameters), types.String),
			"allowedParameters":     llx.DictData(parameterDict(p.AllowedParameters)),
			"deniedParameters":      llx.DictData(parameterDict(p.DeniedParameters)),
			"minWrappingTtlSeconds": llx.IntData(int64(p.MinWrappingTTL)),
			"maxWrappingTtlSeconds": llx.IntData(int64(p.MaxWrappingTTL)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, path)
	}
	return res, nil
}

// parameterDict turns allowed or denied parameters into a dict of lists. An
// absent block is an empty dict.
func parameterDict(params map[string][]any) map[string]any {
	res := make(map[string]any, len(params))
	for k, v := range params {
		values := make([]any, 0, len(v))
		values = append(values, v...)
		res[k] = values
	}
	return res
}

func (r *mqlVault) pkiEngines() ([]any, error) {
	mounts, err := vaultConnection(r.MqlRuntime).SecretsEngines()
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, m := range mounts {
		if m.Type != "pki" {
			continue
		}
		pki, err := newPki(r.MqlRuntime, m.Path)
		if err != nil {
			return nil, err
		}
		res = append(res, pki)
	}
	return res, nil
}
