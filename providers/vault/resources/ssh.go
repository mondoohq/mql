// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/sshutil"
	"go.mondoo.com/mql/providers/vault/connection"
	"go.mondoo.com/mql/types"
)

func (r *mqlVault) sshEngines() ([]any, error) {
	mounts, err := mountsOfType(r.MqlRuntime, "ssh")
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(mounts))
	for _, m := range mounts {
		ssh, err := newSSH(r.MqlRuntime, m.Path)
		if err != nil {
			return nil, err
		}
		res = append(res, ssh)
	}
	return res, nil
}

// newSSH returns the resource of the SSH engine mounted at path, one
// instance per path.
func newSSH(runtime *plugin.Runtime, path string) (*mqlVaultSsh, error) {
	res, err := CreateResource(runtime, ResourceVaultSsh, map[string]*llx.RawData{
		"__id": llx.StringData(engineID("vault.ssh", path)),
		"path": llx.StringData(path),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlVaultSsh), nil
}

// sshCA is the CA key of an SSH engine. configured is false when the engine
// has none.
type sshCA struct {
	configured bool
	publicKey  string
	key        sshutil.PublicKey
	parsed     bool
}

// newSSHCA reads the public key Vault returns for the CA of an engine.
func newSSHCA(publicKey string, configured bool) *sshCA {
	ca := &sshCA{configured: configured, publicKey: publicKey}
	if configured {
		ca.key, ca.parsed = sshutil.ParsePublicKeyLine(publicKey)
	}
	return ca
}

type mqlVaultSshInternal struct {
	ca once[*sshCA]
}

func (r *mqlVaultSsh) secretsEngine() (*mqlVaultSecretsEngine, error) {
	return secretsEngineAt(r.MqlRuntime, r.Path.Data)
}

func (r *mqlVaultSsh) caKey() (*sshCA, error) {
	return r.ca.get(func() (*sshCA, error) {
		key, ok, err := vaultClient(r.MqlRuntime).SSHCAPublicKey(context.Background(), r.Path.Data)
		if err != nil {
			return nil, err
		}
		return newSSHCA(key, ok), nil
	})
}

func (r *mqlVaultSsh) caPublicKey() (string, error) {
	ca, err := r.caKey()
	if err != nil {
		return "", err
	}
	if !ca.configured {
		r.CaPublicKey.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return ca.publicKey, nil
}

func (r *mqlVaultSsh) caKeyAlgorithm() (string, error) {
	ca, err := r.caKey()
	if err != nil {
		return "", err
	}
	if !ca.parsed {
		r.CaKeyAlgorithm.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return ca.key.Algorithm, nil
}

func (r *mqlVaultSsh) caKeyBits() (int64, error) {
	ca, err := r.caKey()
	if err != nil {
		return 0, err
	}
	if !ca.parsed || ca.key.Bits == 0 {
		r.CaKeyBits.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return ca.key.Bits, nil
}

func (r *mqlVaultSsh) caKeyFingerprint() (string, error) {
	ca, err := r.caKey()
	if err != nil {
		return "", err
	}
	if !ca.parsed {
		r.CaKeyFingerprint.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return ca.key.Fingerprint, nil
}

func (r *mqlVaultSsh) roles() ([]any, error) {
	client := vaultClient(r.MqlRuntime)
	ctx := context.Background()
	names, err := client.SSHRoleNames(ctx, r.Path.Data)
	if err != nil {
		return nil, err
	}
	records := fetchAll(names, fetchWorkers, func(name string) (*connection.SSHRole, error) {
		return client.SSHRole(ctx, r.Path.Data, name)
	})
	if err := firstError(names, records); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(names))
	for _, name := range names {
		args := sshRoleArgs(records[name].rec)
		args["__id"] = llx.StringData(engineID("vault.ssh", r.Path.Data, "roles", name))
		args["name"] = llx.StringData(name)
		role, err := CreateResource(r.MqlRuntime, ResourceVaultSshRole, args)
		if err != nil {
			return nil, err
		}
		mqlRole := role.(*mqlVaultSshRole)
		mqlRole.mount = r.Path.Data
		res = append(res, mqlRole)
	}
	return res, nil
}

func initVaultSshRole(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return nil, nil, errNotStandalone("vault.ssh.role", "sshEngines { roles }")
}

type mqlVaultSshRoleInternal struct {
	mount string
}

func (r *mqlVaultSshRole) ssh() (*mqlVaultSsh, error) {
	return newSSH(r.MqlRuntime, r.mount)
}

// sshRoleArgs are the fields of an SSH role. The fields of a ca role are null
// in an otp role and the other way around. Vault sends the fields of the
// role's key type only, so which ones are null is decided by the key type.
func sshRoleArgs(rec *connection.SSHRole) map[string]*llx.RawData {
	res := map[string]*llx.RawData{
		"keyType":                llx.StringData(rec.KeyType),
		"allowedUsers":           llx.ArrayData(stringList(rec.AllowedUsers), types.String),
		"defaultUser":            llx.StringData(rec.DefaultUser),
		"algorithmSigner":        llx.NilData,
		"allowedUserKeyLengths":  llx.NilData,
		"allowUserCertificates":  llx.NilData,
		"allowHostCertificates":  llx.NilData,
		"allowedDomains":         llx.NilData,
		"allowSubdomains":        llx.NilData,
		"allowBareDomains":       llx.NilData,
		"allowEmptyPrincipals":   llx.NilData,
		"allowedExtensions":      llx.NilData,
		"defaultExtensions":      llx.NilData,
		"allowedCriticalOptions": llx.NilData,
		"defaultCriticalOptions": llx.NilData,
		"ttlSeconds":             llx.NilData,
		"maxTtlSeconds":          llx.NilData,
		"notBeforeSeconds":       llx.NilData,
		"cidrList":               llx.NilData,
		"excludeCidrList":        llx.NilData,
		"port":                   llx.NilData,
	}
	switch rec.KeyType {
	case "ca":
		res["algorithmSigner"] = llx.StringData(rec.AlgorithmSigner)
		res["allowedUserKeyLengths"] = llx.MapData(keyLengthsMap(rec.AllowedUserKeyLengths), types.Array(types.Int))
		res["allowUserCertificates"] = llx.BoolData(rec.AllowUserCertificates)
		res["allowHostCertificates"] = llx.BoolData(rec.AllowHostCertificates)
		res["allowedDomains"] = llx.ArrayData(stringList(rec.AllowedDomains), types.String)
		res["allowSubdomains"] = llx.BoolData(rec.AllowSubdomains)
		res["allowBareDomains"] = llx.BoolData(rec.AllowBareDomains)
		res["allowEmptyPrincipals"] = llx.BoolData(rec.AllowEmptyPrincipals)
		res["allowedExtensions"] = llx.ArrayData(stringList(rec.AllowedExtensions), types.String)
		res["defaultExtensions"] = llx.MapData(stringMap(rec.DefaultExtensions), types.String)
		res["allowedCriticalOptions"] = llx.ArrayData(stringList(rec.AllowedCriticalOptions), types.String)
		res["defaultCriticalOptions"] = llx.MapData(stringMap(rec.DefaultCriticalOptions), types.String)
		res["ttlSeconds"] = llx.IntData(int64(rec.TTL))
		res["maxTtlSeconds"] = llx.IntData(int64(rec.MaxTTL))
		res["notBeforeSeconds"] = llx.IntData(int64(rec.NotBeforeDuration))
	case "otp":
		res["cidrList"] = llx.ArrayData(stringList(rec.CIDRList), types.String)
		res["excludeCidrList"] = llx.ArrayData(stringList(rec.ExcludeCIDRList), types.String)
		res["port"] = llx.IntData(rec.Port)
	}
	return res
}

// keyLengthsMap turns the allowed key lengths of a role into an MQL map of
// int lists.
func keyLengthsMap(lengths connection.SSHKeyLengths) map[string]any {
	res := make(map[string]any, len(lengths))
	for typ, bits := range lengths {
		list := make([]any, 0, len(bits))
		for _, b := range bits {
			list = append(list, b)
		}
		res[typ] = list
	}
	return res
}
