// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// vaultConfigurationRecord is a Vault connection as the Access API reports it.
// The client private key (certificateKey) and the AppRole secret (secretId)
// are deliberately not decoded, so they never reach a resource.
type vaultConfigurationRecord struct {
	Key    string `json:"key"`
	Type   string `json:"type"`
	Config struct {
		URL  string `json:"url"`
		Auth struct {
			Type        string `json:"type"`
			Certificate string `json:"certificate"`
		} `json:"auth"`
		Mounts []vaultMountRecord `json:"mounts"`
	} `json:"config"`
}

type vaultMountRecord struct {
	Path string `json:"path"`
	Type string `json:"type"`
}

type mqlArtifactoryVaultConfigurationInternal struct {
	certificateData string
}

// vaultConfigurations lists the Vault connections of the platform. The
// endpoint answers with every configuration in one response.
func (a *mqlArtifactory) vaultConfigurations() ([]any, error) {
	conn := artifactoryConn(a.MqlRuntime)

	var records []vaultConfigurationRecord
	if err := conn.GetJSON(context.Background(), conn.AccessURL("/api/v1/vault/configs"), &records); err != nil {
		return nil, err
	}

	res := make([]any, 0, len(records))
	for i := range records {
		rec := &records[i]
		created, err := CreateResource(a.MqlRuntime, "artifactory.vaultConfiguration", map[string]*llx.RawData{
			"name":     llx.StringData(rec.Key),
			"type":     llx.StringData(rec.Type),
			"url":      llx.StringData(rec.Config.URL),
			"authType": llx.StringData(rec.Config.Auth.Type),
			"mounts":   llx.ArrayData(vaultMounts(rec.Config.Mounts), types.Dict),
		})
		if err != nil {
			return nil, err
		}
		cfg := created.(*mqlArtifactoryVaultConfiguration)
		cfg.certificateData = rec.Config.Auth.Certificate
		res = append(res, cfg)
	}
	return res, nil
}

func (v *mqlArtifactoryVaultConfiguration) id() (string, error) {
	return "artifactory.vaultConfiguration/" + v.Name.Data, v.Name.Error
}

// vaultMounts turns the mount records into the dicts the mounts field holds.
func vaultMounts(mounts []vaultMountRecord) []any {
	res := make([]any, 0, len(mounts))
	for _, m := range mounts {
		res = append(res, map[string]any{
			"path": m.Path,
			"type": m.Type,
		})
	}
	return res
}

// certificate parses the client certificate the platform presents to Vault.
func (v *mqlArtifactoryVaultConfiguration) certificate() (plugin.Resource, error) {
	cert, err := firstCertificate(v.MqlRuntime, v.certificateData)
	if err != nil {
		return nil, err
	}
	if cert == nil {
		v.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return cert, nil
}
