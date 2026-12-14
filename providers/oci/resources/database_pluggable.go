// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"

	"github.com/oracle/oci-go-sdk/v65/database"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/oci/connection"
	"go.mondoo.com/mql/types"
)

// ----- pluggable databases -----

// pluggableDatabases lists the PDBs in every compartment and region. The list
// summary carries every field the resource exposes, so no PDB is fetched on
// its own.
func (o *mqlOciDatabase) pluggableDatabases() ([]any, error) {
	conn := o.MqlRuntime.Connection.(*connection.OciConnection)

	return ociCollect(o.MqlRuntime, ociScopeAllCompartments,
		func(ctx context.Context, region string, compartmentID string) ([]any, error) {
			log.Debug().Msgf("calling oci pluggable databases with region %s", region)

			svc, err := conn.DatabaseClient(region)
			if err != nil {
				return nil, err
			}

			items, err := ociPaginate(ctx, func(ctx context.Context, page *string) ([]database.PluggableDatabaseSummary, *string, error) {
				response, err := svc.ListPluggableDatabases(ctx, database.ListPluggableDatabasesRequest{
					CompartmentId: new(compartmentID),
					Page:          page,
				})
				if err != nil {
					return nil, nil, err
				}
				return response.Items, response.OpcNextPage, nil
			})
			if err != nil {
				return nil, err
			}

			res := make([]any, 0, len(items))
			for i := range items {
				p := items[i]
				mqlInstance, err := createOciResourceInCompartment(o.MqlRuntime, "oci.database.pluggableDatabase", stringValue(p.CompartmentId), ociPluggableDatabaseArgs(&p))
				if err != nil {
					return nil, err
				}
				pdb := mqlInstance.(*mqlOciDatabasePluggableDatabase)
				pdb.cacheContainerDatabaseID = stringValue(p.ContainerDatabaseId)
				pdb.cacheKmsKeyID = stringValue(p.KmsKeyId)
				res = append(res, pdb)
			}
			return res, nil
		})
}

// ociPluggableDatabaseArgs maps a PDB summary onto its resource fields.
//
// The summary's top-level OpenMode is deprecated in favor of the per-node
// details, so only those are exposed: on a multi-node database the PDB can be
// open read-write on one node and read-only or mounted on another.
func ociPluggableDatabaseArgs(p *database.PluggableDatabaseSummary) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"id":                        llx.StringDataPtr(p.Id),
		"name":                      llx.StringDataPtr(p.PdbName),
		"nodeOpenModes":             llx.MapData(ociPdbNodeOpenModes(p.PdbNodeLevelDetails), types.String),
		"isRestricted":              llx.BoolDataPtr(p.IsRestricted),
		"connectionStrings":         ociPdbConnectionStrings(p.ConnectionStrings),
		"workloadIdentityProviders": ociPdbWorkloadIdentityProviders(p.WorkloadIdentityConfig),
		"dataSafeState":             llx.StringData(string(p.DataSafeState)),
		"patchVersion":              llx.StringDataPtr(p.PatchVersion),
		"state":                     llx.StringData(string(p.LifecycleState)),
		"lifecycleDetails":          llx.StringDataPtr(p.LifecycleDetails),
		"created":                   sdkTimeData(p.TimeCreated),
		"freeformTags":              llx.MapData(strMapToAny(p.FreeformTags), types.String),
		"definedTags":               llx.MapData(definedTagsToAny(p.DefinedTags), types.Any),
		"systemTags":                llx.MapData(definedTagsToAny(p.SystemTags), types.Dict),
	}
}

// ociPdbNodeOpenModes keys each node's open mode by node name. A node entry
// without a name cannot be keyed and is dropped.
func ociPdbNodeOpenModes(details []database.PluggableDatabaseNodeLevelDetails) map[string]any {
	res := make(map[string]any, len(details))
	for _, d := range details {
		name := stringValue(d.NodeName)
		if name == "" {
			continue
		}
		res[name] = string(d.OpenMode)
	}
	return res
}

// ociPdbConnectionStrings merges the named connection strings with the two
// defaults the API reports beside them. Null when the API reports none.
func ociPdbConnectionStrings(cs *database.PluggableDatabaseConnectionStrings) *llx.RawData {
	if cs == nil {
		return llx.NilData
	}
	res := make(map[string]any, len(cs.AllConnectionStrings)+2)
	for k, v := range cs.AllConnectionStrings {
		res[k] = v
	}
	if v := stringValue(cs.PdbDefault); v != "" {
		if _, ok := res["pdbDefault"]; !ok {
			res["pdbDefault"] = v
		}
	}
	if v := stringValue(cs.PdbIpDefault); v != "" {
		if _, ok := res["pdbIpDefault"]; !ok {
			res["pdbIpDefault"] = v
		}
	}
	return llx.MapData(res, types.String)
}

// ociPdbWorkloadIdentityProviders keys each workload identity provider
// configuration by provider, with its desired state as the value. Null when
// the PDB has no workload identity configuration at all.
//
// Read back through JSON because the provider name is the polymorphic
// discriminator: the SDK decodes OCI into its own struct, which carries no
// provider field, and any other provider into an unexported struct. Both
// marshal with `provider` and `desiredState`, so a provider the SDK does not
// know yet is still reported rather than lost.
func ociPdbWorkloadIdentityProviders(cfg *database.WorkloadIdentityConfigDetails) *llx.RawData {
	if cfg == nil {
		return llx.NilData
	}
	res := make(map[string]any, len(cfg.ProviderConfigs))
	for _, pc := range cfg.ProviderConfigs {
		if pc == nil {
			continue
		}
		raw, err := json.Marshal(pc)
		if err != nil {
			log.Debug().Err(err).Msg("could not encode workload identity provider config")
			continue
		}
		var decoded struct {
			Provider     string `json:"provider"`
			DesiredState string `json:"desiredState"`
		}
		if err := json.Unmarshal(raw, &decoded); err != nil || decoded.Provider == "" {
			continue
		}
		res[decoded.Provider] = decoded.DesiredState
	}
	return llx.MapData(res, types.String)
}

type mqlOciDatabasePluggableDatabaseInternal struct {
	ociCompartmentRef
	cacheContainerDatabaseID string
	cacheKmsKeyID            string
}

func (o *mqlOciDatabasePluggableDatabase) id() (string, error) {
	return "oci.database.pluggableDatabase/" + o.Id.Data, nil
}

func (o *mqlOciDatabasePluggableDatabase) compartment() (*mqlOciCompartment, error) {
	return resolveOciCompartment(o.MqlRuntime, o.cacheCompartmentID, &o.Compartment)
}

func (o *mqlOciDatabasePluggableDatabase) kmsKey() (*mqlOciKmsKey, error) {
	return resolveOciKmsKey(o.MqlRuntime, ocidOrEmpty(o.cacheKmsKeyID), &o.KmsKey)
}

// containerDatabase finds the CDB in the service-wide database listing. A CDB
// the scan cannot read, or one outside the compartment filters, reads as null
// rather than as a not-found error on every PDB it hosts.
func (o *mqlOciDatabasePluggableDatabase) containerDatabase() (*mqlOciDatabaseDatabase, error) {
	if o.cacheContainerDatabaseID == "" {
		o.ContainerDatabase.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	items, err := ociServiceCollection(o.MqlRuntime, "oci.database", func(r plugin.Resource) *plugin.TValue[[]any] {
		return r.(*mqlOciDatabase).GetDatabases()
	})
	if err != nil {
		return nil, err
	}
	for _, raw := range items {
		if d, ok := raw.(*mqlOciDatabaseDatabase); ok && d.Id.Data == o.cacheContainerDatabaseID {
			return d, nil
		}
	}
	o.ContainerDatabase.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// pluggableDatabases filters the service-wide PDB listing, so a database asking
// for its PDBs shares the one listing instead of issuing its own calls.
func (o *mqlOciDatabaseDatabase) pluggableDatabases() ([]any, error) {
	items, err := ociServiceCollection(o.MqlRuntime, "oci.database", func(r plugin.Resource) *plugin.TValue[[]any] {
		return r.(*mqlOciDatabase).GetPluggableDatabases()
	})
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, raw := range items {
		if p, ok := raw.(*mqlOciDatabasePluggableDatabase); ok && p.cacheContainerDatabaseID == o.Id.Data {
			res = append(res, p)
		}
	}
	return res, nil
}
