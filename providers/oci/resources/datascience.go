// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/datascience"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/oci/connection"
	"go.mondoo.com/mql/types"
)

func (o *mqlOciAiDataScience) id() (string, error) {
	return "oci.ai.dataScience", nil
}

// listRegional runs fetch against the Data Science API in every subscribed
// region and every admitted compartment (see ociListRegionalAI).
func (o *mqlOciAiDataScience) listRegional(fetch func(svc *datascience.DataScienceClient, compartmentID string) ([]any, error)) ([]any, error) {
	conn := o.MqlRuntime.Connection.(*connection.OciConnection)
	return ociListRegionalAI(o.MqlRuntime, func(region string, compartmentID string) ([]any, error) {
		svc, err := conn.DataScienceClient(region)
		if err != nil {
			return nil, err
		}
		return fetch(svc, compartmentID)
	})
}

// ----- projects -----

func (o *mqlOciAiDataScience) projects() ([]any, error) {
	return o.listRegional(o.fetchProjects)
}

func (o *mqlOciAiDataScience) fetchProjects(svc *datascience.DataScienceClient, compartmentID string) ([]any, error) {
	ctx := context.Background()
	items, err := ociPaginate(ctx, func(ctx context.Context, page *string) ([]datascience.ProjectSummary, *string, error) {
		resp, err := svc.ListProjects(ctx, datascience.ListProjectsRequest{
			CompartmentId: new(compartmentID),
			Page:          page,
		})
		if err != nil {
			return nil, nil, err
		}
		return resp.Items, resp.OpcNextPage, nil
	})
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(items))
	for i := range items {
		p := items[i]
		mqlProject, err := CreateResource(o.MqlRuntime, "oci.ai.dataScience.project", map[string]*llx.RawData{
			"id":            llx.StringDataPtr(p.Id),
			"name":          llx.StringDataPtr(p.DisplayName),
			"compartmentID": llx.StringDataPtr(p.CompartmentId),
			"description":   llx.StringDataPtr(p.Description),
			"createdBy":     llx.StringDataPtr(p.CreatedBy),
			"state":         llx.StringData(string(p.LifecycleState)),
			"created":       sdkTimeData(p.TimeCreated),
			"freeformTags":  llx.MapData(strMapToAny(p.FreeformTags), types.String),
			"definedTags":   llx.MapData(definedTagsToAny(p.DefinedTags), types.Any),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlProject)
	}
	return res, nil
}

func initOciAiDataScienceProject(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return findOciDataScienceByID(runtime, args, "oci.ai.dataScience.project", (*mqlOciAiDataScience).GetProjects)
}

func (o *mqlOciAiDataScienceProject) id() (string, error) {
	return "oci.ai.dataScience.project/" + o.Id.Data, nil
}

func (o *mqlOciAiDataScienceProject) compartment() (*mqlOciCompartment, error) {
	return resolveOciCompartment(o.MqlRuntime, o.CompartmentID.Data, &o.Compartment)
}

// ----- notebook sessions -----

func (o *mqlOciAiDataScience) notebookSessions() ([]any, error) {
	return o.listRegional(o.fetchNotebookSessions)
}

func (o *mqlOciAiDataScience) fetchNotebookSessions(svc *datascience.DataScienceClient, compartmentID string) ([]any, error) {
	ctx := context.Background()
	items, err := ociPaginate(ctx, func(ctx context.Context, page *string) ([]datascience.NotebookSessionSummary, *string, error) {
		resp, err := svc.ListNotebookSessions(ctx, datascience.ListNotebookSessionsRequest{
			CompartmentId: new(compartmentID),
			Page:          page,
		})
		if err != nil {
			return nil, nil, err
		}
		return resp.Items, resp.OpcNextPage, nil
	})
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(items))
	for i := range items {
		ns := items[i]

		var shape, subnetID, privateEndpointID string
		var blockStorage int64
		if cfg := ns.NotebookSessionConfigDetails; cfg != nil {
			shape = stringValue(cfg.Shape)
			subnetID = stringValue(cfg.SubnetId)
			privateEndpointID = stringValue(cfg.PrivateEndpointId)
			blockStorage = intValue(cfg.BlockStorageSizeInGBs)
		} else if cfg := ns.NotebookSessionConfigurationDetails; cfg != nil {
			shape = stringValue(cfg.Shape)
			subnetID = stringValue(cfg.SubnetId)
			privateEndpointID = stringValue(cfg.PrivateEndpointId)
			blockStorage = intValue(cfg.BlockStorageSizeInGBs)
		}

		mqlSession, err := CreateResource(o.MqlRuntime, "oci.ai.dataScience.notebookSession", map[string]*llx.RawData{
			"id":                    llx.StringDataPtr(ns.Id),
			"name":                  llx.StringDataPtr(ns.DisplayName),
			"compartmentID":         llx.StringDataPtr(ns.CompartmentId),
			"projectID":             llx.StringDataPtr(ns.ProjectId),
			"createdBy":             llx.StringDataPtr(ns.CreatedBy),
			"shape":                 llx.StringData(shape),
			"subnetID":              llx.StringData(subnetID),
			"blockStorageSizeInGBs": llx.IntData(blockStorage),
			"privateEndpointID":     llx.StringData(privateEndpointID),
			"notebookSessionUrl":    llx.StringDataPtr(ns.NotebookSessionUrl),
			"state":                 llx.StringData(string(ns.LifecycleState)),
			"created":               sdkTimeData(ns.TimeCreated),
			"freeformTags":          llx.MapData(strMapToAny(ns.FreeformTags), types.String),
			"definedTags":           llx.MapData(definedTagsToAny(ns.DefinedTags), types.Any),
		})
		if err != nil {
			return nil, err
		}
		mqlSessionTyped := mqlSession.(*mqlOciAiDataScienceNotebookSession)
		mqlSessionTyped.cacheProjectID = stringValue(ns.ProjectId)
		mqlSessionTyped.cacheSubnetID = subnetID
		mqlSessionTyped.cachePrivateEndpointID = privateEndpointID
		res = append(res, mqlSessionTyped)
	}
	return res, nil
}

type mqlOciAiDataScienceNotebookSessionInternal struct {
	cacheProjectID         string
	cacheSubnetID          string
	cachePrivateEndpointID string
	ingress                ociRetryLazy[*datascience.NotebookSessionIngressConfigDetails]
}

// getIngress reads what can connect to the session, which the listing leaves
// out. It is nil for a session without ingress settings.
func (o *mqlOciAiDataScienceNotebookSession) getIngress() (*datascience.NotebookSessionIngressConfigDetails, error) {
	return o.ingress.get(func() (*datascience.NotebookSessionIngressConfigDetails, error) {
		conn := o.MqlRuntime.Connection.(*connection.OciConnection)
		svc, err := conn.DataScienceClient(ociRegionFromOCID(o.Id.Data))
		if err != nil {
			return nil, err
		}
		resp, err := svc.GetNotebookSession(context.Background(), datascience.GetNotebookSessionRequest{
			NotebookSessionId: new(o.Id.Data),
		})
		if err != nil {
			return nil, err
		}
		return resp.NotebookSessionIngressConfigDetails, nil
	})
}

func (o *mqlOciAiDataScienceNotebookSession) sshPublicKeys() ([]any, error) {
	ingress, err := o.getIngress()
	if err != nil {
		return nil, err
	}
	return notebookSshPublicKeys(ingress), nil
}

func (o *mqlOciAiDataScienceNotebookSession) portMappings() (map[string]any, error) {
	ingress, err := o.getIngress()
	if err != nil {
		return nil, err
	}
	return notebookPortMappings(ingress), nil
}

func notebookSshPublicKeys(ingress *datascience.NotebookSessionIngressConfigDetails) []any {
	res := []any{}
	if ingress == nil {
		return res
	}
	for _, u := range ingress.SshUsers {
		if key := stringValue(u.PubKey); key != "" {
			res = append(res, key)
		}
	}
	return res
}

func notebookPortMappings(ingress *datascience.NotebookSessionIngressConfigDetails) map[string]any {
	res := map[string]any{}
	if ingress == nil {
		return res
	}
	for _, m := range ingress.PortMappings {
		if m.Route != nil && m.Port != nil {
			res[*m.Route] = int64(*m.Port)
		}
	}
	return res
}

func initOciAiDataScienceNotebookSession(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return findOciDataScienceByID(runtime, args, "oci.ai.dataScience.notebookSession", (*mqlOciAiDataScience).GetNotebookSessions)
}

func (o *mqlOciAiDataScienceNotebookSession) id() (string, error) {
	return "oci.ai.dataScience.notebookSession/" + o.Id.Data, nil
}

func (o *mqlOciAiDataScienceNotebookSession) compartment() (*mqlOciCompartment, error) {
	return resolveOciCompartment(o.MqlRuntime, o.CompartmentID.Data, &o.Compartment)
}

func (o *mqlOciAiDataScienceNotebookSession) project() (*mqlOciAiDataScienceProject, error) {
	return resolveOciDataScienceProject(o.MqlRuntime, o.cacheProjectID, &o.Project)
}

func (o *mqlOciAiDataScienceNotebookSession) subnet() (*mqlOciNetworkSubnet, error) {
	if o.cacheSubnetID == "" {
		o.Subnet.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	r, err := NewResource(o.MqlRuntime, "oci.network.subnet", map[string]*llx.RawData{
		"id": llx.StringData(o.cacheSubnetID),
	})
	if err != nil {
		return nil, err
	}
	return r.(*mqlOciNetworkSubnet), nil
}

func (o *mqlOciAiDataScienceNotebookSession) privateEndpoint() (*mqlOciAiDataSciencePrivateEndpoint, error) {
	return resolveRef(o.MqlRuntime, "oci.ai.dataScience.privateEndpoint", o.cachePrivateEndpointID, &o.PrivateEndpoint)
}

// ----- models -----

func (o *mqlOciAiDataScience) models() ([]any, error) {
	return o.listRegional(o.fetchModels)
}

func (o *mqlOciAiDataScience) fetchModels(svc *datascience.DataScienceClient, compartmentID string) ([]any, error) {
	ctx := context.Background()
	items, err := ociPaginate(ctx, func(ctx context.Context, page *string) ([]datascience.ModelSummary, *string, error) {
		resp, err := svc.ListModels(ctx, datascience.ListModelsRequest{
			CompartmentId: new(compartmentID),
			Page:          page,
		})
		if err != nil {
			return nil, nil, err
		}
		return resp.Items, resp.OpcNextPage, nil
	})
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(items))
	for i := range items {
		m := items[i]
		mqlModel, err := CreateResource(o.MqlRuntime, "oci.ai.dataScience.model", map[string]*llx.RawData{
			"id":                  llx.StringDataPtr(m.Id),
			"name":                llx.StringDataPtr(m.DisplayName),
			"compartmentID":       llx.StringDataPtr(m.CompartmentId),
			"projectID":           llx.StringDataPtr(m.ProjectId),
			"createdBy":           llx.StringDataPtr(m.CreatedBy),
			"modelVersionSetID":   llx.StringDataPtr(m.ModelVersionSetId),
			"modelVersionSetName": llx.StringDataPtr(m.ModelVersionSetName),
			"versionId":           llx.IntDataPtr(m.VersionId),
			"versionLabel":        llx.StringDataPtr(m.VersionLabel),
			"category":            llx.StringData(string(m.Category)),
			"isModelByReference":  llx.BoolDataPtr(m.IsModelByReference),
			"state":               llx.StringData(string(m.LifecycleState)),
			"lifecycleDetails":    llx.StringDataPtr(m.LifecycleDetails),
			"created":             sdkTimeData(m.TimeCreated),
			"freeformTags":        llx.MapData(strMapToAny(m.FreeformTags), types.String),
			"definedTags":         llx.MapData(definedTagsToAny(m.DefinedTags), types.Any),
		})
		if err != nil {
			return nil, err
		}
		mqlModelTyped := mqlModel.(*mqlOciAiDataScienceModel)
		mqlModelTyped.cacheProjectID = stringValue(m.ProjectId)
		mqlModelTyped.cacheModelVersionSetID = stringValue(m.ModelVersionSetId)
		res = append(res, mqlModelTyped)
	}
	return res, nil
}

type mqlOciAiDataScienceModelInternal struct {
	cacheProjectID         string
	cacheModelVersionSetID string
}

func initOciAiDataScienceModel(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return findOciDataScienceByID(runtime, args, "oci.ai.dataScience.model", (*mqlOciAiDataScience).GetModels)
}

func (o *mqlOciAiDataScienceModel) id() (string, error) {
	return "oci.ai.dataScience.model/" + o.Id.Data, nil
}

func (o *mqlOciAiDataScienceModel) compartment() (*mqlOciCompartment, error) {
	return resolveOciCompartment(o.MqlRuntime, o.CompartmentID.Data, &o.Compartment)
}

func (o *mqlOciAiDataScienceModel) project() (*mqlOciAiDataScienceProject, error) {
	return resolveOciDataScienceProject(o.MqlRuntime, o.cacheProjectID, &o.Project)
}

func (o *mqlOciAiDataScienceModel) modelVersionSet() (*mqlOciAiDataScienceModelVersionSet, error) {
	if o.cacheModelVersionSetID == "" {
		o.ModelVersionSet.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	r, err := NewResource(o.MqlRuntime, "oci.ai.dataScience.modelVersionSet", map[string]*llx.RawData{
		"id": llx.StringData(o.cacheModelVersionSetID),
	})
	if err != nil {
		return nil, err
	}
	return r.(*mqlOciAiDataScienceModelVersionSet), nil
}

// signatures lists the signatures made over the model's artifact. The list
// API is keyed by model, so this is one call per model, made only when the
// field is read.
func (o *mqlOciAiDataScienceModel) signatures() ([]any, error) {
	region := ociRegionFromOCID(o.Id.Data)
	conn := o.MqlRuntime.Connection.(*connection.OciConnection)
	svc, err := conn.DataScienceClient(region)
	if err != nil {
		return nil, err
	}
	compartmentID := o.CompartmentID.Data
	ctx := context.Background()
	items, err := ociPaginate(ctx, func(ctx context.Context, page *string) ([]datascience.ModelArtifactSignatureSummary, *string, error) {
		resp, err := svc.ListModelArtifactSignatures(ctx, datascience.ListModelArtifactSignaturesRequest{
			ModelId:       new(o.Id.Data),
			CompartmentId: new(compartmentID),
			Page:          page,
		})
		if err != nil {
			return nil, nil, err
		}
		return resp.Items, resp.OpcNextPage, nil
	})
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(items))
	for i := range items {
		s := items[i]
		mqlSig, err := createOciResourceInCompartment(o.MqlRuntime, "oci.ai.dataScience.modelArtifactSignature", stringValue(s.CompartmentId), map[string]*llx.RawData{
			"id":           llx.StringDataPtr(s.Id),
			"name":         llx.StringDataPtr(s.DisplayName),
			"digest":       llx.StringDataPtr(s.Digest),
			"state":        llx.StringData(string(s.LifecycleState)),
			"createdBy":    llx.StringDataPtr(s.CreatedBy),
			"created":      sdkTimeData(s.TimeCreated),
			"timeUpdated":  sdkTimeData(s.TimeUpdated),
			"freeformTags": llx.MapData(strMapToAny(s.FreeformTags), types.String),
			"definedTags":  llx.MapData(definedTagsToAny(s.DefinedTags), types.Any),
		})
		if err != nil {
			return nil, err
		}
		sig := mqlSig.(*mqlOciAiDataScienceModelArtifactSignature)
		sig.cacheModelID = stringValue(s.ModelId)
		sig.cacheRegion = region
		res = append(res, sig)
	}
	return res, nil
}

// ----- model artifact signatures -----

type mqlOciAiDataScienceModelArtifactSignatureInternal struct {
	ociCompartmentRef
	cacheModelID string
	cacheRegion  string
	details      ociLazy[*datascience.ModelArtifactSignature]
}

func (o *mqlOciAiDataScienceModelArtifactSignature) id() (string, error) {
	return "oci.ai.dataScience.modelArtifactSignature/" + o.Id.Data, nil
}

func (o *mqlOciAiDataScienceModelArtifactSignature) compartment() (*mqlOciCompartment, error) {
	return resolveOciCompartment(o.MqlRuntime, o.cacheCompartmentID, &o.Compartment)
}

func (o *mqlOciAiDataScienceModelArtifactSignature) model() (*mqlOciAiDataScienceModel, error) {
	return resolveRef(o.MqlRuntime, "oci.ai.dataScience.model", o.cacheModelID, &o.Model)
}

// getDetails reads the signature record. The list API's summary does not
// carry the KMS key, key version, or signing algorithm.
func (o *mqlOciAiDataScienceModelArtifactSignature) getDetails() (*datascience.ModelArtifactSignature, error) {
	return o.details.get(func() (*datascience.ModelArtifactSignature, error) {
		region := o.cacheRegion
		if region == "" {
			region = ociRegionFromOCID(o.Id.Data)
		}
		conn := o.MqlRuntime.Connection.(*connection.OciConnection)
		svc, err := conn.DataScienceClient(region)
		if err != nil {
			return nil, err
		}
		resp, err := svc.GetModelArtifactSignature(context.Background(), datascience.GetModelArtifactSignatureRequest{
			ModelId:             new(o.cacheModelID),
			ArtifactSignatureId: new(o.Id.Data),
		})
		if err != nil {
			return nil, err
		}
		return &resp.ModelArtifactSignature, nil
	})
}

func (o *mqlOciAiDataScienceModelArtifactSignature) signingAlgorithm() (string, error) {
	d, err := o.getDetails()
	if err != nil {
		return "", err
	}
	return string(d.SigningAlgorithm), nil
}

func (o *mqlOciAiDataScienceModelArtifactSignature) kmsKey() (*mqlOciKmsKey, error) {
	d, err := o.getDetails()
	if err != nil {
		return nil, err
	}
	return resolveOciKmsKey(o.MqlRuntime, ocidOrEmpty(stringValue(d.KmsKeyId)), &o.KmsKey)
}

// kmsKeyVersion finds the signing key version among the key's versions: key
// versions have no lookup of their own.
func (o *mqlOciAiDataScienceModelArtifactSignature) kmsKeyVersion() (*mqlOciKmsKeyVersion, error) {
	d, err := o.getDetails()
	if err != nil {
		return nil, err
	}
	versionID := stringValue(d.KmsKeyVersionId)
	if versionID == "" {
		o.KmsKeyVersion.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return resolveOciKmsKeyVersion(*o.GetKmsKey(), versionID, &o.KmsKeyVersion)
}

// ociKeyVersionByID picks the key version with the given OCID out of a key's
// listed versions, or nil when none matches.
func ociKeyVersionByID(items []any, id string) *mqlOciKmsKeyVersion {
	for _, raw := range items {
		v, ok := raw.(*mqlOciKmsKeyVersion)
		if ok && v.Id.Data == id {
			return v
		}
	}
	return nil
}

// ----- model version sets -----

func (o *mqlOciAiDataScience) modelVersionSets() ([]any, error) {
	return o.listRegional(o.fetchModelVersionSets)
}

func (o *mqlOciAiDataScience) fetchModelVersionSets(svc *datascience.DataScienceClient, compartmentID string) ([]any, error) {
	ctx := context.Background()
	items, err := ociPaginate(ctx, func(ctx context.Context, page *string) ([]datascience.ModelVersionSetSummary, *string, error) {
		resp, err := svc.ListModelVersionSets(ctx, datascience.ListModelVersionSetsRequest{
			CompartmentId: new(compartmentID),
			Page:          page,
		})
		if err != nil {
			return nil, nil, err
		}
		return resp.Items, resp.OpcNextPage, nil
	})
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(items))
	for i := range items {
		mvs := items[i]
		mqlSet, err := CreateResource(o.MqlRuntime, "oci.ai.dataScience.modelVersionSet", map[string]*llx.RawData{
			"id":            llx.StringDataPtr(mvs.Id),
			"name":          llx.StringDataPtr(mvs.Name),
			"compartmentID": llx.StringDataPtr(mvs.CompartmentId),
			"projectID":     llx.StringDataPtr(mvs.ProjectId),
			"createdBy":     llx.StringDataPtr(mvs.CreatedBy),
			"category":      llx.StringData(string(mvs.Category)),
			"state":         llx.StringData(string(mvs.LifecycleState)),
			"created":       sdkTimeData(mvs.TimeCreated),
			"timeUpdated":   sdkTimeData(mvs.TimeUpdated),
			"freeformTags":  llx.MapData(strMapToAny(mvs.FreeformTags), types.String),
			"definedTags":   llx.MapData(definedTagsToAny(mvs.DefinedTags), types.Any),
		})
		if err != nil {
			return nil, err
		}
		mqlSetTyped := mqlSet.(*mqlOciAiDataScienceModelVersionSet)
		mqlSetTyped.cacheProjectID = stringValue(mvs.ProjectId)
		res = append(res, mqlSetTyped)
	}
	return res, nil
}

type mqlOciAiDataScienceModelVersionSetInternal struct {
	cacheProjectID string
}

func initOciAiDataScienceModelVersionSet(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return findOciDataScienceByID(runtime, args, "oci.ai.dataScience.modelVersionSet", (*mqlOciAiDataScience).GetModelVersionSets)
}

func (o *mqlOciAiDataScienceModelVersionSet) id() (string, error) {
	return "oci.ai.dataScience.modelVersionSet/" + o.Id.Data, nil
}

func (o *mqlOciAiDataScienceModelVersionSet) compartment() (*mqlOciCompartment, error) {
	return resolveOciCompartment(o.MqlRuntime, o.CompartmentID.Data, &o.Compartment)
}

func (o *mqlOciAiDataScienceModelVersionSet) project() (*mqlOciAiDataScienceProject, error) {
	return resolveOciDataScienceProject(o.MqlRuntime, o.cacheProjectID, &o.Project)
}

// ----- model deployments -----

func (o *mqlOciAiDataScience) modelDeployments() ([]any, error) {
	return o.listRegional(o.fetchModelDeployments)
}

func (o *mqlOciAiDataScience) fetchModelDeployments(svc *datascience.DataScienceClient, compartmentID string) ([]any, error) {
	ctx := context.Background()
	items, err := ociPaginate(ctx, func(ctx context.Context, page *string) ([]datascience.ModelDeploymentSummary, *string, error) {
		resp, err := svc.ListModelDeployments(ctx, datascience.ListModelDeploymentsRequest{
			CompartmentId: new(compartmentID),
			Page:          page,
		})
		if err != nil {
			return nil, nil, err
		}
		return resp.Items, resp.OpcNextPage, nil
	})
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(items))
	for i := range items {
		md := items[i]

		configuration, err := convert.JsonToDict(md.ModelDeploymentConfigurationDetails)
		if err != nil {
			return nil, err
		}
		logging, err := convert.JsonToDict(md.CategoryLogDetails)
		if err != nil {
			return nil, err
		}

		network := ociModelDeploymentNetwork(md.ModelDeploymentConfigurationDetails)

		mqlDeployment, err := CreateResource(o.MqlRuntime, "oci.ai.dataScience.modelDeployment", map[string]*llx.RawData{
			"id":                   llx.StringDataPtr(md.Id),
			"name":                 llx.StringDataPtr(md.DisplayName),
			"compartmentID":        llx.StringDataPtr(md.CompartmentId),
			"projectID":            llx.StringDataPtr(md.ProjectId),
			"createdBy":            llx.StringDataPtr(md.CreatedBy),
			"description":          llx.StringDataPtr(md.Description),
			"modelDeploymentUrl":   llx.StringDataPtr(md.ModelDeploymentUrl),
			"configuration":        llx.DictData(configuration),
			"loggingConfiguration": llx.DictData(logging),
			"networkAccessType":    llx.StringData(network.networkAccessType),
			"state":                llx.StringData(string(md.LifecycleState)),
			"created":              sdkTimeData(md.TimeCreated),
			"freeformTags":         llx.MapData(strMapToAny(md.FreeformTags), types.String),
			"definedTags":          llx.MapData(definedTagsToAny(md.DefinedTags), types.Any),
		})
		if err != nil {
			return nil, err
		}
		mqlDeploymentTyped := mqlDeployment.(*mqlOciAiDataScienceModelDeployment)
		mqlDeploymentTyped.cacheProjectID = stringValue(md.ProjectId)
		mqlDeploymentTyped.cacheNetwork = network
		mqlDeploymentTyped.cacheAccessLog, mqlDeploymentTyped.cachePredictLog = ociModelDeploymentLogs(md.CategoryLogDetails)
		res = append(res, mqlDeploymentTyped)
	}
	return res, nil
}

type mqlOciAiDataScienceModelDeploymentInternal struct {
	cacheProjectID  string
	cacheNetwork    ociModelDeploymentNetworkConfig
	cacheAccessLog  ociLogRef
	cachePredictLog ociLogRef
}

func initOciAiDataScienceModelDeployment(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return findOciDataScienceByID(runtime, args, "oci.ai.dataScience.modelDeployment", (*mqlOciAiDataScience).GetModelDeployments)
}

func (o *mqlOciAiDataScienceModelDeployment) id() (string, error) {
	return "oci.ai.dataScience.modelDeployment/" + o.Id.Data, nil
}

func (o *mqlOciAiDataScienceModelDeployment) compartment() (*mqlOciCompartment, error) {
	return resolveOciCompartment(o.MqlRuntime, o.CompartmentID.Data, &o.Compartment)
}

func (o *mqlOciAiDataScienceModelDeployment) project() (*mqlOciAiDataScienceProject, error) {
	return resolveOciDataScienceProject(o.MqlRuntime, o.cacheProjectID, &o.Project)
}

func (o *mqlOciAiDataScienceModelDeployment) subnet() (*mqlOciNetworkSubnet, error) {
	return resolveOciSubnet(o.MqlRuntime, o.cacheNetwork.subnetID, &o.Subnet)
}

func (o *mqlOciAiDataScienceModelDeployment) privateEndpoint() (*mqlOciAiDataSciencePrivateEndpoint, error) {
	return resolveRef(o.MqlRuntime, "oci.ai.dataScience.privateEndpoint", o.cacheNetwork.privateEndpointID, &o.PrivateEndpoint)
}

func (o *mqlOciAiDataScienceModelDeployment) model() (*mqlOciAiDataScienceModel, error) {
	return resolveRef(o.MqlRuntime, "oci.ai.dataScience.model", o.cacheNetwork.modelID, &o.Model)
}

func (o *mqlOciAiDataScienceModelDeployment) accessLog() (*mqlOciLoggingLog, error) {
	return resolveOciLoggingLog(o.MqlRuntime, o.cacheAccessLog, &o.AccessLog)
}

func (o *mqlOciAiDataScienceModelDeployment) predictLog() (*mqlOciLoggingLog, error) {
	return resolveOciLoggingLog(o.MqlRuntime, o.cachePredictLog, &o.PredictLog)
}

// ociModelDeploymentNetworkConfig is what a model deployment's configuration
// says about the model it serves and the network its instances sit in.
type ociModelDeploymentNetworkConfig struct {
	modelID           string
	subnetID          string
	privateEndpointID string
	networkAccessType string
}

// ociModelDeploymentNetwork extracts the served model and the instance network
// settings from the polymorphic deployment configuration. A single-model
// deployment carries both under its model configuration; a model-group
// deployment serves a model group (not a catalog model) and carries the
// network settings on its instance-pool infrastructure; a flex deployment on
// a managed compute cluster names its model but reports no instance network.
func ociModelDeploymentNetwork(cfg datascience.ModelDeploymentConfigurationDetails) ociModelDeploymentNetworkConfig {
	var res ociModelDeploymentNetworkConfig
	var ic *datascience.InstanceConfiguration

	switch c := cfg.(type) {
	case datascience.SingleModelDeploymentConfigurationDetails:
		if mc := c.ModelConfigurationDetails; mc != nil {
			res.modelID = stringValue(mc.ModelId)
			ic = mc.InstanceConfiguration
		}
	case *datascience.SingleModelDeploymentConfigurationDetails:
		if c != nil && c.ModelConfigurationDetails != nil {
			res.modelID = stringValue(c.ModelConfigurationDetails.ModelId)
			ic = c.ModelConfigurationDetails.InstanceConfiguration
		}
	case datascience.ModelGroupDeploymentConfigurationDetails:
		ic = ociInstancePoolInstanceConfiguration(c.InfrastructureConfigurationDetails)
	case *datascience.ModelGroupDeploymentConfigurationDetails:
		if c != nil {
			ic = ociInstancePoolInstanceConfiguration(c.InfrastructureConfigurationDetails)
		}
	case datascience.SingleModelDeploymentFlexConfigurationDetails:
		if c.ModelConfigurationDetails != nil {
			res.modelID = stringValue(c.ModelConfigurationDetails.ModelId)
		}
	case *datascience.SingleModelDeploymentFlexConfigurationDetails:
		if c != nil && c.ModelConfigurationDetails != nil {
			res.modelID = stringValue(c.ModelConfigurationDetails.ModelId)
		}
	}

	if ic != nil {
		res.subnetID = stringValue(ic.SubnetId)
		res.privateEndpointID = stringValue(ic.PrivateEndpointId)
		res.networkAccessType = string(ic.NetworkAccessType)
	}
	return res
}

func ociInstancePoolInstanceConfiguration(infra datascience.InfrastructureConfigurationDetails) *datascience.InstanceConfiguration {
	switch c := infra.(type) {
	case datascience.InstancePoolInfrastructureConfigurationDetails:
		return c.InstanceConfiguration
	case *datascience.InstancePoolInfrastructureConfigurationDetails:
		if c != nil {
			return c.InstanceConfiguration
		}
	}
	return nil
}

// ociModelDeploymentLogs returns the access and predict log references of a
// model deployment. Either is empty when that category is not logged.
func ociModelDeploymentLogs(details *datascience.CategoryLogDetails) (access ociLogRef, predict ociLogRef) {
	if details == nil {
		return access, predict
	}
	if l := details.Access; l != nil {
		access = ociLogRef{logGroupID: stringValue(l.LogGroupId), logID: stringValue(l.LogId)}
	}
	if l := details.Predict; l != nil {
		predict = ociLogRef{logGroupID: stringValue(l.LogGroupId), logID: stringValue(l.LogId)}
	}
	return access, predict
}

// ----- private endpoints -----

func (o *mqlOciAiDataScience) privateEndpoints() ([]any, error) {
	return o.listRegional(o.fetchPrivateEndpoints)
}

func (o *mqlOciAiDataScience) fetchPrivateEndpoints(svc *datascience.DataScienceClient, compartmentID string) ([]any, error) {
	ctx := context.Background()
	items, err := ociPaginate(ctx, func(ctx context.Context, page *string) ([]datascience.DataSciencePrivateEndpointSummary, *string, error) {
		resp, err := svc.ListDataSciencePrivateEndpoints(ctx, datascience.ListDataSciencePrivateEndpointsRequest{
			CompartmentId: new(compartmentID),
			Page:          page,
		})
		if err != nil {
			return nil, nil, err
		}
		return resp.Items, resp.OpcNextPage, nil
	})
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(items))
	for i := range items {
		pe := items[i]
		mqlPe, err := CreateResource(o.MqlRuntime, "oci.ai.dataScience.privateEndpoint", map[string]*llx.RawData{
			"id":                      llx.StringDataPtr(pe.Id),
			"name":                    llx.StringDataPtr(pe.DisplayName),
			"compartmentID":           llx.StringDataPtr(pe.CompartmentId),
			"createdBy":               llx.StringDataPtr(pe.CreatedBy),
			"fqdn":                    llx.StringDataPtr(pe.Fqdn),
			"dataScienceResourceType": llx.StringData(string(pe.DataScienceResourceType)),
			"state":                   llx.StringData(string(pe.LifecycleState)),
			"lifecycleDetails":        llx.StringDataPtr(pe.LifecycleDetails),
			"created":                 sdkTimeData(pe.TimeCreated),
			"timeUpdated":             sdkTimeData(pe.TimeUpdated),
			"freeformTags":            llx.MapData(strMapToAny(pe.FreeformTags), types.String),
			"definedTags":             llx.MapData(definedTagsToAny(pe.DefinedTags), types.Any),
		})
		if err != nil {
			return nil, err
		}
		mqlPeTyped := mqlPe.(*mqlOciAiDataSciencePrivateEndpoint)
		mqlPeTyped.cacheSubnetID = stringValue(pe.SubnetId)
		mqlPeTyped.cacheNsgIDs = pe.NsgIds
		res = append(res, mqlPeTyped)
	}
	return res, nil
}

type mqlOciAiDataSciencePrivateEndpointInternal struct {
	cacheSubnetID string
	cacheNsgIDs   []string
}

func initOciAiDataSciencePrivateEndpoint(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return findOciDataScienceByID(runtime, args, "oci.ai.dataScience.privateEndpoint", (*mqlOciAiDataScience).GetPrivateEndpoints)
}

func (o *mqlOciAiDataSciencePrivateEndpoint) id() (string, error) {
	return "oci.ai.dataScience.privateEndpoint/" + o.Id.Data, nil
}

func (o *mqlOciAiDataSciencePrivateEndpoint) compartment() (*mqlOciCompartment, error) {
	return resolveOciCompartment(o.MqlRuntime, o.CompartmentID.Data, &o.Compartment)
}

func (o *mqlOciAiDataSciencePrivateEndpoint) subnet() (*mqlOciNetworkSubnet, error) {
	return resolveOciSubnet(o.MqlRuntime, o.cacheSubnetID, &o.Subnet)
}

func (o *mqlOciAiDataSciencePrivateEndpoint) networkSecurityGroups() ([]any, error) {
	return resolveOciNetworkSecurityGroups(o.MqlRuntime, o.cacheNsgIDs), nil
}

// ----- jobs -----

func (o *mqlOciAiDataScience) jobs() ([]any, error) {
	return o.listRegional(o.fetchJobs)
}

func (o *mqlOciAiDataScience) fetchJobs(svc *datascience.DataScienceClient, compartmentID string) ([]any, error) {
	ctx := context.Background()
	items, err := ociPaginate(ctx, func(ctx context.Context, page *string) ([]datascience.JobSummary, *string, error) {
		resp, err := svc.ListJobs(ctx, datascience.ListJobsRequest{
			CompartmentId: new(compartmentID),
			Page:          page,
		})
		if err != nil {
			return nil, nil, err
		}
		return resp.Items, resp.OpcNextPage, nil
	})
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(items))
	for i := range items {
		j := items[i]
		mqlJob, err := CreateResource(o.MqlRuntime, "oci.ai.dataScience.job", map[string]*llx.RawData{
			"id":            llx.StringDataPtr(j.Id),
			"name":          llx.StringDataPtr(j.DisplayName),
			"compartmentID": llx.StringDataPtr(j.CompartmentId),
			"projectID":     llx.StringDataPtr(j.ProjectId),
			"createdBy":     llx.StringDataPtr(j.CreatedBy),
			"state":         llx.StringData(string(j.LifecycleState)),
			"created":       sdkTimeData(j.TimeCreated),
			"freeformTags":  llx.MapData(strMapToAny(j.FreeformTags), types.String),
			"definedTags":   llx.MapData(definedTagsToAny(j.DefinedTags), types.Any),
		})
		if err != nil {
			return nil, err
		}
		mqlJobTyped := mqlJob.(*mqlOciAiDataScienceJob)
		mqlJobTyped.cacheProjectID = stringValue(j.ProjectId)
		res = append(res, mqlJobTyped)
	}
	return res, nil
}

type mqlOciAiDataScienceJobInternal struct {
	cacheProjectID string
}

func initOciAiDataScienceJob(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return findOciDataScienceByID(runtime, args, "oci.ai.dataScience.job", (*mqlOciAiDataScience).GetJobs)
}

func (o *mqlOciAiDataScienceJob) id() (string, error) {
	return "oci.ai.dataScience.job/" + o.Id.Data, nil
}

func (o *mqlOciAiDataScienceJob) compartment() (*mqlOciCompartment, error) {
	return resolveOciCompartment(o.MqlRuntime, o.CompartmentID.Data, &o.Compartment)
}

func (o *mqlOciAiDataScienceJob) project() (*mqlOciAiDataScienceProject, error) {
	return resolveOciDataScienceProject(o.MqlRuntime, o.cacheProjectID, &o.Project)
}

// ----- pipelines -----

func (o *mqlOciAiDataScience) pipelines() ([]any, error) {
	return o.listRegional(o.fetchPipelines)
}

func (o *mqlOciAiDataScience) fetchPipelines(svc *datascience.DataScienceClient, compartmentID string) ([]any, error) {
	ctx := context.Background()
	items, err := ociPaginate(ctx, func(ctx context.Context, page *string) ([]datascience.PipelineSummary, *string, error) {
		resp, err := svc.ListPipelines(ctx, datascience.ListPipelinesRequest{
			CompartmentId: new(compartmentID),
			Page:          page,
		})
		if err != nil {
			return nil, nil, err
		}
		return resp.Items, resp.OpcNextPage, nil
	})
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(items))
	for i := range items {
		p := items[i]
		mqlPipeline, err := CreateResource(o.MqlRuntime, "oci.ai.dataScience.pipeline", map[string]*llx.RawData{
			"id":            llx.StringDataPtr(p.Id),
			"name":          llx.StringDataPtr(p.DisplayName),
			"compartmentID": llx.StringDataPtr(p.CompartmentId),
			"projectID":     llx.StringDataPtr(p.ProjectId),
			"createdBy":     llx.StringDataPtr(p.CreatedBy),
			"state":         llx.StringData(string(p.LifecycleState)),
			"created":       sdkTimeData(p.TimeCreated),
			"timeUpdated":   sdkTimeData(p.TimeUpdated),
			"freeformTags":  llx.MapData(strMapToAny(p.FreeformTags), types.String),
			"definedTags":   llx.MapData(definedTagsToAny(p.DefinedTags), types.Any),
		})
		if err != nil {
			return nil, err
		}
		mqlPipelineTyped := mqlPipeline.(*mqlOciAiDataSciencePipeline)
		mqlPipelineTyped.cacheProjectID = stringValue(p.ProjectId)
		res = append(res, mqlPipelineTyped)
	}
	return res, nil
}

type mqlOciAiDataSciencePipelineInternal struct {
	cacheProjectID string
}

func initOciAiDataSciencePipeline(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return findOciDataScienceByID(runtime, args, "oci.ai.dataScience.pipeline", (*mqlOciAiDataScience).GetPipelines)
}

func (o *mqlOciAiDataSciencePipeline) id() (string, error) {
	return "oci.ai.dataScience.pipeline/" + o.Id.Data, nil
}

func (o *mqlOciAiDataSciencePipeline) compartment() (*mqlOciCompartment, error) {
	return resolveOciCompartment(o.MqlRuntime, o.CompartmentID.Data, &o.Compartment)
}

func (o *mqlOciAiDataSciencePipeline) project() (*mqlOciAiDataScienceProject, error) {
	return resolveOciDataScienceProject(o.MqlRuntime, o.cacheProjectID, &o.Project)
}

// ----- schedules -----

func (o *mqlOciAiDataScience) schedules() ([]any, error) {
	return o.listRegional(o.fetchSchedules)
}

func (o *mqlOciAiDataScience) fetchSchedules(svc *datascience.DataScienceClient, compartmentID string) ([]any, error) {
	ctx := context.Background()
	items, err := ociPaginate(ctx, func(ctx context.Context, page *string) ([]datascience.ScheduleSummary, *string, error) {
		resp, err := svc.ListSchedules(ctx, datascience.ListSchedulesRequest{
			CompartmentId: new(compartmentID),
			Page:          page,
		})
		if err != nil {
			return nil, nil, err
		}
		return resp.Items, resp.OpcNextPage, nil
	})
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(items))
	for i := range items {
		s := items[i]
		args := ociScheduleTriggerArgs(s.Trigger)
		args["id"] = llx.StringDataPtr(s.Id)
		args["name"] = llx.StringDataPtr(s.DisplayName)
		args["createdBy"] = llx.StringDataPtr(s.CreatedBy)
		args["state"] = llx.StringData(string(s.LifecycleState))
		args["created"] = sdkTimeData(s.TimeCreated)
		args["timeUpdated"] = sdkTimeData(s.TimeUpdated)
		args["freeformTags"] = llx.MapData(strMapToAny(s.FreeformTags), types.String)
		args["definedTags"] = llx.MapData(definedTagsToAny(s.DefinedTags), types.Any)
		mqlSchedule, err := createOciResourceInCompartment(o.MqlRuntime, "oci.ai.dataScience.schedule", stringValue(s.CompartmentId), args)
		if err != nil {
			return nil, err
		}
		schedule := mqlSchedule.(*mqlOciAiDataScienceSchedule)
		schedule.cacheProjectID = stringValue(s.ProjectId)
		res = append(res, schedule)
	}
	return res, nil
}

// ociScheduleTriggerArgs maps a schedule's trigger to its resource arguments.
// Members that do not belong to the trigger's kind are null.
func ociScheduleTriggerArgs(trigger datascience.ScheduleTrigger) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"triggerType":       llx.NilData,
		"cronExpression":    llx.NilData,
		"interval":          llx.NilData,
		"intervalFrequency": llx.NilData,
		"icalRecurrence":    llx.NilData,
		"triggerStartsAt":   llx.NilData,
		"triggerEndsAt":     llx.NilData,
	}
	if trigger == nil {
		return args
	}
	args["triggerStartsAt"] = sdkTimeData(trigger.GetTimeStart())
	args["triggerEndsAt"] = sdkTimeData(trigger.GetTimeEnd())
	switch t := trigger.(type) {
	case datascience.ScheduleCronTrigger:
		args["triggerType"] = llx.StringData(string(datascience.ScheduleTriggerTriggerTypeCron))
		args["cronExpression"] = llx.StringDataPtr(t.CronExpression)
	case datascience.ScheduleIntervalTrigger:
		args["triggerType"] = llx.StringData(string(datascience.ScheduleTriggerTriggerTypeInterval))
		args["interval"] = llx.IntDataPtr(intPtrToInt64(t.Interval))
		args["intervalFrequency"] = ociNonEmptyString(string(t.Frequency))
	case datascience.ScheduleICalTrigger:
		args["triggerType"] = llx.StringData(string(datascience.ScheduleTriggerTriggerTypeIcal))
		args["icalRecurrence"] = llx.StringDataPtr(t.Recurrence)
	default:
		args["triggerType"] = ociNonEmptyString(ociUnknownVariant(trigger).TriggerType)
	}
	return args
}

// ociNonEmptyString returns null for an enum or discriminator the API left out.
func ociNonEmptyString(s string) *llx.RawData {
	if s == "" {
		return llx.NilData
	}
	return llx.StringData(s)
}

// ociScheduleVariant holds the discriminators of the schedule unions. The rest
// of an unknown variant is not decoded, because it can carry secrets.
type ociScheduleVariant struct {
	TriggerType    string `json:"triggerType"`
	ActionType     string `json:"actionType"`
	HTTPActionType string `json:"httpActionType"`
}

// ociUnknownVariant reads the discriminator of a union member the SDK has no
// type for. The SDK hands those over as an unexported struct, whose exported
// fields are reachable only through its JSON form.
func ociUnknownVariant(v any) ociScheduleVariant {
	var out ociScheduleVariant
	if raw, err := json.Marshal(v); err == nil {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

// ociScheduleTarget returns what a schedule's action starts: its kind and the
// OCID it acts on. Nothing else of the action is read, because the details of a
// job or pipeline run carry environment variables, command arguments, and
// parameters.
func ociScheduleTarget(action datascience.ScheduleAction) (kind string, targetID string) {
	if action == nil {
		return "", ""
	}
	httpAction, ok := action.(datascience.ScheduleHttpAction)
	if !ok {
		return ociUnknownVariant(action).ActionType, ""
	}
	switch d := httpAction.ActionDetails.(type) {
	case nil:
		return string(datascience.ScheduleActionActionTypeHttp), ""
	case datascience.CreateJobRunScheduleActionDetails:
		if d.CreateJobRunDetails != nil {
			targetID = stringValue(d.CreateJobRunDetails.JobId)
		}
		return string(datascience.ScheduleHttpActionDetailsHttpActionTypeCreateJobRun), targetID
	case datascience.CreatePipelineRunScheduleActionDetails:
		if d.CreatePipelineRunDetails != nil {
			targetID = stringValue(d.CreatePipelineRunDetails.PipelineId)
		}
		return string(datascience.ScheduleHttpActionDetailsHttpActionTypeCreatePipelineRun), targetID
	case datascience.InvokeMlApplicationProviderTriggerScheduleActionDetails:
		return string(datascience.ScheduleHttpActionDetailsHttpActionTypeInvokeMlApplicationProviderTrigger), stringValue(d.MlApplicationInstanceViewId)
	default:
		return ociUnknownVariant(d).HTTPActionType, ""
	}
}

// ociScheduleDetails is the part of a schedule the list API leaves out. Only
// these values are kept from the detail response, so the parameters of the
// action are dropped once the response is mapped.
type ociScheduleDetails struct {
	description      string
	lifecycleDetails string
	actionType       string
	targetID         string
	lastRunAt        *time.Time
	lastRunDetails   string
	nextRunAt        *time.Time
}

func newOciScheduleDetails(s datascience.Schedule) ociScheduleDetails {
	d := ociScheduleDetails{
		description:      stringValue(s.Description),
		lifecycleDetails: stringValue(s.LifecycleDetails),
		lastRunDetails:   stringValue(s.LastScheduleRunDetails),
	}
	d.actionType, d.targetID = ociScheduleTarget(s.Action)
	if s.TimeLastScheduleRun != nil {
		d.lastRunAt = &s.TimeLastScheduleRun.Time
	}
	if s.TimeNextScheduledRun != nil {
		d.nextRunAt = &s.TimeNextScheduledRun.Time
	}
	return d
}

type mqlOciAiDataScienceScheduleInternal struct {
	ociCompartmentRef
	cacheProjectID string
	details        ociLazy[ociScheduleDetails]
}

func initOciAiDataScienceSchedule(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return findOciDataScienceByID(runtime, args, "oci.ai.dataScience.schedule", (*mqlOciAiDataScience).GetSchedules)
}

func (o *mqlOciAiDataScienceSchedule) id() (string, error) {
	return "oci.ai.dataScience.schedule/" + o.Id.Data, nil
}

func (o *mqlOciAiDataScienceSchedule) compartment() (*mqlOciCompartment, error) {
	return resolveOciCompartment(o.MqlRuntime, o.cacheCompartmentID, &o.Compartment)
}

func (o *mqlOciAiDataScienceSchedule) project() (*mqlOciAiDataScienceProject, error) {
	return listedOciDataScience(o.MqlRuntime, o.cacheProjectID, (*mqlOciAiDataScience).GetProjects, &o.Project)
}

func (o *mqlOciAiDataScienceSchedule) createdByUser() (*mqlOciIdentityUser, error) {
	return listedOciIdentityUser(o.MqlRuntime, o.CreatedBy.Data, &o.CreatedByUser)
}

// getDetails reads the schedule record once for every field the list API's
// summary does not carry.
func (o *mqlOciAiDataScienceSchedule) getDetails() (ociScheduleDetails, error) {
	return o.details.get(func() (ociScheduleDetails, error) {
		conn := o.MqlRuntime.Connection.(*connection.OciConnection)
		svc, err := conn.DataScienceClient(ociRegionFromOCID(o.Id.Data))
		if err != nil {
			return ociScheduleDetails{}, err
		}
		resp, err := svc.GetSchedule(context.Background(), datascience.GetScheduleRequest{
			ScheduleId: new(o.Id.Data),
		})
		if err != nil {
			return ociScheduleDetails{}, classifyOciRefusal(err)
		}
		return newOciScheduleDetails(resp.Schedule), nil
	})
}

// ociFeatureNotEntitled reports whether the service refused a call because the
// tenancy may not use the feature at all. OCI answers that with a 401
// NotAuthenticated, the same status and code as a bad credential, and only the
// message tells them apart ("Tenancy not authorised to use Advanced URL
// filtering profile"). The credential is fine and every other call works, so
// this must not read as an authentication failure.
func ociFeatureNotEntitled(err error) bool {
	svcErr, ok := common.IsServiceError(err)
	if !ok || svcErr.GetHTTPStatusCode() != http.StatusUnauthorized {
		return false
	}
	return strings.Contains(strings.ToLower(svcErr.GetMessage()), "tenancy not authorised to use")
}

// classifyOciRefusal wraps a failed read in the error kind the service's answer
// supports. A 404 stays as it is: OCI answers it both for a missing resource
// and for one the caller may not see.
func classifyOciRefusal(err error) error {
	svcErr, ok := common.IsServiceError(err)
	if !ok {
		return err
	}
	if ociFeatureNotEntitled(err) {
		return llx.NotApplicable(err)
	}
	switch svcErr.GetHTTPStatusCode() {
	case http.StatusUnauthorized:
		return llx.Unauthenticated(err)
	case http.StatusForbidden:
		return llx.Forbidden(err)
	case http.StatusTooManyRequests:
		return llx.TooManyRequests(err)
	}
	return err
}

// detailString returns one string of the schedule's details, marking the field
// null when the service reports none.
func (o *mqlOciAiDataScienceSchedule) detailString(pick func(ociScheduleDetails) string, field *plugin.TValue[string]) (string, error) {
	d, err := o.getDetails()
	if err != nil {
		return "", err
	}
	v := pick(d)
	if v == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (o *mqlOciAiDataScienceSchedule) description() (string, error) {
	return o.detailString(func(d ociScheduleDetails) string { return d.description }, &o.Description)
}

func (o *mqlOciAiDataScienceSchedule) lifecycleDetails() (string, error) {
	return o.detailString(func(d ociScheduleDetails) string { return d.lifecycleDetails }, &o.LifecycleDetails)
}

func (o *mqlOciAiDataScienceSchedule) actionType() (string, error) {
	return o.detailString(func(d ociScheduleDetails) string { return d.actionType }, &o.ActionType)
}

func (o *mqlOciAiDataScienceSchedule) targetId() (string, error) {
	return o.detailString(func(d ociScheduleDetails) string { return d.targetID }, &o.TargetId)
}

func (o *mqlOciAiDataScienceSchedule) lastRunDetails() (string, error) {
	return o.detailString(func(d ociScheduleDetails) string { return d.lastRunDetails }, &o.LastRunDetails)
}

func (o *mqlOciAiDataScienceSchedule) lastRunAt() (*time.Time, error) {
	d, err := o.getDetails()
	return d.lastRunAt, err
}

func (o *mqlOciAiDataScienceSchedule) nextRunAt() (*time.Time, error) {
	d, err := o.getDetails()
	return d.nextRunAt, err
}

func (o *mqlOciAiDataScienceSchedule) job() (*mqlOciAiDataScienceJob, error) {
	d, err := o.getDetails()
	if err != nil {
		return nil, err
	}
	return listedOciDataScience(o.MqlRuntime, d.targetOfKind(datascience.ScheduleHttpActionDetailsHttpActionTypeCreateJobRun),
		(*mqlOciAiDataScience).GetJobs, &o.Job)
}

func (o *mqlOciAiDataScienceSchedule) pipeline() (*mqlOciAiDataSciencePipeline, error) {
	d, err := o.getDetails()
	if err != nil {
		return nil, err
	}
	return listedOciDataScience(o.MqlRuntime, d.targetOfKind(datascience.ScheduleHttpActionDetailsHttpActionTypeCreatePipelineRun),
		(*mqlOciAiDataScience).GetPipelines, &o.Pipeline)
}

// targetOfKind returns the target OCID when the schedule's action is of the
// given kind, and "" otherwise.
func (d ociScheduleDetails) targetOfKind(kind datascience.ScheduleHttpActionDetailsHttpActionTypeEnum) string {
	if d.actionType != string(kind) {
		return ""
	}
	return d.targetID
}

// ----- job and pipeline runs -----

// maxDataScienceRuns caps the runs listed per region and compartment. It is
// also the largest page the API returns. The schema documents the number.
const maxDataScienceRuns = 100

func (o *mqlOciAiDataScience) jobRuns() ([]any, error) {
	return o.listRegional(o.fetchJobRuns)
}

func (o *mqlOciAiDataScience) fetchJobRuns(svc *datascience.DataScienceClient, compartmentID string) ([]any, error) {
	items, err := ociPaginateUpTo(context.Background(), maxDataScienceRuns, func(ctx context.Context, page *string) ([]datascience.JobRunSummary, *string, error) {
		resp, err := svc.ListJobRuns(ctx, datascience.ListJobRunsRequest{
			CompartmentId: new(compartmentID),
			Limit:         new(maxDataScienceRuns),
			SortBy:        datascience.ListJobRunsSortByTimecreated,
			SortOrder:     datascience.ListJobRunsSortOrderDesc,
			Page:          page,
		})
		if err != nil {
			return nil, nil, err
		}
		return resp.Items, resp.OpcNextPage, nil
	})
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(items))
	for i := range items {
		r := items[i]
		mqlRun, err := createOciResourceInCompartment(o.MqlRuntime, "oci.ai.dataScience.jobRun", stringValue(r.CompartmentId), map[string]*llx.RawData{
			"id":           llx.StringDataPtr(r.Id),
			"name":         llx.StringDataPtr(r.DisplayName),
			"createdBy":    llx.StringDataPtr(r.CreatedBy),
			"state":        llx.StringData(string(r.LifecycleState)),
			"acceptedAt":   sdkTimeData(r.TimeAccepted),
			"startedAt":    sdkTimeData(r.TimeStarted),
			"finishedAt":   sdkTimeData(r.TimeFinished),
			"freeformTags": llx.MapData(strMapToAny(r.FreeformTags), types.String),
			"definedTags":  llx.MapData(definedTagsToAny(r.DefinedTags), types.Any),
		})
		if err != nil {
			return nil, err
		}
		run := mqlRun.(*mqlOciAiDataScienceJobRun)
		run.cacheProjectID = stringValue(r.ProjectId)
		run.cacheJobID = stringValue(r.JobId)
		res = append(res, run)
	}
	return res, nil
}

type mqlOciAiDataScienceJobRunInternal struct {
	ociCompartmentRef
	cacheProjectID string
	cacheJobID     string
}

func (o *mqlOciAiDataScienceJobRun) id() (string, error) {
	return "oci.ai.dataScience.jobRun/" + o.Id.Data, nil
}

func (o *mqlOciAiDataScienceJobRun) compartment() (*mqlOciCompartment, error) {
	return resolveOciCompartment(o.MqlRuntime, o.cacheCompartmentID, &o.Compartment)
}

func (o *mqlOciAiDataScienceJobRun) project() (*mqlOciAiDataScienceProject, error) {
	return listedOciDataScience(o.MqlRuntime, o.cacheProjectID, (*mqlOciAiDataScience).GetProjects, &o.Project)
}

func (o *mqlOciAiDataScienceJobRun) job() (*mqlOciAiDataScienceJob, error) {
	return listedOciDataScience(o.MqlRuntime, o.cacheJobID, (*mqlOciAiDataScience).GetJobs, &o.Job)
}

func (o *mqlOciAiDataScienceJobRun) createdByUser() (*mqlOciIdentityUser, error) {
	return listedOciIdentityUser(o.MqlRuntime, o.CreatedBy.Data, &o.CreatedByUser)
}

func (o *mqlOciAiDataScience) pipelineRuns() ([]any, error) {
	return o.listRegional(o.fetchPipelineRuns)
}

func (o *mqlOciAiDataScience) fetchPipelineRuns(svc *datascience.DataScienceClient, compartmentID string) ([]any, error) {
	items, err := ociPaginateUpTo(context.Background(), maxDataScienceRuns, func(ctx context.Context, page *string) ([]datascience.PipelineRunSummary, *string, error) {
		resp, err := svc.ListPipelineRuns(ctx, datascience.ListPipelineRunsRequest{
			CompartmentId: new(compartmentID),
			Limit:         new(maxDataScienceRuns),
			SortBy:        datascience.ListPipelineRunsSortByTimeaccepted,
			SortOrder:     datascience.ListPipelineRunsSortOrderDesc,
			Page:          page,
		})
		if err != nil {
			return nil, nil, err
		}
		return resp.Items, resp.OpcNextPage, nil
	})
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(items))
	for i := range items {
		r := items[i]
		mqlRun, err := createOciResourceInCompartment(o.MqlRuntime, "oci.ai.dataScience.pipelineRun", stringValue(r.CompartmentId), map[string]*llx.RawData{
			"id":           llx.StringDataPtr(r.Id),
			"name":         llx.StringDataPtr(r.DisplayName),
			"createdBy":    llx.StringDataPtr(r.CreatedBy),
			"state":        llx.StringData(string(r.LifecycleState)),
			"acceptedAt":   sdkTimeData(r.TimeAccepted),
			"startedAt":    sdkTimeData(r.TimeStarted),
			"finishedAt":   sdkTimeData(r.TimeFinished),
			"freeformTags": llx.MapData(strMapToAny(r.FreeformTags), types.String),
			"definedTags":  llx.MapData(definedTagsToAny(r.DefinedTags), types.Any),
		})
		if err != nil {
			return nil, err
		}
		run := mqlRun.(*mqlOciAiDataSciencePipelineRun)
		run.cacheProjectID = stringValue(r.ProjectId)
		run.cachePipelineID = stringValue(r.PipelineId)
		res = append(res, run)
	}
	return res, nil
}

type mqlOciAiDataSciencePipelineRunInternal struct {
	ociCompartmentRef
	cacheProjectID  string
	cachePipelineID string
}

func (o *mqlOciAiDataSciencePipelineRun) id() (string, error) {
	return "oci.ai.dataScience.pipelineRun/" + o.Id.Data, nil
}

func (o *mqlOciAiDataSciencePipelineRun) compartment() (*mqlOciCompartment, error) {
	return resolveOciCompartment(o.MqlRuntime, o.cacheCompartmentID, &o.Compartment)
}

func (o *mqlOciAiDataSciencePipelineRun) project() (*mqlOciAiDataScienceProject, error) {
	return listedOciDataScience(o.MqlRuntime, o.cacheProjectID, (*mqlOciAiDataScience).GetProjects, &o.Project)
}

func (o *mqlOciAiDataSciencePipelineRun) pipeline() (*mqlOciAiDataSciencePipeline, error) {
	return listedOciDataScience(o.MqlRuntime, o.cachePipelineID, (*mqlOciAiDataScience).GetPipelines, &o.Pipeline)
}

func (o *mqlOciAiDataSciencePipelineRun) createdByUser() (*mqlOciIdentityUser, error) {
	return listedOciIdentityUser(o.MqlRuntime, o.CreatedBy.Data, &o.CreatedByUser)
}

// ----- helpers -----

// listedOciDataScience resolves an OCID against an already listed Data Science
// collection. An OCID absent from it (a job deleted after its last run, for
// example) leaves the field null. A failure to list is returned.
func listedOciDataScience[T interface {
	plugin.Resource
	GetId() *plugin.TValue[string]
}](runtime *plugin.Runtime, id string, list func(*mqlOciAiDataScience) *plugin.TValue[[]any], field *plugin.TValue[T]) (T, error) {
	var zero T
	if id != "" {
		obj, err := CreateResource(runtime, "oci.ai.dataScience", nil)
		if err != nil {
			return zero, err
		}
		items := list(obj.(*mqlOciAiDataScience))
		if items.Error != nil {
			return zero, items.Error
		}
		for _, raw := range items.Data {
			if res, ok := raw.(T); ok && res.GetId().Data == id {
				return res, nil
			}
		}
	}
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return zero, nil
}

// listedOciIdentityUser resolves a principal OCID against the tenancy's users.
// A principal that is not an IAM user, and a user who is no longer in the
// tenancy, leave the field null. A failure to list the users is returned.
func listedOciIdentityUser(runtime *plugin.Runtime, ocid string, field *plugin.TValue[*mqlOciIdentityUser]) (*mqlOciIdentityUser, error) {
	if ociResourceTypeFromOCID(ocid) == "user" {
		obj, err := CreateResource(runtime, "oci.identity", nil)
		if err != nil {
			return nil, err
		}
		users := obj.(*mqlOciIdentity).GetUsers()
		if users.Error != nil {
			return nil, users.Error
		}
		for _, raw := range users.Data {
			if user, ok := raw.(*mqlOciIdentityUser); ok && user.Id.Data == ocid {
				return user, nil
			}
		}
	}
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// findOciDataScienceByID powers the init functions for Data Science resources:
// it lists the requested collection and returns the entry whose id matches the
// "id" argument, so a resource can be selected directly by OCID.
func findOciDataScienceByID(runtime *plugin.Runtime, args map[string]*llx.RawData, resourceName string, list func(svc *mqlOciAiDataScience) *plugin.TValue[[]any]) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	idVal := ociArgString(args, "id")
	if idVal == "" {
		return args, nil, nil
	}
	obj, err := CreateResource(runtime, "oci.ai.dataScience", nil)
	if err != nil {
		return nil, nil, err
	}
	svc := obj.(*mqlOciAiDataScience)
	items := list(svc)
	if items.Error != nil {
		return nil, nil, items.Error
	}
	for _, raw := range items.Data {
		res := raw.(plugin.Resource)
		if res.MqlID() == "" {
			continue
		}
		if idField, ok := raw.(interface{ GetId() *plugin.TValue[string] }); ok && idField.GetId().Data == idVal {
			return args, res, nil
		}
	}
	return nil, nil, errors.New(resourceName + " not found: " + idVal)
}

// resolveOciDataScienceProject resolves a typed project resource from a project
// OCID. Returns (nil, nil) and marks the field null when the OCID is empty.
func resolveOciDataScienceProject(runtime *plugin.Runtime, id string, field *plugin.TValue[*mqlOciAiDataScienceProject]) (*mqlOciAiDataScienceProject, error) {
	if id == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	r, err := NewResource(runtime, "oci.ai.dataScience.project", map[string]*llx.RawData{
		"id": llx.StringData(id),
	})
	if err != nil {
		return nil, err
	}
	return r.(*mqlOciAiDataScienceProject), nil
}
