// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"strings"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/gcp/connection"
	"go.mondoo.com/mql/types"
	"google.golang.org/api/composer/v1"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/option"
)

func (g *mqlGcpProject) composer() (*mqlGcpProjectComposerService, error) {
	if g.Id.Error != nil {
		return nil, g.Id.Error
	}
	res, err := CreateResource(g.MqlRuntime, "gcp.project.composerService", map[string]*llx.RawData{
		"projectId": llx.StringData(g.Id.Data),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectComposerService), nil
}

func (g *mqlGcpProjectComposerService) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	return fmt.Sprintf("gcp.project/%s/composerService", g.ProjectId.Data), nil
}

func (g *mqlGcpProjectComposerService) environments() ([]any, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	client, err := conn.Client(composer.CloudPlatformScope)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	svc, err := composer.NewService(ctx, option.WithHTTPClient(client))
	if err != nil {
		return nil, err
	}

	// Cloud Composer environments are regional and the environments.list API
	// rejects the "-" location wildcard, so enumerate the project's regions
	// and list environments in each.
	computeSvc, err := compute.NewService(ctx, option.WithHTTPClient(client))
	if err != nil {
		return nil, err
	}
	regions, err := computeSvc.Regions.List(projectId).Do()
	if err != nil {
		return nil, err
	}

	return fanOutAll(regions.Items, func(region *compute.Region) ([]any, error) {
		var res []any
		parent := fmt.Sprintf("projects/%s/locations/%s", projectId, region.Name)
		req := svc.Projects.Locations.Environments.List(parent)
		if err := req.Pages(ctx, func(page *composer.ListEnvironmentsResponse) error {
			for _, e := range page.Environments {
				cfg, err := convert.JsonToDict(e.Config)
				if err != nil {
					return err
				}

				var imageVersion string
				if e.Config != nil && e.Config.SoftwareConfig != nil {
					imageVersion = e.Config.SoftwareConfig.ImageVersion
				}

				privateEnvironmentEnabled := false
				webServerAllowedIpRanges := []any{}
				if e.Config != nil {
					if e.Config.PrivateEnvironmentConfig != nil {
						privateEnvironmentEnabled = e.Config.PrivateEnvironmentConfig.EnablePrivateEnvironment
					}
					if e.Config.WebServerNetworkAccessControl != nil {
						for _, r := range e.Config.WebServerNetworkAccessControl.AllowedIpRanges {
							if r != nil && r.Value != "" {
								webServerAllowedIpRanges = append(webServerAllowedIpRanges, r.Value)
							}
						}
					}
				}

				settings := composerEnvironmentSettingsOf(e)
				// Without a master authorized networks configuration the list is
				// null, not empty: an empty list would read as "no network allowed".
				masterAuthorizedNetworksCidrs := llx.NilData
				if settings.masterAuthorizedNetworksCidrs != nil {
					masterAuthorizedNetworksCidrs = llx.ArrayData(convert.SliceAnyToInterface(settings.masterAuthorizedNetworksCidrs), types.String)
				}

				mqlEnv, err := CreateResource(g.MqlRuntime, "gcp.project.composerService.environment", map[string]*llx.RawData{
					"projectId":                       llx.StringData(projectId),
					"name":                            llx.StringData(e.Name),
					"state":                           llx.StringData(e.State),
					"uuid":                            llx.StringData(e.Uuid),
					"createTime":                      llx.TimeDataPtr(parseTime(e.CreateTime)),
					"updateTime":                      llx.TimeDataPtr(parseTime(e.UpdateTime)),
					"labels":                          llx.MapData(convert.MapToInterfaceMap(e.Labels), types.String),
					"imageVersion":                    llx.StringData(imageVersion),
					"config":                          llx.DictData(cfg),
					"privateEnvironmentEnabled":       llx.BoolData(privateEnvironmentEnabled),
					"webServerAllowedIpRanges":        llx.ArrayData(webServerAllowedIpRanges, types.String),
					"serviceAccountEmail":             llx.StringDataPtr(nonEmptyStringPtr(settings.serviceAccount)),
					"privateEndpointEnabled":          llx.BoolDataPtr(settings.privateEndpointEnabled),
					"masterAuthorizedNetworksEnabled": llx.BoolDataPtr(settings.masterAuthorizedNetworksEnabled),
					"masterAuthorizedNetworksCidrs":   masterAuthorizedNetworksCidrs,
					"environmentVariableNames":        llx.ArrayData(convert.SliceAnyToInterface(settings.environmentVariableNames), types.String),
					"airflowConfigOverrideNames":      llx.ArrayData(convert.SliceAnyToInterface(settings.airflowConfigOverrideNames), types.String),
					"pypiPackages":                    llx.MapData(convert.MapToInterfaceMap(settings.pypiPackages), types.String),
					"webServerPluginsMode":            llx.StringDataPtr(nonEmptyStringPtr(settings.webServerPluginsMode)),
				})
				if err != nil {
					return err
				}
				env := mqlEnv.(*mqlGcpProjectComposerServiceEnvironment)
				if e.Config != nil && e.Config.EncryptionConfig != nil {
					env.cacheKmsKeyName = e.Config.EncryptionConfig.KmsKeyName
				}
				env.cacheServiceAccount = settings.serviceAccount
				env.cacheNetwork = settings.network
				env.cacheSubnetwork = settings.subnetwork
				env.cacheBucket = settings.bucket
				res = append(res, mqlEnv)
			}
			return nil
		}); err != nil {
			if isServiceDisabled(err) {
				// Cloud Composer is not offered in every Compute region, and
				// this classifier treats any 404 as "not available here". It is
				// therefore a PER-REGION signal, not a project-wide one:
				// returning an empty slice here discarded every environment
				// already collected from the regions that did answer, so a
				// project with a dozen environments reported none.
				log.Debug().Str("project", projectId).Str("region", region.Name).
					Msg("cloud composer not available in region, skipping")
				return res, nil
			}
			// Surface transient or server-side errors instead of silently
			// dropping this region's environments from the result set.
			return nil, err
		}
		return res, nil
	})
}

type mqlGcpProjectComposerServiceEnvironmentInternal struct {
	cacheKmsKeyName     string
	cacheServiceAccount string
	cacheNetwork        string
	cacheSubnetwork     string
	cacheBucket         string
}

// composerEnvironmentSettings holds what the environment fields read out of
// the nested configuration messages of an environment record. Every message
// in that record is optional, so a field stays at its zero value (or nil, for
// the ones that tell "not reported" apart from "off") when its message is
// absent.
type composerEnvironmentSettings struct {
	serviceAccount string
	network        string
	subnetwork     string
	// bucket is the name of the environment's Cloud Storage bucket, without
	// the gs:// scheme.
	bucket string
	// privateEndpointEnabled is nil without a private cluster configuration.
	privateEndpointEnabled *bool
	// masterAuthorizedNetworksEnabled and masterAuthorizedNetworksCidrs are
	// nil without a master authorized networks configuration.
	masterAuthorizedNetworksEnabled *bool
	masterAuthorizedNetworksCidrs   []string
	// Names only. The values of environment variables and of Airflow
	// configuration overrides can hold credentials and are dropped here.
	environmentVariableNames   []string
	airflowConfigOverrideNames []string
	pypiPackages               map[string]string
	webServerPluginsMode       string
}

func composerEnvironmentSettingsOf(e *composer.Environment) composerEnvironmentSettings {
	s := composerEnvironmentSettings{
		environmentVariableNames:   []string{},
		airflowConfigOverrideNames: []string{},
	}
	if e == nil {
		return s
	}
	if e.StorageConfig != nil {
		s.bucket = gcsBucketFromURI(e.StorageConfig.Bucket)
	}
	cfg := e.Config
	if cfg == nil {
		return s
	}
	if s.bucket == "" {
		// The DAG prefix has the form gs://{bucket}/dags and names the same
		// bucket when the record carries no storage configuration.
		s.bucket = gcsBucketFromURI(cfg.DagGcsPrefix)
	}
	if nc := cfg.NodeConfig; nc != nil {
		s.serviceAccount = nc.ServiceAccount
		s.network = nc.Network
		s.subnetwork = nc.Subnetwork
	}
	if pe := cfg.PrivateEnvironmentConfig; pe != nil && pe.PrivateClusterConfig != nil {
		s.privateEndpointEnabled = new(pe.PrivateClusterConfig.EnablePrivateEndpoint)
	}
	if man := cfg.MasterAuthorizedNetworksConfig; man != nil {
		s.masterAuthorizedNetworksEnabled = new(man.Enabled)
		s.masterAuthorizedNetworksCidrs = []string{}
		for _, b := range man.CidrBlocks {
			if b != nil && b.CidrBlock != "" {
				s.masterAuthorizedNetworksCidrs = append(s.masterAuthorizedNetworksCidrs, b.CidrBlock)
			}
		}
	}
	if sc := cfg.SoftwareConfig; sc != nil {
		s.environmentVariableNames = sortedKeys(sc.EnvVariables)
		s.airflowConfigOverrideNames = sortedKeys(sc.AirflowConfigOverrides)
		s.pypiPackages = sc.PypiPackages
		s.webServerPluginsMode = sc.WebServerPluginsMode
	}
	return s
}

// composerServiceAccountInProject reports whether the service account an
// environment runs as can be looked up in the service account list of the
// environment's own project: a user-managed account of that project, or a
// Compute Engine default account, whose address carries a project number
// instead of the project ID.
func composerServiceAccountInProject(email, projectId string) bool {
	if email == "" || projectId == "" {
		return false
	}
	if owner := serviceAccountProjectFromEmail(email); owner != "" {
		return owner == projectId
	}
	return strings.HasSuffix(email, "-compute@developer.gserviceaccount.com")
}

func (g *mqlGcpProjectComposerServiceEnvironment) id() (string, error) {
	if g.Name.Error != nil {
		return "", g.Name.Error
	}
	return g.Name.Data, nil
}

func (g *mqlGcpProjectComposerServiceEnvironment) kmsKey() (*mqlGcpProjectKmsServiceKeyringCryptokey, error) {
	return newKmsCryptoKeyRef(g.MqlRuntime, &g.KmsKey, g.cacheKmsKeyName)
}

func (g *mqlGcpProjectComposerServiceEnvironment) serviceAccount() (*mqlGcpProjectIamServiceServiceAccount, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data
	var sa *mqlGcpProjectIamServiceServiceAccount
	// Only an account of the environment's project is in the list the
	// reference is resolved from.
	if composerServiceAccountInProject(g.cacheServiceAccount, projectId) {
		var err error
		if sa, err = resolveServiceAccountRef(g.MqlRuntime, g.cacheServiceAccount, projectId); err != nil {
			return nil, err
		}
	}
	if sa == nil {
		g.ServiceAccount.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return sa, nil
}

func (g *mqlGcpProjectComposerServiceEnvironment) network() (*mqlGcpProjectComputeServiceNetwork, error) {
	return vertexaiNetworkRef(g.MqlRuntime, &g.Network, g.cacheNetwork)
}

func (g *mqlGcpProjectComposerServiceEnvironment) subnetwork() (*mqlGcpProjectComputeServiceSubnetwork, error) {
	return vertexaiSubnetworkRef(g.MqlRuntime, &g.Subnetwork, g.cacheSubnetwork)
}

func (g *mqlGcpProjectComposerServiceEnvironment) bucket() (*mqlGcpProjectStorageServiceBucket, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	return dialogflowCxBucketRef(g.MqlRuntime, g.ProjectId.Data, &g.Bucket, g.cacheBucket)
}
