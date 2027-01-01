// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	alloydb "cloud.google.com/go/alloydb/apiv1"
	"cloud.google.com/go/alloydb/apiv1/alloydbpb"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/gcp/connection"
	"go.mondoo.com/mql/types"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
	"google.golang.org/grpc/codes"
)

func (g *mqlGcpProject) alloydb() (*mqlGcpProjectAlloydbService, error) {
	if g.Id.Error != nil {
		return nil, g.Id.Error
	}
	res, err := CreateResource(g.MqlRuntime, "gcp.project.alloydbService", map[string]*llx.RawData{
		"projectId": llx.StringData(g.Id.Data),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectAlloydbService), nil
}

func initGcpProjectAlloydbService(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 0 {
		return args, nil, nil
	}
	conn, ok := runtime.Connection.(*connection.GcpConnection)
	if !ok {
		return nil, nil, errors.New("invalid connection provided, it is not a GCP connection")
	}
	args["projectId"] = llx.StringData(conn.ResourceID())
	return args, nil, nil
}

func (g *mqlGcpProjectAlloydbService) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	return fmt.Sprintf("gcp.project/%s/alloydbService", g.ProjectId.Data), nil
}

func (g *mqlGcpProjectAlloydbService) clusters() ([]any, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(alloydb.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	client, err := alloydb.NewAlloyDBAdminClient(ctx, option.WithCredentials(creds), connection.GRPCClientTraceOption())
	if err != nil {
		return nil, err
	}
	defer client.Close()

	it := client.ListClusters(ctx, &alloydbpb.ListClustersRequest{
		Parent: fmt.Sprintf("projects/%s/locations/-", projectId),
	})

	res := []any{}
	for {
		cluster, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return refusedRead(err, &g.Clusters, "could not list AlloyDB clusters", "alloydb.clusters.list")
		}

		networkConfig, err := protoToDict(cluster.NetworkConfig)
		if err != nil {
			return nil, err
		}
		encryptionConfig, err := protoToDict(cluster.EncryptionConfig)
		if err != nil {
			return nil, err
		}
		encryptionInfo, err := protoToDict(cluster.EncryptionInfo)
		if err != nil {
			return nil, err
		}
		automatedBackupPolicy, err := protoToDict(cluster.AutomatedBackupPolicy)
		if err != nil {
			return nil, err
		}
		continuousBackupConfig, err := protoToDict(cluster.ContinuousBackupConfig)
		if err != nil {
			return nil, err
		}
		continuousBackupInfo, err := protoToDict(cluster.ContinuousBackupInfo)
		if err != nil {
			return nil, err
		}
		sslConfig, err := protoToDict(cluster.SslConfig)
		if err != nil {
			return nil, err
		}
		primaryConfig, err := protoToDict(cluster.PrimaryConfig)
		if err != nil {
			return nil, err
		}
		secondaryConfig, err := protoToDict(cluster.SecondaryConfig)
		if err != nil {
			return nil, err
		}
		maintenanceUpdatePolicy, err := protoToDict(cluster.MaintenanceUpdatePolicy)
		if err != nil {
			return nil, err
		}
		maintenanceSchedule, err := protoToDict(cluster.MaintenanceSchedule)
		if err != nil {
			return nil, err
		}

		var createdAt *llx.RawData
		if cluster.CreateTime != nil {
			createdAt = llx.TimeData(cluster.CreateTime.AsTime())
		} else {
			createdAt = llx.NilData
		}

		var updatedAt *llx.RawData
		if cluster.UpdateTime != nil {
			updatedAt = llx.TimeData(cluster.UpdateTime.AsTime())
		} else {
			updatedAt = llx.NilData
		}

		// Extract location from the cluster name: projects/{project}/locations/{location}/clusters/{cluster}
		location := ""
		if parts := parseAlloyDBClusterName(cluster.Name); parts != nil {
			location = parts.location
		}

		mqlCluster, err := CreateResource(g.MqlRuntime, "gcp.project.alloydbService.cluster", map[string]*llx.RawData{
			"projectId":                       llx.StringData(projectId),
			"name":                            llx.StringData(cluster.Name),
			"displayName":                     llx.StringData(cluster.DisplayName),
			"uid":                             llx.StringData(cluster.Uid),
			"state":                           llx.StringData(cluster.State.String()),
			"clusterType":                     llx.StringData(cluster.ClusterType.String()),
			"databaseVersion":                 llx.StringData(cluster.DatabaseVersion.String()),
			"networkConfig":                   llx.DictData(networkConfig),
			"pscEnabled":                      llx.BoolData(cluster.GetPscConfig().GetPscEnabled()),
			"encryptionConfig":                llx.DictData(encryptionConfig),
			"encryptionInfo":                  llx.DictData(encryptionInfo),
			"automatedBackupPolicy":           llx.DictData(automatedBackupPolicy),
			"continuousBackupConfig":          llx.DictData(continuousBackupConfig),
			"continuousBackupInfo":            llx.DictData(continuousBackupInfo),
			"sslConfig":                       llx.DictData(sslConfig),
			"labels":                          llx.MapData(convert.MapToInterfaceMap(cluster.Labels), types.String),
			"annotations":                     llx.MapData(convert.MapToInterfaceMap(cluster.Annotations), types.String),
			"primaryConfig":                   llx.DictData(primaryConfig),
			"secondaryConfig":                 llx.DictData(secondaryConfig),
			"maintenanceUpdatePolicy":         llx.DictData(maintenanceUpdatePolicy),
			"maintenanceSchedule":             llx.DictData(maintenanceSchedule),
			"location":                        llx.StringData(location),
			"reconciling":                     llx.BoolData(cluster.Reconciling),
			"etag":                            llx.StringData(cluster.Etag),
			"createdAt":                       createdAt,
			"updatedAt":                       updatedAt,
			"deletedAt":                       llx.TimeDataPtr(timestampAsTimePtr(cluster.DeleteTime)),
			"subscriptionType":                llx.StringData(cluster.SubscriptionType.String()),
			"trialStartTime":                  llx.TimeDataPtr(timestampAsTimePtr(cluster.GetTrialMetadata().GetStartTime())),
			"trialEndTime":                    llx.TimeDataPtr(timestampAsTimePtr(cluster.GetTrialMetadata().GetEndTime())),
			"trialUpgradeTime":                llx.TimeDataPtr(timestampAsTimePtr(cluster.GetTrialMetadata().GetUpgradeTime())),
			"trialGraceEndTime":               llx.TimeDataPtr(timestampAsTimePtr(cluster.GetTrialMetadata().GetGraceEndTime())),
			"satisfiesPzs":                    llx.BoolData(cluster.SatisfiesPzs),
			"pscServiceOwnedProjectNumber":    llx.IntData(cluster.GetPscConfig().GetServiceOwnedProjectNumber()),
			"dataplexEnabled":                 llx.BoolData(cluster.GetDataplexConfig().GetEnabled()),
			"tags":                            llx.MapData(convert.MapToInterfaceMap(cluster.GetTags()), types.String),
			"restoredFromCloudSqlBackupRunId": llx.IntData(cluster.GetCloudsqlBackupRunSource().GetBackupRunId()),
			"migrationSource":                 llx.DictData(alloydbMigrationSource(cluster.GetMigrationSource())),
		})
		if err != nil {
			return nil, err
		}
		mqlAlloyCluster := mqlCluster.(*mqlGcpProjectAlloydbServiceCluster)
		if cluster.EncryptionConfig != nil {
			mqlAlloyCluster.cacheKmsKeyName = cluster.EncryptionConfig.KmsKeyName
		}
		if cluster.NetworkConfig != nil {
			mqlAlloyCluster.cacheNetworkName = cluster.NetworkConfig.Network
		}
		if cluster.SecondaryConfig != nil {
			mqlAlloyCluster.cachePrimaryClusterName = cluster.SecondaryConfig.PrimaryClusterName
		}
		if cluster.PrimaryConfig != nil {
			mqlAlloyCluster.cacheSecondaryClusterNames = cluster.PrimaryConfig.SecondaryClusterNames
		}
		mqlAlloyCluster.cacheBackupSourceName = cluster.GetBackupSource().GetBackupName()
		if src := cluster.GetCloudsqlBackupRunSource(); src != nil {
			mqlAlloyCluster.cacheCloudSqlProject = src.GetProject()
			mqlAlloyCluster.cacheCloudSqlInstance = src.GetInstanceId()
		}
		res = append(res, mqlCluster)
	}

	return res, nil
}

type mqlGcpProjectAlloydbServiceClusterInternal struct {
	cacheKmsKeyName            string
	cacheNetworkName           string
	cachePrimaryClusterName    string
	cacheSecondaryClusterNames []string
	cacheBackupSourceName      string
	cacheCloudSqlProject       string
	cacheCloudSqlInstance      string
}

type mqlGcpProjectAlloydbServiceBackupInternal struct {
	cacheKmsKeyName string
}

// getAlloyDBClusterByName resolves an AlloyDB cluster by its full resource name
// (projects/{project}/locations/{location}/clusters/{cluster}). It lists the
// referenced project's clusters (served from the runtime cache when the parent
// traversal already listed them) and matches by full name. Returns nil when the
// name is empty, malformed, or no matching cluster exists (for example a source
// cluster that has since been deleted).
func getAlloyDBClusterByName(runtime *plugin.Runtime, resourceName string) (*mqlGcpProjectAlloydbServiceCluster, error) {
	if resourceName == "" {
		return nil, nil
	}
	parts := parseAlloyDBClusterName(resourceName)
	if parts == nil {
		return nil, nil
	}
	obj, err := CreateResource(runtime, "gcp.project.alloydbService", map[string]*llx.RawData{
		"projectId": llx.StringData(parts.project),
	})
	if err != nil {
		return nil, err
	}
	svc := obj.(*mqlGcpProjectAlloydbService)
	clusters := svc.GetClusters()
	if clusters.Error != nil {
		return nil, clusters.Error
	}
	for _, c := range clusters.Data {
		cluster := c.(*mqlGcpProjectAlloydbServiceCluster)
		if cluster.Name.Error != nil {
			return nil, cluster.Name.Error
		}
		if cluster.Name.Data == resourceName {
			return cluster, nil
		}
	}
	return nil, nil
}

func (g *mqlGcpProjectAlloydbServiceCluster) network() (*mqlGcpProjectComputeServiceNetwork, error) {
	n, err := getNetworkByUrl(g.cacheNetworkName, g.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if n == nil {
		g.Network.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return n, nil
}

func (g *mqlGcpProjectAlloydbServiceCluster) primaryCluster() (*mqlGcpProjectAlloydbServiceCluster, error) {
	c, err := getAlloyDBClusterByName(g.MqlRuntime, g.cachePrimaryClusterName)
	if err != nil {
		return nil, err
	}
	if c == nil {
		g.PrimaryCluster.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return c, nil
}

func (g *mqlGcpProjectAlloydbServiceCluster) secondaryClusters() ([]any, error) {
	res := []any{}
	for _, name := range g.cacheSecondaryClusterNames {
		c, err := getAlloyDBClusterByName(g.MqlRuntime, name)
		if err != nil {
			return nil, err
		}
		if c != nil {
			res = append(res, c)
		}
	}
	return res, nil
}

func (g *mqlGcpProjectAlloydbServiceCluster) managedBy() (string, error) {
	return managedByFromLabels(g.GetLabels(), g.GetAnnotations())
}

func (g *mqlGcpProjectAlloydbServiceCluster) kmsKey() (*mqlGcpProjectKmsServiceKeyringCryptokey, error) {
	if g.cacheKmsKeyName == "" {
		g.KmsKey.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(g.MqlRuntime, "gcp.project.kmsService.keyring.cryptokey",
		map[string]*llx.RawData{"resourcePath": llx.StringData(g.cacheKmsKeyName)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectKmsServiceKeyringCryptokey), nil
}

func (g *mqlGcpProjectAlloydbServiceCluster) users() ([]any, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	projectId := g.ProjectId.Data
	clusterName := g.Name.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(alloydb.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	client, err := alloydb.NewAlloyDBAdminClient(ctx, option.WithCredentials(creds), connection.GRPCClientTraceOption())
	if err != nil {
		return nil, err
	}
	defer client.Close()

	res := []any{}
	it := client.ListUsers(ctx, &alloydbpb.ListUsersRequest{Parent: clusterName})
	for {
		user, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return refusedRead(err, &g.Users, "could not list AlloyDB users", "alloydb.users.list")
		}
		mqlUser, err := CreateResource(g.MqlRuntime, "gcp.project.alloydbService.cluster.user", map[string]*llx.RawData{
			"projectId":     llx.StringData(projectId),
			"clusterName":   llx.StringData(clusterName),
			"name":          llx.StringData(user.Name),
			"userType":      llx.StringData(user.UserType.String()),
			"databaseRoles": llx.ArrayData(convert.SliceAnyToInterface(user.DatabaseRoles), types.String),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlUser)
	}
	return res, nil
}

func (g *mqlGcpProjectAlloydbServiceClusterUser) id() (string, error) {
	if g.Name.Error != nil {
		return "", g.Name.Error
	}
	return g.Name.Data, nil
}

type alloyDBClusterParts struct {
	project  string
	location string
	cluster  string
}

func parseAlloyDBClusterName(name string) *alloyDBClusterParts {
	// Format: projects/{project}/locations/{location}/clusters/{cluster}
	parts := strings.Split(name, "/")
	if len(parts) < 6 {
		return nil
	}
	return &alloyDBClusterParts{
		project:  parts[1],
		location: parts[3],
		cluster:  parts[5],
	}
}

func initGcpProjectAlloydbServiceCluster(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 3 {
		return args, nil, nil
	}

	if len(args) == 0 {
		if args == nil {
			args = make(map[string]*llx.RawData)
		}
		if ids := getAssetIdentifier(runtime); ids != nil {
			args["name"] = llx.StringData(ids.name)
			args["location"] = llx.StringData(ids.region)
			args["projectId"] = llx.StringData(ids.project)
		} else {
			return nil, nil, errors.New("no asset identifier found")
		}
	}

	// Guard before building the parent: CreateResource hands args["projectId"]
	// to the generated setter, which dereferences it, so nil panics the provider.
	if args["projectId"] == nil {
		return nil, nil, errors.New("gcp.project.alloydbService.cluster requires a \"projectId\" argument")
	}

	obj, err := CreateResource(runtime, "gcp.project.alloydbService", map[string]*llx.RawData{
		"projectId": args["projectId"],
	})
	if err != nil {
		return nil, nil, err
	}
	alloydbSvc := obj.(*mqlGcpProjectAlloydbService)
	clusters := alloydbSvc.GetClusters()
	if clusters.Error != nil {
		return nil, nil, clusters.Error
	}

	nameRaw := args["name"]
	if nameRaw == nil {
		return nil, nil, errors.New("gcp.project.alloydbService.cluster requires a \"name\" argument")
	}
	nameVal, _ := nameRaw.Value.(string)
	locationVal := ""
	if args["location"] != nil {
		locationVal, _ = args["location"].Value.(string)
	}
	for _, c := range clusters.Data {
		cluster := c.(*mqlGcpProjectAlloydbServiceCluster)
		nameParts := strings.Split(cluster.Name.Data, "/")
		clusterName := nameParts[len(nameParts)-1]

		if clusterName == nameVal && (locationVal == "" || cluster.Location.Data == locationVal) {
			return args, cluster, nil
		}
	}

	return nil, nil, fmt.Errorf("AlloyDB cluster %q not found", nameVal)
}

func (g *mqlGcpProjectAlloydbServiceCluster) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	if g.Name.Error != nil {
		return "", g.Name.Error
	}
	return fmt.Sprintf("gcp.project/%s/alloydbService/%s", g.ProjectId.Data, g.Name.Data), nil
}

func (g *mqlGcpProjectAlloydbServiceCluster) instances() ([]any, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	projectId := g.ProjectId.Data
	clusterName := g.Name.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(alloydb.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	client, err := alloydb.NewAlloyDBAdminClient(ctx, option.WithCredentials(creds), connection.GRPCClientTraceOption())
	if err != nil {
		return nil, err
	}
	defer client.Close()

	it := client.ListInstances(ctx, &alloydbpb.ListInstancesRequest{
		Parent: clusterName,
	})

	res := []any{}
	for {
		inst, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return refusedRead(err, &g.Instances, "could not list AlloyDB instances", "alloydb.instances.list")
		}

		machineConfig, err := protoToDict(inst.MachineConfig)
		if err != nil {
			return nil, err
		}
		queryInsightsConfig, err := protoToDict(inst.QueryInsightsConfig)
		if err != nil {
			return nil, err
		}
		readPoolConfig, err := protoToDict(inst.ReadPoolConfig)
		if err != nil {
			return nil, err
		}
		clientConnectionConfig, err := protoToDict(inst.ClientConnectionConfig)
		if err != nil {
			return nil, err
		}
		pscInstanceConfig, err := protoToDict(inst.PscInstanceConfig)
		if err != nil {
			return nil, err
		}
		networkConfig, err := protoToDict(inst.NetworkConfig)
		if err != nil {
			return nil, err
		}
		var enablePublicIp bool
		if inst.NetworkConfig != nil {
			enablePublicIp = inst.NetworkConfig.EnablePublicIp
		}
		connectionPoolConfig, err := protoToDict(inst.ConnectionPoolConfig)
		if err != nil {
			return nil, err
		}
		writableNode, err := protoToDict(inst.WritableNode)
		if err != nil {
			return nil, err
		}

		nodes := make([]any, 0, len(inst.Nodes))
		for _, node := range inst.Nodes {
			nodeDict, err := protoToDict(node)
			if err != nil {
				return nil, err
			}
			nodes = append(nodes, nodeDict)
		}

		var createdAt *llx.RawData
		if inst.CreateTime != nil {
			createdAt = llx.TimeData(inst.CreateTime.AsTime())
		} else {
			createdAt = llx.NilData
		}

		var updatedAt *llx.RawData
		if inst.UpdateTime != nil {
			updatedAt = llx.TimeData(inst.UpdateTime.AsTime())
		} else {
			updatedAt = llx.NilData
		}

		mqlInst, err := CreateResource(g.MqlRuntime, "gcp.project.alloydbService.instance", map[string]*llx.RawData{
			"projectId":                  llx.StringData(projectId),
			"clusterName":                llx.StringData(clusterName),
			"name":                       llx.StringData(inst.Name),
			"displayName":                llx.StringData(inst.DisplayName),
			"uid":                        llx.StringData(inst.Uid),
			"state":                      llx.StringData(inst.State.String()),
			"instanceType":               llx.StringData(inst.InstanceType.String()),
			"machineConfig":              llx.DictData(machineConfig),
			"availabilityType":           llx.StringData(inst.AvailabilityType.String()),
			"gceZone":                    llx.StringData(inst.GceZone),
			"ipAddress":                  llx.StringData(inst.IpAddress),
			"publicIpAddress":            llx.StringData(inst.PublicIpAddress),
			"networkConfig":              llx.DictData(networkConfig),
			"enablePublicIp":             llx.BoolData(enablePublicIp),
			"outboundPublicIpAddresses":  llx.ArrayData(convert.SliceAnyToInterface(inst.OutboundPublicIpAddresses), types.String),
			"outboundPublicIpEnabled":    llx.BoolDataPtr(alloydbOutboundPublicIpEnabled(inst.NetworkConfig)),
			"authorizedExternalNetworks": alloydbAuthorizedExternalNetworks(inst.NetworkConfig),
			"sslMode":                    llx.StringDataPtr(alloydbSslMode(inst.ClientConnectionConfig)),
			"connectorsRequired":         llx.BoolDataPtr(alloydbConnectorsRequired(inst.ClientConnectionConfig)),
			"databaseFlags":              llx.MapData(convert.MapToInterfaceMap(inst.DatabaseFlags), types.String),
			"labels":                     llx.MapData(convert.MapToInterfaceMap(inst.Labels), types.String),
			"queryInsightsConfig":        llx.DictData(queryInsightsConfig),
			"readPoolConfig":             llx.DictData(readPoolConfig),
			"clientConnectionConfig":     llx.DictData(clientConnectionConfig),
			"pscInstanceConfig":          llx.DictData(pscInstanceConfig),
			"activationPolicy":           llx.StringData(inst.ActivationPolicy.String()),
			"connectionPoolConfig":       llx.DictData(connectionPoolConfig),
			"nodes":                      llx.ArrayData(nodes, types.Dict),
			"writableNode":               llx.DictData(writableNode),
			"reconciling":                llx.BoolData(inst.Reconciling),
			"etag":                       llx.StringData(inst.Etag),
			"createdAt":                  createdAt,
			"updatedAt":                  updatedAt,
			"deletedAt":                  llx.TimeDataPtr(timestampAsTimePtr(inst.DeleteTime)),
			"annotations":                llx.MapData(convert.MapToInterfaceMap(inst.Annotations), types.String),
			"satisfiesPzs":               llx.BoolData(inst.SatisfiesPzs),
			"observabilityConfig":        llx.DictData(alloydbObservability(inst)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlInst)
	}

	return res, nil
}

func (g *mqlGcpProjectAlloydbServiceInstance) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	if g.Name.Error != nil {
		return "", g.Name.Error
	}
	return fmt.Sprintf("gcp.project/%s/alloydbService/%s", g.ProjectId.Data, g.Name.Data), nil
}

func (g *mqlGcpProjectAlloydbServiceCluster) backups() ([]any, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	projectId := g.ProjectId.Data
	clusterName := g.Name.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(alloydb.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	client, err := alloydb.NewAlloyDBAdminClient(ctx, option.WithCredentials(creds), connection.GRPCClientTraceOption())
	if err != nil {
		return nil, err
	}
	defer client.Close()

	// Extract location from cluster name for the backup list parent
	location := ""
	if parts := parseAlloyDBClusterName(clusterName); parts != nil {
		location = parts.location
	}
	if location == "" {
		location = "-"
	}

	it := client.ListBackups(ctx, &alloydbpb.ListBackupsRequest{
		Parent: fmt.Sprintf("projects/%s/locations/%s", projectId, location),
		Filter: fmt.Sprintf("cluster_name=%q", clusterName),
	})

	res := []any{}
	for {
		backup, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return refusedRead(err, &g.Backups, "could not list AlloyDB backups", "alloydb.backups.list")
		}

		mqlBackup, err := newMqlAlloydbBackup(g.MqlRuntime, projectId, backup)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlBackup)
	}

	return res, nil
}

// newMqlAlloydbBackup builds the gcp.project.alloydbService.backup resource for
// a backup returned by ListBackups or GetBackup.
func newMqlAlloydbBackup(runtime *plugin.Runtime, projectId string, backup *alloydbpb.Backup) (*mqlGcpProjectAlloydbServiceBackup, error) {
	encryptionConfig, err := protoToDict(backup.EncryptionConfig)
	if err != nil {
		return nil, err
	}
	encryptionInfo, err := protoToDict(backup.EncryptionInfo)
	if err != nil {
		return nil, err
	}
	expiryQuantity, err := protoToDict(backup.ExpiryQuantity)
	if err != nil {
		return nil, err
	}

	var createdAt *llx.RawData
	if backup.CreateTime != nil {
		createdAt = llx.TimeData(backup.CreateTime.AsTime())
	} else {
		createdAt = llx.NilData
	}

	var updatedAt *llx.RawData
	if backup.UpdateTime != nil {
		updatedAt = llx.TimeData(backup.UpdateTime.AsTime())
	} else {
		updatedAt = llx.NilData
	}

	var expiryTime *llx.RawData
	if backup.ExpiryTime != nil {
		expiryTime = llx.TimeData(backup.ExpiryTime.AsTime())
	} else {
		expiryTime = llx.NilData
	}

	mqlBackup, err := CreateResource(runtime, "gcp.project.alloydbService.backup", map[string]*llx.RawData{
		"projectId":            llx.StringData(projectId),
		"name":                 llx.StringData(backup.Name),
		"displayName":          llx.StringData(backup.DisplayName),
		"uid":                  llx.StringData(backup.Uid),
		"state":                llx.StringData(backup.State.String()),
		"type":                 llx.StringData(backup.Type.String()),
		"description":          llx.StringData(backup.Description),
		"clusterName":          llx.StringData(backup.ClusterName),
		"databaseVersion":      llx.StringData(backup.DatabaseVersion.String()),
		"encryptionConfig":     llx.DictData(encryptionConfig),
		"encryptionInfo":       llx.DictData(encryptionInfo),
		"sizeBytes":            llx.IntData(backup.SizeBytes),
		"expiryTime":           expiryTime,
		"expiryQuantity":       llx.DictData(expiryQuantity),
		"labels":               llx.MapData(convert.MapToInterfaceMap(backup.Labels), types.String),
		"etag":                 llx.StringData(backup.Etag),
		"reconciling":          llx.BoolData(backup.Reconciling),
		"createdAt":            createdAt,
		"updatedAt":            updatedAt,
		"deletedAt":            llx.TimeDataPtr(timestampAsTimePtr(backup.DeleteTime)),
		"createCompletionTime": llx.TimeDataPtr(timestampAsTimePtr(backup.CreateCompletionTime)),
		"clusterUid":           llx.StringData(backup.ClusterUid),
		"annotations":          llx.MapData(convert.MapToInterfaceMap(backup.Annotations), types.String),
		"satisfiesPzs":         llx.BoolData(backup.SatisfiesPzs),
		"tags":                 llx.MapData(convert.MapToInterfaceMap(backup.Tags), types.String),
	})
	if err != nil {
		return nil, err
	}
	mqlAlloyBackup := mqlBackup.(*mqlGcpProjectAlloydbServiceBackup)
	if backup.EncryptionConfig != nil {
		mqlAlloyBackup.cacheKmsKeyName = backup.EncryptionConfig.KmsKeyName
	}
	return mqlAlloyBackup, nil
}

func (g *mqlGcpProjectAlloydbServiceBackup) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	if g.Name.Error != nil {
		return "", g.Name.Error
	}
	return fmt.Sprintf("gcp.project/%s/alloydbService/%s", g.ProjectId.Data, g.Name.Data), nil
}

func (g *mqlGcpProjectAlloydbServiceBackup) sourceCluster() (*mqlGcpProjectAlloydbServiceCluster, error) {
	if g.ClusterName.Error != nil {
		return nil, g.ClusterName.Error
	}
	c, err := getAlloyDBClusterByName(g.MqlRuntime, g.ClusterName.Data)
	if err != nil {
		return nil, err
	}
	if c == nil {
		g.SourceCluster.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return c, nil
}

func (g *mqlGcpProjectAlloydbServiceBackup) kmsKey() (*mqlGcpProjectKmsServiceKeyringCryptokey, error) {
	if g.cacheKmsKeyName == "" {
		g.KmsKey.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(g.MqlRuntime, "gcp.project.kmsService.keyring.cryptokey",
		map[string]*llx.RawData{"resourcePath": llx.StringData(g.cacheKmsKeyName)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectKmsServiceKeyringCryptokey), nil
}

func (g *mqlGcpProjectAlloydbServiceCluster) restoredFromBackup() (*mqlGcpProjectAlloydbServiceBackup, error) {
	name := g.cacheBackupSourceName
	projectId := projectFromResourceName(name)
	// The backup name comes from API data; only a backup of the cluster's own
	// project is read.
	if name == "" || projectId == "" || g.ProjectId.Error != nil || projectId != g.ProjectId.Data {
		g.RestoredFromBackup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(alloydb.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}
	client, err := alloydb.NewAlloyDBAdminClient(context.Background(), option.WithCredentials(creds), connection.GRPCClientTraceOption())
	if err != nil {
		return nil, err
	}
	defer client.Close()

	backup, err := client.GetBackup(context.Background(), &alloydbpb.GetBackupRequest{Name: name})
	if err != nil {
		// The source backup may have expired or been deleted since the restore.
		if s, ok := grpcStatusOf(err); ok && s.Code() == codes.NotFound {
			g.RestoredFromBackup.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		if rerr := classifyRefusal(err, "alloydb.backups.get"); rerr != nil {
			return nil, rerr
		}
		return nil, err
	}
	return newMqlAlloydbBackup(g.MqlRuntime, projectId, backup)
}

func (g *mqlGcpProjectAlloydbServiceCluster) restoredFromCloudSqlInstance() (*mqlGcpProjectSqlServiceInstance, error) {
	// Only an instance of the cluster's own project is resolved.
	if g.cacheCloudSqlProject == "" || g.cacheCloudSqlInstance == "" ||
		g.ProjectId.Error != nil || g.cacheCloudSqlProject != g.ProjectId.Data {
		g.RestoredFromCloudSqlInstance.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	inst, err := getSqlInstanceByName(g.MqlRuntime, g.cacheCloudSqlProject, g.cacheCloudSqlInstance)
	if err != nil {
		return nil, err
	}
	if inst == nil {
		g.RestoredFromCloudSqlInstance.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return inst, nil
}

// alloydbMigrationSource returns a cluster's migration source as a dict, or
// nil for clusters not created by migration.
func alloydbMigrationSource(src *alloydbpb.MigrationSource) map[string]any {
	if src == nil {
		return nil
	}
	sourceType := ""
	if src.GetSourceType() != alloydbpb.MigrationSource_MIGRATION_SOURCE_TYPE_UNSPECIFIED {
		sourceType = src.GetSourceType().String()
	}
	return map[string]any{
		"hostPort":    src.GetHostPort(),
		"referenceId": src.GetReferenceId(),
		"sourceType":  sourceType,
	}
}

func (g *mqlGcpProjectAlloydbServiceCluster) databases() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(alloydb.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}
	client, err := alloydb.NewAlloyDBAdminClient(context.Background(), option.WithCredentials(creds), connection.GRPCClientTraceOption())
	if err != nil {
		return nil, err
	}
	defer client.Close()

	res := []any{}
	it := client.ListDatabases(context.Background(), &alloydbpb.ListDatabasesRequest{Parent: g.Name.Data})
	for {
		db, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			if rerr := classifyRefusal(err, "alloydb.databases.list"); rerr != nil {
				return nil, rerr
			}
			return nil, err
		}
		mqlDb, err := CreateResource(g.MqlRuntime, "gcp.project.alloydbService.cluster.database", map[string]*llx.RawData{
			"name":               llx.StringData(db.GetName()),
			"charset":            llx.StringData(db.GetCharset()),
			"collation":          llx.StringData(db.GetCollation()),
			"characterType":      llx.StringData(db.GetCharacterType()),
			"isTemplateDatabase": llx.BoolData(db.GetIsTemplateDatabase()),
			"databaseTemplate":   llx.StringData(db.GetDatabaseTemplate()),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlDb)
	}
	return res, nil
}

func (g *mqlGcpProjectAlloydbServiceClusterDatabase) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

// alloydbObservability returns the enhanced query insights settings in
// effect: the output-only observabilityInstanceInfo when the API reports it,
// otherwise the configured values. Nil when neither is set.
func alloydbObservability(inst *alloydbpb.Instance) map[string]any {
	if inst == nil {
		return nil
	}
	if info := inst.GetObservabilityInstanceInfo(); info != nil {
		return map[string]any{
			"enabled":               info.GetEnabled(),
			"preserveComments":      info.GetPreserveComments(),
			"trackWaitEvents":       info.GetTrackWaitEvents(),
			"trackWaitEventTypes":   info.GetTrackWaitEventTypes(),
			"maxQueryStringLength":  int64(info.GetMaxQueryStringLength()),
			"recordApplicationTags": info.GetRecordApplicationTags(),
			"queryPlansPerMinute":   int64(info.GetQueryPlansPerMinute()),
			"trackActiveQueries":    info.GetTrackActiveQueries(),
		}
	}
	cfg := inst.GetObservabilityConfig()
	if cfg == nil {
		return nil
	}
	optBool := func(b *bool) any {
		if b == nil {
			return nil
		}
		return *b
	}
	optInt := func(i *int32) any {
		if i == nil {
			return nil
		}
		return int64(*i)
	}
	return map[string]any{
		"enabled":               optBool(cfg.Enabled),
		"preserveComments":      optBool(cfg.PreserveComments),
		"trackWaitEvents":       optBool(cfg.TrackWaitEvents),
		"trackWaitEventTypes":   optBool(cfg.TrackWaitEventTypes),
		"maxQueryStringLength":  optInt(cfg.MaxQueryStringLength),
		"recordApplicationTags": optBool(cfg.RecordApplicationTags),
		"queryPlansPerMinute":   optInt(cfg.QueryPlansPerMinute),
		"trackActiveQueries":    optBool(cfg.TrackActiveQueries),
	}
}

// alloydbOutboundPublicIpEnabled reports whether the instance has an outbound
// public IP. Nil when the instance reports no network settings.
func alloydbOutboundPublicIpEnabled(cfg *alloydbpb.Instance_InstanceNetworkConfig) *bool {
	if cfg == nil {
		return nil
	}
	v := cfg.GetEnableOutboundPublicIp()
	return &v
}

// alloydbAuthorizedExternalNetworks returns the CIDR ranges authorized to
// reach the public IP endpoint: null when the instance reports no network
// settings, an empty list when it reports them without any range.
func alloydbAuthorizedExternalNetworks(cfg *alloydbpb.Instance_InstanceNetworkConfig) *llx.RawData {
	if cfg == nil {
		return llx.NilData
	}
	cidrs := make([]any, 0, len(cfg.GetAuthorizedExternalNetworks()))
	for _, n := range cfg.GetAuthorizedExternalNetworks() {
		if n == nil {
			continue
		}
		cidrs = append(cidrs, n.GetCidrRange())
	}
	return llx.ArrayData(cidrs, types.String)
}

// alloydbSslMode returns the SSL mode of the instance. Nil when the instance
// reports none: no client connection settings, no SSL settings, or the
// unspecified mode.
func alloydbSslMode(cfg *alloydbpb.Instance_ClientConnectionConfig) *string {
	ssl := cfg.GetSslConfig()
	if ssl == nil || ssl.GetSslMode() == alloydbpb.SslConfig_SSL_MODE_UNSPECIFIED {
		return nil
	}
	v := ssl.GetSslMode().String()
	return &v
}

// alloydbConnectorsRequired reports whether the instance accepts connections
// only through the Auth Proxy or a language connector. Nil when the instance
// reports no client connection settings.
func alloydbConnectorsRequired(cfg *alloydbpb.Instance_ClientConnectionConfig) *bool {
	if cfg == nil {
		return nil
	}
	v := cfg.GetRequireConnectors()
	return &v
}

// alloydbAuthorizedNetworksOpen reports whether the authorized CIDR ranges,
// taken together, admit the internet (see internetSourceFamilies). The second
// result is false when the answer is not known: no range that can be read
// admits the internet, and at least one entry is not a CIDR range, so it
// cannot be ruled out.
func alloydbAuthorizedNetworksOpen(cidrs []any) (open bool, known bool) {
	if v4, v6 := internetSourceFamilies(cidrs); v4 || v6 {
		return true, true
	}
	for _, c := range cidrs {
		s, ok := c.(string)
		if !ok {
			return false, false
		}
		if _, err := netip.ParsePrefix(strings.TrimSpace(s)); err != nil {
			return false, false
		}
	}
	return false, true
}

func (g *mqlGcpProjectAlloydbServiceInstance) hasOpenAuthorizedNetworks() (bool, error) {
	if g.AuthorizedExternalNetworks.Error != nil {
		return false, g.AuthorizedExternalNetworks.Error
	}
	if g.AuthorizedExternalNetworks.IsNull() {
		g.HasOpenAuthorizedNetworks.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	open, known := alloydbAuthorizedNetworksOpen(g.AuthorizedExternalNetworks.Data)
	if !known {
		g.HasOpenAuthorizedNetworks.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return open, nil
}

func (g *mqlGcpProjectAlloydbServiceInstance) internetReachable() (bool, error) {
	if g.AuthorizedExternalNetworks.Error != nil {
		return false, g.AuthorizedExternalNetworks.Error
	}
	if g.EnablePublicIp.Error != nil {
		return false, g.EnablePublicIp.Error
	}
	// No network settings reported: the public IP state is not known.
	if g.AuthorizedExternalNetworks.IsNull() {
		g.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	if !g.EnablePublicIp.Data {
		return false, nil
	}
	open := g.GetHasOpenAuthorizedNetworks()
	if open.Error != nil {
		return false, open.Error
	}
	if open.IsNull() {
		g.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return open.Data, nil
}

// alloydbFlagBool reads a boolean database flag. PostgreSQL accepts on/off,
// true/false, yes/no, and 1/0. The second result is false when the flag is not
// set or its value is not a recognizable boolean.
func alloydbFlagBool(flags map[string]any, name string) (bool, bool) {
	raw, ok := flags[name]
	if !ok {
		return false, false
	}
	v, ok := raw.(string)
	if !ok {
		return false, false
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "on", "true", "yes", "1":
		return true, true
	case "off", "false", "no", "0":
		return false, true
	}
	return false, false
}

// instanceFlag reads a boolean database flag of the instance. When the flag is
// unset (or unreadable), def decides: nil leaves the field null, otherwise the
// documented default is returned.
func (g *mqlGcpProjectAlloydbServiceInstance) instanceFlag(field *plugin.TValue[bool], name string, def *bool) (bool, error) {
	if g.DatabaseFlags.Error != nil {
		return false, g.DatabaseFlags.Error
	}
	if v, ok := alloydbFlagBool(g.DatabaseFlags.Data, name); ok {
		return v, nil
	}
	if def == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *def, nil
}

func (g *mqlGcpProjectAlloydbServiceInstance) modelEndpointManagementEnabled() (bool, error) {
	return g.instanceFlag(&g.ModelEndpointManagementEnabled, "google_ml_integration.enable_model_support", nil)
}

func (g *mqlGcpProjectAlloydbServiceInstance) aiQueryEngineEnabled() (bool, error) {
	return g.instanceFlag(&g.AiQueryEngineEnabled, "google_ml_integration.enable_ai_query_engine", nil)
}

func (g *mqlGcpProjectAlloydbServiceInstance) naturalLanguageEnabled() (bool, error) {
	off := false
	return g.instanceFlag(&g.NaturalLanguageEnabled, "alloydb_ai_nl.enabled", &off)
}
