// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sync"

	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	tke "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/tke/v20180525"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tencentcloud/connection"
	"go.mondoo.com/mql/types"
)

func fetchTkeClusters(c *tke.Client) ([]*tke.Cluster, error) {
	return pageAll(regionalPageSize, func(cl *tke.Cluster) string { return strVal(cl.ClusterId) },
		func(page, size uint64) ([]*tke.Cluster, uint64, error) {
			req := tke.NewDescribeClustersRequest()
			req.Offset, req.Limit = common.Int64Ptr(int64(offsetPage(page, size))), common.Int64Ptr(int64(size))
			resp, err := c.DescribeClusters(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.Clusters), i64(resp.Response.TotalCount), nil
		})
}

// fetchTkeEndpoints reads where the API server listens. It is the endpoint
// API, not the cluster security API, which also returns credentials.
func fetchTkeEndpoints(c *tke.Client, clusterID string) (*tke.DescribeClusterEndpointsResponseParams, error) {
	req := tke.NewDescribeClusterEndpointsRequest()
	req.ClusterId = common.StringPtr(clusterID)
	resp, err := c.DescribeClusterEndpoints(req)
	if err != nil {
		return nil, err
	}
	return resp.Response, nil
}

// fetchTkeLogSwitches reads the log collection switches of one cluster. It
// returns nil when the answer holds no entry for the cluster.
func fetchTkeLogSwitches(c *tke.Client, clusterID string) (*tke.Switch, error) {
	req := tke.NewDescribeLogSwitchesRequest()
	req.ClusterIds = []*string{common.StringPtr(clusterID)}
	resp, err := c.DescribeLogSwitches(req)
	if err != nil || resp.Response == nil {
		return nil, err
	}
	for _, sw := range resp.Response.SwitchSet {
		if sw != nil && strVal(sw.ClusterId) == clusterID {
			return sw, nil
		}
	}
	return nil, nil
}

// fetchTkeEncryptionStatus reads whether Kubernetes secrets are encrypted at
// rest with KMS. The answer carries the state only, not the key.
func fetchTkeEncryptionStatus(c *tke.Client, clusterID string) (*tke.DescribeEncryptionStatusResponseParams, error) {
	req := tke.NewDescribeEncryptionStatusRequest()
	req.ClusterId = common.StringPtr(clusterID)
	resp, err := c.DescribeEncryptionStatus(req)
	if err != nil {
		return nil, err
	}
	return resp.Response, nil
}

// fetchTkeAuthenticationOptions reads the service account and OIDC settings
// of the API server.
func fetchTkeAuthenticationOptions(c *tke.Client, clusterID string) (*tke.DescribeClusterAuthenticationOptionsResponseParams, error) {
	req := tke.NewDescribeClusterAuthenticationOptionsRequest()
	req.ClusterId = common.StringPtr(clusterID)
	resp, err := c.DescribeClusterAuthenticationOptions(req)
	if err != nil {
		return nil, err
	}
	return resp.Response, nil
}

// tkeSwitchEnabled reports whether a log switch is on. It is nil when the
// API gave no switch, no state, or says it could not read the state.
func tkeSwitchEnabled(sw *tke.SwitchInfo) *bool {
	if sw == nil || strVal(sw.ErrorMsg) != "" {
		return nil
	}
	return sw.Enable
}

// tkeSecretsEncryptionEnabled maps the encryption status to a boolean. It is
// nil for no status and for the Opening and Closing transitions, where
// neither answer is a fact yet.
func tkeSecretsEncryptionEnabled(status *string) *bool {
	switch strVal(status) {
	case "Opened":
		return common.BoolPtr(true)
	case "Closed":
		return common.BoolPtr(false)
	}
	return nil
}

// tkeDetail holds the answer of one describe call of a cluster, fetched on
// first use. A failed call is not kept, so the next read asks again.
type tkeDetail[T any] struct {
	lock sync.Mutex
	done bool
	val  *T
}

func (d *tkeDetail[T]) get(fetch func() (*T, error)) (*T, error) {
	d.lock.Lock()
	defer d.lock.Unlock()
	if d.done {
		return d.val, nil
	}
	val, err := fetch()
	if err != nil {
		return nil, err
	}
	if val == nil {
		val = new(T)
	}
	d.val, d.done = val, true
	return val, nil
}

// optionalField returns an optional API value, and sets the field null when
// the API did not report it.
func optionalField[T any](v *T, field *plugin.TValue[T]) (T, error) {
	if v == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		var zero T
		return zero, nil
	}
	return *v, nil
}

func (r *mqlTencentcloudTke) id() (string, error) {
	return "tencentcloud.tke", nil
}

type mqlTencentcloudTkeClusterInternal struct {
	cacheVpcID               string
	cacheCoreSecurityGroupID string
	cacheLoadBalancerID      string
	lock                     sync.Mutex
	endpoints                *tke.DescribeClusterEndpointsResponseParams
	epDone                   bool
	logSwitches              tkeDetail[tke.Switch]
	encryption               tkeDetail[tke.DescribeEncryptionStatusResponseParams]
	authentication           tkeDetail[tke.DescribeClusterAuthenticationOptionsResponseParams]
	launchConfigs            tkeDetail[map[string]*tkeLaunchConfig]
	nodePoolIdx              idIndex[*mqlTencentcloudTkeNodePool]
	nodesByPool              multiIndex[*mqlTencentcloudTkeNode]
}

func (r *mqlTencentcloudTke) clusters() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.TencentcloudConnection)
	return perRegion(r.MqlRuntime, "tke:DescribeClusters", func(region string) ([]any, error) {
		client, err := conn.TKE(region)
		if err != nil {
			return nil, err
		}
		clusters, err := fetchTkeClusters(client)
		if err != nil {
			return nil, err
		}
		res := make([]any, 0, len(clusters))
		for _, cl := range clusters {
			created, err := CreateResource(r.MqlRuntime, "tencentcloud.tke.cluster", tkeClusterArgs(region, cl))
			if err != nil {
				return nil, err
			}
			c := created.(*mqlTencentcloudTkeCluster)
			if cl.ClusterNetworkSettings != nil {
				c.cacheVpcID = strVal(cl.ClusterNetworkSettings.VpcId)
			}
			c.cacheCoreSecurityGroupID = strVal(cl.MasterUSG)
			c.cacheLoadBalancerID = strVal(cl.ClbId)
			res = append(res, c)
		}
		return res, nil
	})
}

func tkeClusterArgs(region string, cl *tke.Cluster) map[string]*llx.RawData {
	var net tke.ClusterNetworkSettings
	if cl.ClusterNetworkSettings != nil {
		net = *cl.ClusterNetworkSettings
	}
	tags := map[string]any{}
	for _, spec := range cl.TagSpecification {
		if spec == nil {
			continue
		}
		for k, v := range tagMap(spec.Tags, func(t *tke.Tag) (*string, *string) { return t.Key, t.Value }) {
			tags[k] = v
		}
	}
	return map[string]*llx.RawData{
		"__id":                           llx.StringData("tencentcloud.tke.cluster/" + region + "/" + strVal(cl.ClusterId)),
		"clusterId":                      llx.StringDataPtr(cl.ClusterId),
		"name":                           llx.StringDataPtr(cl.ClusterName),
		"description":                    llx.StringDataPtr(cl.ClusterDescription),
		"region":                         llx.StringData(region),
		"clusterVersion":                 llx.StringDataPtr(cl.ClusterVersion),
		"clusterOs":                      llx.StringDataPtr(cl.ClusterOs),
		"deployType":                     llx.StringDataPtr(cl.ClusterType),
		"status":                         llx.StringDataPtr(cl.ClusterStatus),
		"nodeCount":                      llx.IntData(u64Val(cl.ClusterNodeNum)),
		"clusterLevel":                   llx.StringDataPtr(cl.ClusterLevel),
		"autoUpgradeClusterLevelEnabled": llx.BoolDataPtr(cl.AutoUpgradeClusterLevel),
		"deletionProtectionEnabled":      llx.BoolDataPtr(cl.DeletionProtection),
		"containerRuntime":               llx.StringDataPtr(cl.ContainerRuntime),
		"runtimeVersion":                 llx.StringDataPtr(cl.RuntimeVersion),
		"clusterCidr":                    llx.StringData(strVal(net.ClusterCIDR)),
		"serviceCidr":                    llx.StringData(strVal(net.ServiceCIDR)),
		"kubeProxyMode":                  llx.StringData(strVal(net.KubeProxyMode)),
		"projectId":                      llx.IntData(u64Val(cl.ProjectId)),
		"createdAt":                      llx.TimeDataPtr(parseTencentTime(cl.CreatedTime)),
		"tags":                           llx.MapData(tags, types.String),
	}
}

func (r *mqlTencentcloudTkeCluster) vpc() (*mqlTencentcloudVpcVpc, error) {
	v, err := vpcByID(r.MqlRuntime, r.cacheVpcID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (r *mqlTencentcloudTkeCluster) fetchEndpoints() (*tke.DescribeClusterEndpointsResponseParams, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.epDone {
		return r.endpoints, nil
	}
	client, err := r.MqlRuntime.Connection.(*connection.TencentcloudConnection).TKE(r.Region.Data)
	if err != nil {
		return nil, err
	}
	ep, err := fetchTkeEndpoints(client, r.ClusterId.Data)
	if err != nil {
		return nil, classifyError(err, "tke:DescribeClusterEndpoints")
	}
	if ep == nil {
		ep = &tke.DescribeClusterEndpointsResponseParams{}
	}
	r.endpoints, r.epDone = ep, true
	return ep, nil
}

// tkePublicEndpoint returns the internet-facing address of the API server,
// preferring the IP address over the domain.
func tkePublicEndpoint(ep *tke.DescribeClusterEndpointsResponseParams) string {
	if v := strVal(ep.ClusterExternalEndpoint); v != "" {
		return v
	}
	return strVal(ep.ClusterExternalDomain)
}

func (r *mqlTencentcloudTkeCluster) clusterInternetEnabled() (bool, error) {
	ep, err := r.fetchEndpoints()
	if err != nil {
		return false, err
	}
	return tkePublicEndpoint(ep) != "", nil
}

func (r *mqlTencentcloudTkeCluster) publicEndpoint() (string, error) {
	ep, err := r.fetchEndpoints()
	if err != nil {
		return "", err
	}
	return tkePublicEndpoint(ep), nil
}

func (r *mqlTencentcloudTkeCluster) publicEndpointAllowedCidrs() ([]any, error) {
	ep, err := r.fetchEndpoints()
	if err != nil {
		return nil, err
	}
	return strSlice(ep.ClusterExternalACL), nil
}

func (r *mqlTencentcloudTkeCluster) clusterInternetSecurityGroup() (*mqlTencentcloudVpcSecurityGroup, error) {
	ep, err := r.fetchEndpoints()
	if err != nil {
		return nil, err
	}
	sgID := strVal(ep.SecurityGroup)
	if sgID == "" {
		r.ClusterInternetSecurityGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	groups, err := securityGroupsByID(r.MqlRuntime, []string{sgID})
	if err != nil {
		return nil, err
	}
	if len(groups) == 0 {
		r.ClusterInternetSecurityGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return groups[0].(*mqlTencentcloudVpcSecurityGroup), nil
}

func (r *mqlTencentcloudTkeCluster) clusterIntranetEnabled() (bool, error) {
	ep, err := r.fetchEndpoints()
	if err != nil {
		return false, err
	}
	return strVal(ep.ClusterIntranetEndpoint) != "" || strVal(ep.ClusterIntranetDomain) != "", nil
}

func (r *mqlTencentcloudTkeCluster) tkeClient() (*tke.Client, error) {
	return r.MqlRuntime.Connection.(*connection.TencentcloudConnection).TKE(r.Region.Data)
}

func (r *mqlTencentcloudTkeCluster) fetchLogSwitches() (*tke.Switch, error) {
	return r.logSwitches.get(func() (*tke.Switch, error) {
		client, err := r.tkeClient()
		if err != nil {
			return nil, err
		}
		sw, err := fetchTkeLogSwitches(client, r.ClusterId.Data)
		return sw, classifyError(err, "tke:DescribeLogSwitches")
	})
}

func (r *mqlTencentcloudTkeCluster) auditLogEnabled() (bool, error) {
	sw, err := r.fetchLogSwitches()
	if err != nil {
		return false, err
	}
	return optionalField(tkeSwitchEnabled(sw.Audit), &r.AuditLogEnabled)
}

func (r *mqlTencentcloudTkeCluster) eventLogEnabled() (bool, error) {
	sw, err := r.fetchLogSwitches()
	if err != nil {
		return false, err
	}
	return optionalField(tkeSwitchEnabled(sw.Event), &r.EventLogEnabled)
}

func (r *mqlTencentcloudTkeCluster) fetchEncryptionStatus() (*tke.DescribeEncryptionStatusResponseParams, error) {
	return r.encryption.get(func() (*tke.DescribeEncryptionStatusResponseParams, error) {
		client, err := r.tkeClient()
		if err != nil {
			return nil, err
		}
		st, err := fetchTkeEncryptionStatus(client, r.ClusterId.Data)
		return st, classifyError(err, "tke:DescribeEncryptionStatus")
	})
}

func (r *mqlTencentcloudTkeCluster) secretsEncryptionEnabled() (bool, error) {
	st, err := r.fetchEncryptionStatus()
	if err != nil {
		return false, err
	}
	return optionalField(tkeSecretsEncryptionEnabled(st.Status), &r.SecretsEncryptionEnabled)
}

func (r *mqlTencentcloudTkeCluster) secretsEncryptionStatus() (string, error) {
	st, err := r.fetchEncryptionStatus()
	if err != nil {
		return "", err
	}
	return optionalField(nonEmpty(st.Status), &r.SecretsEncryptionStatus)
}

func (r *mqlTencentcloudTkeCluster) fetchAuthenticationOptions() (*tke.DescribeClusterAuthenticationOptionsResponseParams, error) {
	return r.authentication.get(func() (*tke.DescribeClusterAuthenticationOptionsResponseParams, error) {
		client, err := r.tkeClient()
		if err != nil {
			return nil, err
		}
		opts, err := fetchTkeAuthenticationOptions(client, r.ClusterId.Data)
		return opts, classifyError(err, "tke:DescribeClusterAuthenticationOptions")
	})
}

// serviceAccountOptions returns the service account settings of the API
// server, empty when the API reports none.
func (r *mqlTencentcloudTkeCluster) serviceAccountOptions() (*tke.ServiceAccountAuthenticationOptions, error) {
	opts, err := r.fetchAuthenticationOptions()
	if err != nil {
		return nil, err
	}
	if opts.ServiceAccounts == nil {
		return &tke.ServiceAccountAuthenticationOptions{}, nil
	}
	return opts.ServiceAccounts, nil
}

// oidcOptions returns the OIDC settings of the cluster, empty when the API
// reports none.
func (r *mqlTencentcloudTkeCluster) oidcOptions() (*tke.OIDCConfigAuthenticationOptions, error) {
	opts, err := r.fetchAuthenticationOptions()
	if err != nil {
		return nil, err
	}
	if opts.OIDCConfig == nil {
		return &tke.OIDCConfigAuthenticationOptions{}, nil
	}
	return opts.OIDCConfig, nil
}

func (r *mqlTencentcloudTkeCluster) serviceAccountIssuer() (string, error) {
	sa, err := r.serviceAccountOptions()
	if err != nil {
		return "", err
	}
	return optionalField(nonEmpty(sa.Issuer), &r.ServiceAccountIssuer)
}

func (r *mqlTencentcloudTkeCluster) serviceAccountJwksUri() (string, error) {
	sa, err := r.serviceAccountOptions()
	if err != nil {
		return "", err
	}
	return optionalField(nonEmpty(sa.JWKSURI), &r.ServiceAccountJwksUri)
}

func (r *mqlTencentcloudTkeCluster) anonymousDiscoveryEnabled() (bool, error) {
	sa, err := r.serviceAccountOptions()
	if err != nil {
		return false, err
	}
	return optionalField(sa.AutoCreateDiscoveryAnonymousAuth, &r.AnonymousDiscoveryEnabled)
}

func (r *mqlTencentcloudTkeCluster) oidcProviderEnabled() (bool, error) {
	oidc, err := r.oidcOptions()
	if err != nil {
		return false, err
	}
	return optionalField(oidc.AutoCreateOIDCConfig, &r.OidcProviderEnabled)
}

func (r *mqlTencentcloudTkeCluster) oidcClientIds() ([]any, error) {
	oidc, err := r.oidcOptions()
	if err != nil {
		return nil, err
	}
	return strSlice(oidc.AutoCreateClientId), nil
}

func (r *mqlTencentcloudTkeCluster) coreSecurityGroup() (*mqlTencentcloudVpcSecurityGroup, error) {
	var ids []string
	if r.cacheCoreSecurityGroupID != "" {
		ids = []string{r.cacheCoreSecurityGroupID}
	}
	groups, err := securityGroupsByID(r.MqlRuntime, ids)
	if err != nil {
		return nil, err
	}
	if len(groups) == 0 {
		r.CoreSecurityGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return groups[0].(*mqlTencentcloudVpcSecurityGroup), nil
}

func (r *mqlTencentcloudTkeCluster) loadBalancer() (*mqlTencentcloudClbLoadBalancer, error) {
	lb, err := loadBalancerByID(r.MqlRuntime, r.cacheLoadBalancerID)
	if err != nil {
		return nil, err
	}
	if lb == nil {
		r.LoadBalancer.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return lb, nil
}

// initTencentcloudTkeCluster resolves a cluster by clusterId through the
// cached cluster list.
func initTencentcloudTkeCluster(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.tke.cluster", args,
		rootList(runtime, "tencentcloud.tke", (*mqlTencentcloudTke).GetClusters),
		selector[*mqlTencentcloudTkeCluster]{"clusterId", func(c *mqlTencentcloudTkeCluster) any { return c.ClusterId.Data }},
	)
}
