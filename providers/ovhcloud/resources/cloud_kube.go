// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// kubeClusterRecord is GET /cloud/project/{serviceName}/kube/{kubeId}.
type kubeClusterRecord struct {
	ID                     string                           `json:"id"`
	Name                   string                           `json:"name"`
	Region                 string                           `json:"region"`
	Version                string                           `json:"version"`
	Status                 string                           `json:"status"`
	Plan                   string                           `json:"plan"`
	UpdatePolicy           string                           `json:"updatePolicy"`
	IsUpToDate             bool                             `json:"isUpToDate"`
	ControlPlaneIsUpToDate bool                             `json:"controlPlaneIsUpToDate"`
	NextUpgradeVersions    []string                         `json:"nextUpgradeVersions"`
	URL                    string                           `json:"url"`
	NodesURL               string                           `json:"nodesUrl"`
	KubeProxyMode          string                           `json:"kubeProxyMode"`
	PrivateNetworkID       string                           `json:"privateNetworkId"`
	NodesSubnetID          string                           `json:"nodesSubnetId"`
	LoadBalancersSubnetID  string                           `json:"loadBalancersSubnetId"`
	AuditLogsSubscribed    bool                             `json:"auditLogsSubscribed"`
	Customization          *kubeCustomization               `json:"customization"`
	PrivateNetworkConfig   *kubePrivateNetworkConfiguration `json:"privateNetworkConfiguration"`
	IPAllocationPolicy     *kubeIPAllocationPolicy          `json:"ipAllocationPolicy"`
	CreatedAt              ovhTime                          `json:"createdAt"`
	UpdatedAt              ovhTime                          `json:"updatedAt"`
}

// kubePrivateNetworkConfiguration is cloud.kube.PrivateNetworkConfiguration,
// absent on a cluster without one.
type kubePrivateNetworkConfiguration struct {
	DefaultVrackGateway            string `json:"defaultVrackGateway"`
	PrivateNetworkRoutingAsDefault *bool  `json:"privateNetworkRoutingAsDefault"`
}

// defaultVrackGateway is the gateway address as the API holds it (an empty
// string means disabled), or null when the cluster has no configuration.
func (c *kubePrivateNetworkConfiguration) defaultVrackGateway() *llx.RawData {
	if c == nil {
		return llx.NilData
	}
	return llx.StringData(c.DefaultVrackGateway)
}

func (c *kubePrivateNetworkConfiguration) routingAsDefault() *llx.RawData {
	if c == nil {
		return llx.NilData
	}
	return llx.BoolDataPtr(c.PrivateNetworkRoutingAsDefault)
}

// kubeIPAllocationPolicy is cloud.ProjectKubeIpAllocationPolicy.
type kubeIPAllocationPolicy struct {
	PodsIpv4Cidr     *string `json:"podsIpv4Cidr"`
	ServicesIpv4Cidr *string `json:"servicesIpv4Cidr"`
}

func (p *kubeIPAllocationPolicy) pods() *llx.RawData {
	if p == nil {
		return llx.NilData
	}
	return llx.StringDataPtr(p.PodsIpv4Cidr)
}

func (p *kubeIPAllocationPolicy) services() *llx.RawData {
	if p == nil {
		return llx.NilData
	}
	return llx.StringDataPtr(p.ServicesIpv4Cidr)
}

type kubeCustomization struct {
	APIServer *struct {
		AdmissionPlugins *struct {
			Enabled  []string `json:"enabled"`
			Disabled []string `json:"disabled"`
		} `json:"admissionPlugins"`
	} `json:"apiServer"`
	KubeProxy any `json:"kubeProxy"`
	Cilium    any `json:"cilium"`
}

func (c *kubeCustomization) admissionPlugins() (enabled, disabled []string) {
	if c == nil || c.APIServer == nil || c.APIServer.AdmissionPlugins == nil {
		return nil, nil
	}
	return c.APIServer.AdmissionPlugins.Enabled, c.APIServer.AdmissionPlugins.Disabled
}

type mqlOvhcloudCloudProjectKubeInternal struct {
	projectID        string
	privateNetworkID string
}

func (r *mqlOvhcloudCloudProject) kubeClusters() ([]any, error) {
	var ids []string
	if err := apiGet(r.MqlRuntime, r.basePath()+"/kube", "publicCloudProject:apiovh:kube/get", &ids); err != nil {
		return nil, err
	}
	projectID := r.Id.Data
	return fetchEach(r.MqlRuntime, ids, func(runtime *plugin.Runtime, id string) (plugin.Resource, error) {
		var rec kubeClusterRecord
		if err := apiGet(runtime, "/cloud/project/"+esc(projectID)+"/kube/"+esc(id), "publicCloudProject:apiovh:kube/get", &rec); err != nil {
			return nil, err
		}
		return newKubeCluster(runtime, projectID, rec)
	})
}

func newKubeCluster(runtime *plugin.Runtime, projectID string, rec kubeClusterRecord) (*mqlOvhcloudCloudProjectKube, error) {
	customization, err := toDict(rec.Customization)
	if err != nil {
		return nil, err
	}
	enabled, disabled := rec.Customization.admissionPlugins()
	k, err := newResource[*mqlOvhcloudCloudProjectKube](runtime, ResourceOvhcloudCloudProjectKube, map[string]*llx.RawData{
		"__id":                           llx.StringData("kube/" + projectID + "/" + rec.ID),
		"id":                             llx.StringData(rec.ID),
		"name":                           llx.StringData(rec.Name),
		"region":                         llx.StringData(rec.Region),
		"version":                        llx.StringData(rec.Version),
		"status":                         llx.StringData(rec.Status),
		"plan":                           llx.StringData(rec.Plan),
		"updatePolicy":                   llx.StringData(rec.UpdatePolicy),
		"isUpToDate":                     llx.BoolData(rec.IsUpToDate),
		"controlPlaneIsUpToDate":         llx.BoolData(rec.ControlPlaneIsUpToDate),
		"nextUpgradeVersions":            llx.ArrayData(strSlice(rec.NextUpgradeVersions), types.String),
		"url":                            llx.StringData(rec.URL),
		"nodesUrl":                       llx.StringData(rec.NodesURL),
		"kubeProxyMode":                  llx.StringData(rec.KubeProxyMode),
		"nodesSubnetId":                  llx.StringData(rec.NodesSubnetID),
		"loadBalancersSubnetId":          llx.StringData(rec.LoadBalancersSubnetID),
		"defaultVrackGateway":            rec.PrivateNetworkConfig.defaultVrackGateway(),
		"privateNetworkRoutingAsDefault": rec.PrivateNetworkConfig.routingAsDefault(),
		"podsIpv4Cidr":                   rec.IPAllocationPolicy.pods(),
		"servicesIpv4Cidr":               rec.IPAllocationPolicy.services(),
		"auditLogsSubscribed":            llx.BoolData(rec.AuditLogsSubscribed),
		"enabledAdmissionPlugins":        llx.ArrayData(strSlice(enabled), types.String),
		"disabledAdmissionPlugins":       llx.ArrayData(strSlice(disabled), types.String),
		"customization":                  llx.DictData(customization),
		"createdAt":                      rec.CreatedAt.data(),
		"updatedAt":                      rec.UpdatedAt.data(),
	})
	if err != nil {
		return nil, err
	}
	k.projectID = projectID
	k.privateNetworkID = rec.PrivateNetworkID
	return k, nil
}

func (r *mqlOvhcloudCloudProjectKube) basePath() string {
	return "/cloud/project/" + esc(r.projectID) + "/kube/" + esc(r.Id.Data)
}

func (r *mqlOvhcloudCloudProjectKube) privateNetwork() (*mqlOvhcloudCloudProjectPrivateNetwork, error) {
	n, err := privateNetworkByID(r.MqlRuntime, r.projectID, r.privateNetworkID)
	if err != nil {
		return nil, err
	}
	if n == nil {
		setNull(&r.PrivateNetwork)
	}
	return n, nil
}

func (r *mqlOvhcloudCloudProjectKube) allowedIpRanges() ([]any, error) {
	var ips []string
	if err := apiGet(r.MqlRuntime, r.basePath()+"/ipRestrictions", "publicCloudProject:apiovh:kube/ipRestrictions/get", &ips); err != nil {
		return nil, err
	}
	return strSlice(ips), nil
}

func (r *mqlOvhcloudCloudProjectKube) isApiServerPublic() (bool, error) {
	ips := r.GetAllowedIpRanges()
	if ips.Error != nil {
		return false, ips.Error
	}
	restrictions := make([]string, 0, len(ips.Data))
	for _, x := range ips.Data {
		restrictions = append(restrictions, x.(string))
	}
	return isAPIServerPublic(restrictions), nil
}

// isAPIServerPublic reports whether a cluster's IP restrictions let any
// address reach its API server. No restriction at all means no filter.
func isAPIServerPublic(restrictions []string) bool {
	if len(restrictions) == 0 {
		return true
	}
	for _, ip := range restrictions {
		if isAnyAddress(ip) {
			return true
		}
	}
	return false
}

func (r *mqlOvhcloudCloudProjectKube) openIdConnect() (any, error) {
	var rec map[string]any
	err := apiGet(r.MqlRuntime, r.basePath()+"/openIdConnect", "publicCloudProject:apiovh:kube/openIdConnect/get", &rec)
	if err != nil {
		if isNotFoundErr(err) {
			// No OIDC provider is configured on the cluster.
			setNull(&r.OpenIdConnect)
			return nil, nil
		}
		return nil, err
	}
	// The CA certificate is public material but long; it says nothing an
	// audit needs beyond its presence.
	if ca, ok := rec["caContent"]; ok {
		delete(rec, "caContent")
		rec["hasCaContent"] = ca != nil && ca != ""
	}
	return toDict(rec)
}

// nodePoolRecord is one element of GET
// /cloud/project/{serviceName}/kube/{kubeId}/nodepool.
type nodePoolRecord struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Flavor            string   `json:"flavor"`
	DesiredNodes      int64    `json:"desiredNodes"`
	MinNodes          int64    `json:"minNodes"`
	MaxNodes          int64    `json:"maxNodes"`
	CurrentNodes      int64    `json:"currentNodes"`
	AvailableNodes    int64    `json:"availableNodes"`
	Autoscale         bool     `json:"autoscale"`
	AntiAffinity      bool     `json:"antiAffinity"`
	MonthlyBilled     bool     `json:"monthlyBilled"`
	AvailabilityZones []string `json:"availabilityZones"`
	Status            string   `json:"status"`
	UpToDateNodes     int64    `json:"upToDateNodes"`
	SizeStatus        string   `json:"sizeStatus"`
	AttachFloatingIPs *struct {
		Enabled *bool `json:"enabled"`
	} `json:"attachFloatingIps"`
	Autoscaling *nodePoolAutoscaling `json:"autoscaling"`
	Template    *nodePoolTemplate    `json:"template"`
	CreatedAt   ovhTime              `json:"createdAt"`
	UpdatedAt   ovhTime              `json:"updatedAt"`
}

// nodePoolAutoscaling is cloud.kube.NodePoolAutoscaling.
type nodePoolAutoscaling struct {
	ScaleDownUnneededTimeSeconds  *int64   `json:"scaleDownUnneededTimeSeconds"`
	ScaleDownUnreadyTimeSeconds   *int64   `json:"scaleDownUnreadyTimeSeconds"`
	ScaleDownUtilizationThreshold *float64 `json:"scaleDownUtilizationThreshold"`
}

// nodePoolTemplate is cloud.kube.NodePoolTemplate: what the pool applies to
// each node it creates.
type nodePoolTemplate struct {
	Metadata *struct {
		Annotations map[string]string `json:"annotations"`
		Labels      map[string]string `json:"labels"`
	} `json:"metadata"`
	Spec *struct {
		Taints        []nodePoolTaint `json:"taints"`
		Unschedulable *bool           `json:"unschedulable"`
	} `json:"spec"`
}

// nodePoolTaint is cloud.kube.Taint.
type nodePoolTaint struct {
	Key    string `json:"key"`
	Value  string `json:"value"`
	Effect string `json:"effect"`
}

// floatingIPAttachment is whether the pool exposes each node through a
// floating IP, or null when the pool reports no such parameters.
func (rec nodePoolRecord) floatingIPAttachment() *llx.RawData {
	if rec.AttachFloatingIPs == nil {
		return llx.NilData
	}
	return llx.BoolDataPtr(rec.AttachFloatingIPs.Enabled)
}

func (a *nodePoolAutoscaling) unneededSeconds() *llx.RawData {
	if a == nil {
		return llx.NilData
	}
	return llx.IntDataPtr(a.ScaleDownUnneededTimeSeconds)
}

func (a *nodePoolAutoscaling) unreadySeconds() *llx.RawData {
	if a == nil {
		return llx.NilData
	}
	return llx.IntDataPtr(a.ScaleDownUnreadyTimeSeconds)
}

func (a *nodePoolAutoscaling) utilizationThreshold() *llx.RawData {
	if a == nil {
		return llx.NilData
	}
	return llx.FloatDataPtr(a.ScaleDownUtilizationThreshold)
}

// labels are the labels of the template, or null without a template or
// metadata block. A block without labels is an empty map.
func (t *nodePoolTemplate) labels() *llx.RawData {
	if t == nil || t.Metadata == nil {
		return llx.NilData
	}
	return llx.MapData(strMap(t.Metadata.Labels), types.String)
}

func (t *nodePoolTemplate) annotations() *llx.RawData {
	if t == nil || t.Metadata == nil {
		return llx.NilData
	}
	return llx.MapData(strMap(t.Metadata.Annotations), types.String)
}

// taints are the taints of the template as dicts with the key, value and
// effect of each, or null without a template or spec block.
func (t *nodePoolTemplate) taints() *llx.RawData {
	if t == nil || t.Spec == nil {
		return llx.NilData
	}
	res := make([]any, 0, len(t.Spec.Taints))
	for _, taint := range t.Spec.Taints {
		res = append(res, map[string]any{"key": taint.Key, "value": taint.Value, "effect": taint.Effect})
	}
	return llx.ArrayData(res, types.Dict)
}

func (t *nodePoolTemplate) unschedulable() *llx.RawData {
	if t == nil || t.Spec == nil {
		return llx.NilData
	}
	return llx.BoolDataPtr(t.Spec.Unschedulable)
}

// mqlOvhcloudCloudProjectKubeNodepoolInternal holds the cluster the pool
// belongs to, whose cached node list answers `nodes`.
type mqlOvhcloudCloudProjectKubeNodepoolInternal struct {
	cluster *mqlOvhcloudCloudProjectKube
}

func (r *mqlOvhcloudCloudProjectKube) nodepools() ([]any, error) {
	var recs []nodePoolRecord
	if err := apiGet(r.MqlRuntime, r.basePath()+"/nodepool", "publicCloudProject:apiovh:kube/nodepool/get", &recs); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		p, err := newResource[*mqlOvhcloudCloudProjectKubeNodepool](r.MqlRuntime, ResourceOvhcloudCloudProjectKubeNodepool, map[string]*llx.RawData{
			"__id":                          llx.StringData("kubeNodepool/" + r.projectID + "/" + r.Id.Data + "/" + rec.ID),
			"id":                            llx.StringData(rec.ID),
			"name":                          llx.StringData(rec.Name),
			"flavor":                        llx.StringData(rec.Flavor),
			"desiredNodes":                  llx.IntData(rec.DesiredNodes),
			"minNodes":                      llx.IntData(rec.MinNodes),
			"maxNodes":                      llx.IntData(rec.MaxNodes),
			"currentNodes":                  llx.IntData(rec.CurrentNodes),
			"availableNodes":                llx.IntData(rec.AvailableNodes),
			"upToDateNodes":                 llx.IntData(rec.UpToDateNodes),
			"sizeStatus":                    llx.StringData(rec.SizeStatus),
			"floatingIpAttachmentEnabled":   rec.floatingIPAttachment(),
			"scaleDownUnneededSeconds":      rec.Autoscaling.unneededSeconds(),
			"scaleDownUnreadySeconds":       rec.Autoscaling.unreadySeconds(),
			"scaleDownUtilizationThreshold": rec.Autoscaling.utilizationThreshold(),
			"labels":                        rec.Template.labels(),
			"annotations":                   rec.Template.annotations(),
			"taints":                        rec.Template.taints(),
			"unschedulable":                 rec.Template.unschedulable(),
			"autoscale":                     llx.BoolData(rec.Autoscale),
			"antiAffinity":                  llx.BoolData(rec.AntiAffinity),
			"monthlyBillingEnabled":         llx.BoolData(rec.MonthlyBilled),
			"availabilityZones":             llx.ArrayData(strSlice(rec.AvailabilityZones), types.String),
			"status":                        llx.StringData(rec.Status),
			"createdAt":                     rec.CreatedAt.data(),
			"updatedAt":                     rec.UpdatedAt.data(),
		})
		if err != nil {
			return nil, err
		}
		p.cluster = r
		res = append(res, p)
	}
	return res, nil
}

// kubeNodeRecord is cloud.kube.Node, one element of GET
// /cloud/project/{serviceName}/kube/{kubeId}/node.
type kubeNodeRecord struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Flavor     string  `json:"flavor"`
	Version    string  `json:"version"`
	Status     string  `json:"status"`
	IsUpToDate bool    `json:"isUpToDate"`
	NodePoolID string  `json:"nodePoolId"`
	InstanceID string  `json:"instanceId"`
	CreatedAt  ovhTime `json:"createdAt"`
	DeployedAt ovhTime `json:"deployedAt"`
	UpdatedAt  ovhTime `json:"updatedAt"`
}

type mqlOvhcloudCloudProjectKubeNodeInternal struct {
	cluster    *mqlOvhcloudCloudProjectKube
	nodePoolID string
	instanceID string
}

// nodes reads the nodes of the cluster in one list. The route takes a
// pagination cursor, so the list is walked page by page. Without the
// `history` parameter it returns the nodes that are not deleted.
func (r *mqlOvhcloudCloudProjectKube) nodes() ([]any, error) {
	recs, err := apiGetV2List[kubeNodeRecord](r.MqlRuntime, r.basePath()+"/node", "publicCloudProject:apiovh:kube/node/get")
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		n, err := newResource[*mqlOvhcloudCloudProjectKubeNode](r.MqlRuntime, ResourceOvhcloudCloudProjectKubeNode, map[string]*llx.RawData{
			"__id":       llx.StringData("kubeNode/" + r.projectID + "/" + r.Id.Data + "/" + rec.ID),
			"id":         llx.StringData(rec.ID),
			"name":       llx.StringData(rec.Name),
			"flavor":     llx.StringData(rec.Flavor),
			"version":    llx.StringData(rec.Version),
			"status":     llx.StringData(rec.Status),
			"upToDate":   llx.BoolData(rec.IsUpToDate),
			"createdAt":  rec.CreatedAt.data(),
			"deployedAt": rec.DeployedAt.data(),
			"updatedAt":  rec.UpdatedAt.data(),
		})
		if err != nil {
			return nil, err
		}
		n.cluster = r
		n.nodePoolID = rec.NodePoolID
		n.instanceID = rec.InstanceID
		res = append(res, n)
	}
	return res, nil
}

// nodes are the nodes of the pool's cluster that name the pool, taken from
// the cluster's cached node list.
func (r *mqlOvhcloudCloudProjectKubeNodepool) nodes() ([]any, error) {
	if r.cluster == nil {
		return nil, errors.New("ovhcloud: node pool " + r.Id.Data + " has no cluster to read its nodes from")
	}
	nodes := r.cluster.GetNodes()
	if nodes.Error != nil {
		return nil, nodes.Error
	}
	res := []any{}
	for _, x := range nodes.Data {
		if x.(*mqlOvhcloudCloudProjectKubeNode).nodePoolID == r.Id.Data {
			res = append(res, x)
		}
	}
	return res, nil
}

// nodepool is the pool the node names, from the cluster's cached pool list,
// or null when the list has none with that id.
func (r *mqlOvhcloudCloudProjectKubeNode) nodepool() (*mqlOvhcloudCloudProjectKubeNodepool, error) {
	if r.nodePoolID == "" || r.cluster == nil {
		setNull(&r.Nodepool)
		return nil, nil
	}
	pools := r.cluster.GetNodepools()
	if pools.Error != nil {
		return nil, pools.Error
	}
	for _, x := range pools.Data {
		if p := x.(*mqlOvhcloudCloudProjectKubeNodepool); p.Id.Data == r.nodePoolID {
			return p, nil
		}
	}
	setNull(&r.Nodepool)
	return nil, nil
}

// instance is the Public Cloud instance the node names, from the project's
// cached instance list, or null when the node names none or the list has
// none with that id.
func (r *mqlOvhcloudCloudProjectKubeNode) instance() (*mqlOvhcloudCloudProjectInstance, error) {
	if r.instanceID == "" || r.cluster == nil {
		setNull(&r.Instance)
		return nil, nil
	}
	p, err := projectByID(r.MqlRuntime, r.cluster.projectID)
	if err != nil {
		return nil, err
	}
	index, err := p.instanceIndex.get(func() (map[string]any, error) {
		list := p.GetInstances()
		if list.Error != nil {
			return nil, list.Error
		}
		return indexBy(list.Data, func(x any) string { return x.(*mqlOvhcloudCloudProjectInstance).Id.Data }), nil
	})
	if err != nil {
		return nil, err
	}
	if inst, ok := index[r.instanceID]; ok {
		return inst.(*mqlOvhcloudCloudProjectInstance), nil
	}
	setNull(&r.Instance)
	return nil, nil
}
