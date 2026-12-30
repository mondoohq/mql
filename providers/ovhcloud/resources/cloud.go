// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/ovhcloud/connection"
	"go.mondoo.com/mql/types"
)

// cloudProjectRecord is GET /cloud/project/{serviceName}.
type cloudProjectRecord struct {
	ProjectID    string       `json:"project_id"`
	ProjectName  string       `json:"projectName"`
	Description  string       `json:"description"`
	Status       string       `json:"status"`
	Access       string       `json:"access"`
	PlanCode     string       `json:"planCode"`
	ManualQuota  bool         `json:"manualQuota"`
	Unleash      bool         `json:"unleash"`
	CreationDate ovhTime      `json:"creationDate"`
	Expiration   ovhTime      `json:"expiration"`
	IAM          *iamMetadata `json:"iam"`
}

func newCloudProject(runtime *plugin.Runtime, id string) (plugin.Resource, error) {
	var rec cloudProjectRecord
	if err := apiGet(runtime, "/cloud/project/"+esc(id), "publicCloudProject:apiovh:get", &rec); err != nil {
		return nil, err
	}
	if rec.ProjectID == "" {
		rec.ProjectID = id
	}
	return CreateResource(runtime, ResourceOvhcloudCloudProject, map[string]*llx.RawData{
		"__id":        llx.StringData("cloudProject/" + rec.ProjectID),
		"id":          llx.StringData(rec.ProjectID),
		"name":        llx.StringData(rec.ProjectName),
		"description": llx.StringData(rec.Description),
		"status":      llx.StringData(rec.Status),
		"access":      llx.StringData(rec.Access),
		"planCode":    llx.StringData(rec.PlanCode),
		"manualQuota": llx.BoolData(rec.ManualQuota),
		"unleash":     llx.BoolData(rec.Unleash),
		"urn":         rec.IAM.urn(),
		"tags":        rec.IAM.tags(),
		"createdAt":   rec.CreationDate.data(),
		"expiresAt":   rec.Expiration.data(),
	})
}

func (r *mqlOvhcloudCloudProject) basePath() string {
	return "/cloud/project/" + esc(r.Id.Data)
}

func (r *mqlOvhcloudCloudProject) regions() ([]any, error) {
	var regions []string
	if err := apiGet(r.MqlRuntime, r.basePath()+"/region", "publicCloudProject:apiovh:region/get", &regions); err != nil {
		return nil, err
	}
	return strSlice(regions), nil
}

// instanceRecord is one element of GET /cloud/project/{serviceName}/instance.
type instanceRecord struct {
	ID               string              `json:"id"`
	Name             string              `json:"name"`
	Region           string              `json:"region"`
	AvailabilityZone string              `json:"availabilityZone"`
	Status           string              `json:"status"`
	FlavorID         string              `json:"flavorId"`
	Flavor           *namedRef           `json:"flavor"`
	ImageID          string              `json:"imageId"`
	Image            *namedRef           `json:"image"`
	SSHKeyID         string              `json:"sshKeyId"`
	PlanCode         string              `json:"planCode"`
	MonthlyBilling   *monthlyBilling     `json:"monthlyBilling"`
	IPAddresses      []instanceIPAddress `json:"ipAddresses"`
	Created          ovhTime             `json:"created"`
}

type namedRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (n *namedRef) name() string {
	if n == nil {
		return ""
	}
	return n.Name
}

type monthlyBilling struct {
	Status string `json:"status"`
}

type instanceIPAddress struct {
	IP        string `json:"ip"`
	Type      string `json:"type"`
	Version   int64  `json:"version"`
	NetworkID string `json:"networkId"`
	GatewayIP string `json:"gatewayIp"`
}

// hasPublicIP reports whether one of the addresses is on the public network.
func hasPublicIP(addrs []instanceIPAddress) bool {
	for _, a := range addrs {
		if strings.EqualFold(a.Type, "public") {
			return true
		}
	}
	return false
}

type mqlOvhcloudCloudProjectInstanceInternal struct {
	projectID string
	addrs     []instanceIPAddress
}

func (r *mqlOvhcloudCloudProject) instances() ([]any, error) {
	var recs []instanceRecord
	if err := apiGet(r.MqlRuntime, r.basePath()+"/instance", "publicCloudProject:apiovh:instance/get", &recs); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		addrs, err := toDictList(rec.IPAddresses)
		if err != nil {
			return nil, err
		}
		inst, err := newResource[*mqlOvhcloudCloudProjectInstance](r.MqlRuntime, ResourceOvhcloudCloudProjectInstance, map[string]*llx.RawData{
			"__id":                  llx.StringData("cloudInstance/" + r.Id.Data + "/" + rec.ID),
			"id":                    llx.StringData(rec.ID),
			"name":                  llx.StringData(rec.Name),
			"region":                llx.StringData(rec.Region),
			"availabilityZone":      llx.StringData(rec.AvailabilityZone),
			"status":                llx.StringData(rec.Status),
			"flavorId":              llx.StringData(rec.FlavorID),
			"flavorName":            llx.StringData(rec.Flavor.name()),
			"imageId":               llx.StringData(rec.ImageID),
			"imageName":             llx.StringData(rec.Image.name()),
			"sshKeyId":              llx.StringData(rec.SSHKeyID),
			"planCode":              llx.StringData(rec.PlanCode),
			"monthlyBillingEnabled": llx.BoolData(rec.MonthlyBilling != nil && strings.EqualFold(rec.MonthlyBilling.Status, "ok")),
			"ipAddresses":           llx.ArrayData(addrs, types.Dict),
			"createdAt":             rec.Created.data(),
		})
		if err != nil {
			return nil, err
		}
		inst.projectID = r.Id.Data
		inst.addrs = rec.IPAddresses
		res = append(res, inst)
	}
	return res, nil
}

func (r *mqlOvhcloudCloudProjectInstance) hasPublicIp() (bool, error) {
	return hasPublicIP(r.addrs), nil
}

// cloudUserRecord is one element of GET /cloud/project/{serviceName}/user.
type cloudUserRecord struct {
	ID           int64       `json:"id"`
	Username     string      `json:"username"`
	Description  string      `json:"description"`
	Status       string      `json:"status"`
	OpenstackID  string      `json:"openstackId"`
	Roles        []cloudRole `json:"roles"`
	CreationDate ovhTime     `json:"creationDate"`
}

type cloudRole struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Permissions []string `json:"permissions"`
}

func (r *mqlOvhcloudCloudProject) users() ([]any, error) {
	var recs []cloudUserRecord
	if err := apiGet(r.MqlRuntime, r.basePath()+"/user", "publicCloudProject:apiovh:user/get", &recs); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		roles, err := toDictList(rec.Roles)
		if err != nil {
			return nil, err
		}
		names := make([]string, 0, len(rec.Roles))
		for _, role := range rec.Roles {
			names = append(names, role.Name)
		}
		u, err := newResource[*mqlOvhcloudCloudProjectUser](r.MqlRuntime, ResourceOvhcloudCloudProjectUser, map[string]*llx.RawData{
			"__id":        llx.StringData("cloudUser/" + r.Id.Data + "/" + strconv.FormatInt(rec.ID, 10)),
			"id":          llx.IntData(rec.ID),
			"username":    llx.StringData(rec.Username),
			"description": llx.StringData(rec.Description),
			"status":      llx.StringData(rec.Status),
			"openstackId": llx.StringData(rec.OpenstackID),
			"roleNames":   llx.ArrayData(strSlice(names), types.String),
			"roles":       llx.ArrayData(roles, types.Dict),
			"createdAt":   rec.CreationDate.data(),
		})
		if err != nil {
			return nil, err
		}
		u.projectID = r.Id.Data
		res = append(res, u)
	}
	return res, nil
}

// IAM actions of the user routes read here.
const (
	actionCloudUserS3CredentialsGet = "publicCloudProject:apiovh:user/s3Credentials/get"
	actionCloudUserPolicyGet        = "publicCloudProject:apiovh:user/policy/get"
)

type mqlOvhcloudCloudProjectUserInternal struct {
	projectID string
}

func (r *mqlOvhcloudCloudProjectUser) basePath() string {
	return "/cloud/project/" + esc(r.projectID) + "/user/" + strconv.FormatInt(r.Id.Data, 10)
}

// s3CredentialRecord is one element of GET
// /cloud/project/{serviceName}/user/{userId}/s3Credentials
// (cloud.user.S3Credentials). The model has no secret; the secret is only
// answered by POST .../s3Credentials/{access}/secret, which is never called.
// userId is left out: the credential is read from its user. tenantId is left
// out: the schema does not say what it identifies.
type s3CredentialRecord struct {
	Access string `json:"access"`
}

// s3CredentialID carries the project and the user as well as the access key,
// so the key is unique whatever the API's scope of an access key is.
func s3CredentialID(project string, user int64, access string) string {
	return "cloudUser/" + project + "/" + strconv.FormatInt(user, 10) + "/s3Credential/" + access
}

func (r *mqlOvhcloudCloudProjectUser) s3Credentials() ([]any, error) {
	var recs []s3CredentialRecord
	if err := apiGet(r.MqlRuntime, r.basePath()+"/s3Credentials", actionCloudUserS3CredentialsGet, &recs); err != nil {
		if isNotFoundErr(err) {
			// A user deleted since the list has no credentials.
			return []any{}, nil
		}
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		if rec.Access == "" {
			// Without its access key a credential cannot be told from another.
			continue
		}
		c, err := CreateResource(r.MqlRuntime, ResourceOvhcloudCloudProjectUserS3Credential, map[string]*llx.RawData{
			"__id": llx.StringData(s3CredentialID(r.projectID, r.Id.Data, rec.Access)),
			"id":   llx.StringData(rec.Access),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, c)
	}
	return res, nil
}

// storagePolicyRecord is GET /cloud/project/{serviceName}/user/{userId}/policy
// (cloud.storage.PolicyRaw).
type storagePolicyRecord struct {
	Policy *string `json:"policy"`
}

// document is the policy, or nil when the record carries none. A policy of
// whitespace only is none.
func (rec *storagePolicyRecord) document() *string {
	if rec.Policy == nil || strings.TrimSpace(*rec.Policy) == "" {
		return nil
	}
	return rec.Policy
}

// storagePolicy reads the user's storage policy: one call per user. The
// schema does not say how the route answers for a user without a policy, so
// both a 404 and an empty policy read as null. A refusal is an error.
func (r *mqlOvhcloudCloudProjectUser) storagePolicy() (string, error) {
	var rec storagePolicyRecord
	if err := apiGet(r.MqlRuntime, r.basePath()+"/policy", actionCloudUserPolicyGet, &rec); err != nil {
		if !isNotFoundErr(err) {
			return "", err
		}
	}
	doc := rec.document()
	if doc == nil {
		setNull(&r.StoragePolicy)
		return "", nil
	}
	return *doc, nil
}

// swiftContainerRecord is one element of GET /cloud/project/{serviceName}/storage.
type swiftContainerRecord struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Region        string `json:"region"`
	ContainerType string `json:"containerType"`
	Archive       bool   `json:"archive"`
	StoredObjects int64  `json:"storedObjects"`
	StoredBytes   int64  `json:"storedBytes"`
}

func (r *mqlOvhcloudCloudProject) swiftContainers() ([]any, error) {
	var recs []swiftContainerRecord
	if err := apiGet(r.MqlRuntime, r.basePath()+"/storage", "publicCloudProject:apiovh:storage/get", &recs); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		c, err := CreateResource(r.MqlRuntime, ResourceOvhcloudCloudProjectSwiftContainer, map[string]*llx.RawData{
			"__id":          llx.StringData("swiftContainer/" + r.Id.Data + "/" + rec.ID),
			"id":            llx.StringData(rec.ID),
			"name":          llx.StringData(rec.Name),
			"region":        llx.StringData(rec.Region),
			"containerType": llx.StringData(rec.ContainerType),
			"archive":       llx.BoolData(rec.Archive),
			"objectCount":   llx.IntData(rec.StoredObjects),
			"storedBytes":   llx.IntData(rec.StoredBytes),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, c)
	}
	return res, nil
}

func (r *mqlOvhcloudCloudProjectSwiftContainer) isPublic() (bool, error) {
	return isPublicSwiftContainer(r.ContainerType.Data), nil
}

// isPublicSwiftContainer reports whether a Swift container type serves its
// objects to anyone. Static containers are public website containers.
func isPublicSwiftContainer(containerType string) bool {
	switch strings.ToLower(containerType) {
	case "public", "static":
		return true
	}
	return false
}

// networkPrivateRecord is one element of GET
// /cloud/project/{serviceName}/network/private.
type networkPrivateRecord struct {
	ID      string                 `json:"id"`
	Name    string                 `json:"name"`
	VlanID  int64                  `json:"vlanId"`
	Status  string                 `json:"status"`
	Type    string                 `json:"type"`
	Regions []networkPrivateRegion `json:"regions"`
}

type networkPrivateRegion struct {
	Region      string `json:"region"`
	Status      string `json:"status"`
	OpenstackID string `json:"openstackId"`
}

type mqlOvhcloudCloudProjectPrivateNetworkInternal struct {
	projectID    string
	openstackIDs []string
}

func (r *mqlOvhcloudCloudProject) privateNetworks() ([]any, error) {
	var recs []networkPrivateRecord
	if err := apiGet(r.MqlRuntime, r.basePath()+"/network/private", "publicCloudProject:apiovh:network/private/get", &recs); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		regions, err := toDictList(rec.Regions)
		if err != nil {
			return nil, err
		}
		n, err := newResource[*mqlOvhcloudCloudProjectPrivateNetwork](r.MqlRuntime, ResourceOvhcloudCloudProjectPrivateNetwork, map[string]*llx.RawData{
			"__id":    llx.StringData("networkPrivate/" + r.Id.Data + "/" + rec.ID),
			"id":      llx.StringData(rec.ID),
			"name":    llx.StringData(rec.Name),
			"vlanId":  llx.IntData(rec.VlanID),
			"status":  llx.StringData(rec.Status),
			"type":    llx.StringData(rec.Type),
			"regions": llx.ArrayData(regions, types.Dict),
		})
		if err != nil {
			return nil, err
		}
		n.projectID = r.Id.Data
		n.openstackIDs = n.openstackIDs[:0]
		for _, reg := range rec.Regions {
			if reg.OpenstackID != "" {
				n.openstackIDs = append(n.openstackIDs, reg.OpenstackID)
			}
		}
		res = append(res, n)
	}
	return res, nil
}

// subnetRecord is one element of GET
// /cloud/project/{serviceName}/network/private/{networkId}/subnet.
type subnetRecord struct {
	ID          string         `json:"id"`
	CIDR        string         `json:"cidr"`
	DHCPEnabled bool           `json:"dhcpEnabled"`
	GatewayIP   *string        `json:"gatewayIp"`
	IPPools     []subnetIPPool `json:"ipPools"`
}

type subnetIPPool struct {
	Region  string `json:"region"`
	Network string `json:"network"`
	Start   string `json:"start"`
	End     string `json:"end"`
	DHCP    bool   `json:"dhcp"`
}

// gatewayIP is the subnet's gateway address, or null for a subnet without a
// gateway.
func (rec subnetRecord) gatewayIP() *llx.RawData {
	if rec.GatewayIP == nil || *rec.GatewayIP == "" {
		return llx.NilData
	}
	return llx.StringData(*rec.GatewayIP)
}

func (r *mqlOvhcloudCloudProjectPrivateNetwork) subnets() ([]any, error) {
	var recs []subnetRecord
	path := "/cloud/project/" + esc(r.projectID) + "/network/private/" + esc(r.Id.Data) + "/subnet"
	if err := apiGet(r.MqlRuntime, path, "publicCloudProject:apiovh:network/private/subnet/get", &recs); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		pools, err := toDictList(rec.IPPools)
		if err != nil {
			return nil, err
		}
		x, err := CreateResource(r.MqlRuntime, ResourceOvhcloudCloudProjectPrivateNetworkSubnet, map[string]*llx.RawData{
			"__id":        llx.StringData("networkSubnet/" + r.projectID + "/" + r.Id.Data + "/" + rec.ID),
			"id":          llx.StringData(rec.ID),
			"cidr":        llx.StringData(rec.CIDR),
			"dhcpEnabled": llx.BoolData(rec.DHCPEnabled),
			"gatewayIp":   rec.gatewayIP(),
			"ipPools":     llx.ArrayData(pools, types.Dict),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, x)
	}
	return res, nil
}

// privateNetworkByID resolves a network identifier through the project's
// cached private network list. Kubernetes clusters and databases name the
// network by its OpenStack id in one region, so both the vRack id and every
// regional OpenStack id match.
func privateNetworkByID(runtime *plugin.Runtime, projectID, networkID string) (*mqlOvhcloudCloudProjectPrivateNetwork, error) {
	if networkID == "" {
		return nil, nil
	}
	p, err := projectByID(runtime, projectID)
	if err != nil {
		return nil, err
	}
	nets := p.GetPrivateNetworks()
	if nets.Error != nil {
		return nil, nets.Error
	}
	for _, x := range nets.Data {
		n := x.(*mqlOvhcloudCloudProjectPrivateNetwork)
		if n.Id.Data == networkID {
			return n, nil
		}
		for _, id := range n.openstackIDs {
			if id == networkID {
				return n, nil
			}
		}
	}
	return nil, nil
}

// projectByID returns the cached project resource for an id. Child
// resources carry their project id and come back here instead of holding a
// pointer to the parent.
func projectByID(runtime *plugin.Runtime, projectID string) (*mqlOvhcloudCloudProject, error) {
	if x, ok := runtime.Resources.Get(ResourceOvhcloudCloudProject + "\x00" + "cloudProject/" + projectID); ok {
		return x.(*mqlOvhcloudCloudProject), nil
	}
	res, err := newCloudProject(runtime, projectID)
	if err != nil {
		return nil, err
	}
	return res.(*mqlOvhcloudCloudProject), nil
}

// logSkippedPartition records a region or service that could not be read
// inside a loop over partitions, so one region does not fail the whole list.
func logSkippedPartition(what, projectID, partition string, err error) {
	ev := log.WithLevel(skippedPartitionLevel(err)).Err(err).Str("project", projectID).Str("partition", partition)
	if code := connection.StatusCode(err); code != 0 {
		ev = ev.Int("status", code)
	}
	ev.Msg("ovhcloud> skipping " + what)
}

// skippedPartitionLevel is debug for a partition that does not offer the
// service (the API answers 400 or 404), and warn for any other failure, which
// leaves data out of the result.
func skippedPartitionLevel(err error) zerolog.Level {
	switch connection.StatusCode(err) {
	case http.StatusBadRequest, http.StatusNotFound:
		return zerolog.DebugLevel
	}
	return zerolog.WarnLevel
}
