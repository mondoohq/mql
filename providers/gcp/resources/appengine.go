// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/gcp/connection"
	"go.mondoo.com/mql/types"
	"google.golang.org/api/appengine/v1"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
)

func newAppEngineService(conn *connection.GcpConnection) (*appengine.APIService, error) {
	client, err := conn.Client(appengine.CloudPlatformReadOnlyScope)
	if err != nil {
		return nil, err
	}
	return appengine.NewService(context.Background(), option.WithHTTPClient(client))
}

func (g *mqlGcpProject) appEngine() (*mqlGcpProjectAppEngineService, error) {
	if g.Id.Error != nil {
		return nil, g.Id.Error
	}
	res, err := CreateResource(g.MqlRuntime, "gcp.project.appEngineService", map[string]*llx.RawData{
		"projectId": llx.StringData(g.Id.Data),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectAppEngineService), nil
}

func (g *mqlGcpProjectAppEngineService) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	return fmt.Sprintf("gcp.project/%s/appEngineService", g.ProjectId.Data), nil
}

func (g *mqlGcpProjectAppEngineService) application() (*mqlGcpProjectAppEngineServiceApplication, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	svc, err := newAppEngineService(conn)
	if err != nil {
		return nil, err
	}

	app, err := svc.Apps.Get(projectId).Do()
	if err != nil {
		// App Engine returns 404 when the project has no application and 403
		// when the API is disabled; treat both as "no application" so a
		// project-wide scan doesn't fail on the common no-app case.
		if gerr, ok := err.(*googleapi.Error); ok && (gerr.Code == 403 || gerr.Code == 404) {
			g.Application.State = plugin.StateIsNull | plugin.StateIsSet
			return nil, nil
		}
		return nil, err
	}

	featureSettings, err := appEngineConvertFeatureSettings(app.FeatureSettings)
	if err != nil {
		return nil, err
	}
	iapSettings, err := appEngineConvertIap(app.Iap)
	if err != nil {
		return nil, err
	}

	res, err := CreateResource(g.MqlRuntime, "gcp.project.appEngineService.application", map[string]*llx.RawData{
		"projectId":               llx.StringData(projectId),
		"id":                      llx.StringData(app.Id),
		"locationId":              llx.StringData(app.LocationId),
		"servingStatus":           llx.StringData(app.ServingStatus),
		"defaultHostname":         llx.StringData(app.DefaultHostname),
		"defaultCookieExpiration": llx.StringData(app.DefaultCookieExpiration),
		"codeBucket":              llx.StringData(app.CodeBucket),
		"defaultBucket":           llx.StringData(app.DefaultBucket),
		"gcrDomain":               llx.StringData(app.GcrDomain),
		"databaseType":            llx.StringData(app.DatabaseType),
		"authDomain":              llx.StringData(app.AuthDomain),
		"featureSettings":         llx.DictData(featureSettings),
		"iap":                     llx.DictData(iapSettings),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectAppEngineServiceApplication), nil
}

func (g *mqlGcpProjectAppEngineService) services() ([]any, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	svc, err := newAppEngineService(conn)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	var res []any
	req := svc.Apps.Services.List(projectId)
	if err := req.Pages(ctx, func(page *appengine.ListServicesResponse) error {
		for _, s := range page.Services {
			split, err := appEngineConvertSplit(s.Split)
			if err != nil {
				return err
			}

			mqlService, err := CreateResource(g.MqlRuntime, "gcp.project.appEngineService.service", map[string]*llx.RawData{
				"projectId":             llx.StringData(projectId),
				"id":                    llx.StringData(s.Id),
				"name":                  llx.StringData(s.Name),
				"labels":                llx.MapData(convert.MapToInterfaceMap(s.Labels), types.String),
				"split":                 llx.DictData(split),
				"ingressTrafficAllowed": llx.StringData(appEngineIngressTrafficAllowed(s.NetworkSettings)),
			})
			if err != nil {
				return err
			}
			res = append(res, mqlService)
		}
		return nil
	}); err != nil {
		return nil, err
	}

	return res, nil
}

func (g *mqlGcpProjectAppEngineService) firewallRules() ([]any, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	svc, err := newAppEngineService(conn)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	var res []any
	req := svc.Apps.Firewall.IngressRules.List(projectId)
	if err := req.Pages(ctx, func(page *appengine.ListIngressRulesResponse) error {
		for _, rule := range page.IngressRules {
			mqlRule, err := CreateResource(g.MqlRuntime, "gcp.project.appEngineService.firewallRule", map[string]*llx.RawData{
				"__id":        llx.StringData(fmt.Sprintf("gcp.project/%s/appEngineService.firewallRule/%d", projectId, rule.Priority)),
				"projectId":   llx.StringData(projectId),
				"priority":    llx.IntData(rule.Priority),
				"action":      llx.StringData(rule.Action),
				"sourceRange": llx.StringData(rule.SourceRange),
				"description": llx.StringData(rule.Description),
			})
			if err != nil {
				return err
			}
			res = append(res, mqlRule)
		}
		return nil
	}); err != nil {
		return nil, err
	}

	return res, nil
}

func (g *mqlGcpProjectAppEngineServiceService) versions() ([]any, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	if g.Id.Error != nil {
		return nil, g.Id.Error
	}
	serviceId := g.Id.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	svc, err := newAppEngineService(conn)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	var res []any
	// The FULL view is required for the response to include handlers,
	// libraries, and other detail omitted by the default BASIC view.
	req := svc.Apps.Services.Versions.List(projectId, serviceId).View("FULL")
	if err := req.Pages(ctx, func(page *appengine.ListVersionsResponse) error {
		for _, v := range page.Versions {
			vpcConnector, err := appEngineConvertVpcConnector(v.VpcAccessConnector)
			if err != nil {
				return err
			}
			handlers, err := appEngineConvertHandlers(v.Handlers)
			if err != nil {
				return err
			}
			networkInterfaces, err := g.newAppEngineNetworkInterfaces(projectId, v)
			if err != nil {
				return err
			}
			var vpcEgress *string
			if v.VpcAccess != nil {
				vpcEgress = nonEmptyStringPtr(v.VpcAccess.VpcEgress)
			}

			envNames := appEngineEnvVariableNames(v.EnvVariables)
			buildEnvNames := appEngineEnvVariableNames(v.BuildEnvVariables)

			mqlVersion, err := CreateResource(g.MqlRuntime, "gcp.project.appEngineService.version", map[string]*llx.RawData{
				"projectId":                     llx.StringData(projectId),
				"serviceId":                     llx.StringData(serviceId),
				"id":                            llx.StringData(v.Id),
				"name":                          llx.StringData(v.Name),
				"servingStatus":                 llx.StringData(v.ServingStatus),
				"runtime":                       llx.StringData(v.Runtime),
				"env":                           llx.StringData(v.Env),
				"createTime":                    llx.TimeDataPtr(parseTime(v.CreateTime)),
				"runtimeApiVersion":             llx.StringData(v.RuntimeApiVersion),
				"runtimeChannel":                llx.StringDataPtr(nonEmptyStringPtr(v.RuntimeChannel)),
				"serviceAccountEmail":           llx.StringDataPtr(nonEmptyStringPtr(v.ServiceAccount)),
				"environmentVariableNames":      llx.ArrayData(convert.SliceAnyToInterface(envNames), types.String),
				"buildEnvironmentVariableNames": llx.ArrayData(convert.SliceAnyToInterface(buildEnvNames), types.String),
				"httpsOnly":                     llx.BoolDataPtr(appEngineHttpsOnly(v.Handlers)),
				"vpcAccessConnector":            llx.DictData(vpcConnector),
				"vpcEgress":                     llx.StringDataPtr(vpcEgress),
				"networkInterfaces":             llx.ArrayData(networkInterfaces, types.Resource("gcp.project.appEngineService.version.networkInterface")),
				"handlers":                      llx.ArrayData(handlers, types.Dict),
				"inboundServices":               llx.ArrayData(convert.SliceAnyToInterface(v.InboundServices), types.String),
				"appEngineBundledServices":      llx.ArrayData(convert.SliceAnyToInterface(v.AppEngineBundledServices), types.String),
			})
			if err != nil {
				return err
			}
			mqlVersion.(*mqlGcpProjectAppEngineServiceVersion).cacheServiceAccount = v.ServiceAccount
			res = append(res, mqlVersion)
		}
		return nil
	}); err != nil {
		return nil, err
	}

	return res, nil
}

func (g *mqlGcpProjectAppEngineServiceApplication) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	return fmt.Sprintf("gcp.project/%s/appEngineService.application", g.ProjectId.Data), nil
}

func (g *mqlGcpProjectAppEngineServiceService) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	return fmt.Sprintf("gcp.project/%s/appEngineService.service/%s", g.ProjectId.Data, g.Id.Data), nil
}

func (g *mqlGcpProjectAppEngineServiceVersion) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	return fmt.Sprintf("gcp.project/%s/appEngineService.version/%s/%s", g.ProjectId.Data, g.ServiceId.Data, g.Id.Data), nil
}

type mqlGcpProjectAppEngineServiceVersionInternal struct {
	cacheServiceAccount string
}

// appEngineEnvVariableNames returns the sorted names of a version's
// environment variables. The values are dropped on purpose: they routinely
// hold credentials.
func appEngineEnvVariableNames(vars map[string]string) []string {
	names := make([]string, 0, len(vars))
	for name := range vars {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// appEngineHttpsOnly reports whether every URL handler of a version redirects
// HTTP to HTTPS. A handler does so only with the SECURE_ALWAYS security level;
// any other level, and a handler without one, serves HTTP, so one such handler
// makes the answer false. A version without handlers (the flexible environment
// has none) gives nil: the handlers cannot say whether HTTPS is enforced.
func appEngineHttpsOnly(handlers []*appengine.UrlMap) *bool {
	seen := false
	for _, h := range handlers {
		if h == nil {
			continue
		}
		seen = true
		if h.SecurityLevel != "SECURE_ALWAYS" {
			return new(false)
		}
	}
	if !seen {
		return nil
	}
	return new(true)
}

// appEngineServiceAccountProject returns the project that owns the service
// account a version runs as: the App Engine default account
// "{project}@appspot.gserviceaccount.com" or a user-managed
// "{name}@{project}.iam.gserviceaccount.com". Any other address yields "".
func appEngineServiceAccountProject(email string) string {
	if project, ok := strings.CutSuffix(email, "@appspot.gserviceaccount.com"); ok {
		// A domain-scoped project ("example.com:app") has a default account
		// whose local part is not the project ID.
		if strings.ContainsAny(project, ".@") {
			return ""
		}
		return project
	}
	return serviceAccountProjectFromEmail(email)
}

func (g *mqlGcpProjectAppEngineServiceVersion) serviceAccount() (*mqlGcpProjectIamServiceServiceAccount, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data
	var sa *mqlGcpProjectIamServiceServiceAccount
	// Only an account of the scanned project is in the list the reference is
	// resolved from.
	if projectId != "" && appEngineServiceAccountProject(g.cacheServiceAccount) == projectId {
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

func appEngineConvertFeatureSettings(fs *appengine.FeatureSettings) (map[string]any, error) {
	if fs == nil {
		return nil, nil
	}
	return convert.JsonToDict(struct {
		SplitHealthChecks       bool `json:"splitHealthChecks"`
		UseContainerOptimizedOs bool `json:"useContainerOptimizedOs"`
	}{
		SplitHealthChecks:       fs.SplitHealthChecks,
		UseContainerOptimizedOs: fs.UseContainerOptimizedOs,
	})
}

func appEngineConvertIap(iap *appengine.IdentityAwareProxy) (map[string]any, error) {
	if iap == nil {
		return nil, nil
	}
	return convert.JsonToDict(struct {
		Enabled                  bool   `json:"enabled"`
		Oauth2ClientId           string `json:"oauth2ClientId"`
		Oauth2ClientSecretSha256 string `json:"oauth2ClientSecretSha256"`
	}{
		Enabled:                  iap.Enabled,
		Oauth2ClientId:           iap.Oauth2ClientId,
		Oauth2ClientSecretSha256: iap.Oauth2ClientSecretSha256,
	})
}

func appEngineConvertSplit(s *appengine.TrafficSplit) (map[string]any, error) {
	if s == nil {
		return nil, nil
	}
	return convert.JsonToDict(struct {
		ShardBy     string             `json:"shardBy"`
		Allocations map[string]float64 `json:"allocations"`
	}{
		ShardBy:     s.ShardBy,
		Allocations: s.Allocations,
	})
}

func appEngineConvertHandlers(handlers []*appengine.UrlMap) ([]any, error) {
	res := make([]any, 0, len(handlers))
	for _, h := range handlers {
		if h == nil {
			continue
		}
		d, err := convert.JsonToDict(h)
		if err != nil {
			return nil, err
		}
		res = append(res, d)
	}
	return res, nil
}

// newAppEngineNetworkInterfaces builds the direct VPC network interfaces of a
// version. The network and subnetwork may each be a short name or a resource
// path, and either may be omitted, so they are normalized here and resolved on
// demand.
func (g *mqlGcpProjectAppEngineServiceService) newAppEngineNetworkInterfaces(projectId string, v *appengine.Version) ([]any, error) {
	res := []any{}
	if v.VpcAccess == nil {
		return res, nil
	}
	for i, ni := range v.VpcAccess.NetworkInterfaces {
		if ni == nil {
			continue
		}
		obj, err := CreateResource(g.MqlRuntime, "gcp.project.appEngineService.version.networkInterface", map[string]*llx.RawData{
			"__id": llx.StringData(fmt.Sprintf("gcp.project/%s/appEngineService.version/%s/%s/networkInterfaces/%d", projectId, g.Id.Data, v.Id, i)),
			"tags": llx.ArrayData(convert.SliceAnyToInterface(ni.Tags), types.String),
		})
		if err != nil {
			return nil, err
		}
		mqlNi := obj.(*mqlGcpProjectAppEngineServiceVersionNetworkInterface)
		mqlNi.cacheProjectId = projectId
		mqlNi.cacheNetwork = ni.Network
		mqlNi.cacheSubnet = ni.Subnet
		res = append(res, mqlNi)
	}
	return res, nil
}

type mqlGcpProjectAppEngineServiceVersionNetworkInterfaceInternal struct {
	cacheProjectId string
	cacheNetwork   string
	cacheSubnet    string
}

// appEngineNetworkPath turns a version's network reference into a network
// resource path. A short name refers to a network in the version's project.
func appEngineNetworkPath(projectId, network string) string {
	if network == "" {
		return ""
	}
	if strings.Contains(network, "/") {
		return network
	}
	return fmt.Sprintf("projects/%s/global/networks/%s", projectId, network)
}

// appEngineSubnetworkPath turns a version's subnetwork reference into a
// subnetwork resource path. A short name lives in the network's project and in
// region, and an omitted subnetwork is the one named like the network. It
// returns "" when the subnetwork cannot be determined.
func appEngineSubnetworkPath(projectId, region, network, subnet string) string {
	if strings.Contains(subnet, "/") {
		return subnet
	}
	subnetProject := projectId
	if p, name, ok := parseNetworkURL(appEngineNetworkPath(projectId, network)); ok {
		subnetProject = p
		if subnet == "" {
			subnet = name
		}
	}
	if subnet == "" || region == "" {
		return ""
	}
	return fmt.Sprintf("projects/%s/regions/%s/subnetworks/%s", subnetProject, region, subnet)
}

// appEngineLocationRegion maps an App Engine location to the Compute region
// it runs in. Two App Engine locations drop the trailing zone digit the
// Compute region carries; every other location already is the region name.
func appEngineLocationRegion(locationId string) string {
	switch locationId {
	case "us-central":
		return "us-central1"
	case "europe-west":
		return "europe-west1"
	}
	return locationId
}

// region returns the Compute region of the project's App Engine application,
// needed to resolve a subnetwork given by short name.
func (g *mqlGcpProjectAppEngineServiceVersionNetworkInterface) region() (string, error) {
	obj, err := CreateResource(g.MqlRuntime, "gcp.project.appEngineService", map[string]*llx.RawData{
		"projectId": llx.StringData(g.cacheProjectId),
	})
	if err != nil {
		return "", err
	}
	app := obj.(*mqlGcpProjectAppEngineService).GetApplication()
	if app.Error != nil {
		return "", app.Error
	}
	if app.Data == nil {
		return "", nil
	}
	return appEngineLocationRegion(app.Data.LocationId.Data), nil
}

func (g *mqlGcpProjectAppEngineServiceVersionNetworkInterface) subnetwork() (*mqlGcpProjectComputeServiceSubnetwork, error) {
	var region string
	if !strings.Contains(g.cacheSubnet, "/") && (g.cacheSubnet != "" || g.cacheNetwork != "") {
		var err error
		if region, err = g.region(); err != nil {
			return nil, err
		}
	}
	path := appEngineSubnetworkPath(g.cacheProjectId, region, g.cacheNetwork, g.cacheSubnet)
	subnet, err := getSubnetworkByUrl(path, g.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if subnet == nil {
		g.Subnetwork.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return subnet, nil
}

func (g *mqlGcpProjectAppEngineServiceVersionNetworkInterface) network() (*mqlGcpProjectComputeServiceNetwork, error) {
	if path := appEngineNetworkPath(g.cacheProjectId, g.cacheNetwork); path != "" {
		return getNetworkByUrl(path, g.MqlRuntime)
	}
	// With no network given, the network is the one the subnetwork belongs to.
	subnet := g.GetSubnetwork()
	if subnet.Error != nil {
		return nil, subnet.Error
	}
	if subnet.Data != nil {
		n := subnet.Data.GetNetwork()
		if n.Error != nil {
			return nil, n.Error
		}
		if n.Data != nil {
			return n.Data, nil
		}
	}
	g.Network.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func appEngineConvertVpcConnector(vc *appengine.VpcAccessConnector) (map[string]any, error) {
	if vc == nil {
		return nil, nil
	}
	return convert.JsonToDict(struct {
		Name          string `json:"name"`
		EgressSetting string `json:"egressSetting"`
	}{
		Name:          vc.Name,
		EgressSetting: vc.EgressSetting,
	})
}

// appEngineIngressTrafficAllowed returns the service's ingress setting. The
// API omits networkSettings on a service that never set it, and App Engine
// then allows all traffic, so an absent or unspecified setting reports
// INGRESS_TRAFFIC_ALLOWED_ALL.
func appEngineIngressTrafficAllowed(ns *appengine.NetworkSettings) string {
	if ns == nil || ns.IngressTrafficAllowed == "" || ns.IngressTrafficAllowed == "INGRESS_TRAFFIC_ALLOWED_UNSPECIFIED" {
		return "INGRESS_TRAFFIC_ALLOWED_ALL"
	}
	return ns.IngressTrafficAllowed
}
