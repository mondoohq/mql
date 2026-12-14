// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"

	v3 "github.com/exoscale/egoscale/v3"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/exoscale/connection"
)

type mqlExoscaleDbaasServiceInternal struct {
	detailLock sync.Mutex
	detailDone bool
	detailErr  error
	// Routes of the service's components (public, dynamic, private,
	// privatelink); nil when the engine detail reported none.
	cacheRoutes []string
}

func dbaasMqlID(zone, name string) string {
	return "exoscale.dbaas.service/" + zone + "/" + name
}

func (r *mqlExoscaleDbaasService) id() (string, error) {
	return dbaasMqlID(r.Zone.Data, r.Name.Data), nil
}

func (r *mqlExoscale) dbaasServices() ([]any, error) {
	items, err := listAllZones(r.MqlRuntime, "list-dbaas-services", func(c *v3.Client) ([]v3.DBAASServiceCommon, error) {
		res, err := c.ListDBAASServices(ctx())
		if err != nil {
			return nil, err
		}
		return res.DBAASServices, nil
	})
	if err != nil {
		return nil, err
	}
	// DBaaS services carry no labels, so a label include filter drops them.
	filters := conn(r.MqlRuntime).Filters
	out := make([]any, 0, len(items))
	for _, it := range items {
		s := it.item
		if filters.IsFilteredOut(nil) {
			continue
		}
		// The record carries its own zone; prefer it over the endpoint asked.
		zone := s.Zone
		if zone == "" {
			zone = it.zone
		}
		res, err := CreateResource(r.MqlRuntime, "exoscale.dbaas.service", map[string]*llx.RawData{
			"__id":                  llx.StringData(dbaasMqlID(zone, string(s.Name))),
			"name":                  llx.StringData(string(s.Name)),
			"zone":                  llx.StringData(zone),
			"type":                  llx.StringData(string(s.Type)),
			"plan":                  llx.StringData(s.Plan),
			"state":                 llx.StringData(string(s.State)),
			"nodeCount":             llx.IntData(s.NodeCount),
			"nodeCpuCount":          llx.IntData(s.NodeCPUCount),
			"nodeMemory":            llx.IntData(s.NodeMemory),
			"diskSize":              llx.IntData(s.DiskSize),
			"terminationProtection": boolData(s.TerminationProtection),
			"created":               timeData(s.CreatedAT),
			"updated":               timeData(s.UpdatedAT),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func initExoscaleDbaasService(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	name, zone := stringArg(args, "name"), stringArg(args, "zone")
	if name == "" {
		c := conn(runtime).Conf
		name = connection.AssetOption(c, connection.OptionDbaasService)
		zone = connection.AssetOption(c, connection.OptionZone)
	}
	if name == "" {
		return nil, nil, fmt.Errorf("exoscale.dbaas.service requires a name, for example exoscale.dbaas.service(name: \"my-db\", zone: \"ch-gva-2\")")
	}
	ns, err := root(runtime)
	if err != nil {
		return nil, nil, err
	}
	list := ns.GetDbaasServices()
	if list.Error != nil {
		return nil, nil, list.Error
	}
	for _, e := range list.Data {
		s := e.(*mqlExoscaleDbaasService)
		if s.Name.Data == name && (zone == "" || s.Zone.Data == zone) {
			return args, s, nil
		}
	}
	return nil, nil, fmt.Errorf("exoscale.dbaas.service %q not found", name)
}

// dbaasDetail is the part of the per-engine service record this resource
// reads. Every engine has its own GET operation and response type.
type dbaasDetail struct {
	version     *string
	ipFilter    []string
	maintenance *v3.DBAASServiceMaintenance
	routes      []string
	components  []dbaasComponent
}

// dbaasComponent is one connection endpoint of a service. Every engine has
// its own component type with the same core fields.
type dbaasComponent struct {
	component string
	host      string
	port      int64
	route     string
	usage     string
	// ssl is set only by engines whose components may disable encryption.
	ssl *bool
	// kafkaAuth is set only by Kafka.
	kafkaAuth string
}

// newDbaasDetail builds the detail from an engine's fields and its components
// converted to dbaasComponent.
func newDbaasDetail(version *string, ipFilter []string, maintenance *v3.DBAASServiceMaintenance, components []dbaasComponent) *dbaasDetail {
	d := &dbaasDetail{version: version, ipFilter: ipFilter, maintenance: maintenance, components: components}
	if len(components) > 0 {
		d.routes = make([]string, 0, len(components))
		for _, c := range components {
			d.routes = append(d.routes, c.route)
		}
	}
	return d
}

// mapComponents converts an engine's component list; nil stays nil.
func mapComponents[C any](components []C, conv func(C) dbaasComponent) []dbaasComponent {
	if len(components) == 0 {
		return nil
	}
	out := make([]dbaasComponent, 0, len(components))
	for _, c := range components {
		out = append(out, conv(c))
	}
	return out
}

// endpointDicts renders components as the endpoints field. ssl is null when
// the engine does not report it, which means the endpoint is always
// encrypted.
func endpointDicts(components []dbaasComponent) []any {
	out := make([]any, 0, len(components))
	for _, c := range components {
		var ssl any
		if c.ssl != nil {
			ssl = *c.ssl
		}
		out = append(out, map[string]any{
			"component":                 c.component,
			"host":                      c.host,
			"port":                      c.port,
			"route":                     c.route,
			"usage":                     c.usage,
			"ssl":                       ssl,
			"kafkaAuthenticationMethod": c.kafkaAuth,
		})
	}
	return out
}

func fetchDbaasDetail(c *v3.Client, serviceType, name string) (*dbaasDetail, string, error) {
	str := func(s string) *string { return &s }
	switch serviceType {
	case "pg":
		s, err := c.GetDBAASServicePG(ctx(), name)
		if err != nil {
			return nil, "get-dbaas-service-pg", err
		}
		return newDbaasDetail(str(s.Version), s.IPFilter, s.Maintenance, mapComponents(s.Components, func(c v3.DBAASServicePGComponents) dbaasComponent {
			return dbaasComponent{component: c.Component, host: c.Host, port: c.Port, route: string(c.Route), usage: string(c.Usage)}
		})), "", nil
	case "mysql":
		s, err := c.GetDBAASServiceMysql(ctx(), name)
		if err != nil {
			return nil, "get-dbaas-service-mysql", err
		}
		return newDbaasDetail(str(s.Version), s.IPFilter, s.Maintenance, mapComponents(s.Components, func(c v3.DBAASServiceMysqlComponents) dbaasComponent {
			return dbaasComponent{component: c.Component, host: c.Host, port: c.Port, route: string(c.Route), usage: string(c.Usage)}
		})), "", nil
	case "valkey":
		s, err := c.GetDBAASServiceValkey(ctx(), name)
		if err != nil {
			return nil, "get-dbaas-service-valkey", err
		}
		return newDbaasDetail(str(s.Version), s.IPFilter, s.Maintenance, mapComponents(s.Components, func(c v3.DBAASServiceValkeyComponents) dbaasComponent {
			return dbaasComponent{component: c.Component, host: c.Host, port: c.Port, route: string(c.Route), usage: string(c.Usage), ssl: c.SSL}
		})), "", nil
	case "kafka":
		s, err := c.GetDBAASServiceKafka(ctx(), name)
		if err != nil {
			return nil, "get-dbaas-service-kafka", err
		}
		return newDbaasDetail(str(s.Version), s.IPFilter, s.Maintenance, mapComponents(s.Components, func(c v3.DBAASServiceKafkaComponents) dbaasComponent {
			return dbaasComponent{component: c.Component, host: c.Host, port: c.Port, route: string(c.Route), usage: string(c.Usage), kafkaAuth: string(c.KafkaAuthenticationMethod)}
		})), "", nil
	case "opensearch":
		s, err := c.GetDBAASServiceOpensearch(ctx(), name)
		if err != nil {
			return nil, "get-dbaas-service-opensearch", err
		}
		return newDbaasDetail(str(s.Version), s.IPFilter, s.Maintenance, mapComponents(s.Components, func(c v3.DBAASServiceOpensearchComponents) dbaasComponent {
			return dbaasComponent{component: c.Component, host: c.Host, port: c.Port, route: string(c.Route), usage: string(c.Usage)}
		})), "", nil
	case "grafana":
		s, err := c.GetDBAASServiceGrafana(ctx(), name)
		if err != nil {
			return nil, "get-dbaas-service-grafana", err
		}
		return newDbaasDetail(str(s.Version), s.IPFilter, s.Maintenance, mapComponents(s.Components, func(c v3.DBAASServiceGrafanaComponents) dbaasComponent {
			return dbaasComponent{component: c.Component, host: c.Host, port: c.Port, route: string(c.Route), usage: string(c.Usage)}
		})), "", nil
	case "clickhouse":
		s, err := c.GetDBAASServiceClickhouse(ctx(), name)
		if err != nil {
			return nil, "get-dbaas-service-clickhouse", err
		}
		return newDbaasDetail(str(s.Version), s.IPFilter, s.Maintenance, mapComponents(s.Components, func(c v3.DBAASServiceClickhouseComponents) dbaasComponent {
			return dbaasComponent{component: c.Component, host: c.Host, port: c.Port, route: string(c.Route), usage: string(c.Usage), ssl: c.SSL}
		})), "", nil
	case "thanos":
		s, err := c.GetDBAASServiceThanos(ctx(), name)
		if err != nil {
			return nil, "get-dbaas-service-thanos", err
		}
		return newDbaasDetail(nil, s.IPFilter, s.Maintenance, mapComponents(s.Components, func(c v3.DBAASServiceThanosComponents) dbaasComponent {
			return dbaasComponent{component: c.Component, host: c.Host, port: c.Port, route: string(c.Route), usage: string(c.Usage), ssl: c.SSL}
		})), "", nil
	}
	return nil, "", nil
}

// loadDetail reads the engine-specific record once and fills every field
// that only it carries. An engine this provider does not know leaves them
// null rather than guessing.
func (r *mqlExoscaleDbaasService) loadDetail() error {
	r.detailLock.Lock()
	defer r.detailLock.Unlock()
	if r.detailDone {
		return r.detailErr
	}
	r.detailDone = true

	z, ok, err := zoneByName(r.MqlRuntime, r.Zone.Data)
	if err != nil {
		r.detailErr = err
		return err
	}
	if !ok {
		r.detailErr = fmt.Errorf("exoscale.dbaas.service %s: zone %q is not queried by this connection", r.Name.Data, r.Zone.Data)
		return r.detailErr
	}
	d, op, err := fetchDbaasDetail(conn(r.MqlRuntime).ZoneClient(z), r.Type.Data, r.Name.Data)
	if err != nil {
		r.detailErr = classifyError(err, op)
		return r.detailErr
	}
	r.applyDetail(d)
	return nil
}

func (r *mqlExoscaleDbaasService) applyDetail(d *dbaasDetail) {
	null := plugin.StateIsSet | plugin.StateIsNull
	set := plugin.StateIsSet
	r.Version.State, r.IpFilter.State, r.MaintenanceDow.State, r.MaintenanceTime.State = null, null, null, null
	r.Endpoints.State = null
	if d == nil {
		return
	}
	if len(d.components) > 0 {
		r.Endpoints.Data, r.Endpoints.State = endpointDicts(d.components), set
	}
	if d.version != nil && *d.version != "" {
		r.Version.Data, r.Version.State = *d.version, set
	}
	ipFilter := make([]any, len(d.ipFilter))
	for i, f := range d.ipFilter {
		ipFilter[i] = f
	}
	r.IpFilter.Data, r.IpFilter.State = ipFilter, set
	r.cacheRoutes = d.routes
	if m := d.maintenance; m != nil {
		r.MaintenanceDow.Data, r.MaintenanceDow.State = string(m.Dow), set
		r.MaintenanceTime.Data, r.MaintenanceTime.State = m.Time, set
	}
}

func (r *mqlExoscaleDbaasService) version() (string, error) {
	if err := r.loadDetail(); err != nil {
		return "", err
	}
	return r.Version.Data, nil
}

func (r *mqlExoscaleDbaasService) ipFilter() ([]any, error) {
	if err := r.loadDetail(); err != nil {
		return nil, err
	}
	return r.IpFilter.Data, nil
}

func (r *mqlExoscaleDbaasService) endpoints() ([]any, error) {
	if err := r.loadDetail(); err != nil {
		return nil, err
	}
	return r.Endpoints.Data, nil
}

func (r *mqlExoscaleDbaasService) organization() (*mqlExoscaleOrganization, error) {
	return organizationResource(r.MqlRuntime)
}

func (r *mqlExoscaleDbaasService) maintenanceDow() (string, error) {
	if err := r.loadDetail(); err != nil {
		return "", err
	}
	return r.MaintenanceDow.Data, nil
}

func (r *mqlExoscaleDbaasService) maintenanceTime() (string, error) {
	if err := r.loadDetail(); err != nil {
		return "", err
	}
	return r.MaintenanceTime.Data, nil
}

// dbaasCaCertificate is the organization's DBaaS certificate authority.
// GetDBAASCACertificate takes no zone or service, so one call answers for
// every service. An empty answer is null.
func (r *mqlExoscale) dbaasCaCertificate() (plugin.Resource, error) {
	caPem, err := fetchDbaasCaPem(conn(r.MqlRuntime).Client())
	if err != nil {
		return nil, err
	}
	if caPem == "" {
		nullResource(&r.DbaasCaCertificate)
		return nil, nil
	}
	cert, err := parseFirstCertificate(r.MqlRuntime, caPem)
	if err != nil {
		return nil, err
	}
	if cert == nil {
		nullResource(&r.DbaasCaCertificate)
		return nil, nil
	}
	return cert, nil
}

// caCertificate reads the organization's CA through the root, so every
// service shares one API call.
func (r *mqlExoscaleDbaasService) caCertificate() (plugin.Resource, error) {
	org, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	ca := org.GetDbaasCaCertificate()
	if ca.Error != nil {
		return nil, ca.Error
	}
	if ca.IsNull() || ca.Data == nil {
		nullResource(&r.CaCertificate)
		return nil, nil
	}
	return ca.Data, nil
}

// fetchDbaasCaPem returns the CERTIFICATE blocks of the organization's DBaaS
// CA, or "" when the API returns none.
func fetchDbaasCaPem(c *v3.Client) (string, error) {
	res, err := c.GetDBAASCACertificate(ctx())
	if err != nil {
		return "", classifyError(err, "get-dbaas-ca-certificate")
	}
	if res == nil {
		return "", nil
	}
	return certificatePEMBlocks(res.Certificate), nil
}

// certificatePEMBlocks keeps only the CERTIFICATE blocks of a PEM string, so
// no other block (a key, a CRL) reaches the certificate parser. A value with
// text but no PEM block is returned trimmed, so the parser reports it as
// malformed instead of it reading as no certificate.
func certificatePEMBlocks(s string) string {
	rest := []byte(strings.TrimSpace(s))
	if len(rest) == 0 {
		return ""
	}
	var out strings.Builder
	found := false
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		found = true
		if block.Type == "CERTIFICATE" {
			out.Write(pem.EncodeToMemory(block))
		}
	}
	if !found {
		return strings.TrimSpace(s)
	}
	return out.String()
}

// parseFirstCertificate parses PEM into the network provider's certificate
// resource and returns the first certificate, or nil when there is none. A
// value that does not parse fails with the network provider's parse error.
func parseFirstCertificate(runtime *plugin.Runtime, certPem string) (plugin.Resource, error) {
	certs, err := runtime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(certPem),
	})
	if err != nil {
		return nil, err
	}
	list, err := runtime.GetSharedData("certificates", certs.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	if list.Error != nil {
		return nil, list.Error
	}
	items, ok := list.Value.([]any)
	if !ok {
		return nil, errors.New("unexpected certificate list type")
	}
	if len(items) == 0 {
		return nil, nil
	}
	res, ok := items[0].(plugin.Resource)
	if !ok {
		return nil, errors.New("unexpected certificate data type")
	}
	return res, nil
}
