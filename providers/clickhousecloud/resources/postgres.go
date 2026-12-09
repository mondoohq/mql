// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

type apiTag struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type apiPostgresService struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	Provider           string   `json:"provider"`
	Region             string   `json:"region"`
	PostgresVersion    string   `json:"postgresVersion"`
	Size               string   `json:"size"`
	HaType             string   `json:"haType"`
	StandbyCount       int64    `json:"standbyCount"`
	State              string   `json:"state"`
	IsPrimary          bool     `json:"isPrimary"`
	DeletionProtection bool     `json:"deletionProtection"`
	Tags               []apiTag `json:"tags"`
	CreatedAt          string   `json:"createdAt"`
}

type apiPostgresIPAccess struct {
	ID          string `json:"id"`
	Source      string `json:"source"`
	PortRange   string `json:"portRange"`
	Description string `json:"description"`
}

// apiPostgresServiceDetail holds the fields only the single-service endpoint
// returns.
type apiPostgresServiceDetail struct {
	Hostname     string                `json:"hostname"`
	IPAccessList []apiPostgresIPAccess `json:"ipAccessList"`
}

type apiPostgresConfig struct {
	PgConfig map[string]any `json:"pgConfig"`
}

// tagsMap turns the API's key/value tag list into a map.
func tagsMap(tags []apiTag) map[string]any {
	out := make(map[string]any, len(tags))
	for _, t := range tags {
		if t.Key != "" {
			out[t.Key] = t.Value
		}
	}
	return out
}

// sslMinProtocolVersion reads ssl_min_protocol_version from a Postgres
// service's settings; empty when it is not set.
func sslMinProtocolVersion(pgConfig map[string]any) string {
	v, _ := pgConfig["ssl_min_protocol_version"].(string)
	return v
}

// mqlClickhousecloudPostgresServiceInternal caches the single-service and
// configuration reads, each of which feeds several fields.
type mqlClickhousecloudPostgresServiceInternal struct {
	detailLock    sync.Mutex
	detailFetched bool
	detail        apiPostgresServiceDetail
	detailErr     error

	configLock    sync.Mutex
	configFetched bool
	config        map[string]any
	configErr     error
}

func (r *mqlClickhousecloudOrganization) postgresServices() ([]any, error) {
	conn := clickhousecloudConn(r.MqlRuntime)
	var services []apiPostgresService
	if err := conn.Get(conn.Context(), "/postgres", &services); err != nil {
		return nil, refusal(err)
	}

	orgID := conn.OrgID()
	list := []any{}
	for _, svc := range services {
		res, err := CreateResource(r.MqlRuntime, "clickhousecloud.postgresService", map[string]*llx.RawData{
			"__id":               llx.StringData(orgID + "/postgres/" + svc.ID),
			"id":                 llx.StringData(svc.ID),
			"name":               llx.StringData(svc.Name),
			"cloudProvider":      llx.StringData(svc.Provider),
			"region":             llx.StringData(svc.Region),
			"postgresVersion":    llx.StringData(svc.PostgresVersion),
			"size":               llx.StringData(svc.Size),
			"haType":             llx.StringData(svc.HaType),
			"standbyCount":       llx.IntData(svc.StandbyCount),
			"state":              llx.StringData(svc.State),
			"isPrimary":          llx.BoolData(svc.IsPrimary),
			"deletionProtection": llx.BoolData(svc.DeletionProtection),
			"tags":               llx.MapData(tagsMap(svc.Tags), types.String),
			"createdAt":          timeData(svc.CreatedAt),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}

func (r *mqlClickhousecloudPostgresService) fetchDetail() (apiPostgresServiceDetail, error) {
	r.detailLock.Lock()
	defer r.detailLock.Unlock()
	if r.detailFetched {
		return r.detail, r.detailErr
	}
	conn := clickhousecloudConn(r.MqlRuntime)
	var detail apiPostgresServiceDetail
	err := conn.Get(conn.Context(), "/postgres/"+r.Id.Data, &detail)
	r.detail, r.detailErr, r.detailFetched = detail, refusal(err), true
	return r.detail, r.detailErr
}

func (r *mqlClickhousecloudPostgresService) fetchConfig() (map[string]any, error) {
	r.configLock.Lock()
	defer r.configLock.Unlock()
	if r.configFetched {
		return r.config, r.configErr
	}
	conn := clickhousecloudConn(r.MqlRuntime)
	var cfg apiPostgresConfig
	err := conn.Get(conn.Context(), "/postgres/"+r.Id.Data+"/config", &cfg)
	if cfg.PgConfig == nil {
		cfg.PgConfig = map[string]any{}
	}
	r.config, r.configErr, r.configFetched = cfg.PgConfig, refusal(err), true
	return r.config, r.configErr
}

func (r *mqlClickhousecloudPostgresService) hostname() (string, error) {
	detail, err := r.fetchDetail()
	if err != nil {
		return "", err
	}
	return detail.Hostname, nil
}

func (r *mqlClickhousecloudPostgresService) ipAccessList() ([]any, error) {
	detail, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	orgID := clickhousecloudConn(r.MqlRuntime).OrgID()
	list := []any{}
	for i, ip := range detail.IPAccessList {
		// The index keeps the key unique when two rules share a source with
		// different port ranges.
		res, err := CreateResource(r.MqlRuntime, "clickhousecloud.postgresService.ipAccess", map[string]*llx.RawData{
			"__id":        llx.StringData(orgID + "/postgres/" + r.Id.Data + "/ip/" + strconv.Itoa(i) + "/" + ip.Source + "/" + ip.PortRange),
			"source":      llx.StringData(ip.Source),
			"portRange":   llx.StringData(ip.PortRange),
			"description": llx.StringData(ip.Description),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}

func (r *mqlClickhousecloudPostgresService) sslMinProtocolVersion() (string, error) {
	cfg, err := r.fetchConfig()
	if err != nil {
		return "", err
	}
	return sslMinProtocolVersion(cfg), nil
}

func (r *mqlClickhousecloudPostgresService) settings() (map[string]any, error) {
	return r.fetchConfig()
}

func (r *mqlClickhousecloudPostgresService) caCertificates() ([]any, error) {
	conn := clickhousecloudConn(r.MqlRuntime)
	pem, err := conn.GetPEM(conn.Context(), "/postgres/"+r.Id.Data+"/caCertificates")
	if err != nil {
		return nil, refusal(err)
	}
	return pemCertificates(r.MqlRuntime, pem)
}
