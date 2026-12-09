// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"go.mondoo.com/mql/llx"
)

func TestTagsMap(t *testing.T) {
	got := tagsMap([]apiTag{{Key: "env", Value: "prod"}, {Key: "", Value: "dropped"}, {Key: "team"}})
	if len(got) != 2 || got["env"] != "prod" || got["team"] != "" {
		t.Errorf("tagsMap = %v", got)
	}
	if got := tagsMap(nil); len(got) != 0 {
		t.Errorf("tagsMap(nil) = %v", got)
	}
}

// Synthetic: pgConfig shaped after the postgresInstanceConfig schema of the
// ClickHouse Cloud OpenAPI spec.
func TestSSLMinProtocolVersion(t *testing.T) {
	var cfg apiPostgresConfig
	if err := json.Unmarshal([]byte(`{"pgConfig":{"ssl_min_protocol_version":"TLSv1.2","max_connections":100},"pgBouncerConfig":{}}`), &cfg); err != nil {
		t.Fatal(err)
	}
	if got := sslMinProtocolVersion(cfg.PgConfig); got != "TLSv1.2" {
		t.Errorf("got %q", got)
	}
	if got := sslMinProtocolVersion(map[string]any{}); got != "" {
		t.Errorf("unset: got %q", got)
	}
	if got := sslMinProtocolVersion(map[string]any{"ssl_min_protocol_version": 12}); got != "" {
		t.Errorf("non-string: got %q", got)
	}
}

// Synthetic: list, detail and config responses shaped after the
// PostgresServiceListItem, PostgresService and postgresInstanceConfig schemas.
func TestPostgresServices(t *testing.T) {
	runtime := newFakeRuntime(t, map[string]string{
		"/organizations/org1/postgres": `{"result":[{"id":"pg1","name":"app-db","provider":"aws","region":"us-east-1",
			"postgresVersion":"17","size":"r8gd.large","haType":"sync","standbyCount":2,"state":"running",
			"isPrimary":true,"deletionProtection":true,"tags":[{"key":"env","value":"prod"}],"createdAt":"2026-03-19T20:51:16Z"}]}`,
		"/organizations/org1/postgres/pg1": `{"result":{"id":"pg1","hostname":"pg1.example.clickhouse.cloud",
			"ipAccessList":[{"id":"r1","source":"0.0.0.0/0","portRange":"5432"},{"id":"r2","source":"0.0.0.0/0","portRange":"6432","description":"bouncer"}]}}`,
		"/organizations/org1/postgres/pg1/config": `{"result":{"pgConfig":{"ssl_min_protocol_version":"TLSv1.3"},"pgBouncerConfig":{}}}`,
	})
	org, err := CreateResource(runtime, "clickhousecloud.organization", map[string]*llx.RawData{
		"__id": llx.StringData("org1"), "id": llx.StringData("org1"), "name": llx.StringData("o"), "createdAt": llx.NilData,
	})
	if err != nil {
		t.Fatal(err)
	}
	list, err := org.(*mqlClickhousecloudOrganization).postgresServices()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("got %d services", len(list))
	}
	pg := list[0].(*mqlClickhousecloudPostgresService)
	if pg.PostgresVersion.Data != "17" || pg.HaType.Data != "sync" || pg.StandbyCount.Data != 2 || !pg.DeletionProtection.Data || pg.Tags.Data["env"] != "prod" {
		t.Errorf("list fields = %+v", pg)
	}
	if h, err := pg.hostname(); err != nil || h != "pg1.example.clickhouse.cloud" {
		t.Errorf("hostname = %q, %v", h, err)
	}
	ips, err := pg.ipAccessList()
	if err != nil || len(ips) != 2 {
		t.Fatalf("ipAccessList = %v, %v", ips, err)
	}
	// Two rules with the same source and different port ranges stay distinct.
	second := ips[1].(*mqlClickhousecloudPostgresServiceIpAccess)
	if second.PortRange.Data != "6432" || second.Description.Data != "bouncer" {
		t.Errorf("second rule = %+v", second)
	}
	if v, err := pg.sslMinProtocolVersion(); err != nil || v != "TLSv1.3" {
		t.Errorf("sslMinProtocolVersion = %q, %v", v, err)
	}
}
