// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"slices"
	"testing"

	"go.mondoo.com/mql/llx"
)

func decodeSource(t *testing.T, s string) map[string]json.RawMessage {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	return m
}

// Synthetic: source objects shaped after the ClickPipeSource,
// ClickPipeKafkaSource and ClickPipePostgresSource schemas of the ClickHouse
// Cloud OpenAPI spec; no live ClickPipe was read.
func TestClickPipeSource(t *testing.T) {
	t.Run("kafka with schema registry", func(t *testing.T) {
		kind, src, err := clickPipeSource(decodeSource(t, `{
			"kafka": {"type":"msk","brokers":"b-1.example:9096, b-2.example:9096","authentication":"MUTUAL_TLS",
				"caCertificate":"-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----",
				"schemaRegistry":{"type":"confluent","url":"https://registry.example","caCertificate":"REG"}},
			"postgres": null, "mysql": null, "objectStorage": null}`))
		if err != nil {
			t.Fatal(err)
		}
		if kind != "kafka" || src.Type != "msk" || src.Authentication != "MUTUAL_TLS" {
			t.Errorf("kind=%q type=%q auth=%q", kind, src.Type, src.Authentication)
		}
		if src.CACertificate == "" || src.SchemaRegistry == nil || src.SchemaRegistry.URL != "https://registry.example" || src.SchemaRegistry.CACertificate != "REG" {
			t.Errorf("certificates not decoded: %+v", src)
		}
		if got := splitBrokers(src.Brokers); !slices.Equal(got, []string{"b-1.example:9096", "b-2.example:9096"}) {
			t.Errorf("brokers = %v", got)
		}
		if src.DisableTLS != nil || src.SkipCertVerification != nil {
			t.Errorf("kafka has no TLS toggles, got %+v", src)
		}
	})

	t.Run("postgres with TLS off", func(t *testing.T) {
		kind, src, err := clickPipeSource(decodeSource(t, `{
			"kafka": null,
			"postgres": {"type":"rdspostgres","host":"db.example","port":5432,"authentication":"basic",
				"tlsHost":"db-tls.example","disableTls":true,"skipCertVerification":false}}`))
		if err != nil {
			t.Fatal(err)
		}
		if kind != "postgres" || src.Host != "db.example" || src.Port == nil || *src.Port != 5432 || src.TLSHost != "db-tls.example" {
			t.Errorf("kind=%q src=%+v", kind, src)
		}
		if src.DisableTLS == nil || !*src.DisableTLS || src.SkipCertVerification == nil || *src.SkipCertVerification {
			t.Errorf("TLS toggles = %v / %v", src.DisableTLS, src.SkipCertVerification)
		}
	})

	t.Run("no source", func(t *testing.T) {
		kind, _, err := clickPipeSource(decodeSource(t, `{"kafka": null, "postgres": null}`))
		if err != nil || kind != "" {
			t.Errorf("kind=%q err=%v", kind, err)
		}
	})

	t.Run("malformed source", func(t *testing.T) {
		if _, _, err := clickPipeSource(decodeSource(t, `{"mysql": {"port": "not-a-number"}}`)); err == nil {
			t.Error("expected a decode error")
		}
	})
}

func TestClickPipeTLSSetting(t *testing.T) {
	yes, no := true, false
	cases := []struct {
		name string
		kind string
		v    *bool
		want *llx.RawData
	}{
		{"postgres set true", "postgres", &yes, llx.BoolTrue},
		{"mysql set false", "mysql", &no, llx.BoolFalse},
		{"mongodb omitted defaults to false", "mongodb", nil, llx.BoolFalse},
		{"kafka has no setting", "kafka", nil, llx.NilData},
		{"kinesis ignores a stray value", "kinesis", &yes, llx.NilData},
	}
	for _, c := range cases {
		got := clickPipeTLSSetting(c.kind, c.v)
		if got.Value != c.want.Value || got.Type != c.want.Type {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestSplitBrokers(t *testing.T) {
	cases := map[string][]string{
		"":                   {},
		"a:9092":             {"a:9092"},
		" a:9092 ,, b:9092,": {"a:9092", "b:9092"},
	}
	for in, want := range cases {
		if got := splitBrokers(in); !slices.Equal(got, want) {
			t.Errorf("splitBrokers(%q) = %v, want %v", in, got, want)
		}
	}
}

// Synthetic: two pages of the ClickPipes list, the second carrying a Postgres
// pipe with TLS verification skipped.
func TestServiceClickPipes(t *testing.T) {
	runtime := newFakeRuntime(t, map[string]string{
		"/organizations/org1/services/s1/clickpipes": `{"result":[{"id":"p1","name":"events","state":"Running",
			"source":{"kafka":{"type":"confluent","brokers":"pkc.example:9092","authentication":"PLAIN"},"postgres":null},
			"createdAt":"2026-03-26T20:51:16Z"}],"nextCursor":"n2"}`,
		"/organizations/org1/services/s1/clickpipes?cursor=n2": `{"result":[{"id":"p2","name":"orders","state":"Paused",
			"source":{"kafka":null,"postgres":{"host":"db.example","port":5432,"authentication":"IAM_ROLE",
				"iamRole":"arn:aws:iam::123456789012:role/pipe","skipCertVerification":true}}}],"nextCursor":null}`,
	})
	svc, err := CreateResource(runtime, "clickhousecloud.service", map[string]*llx.RawData{
		"__id": llx.StringData("org1/service/s1"),
		"id":   llx.StringData("s1"),
	})
	if err != nil {
		t.Fatal(err)
	}
	pipes, err := svc.(*mqlClickhousecloudService).clickPipes()
	if err != nil {
		t.Fatal(err)
	}
	if len(pipes) != 2 {
		t.Fatalf("got %d pipes, want 2", len(pipes))
	}
	kafka := pipes[0].(*mqlClickhousecloudClickPipe)
	if kafka.SourceType.Data != "kafka" || kafka.SourcePlatform.Data != "confluent" || kafka.Authentication.Data != "PLAIN" {
		t.Errorf("kafka pipe = %s/%s/%s", kafka.SourceType.Data, kafka.SourcePlatform.Data, kafka.Authentication.Data)
	}
	if !kafka.DisableTls.IsNull() || !kafka.Port.IsNull() {
		t.Error("kafka pipe: disableTls and port must be null")
	}
	pg := pipes[1].(*mqlClickhousecloudClickPipe)
	if pg.SourceType.Data != "postgres" || pg.Port.Data != 5432 || !pg.SkipCertVerification.Data || pg.DisableTls.Data {
		t.Errorf("postgres pipe = %+v", pg)
	}
	if pg.IamRole.Data != "arn:aws:iam::123456789012:role/pipe" || !pg.CreatedAt.IsNull() {
		t.Errorf("postgres pipe iamRole=%q createdAt null=%v", pg.IamRole.Data, pg.CreatedAt.IsNull())
	}
}
