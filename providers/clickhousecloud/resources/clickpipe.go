// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

type apiClickPipe struct {
	ID        string                     `json:"id"`
	Name      string                     `json:"name"`
	State     string                     `json:"state"`
	Source    map[string]json.RawMessage `json:"source"`
	CreatedAt string                     `json:"createdAt"`
	UpdatedAt string                     `json:"updatedAt"`
}

// apiClickPipeSource is the union of the connection and transport-security
// fields of every ClickPipe source kind. A kind that lacks a field leaves it at
// its zero value.
type apiClickPipeSource struct {
	Type                 string                      `json:"type"`
	Authentication       string                      `json:"authentication"`
	IAMRole              string                      `json:"iamRole"`
	Brokers              string                      `json:"brokers"`
	Host                 string                      `json:"host"`
	Port                 *int64                      `json:"port"`
	TLSHost              string                      `json:"tlsHost"`
	CACertificate        string                      `json:"caCertificate"`
	DisableTLS           *bool                       `json:"disableTls"`
	SkipCertVerification *bool                       `json:"skipCertVerification"`
	SchemaRegistry       *apiClickPipeSchemaRegistry `json:"schemaRegistry"`
}

type apiClickPipeSchemaRegistry struct {
	URL           string `json:"url"`
	CACertificate string `json:"caCertificate"`
}

// clickPipeTLSSourceKinds are the source kinds whose API schema carries
// disableTls and skipCertVerification. Both default to false there.
var clickPipeTLSSourceKinds = map[string]bool{
	"postgres": true,
	"mysql":    true,
	"mongodb":  true,
}

// clickPipeSource picks the configured source out of a ClickPipe's source
// object, which holds one key per source kind with all but one set to null.
// It returns the kind and its decoded fields, or an empty kind when no source
// is set.
func clickPipeSource(source map[string]json.RawMessage) (string, apiClickPipeSource, error) {
	kinds := make([]string, 0, len(source))
	for kind, raw := range source {
		trimmed := strings.TrimSpace(string(raw))
		if trimmed == "" || trimmed == "null" {
			continue
		}
		kinds = append(kinds, kind)
	}
	if len(kinds) == 0 {
		return "", apiClickPipeSource{}, nil
	}
	sort.Strings(kinds)
	kind := kinds[0]
	var fields apiClickPipeSource
	if err := json.Unmarshal(source[kind], &fields); err != nil {
		return "", apiClickPipeSource{}, fmt.Errorf("clickhousecloud: cannot decode %s ClickPipe source: %w", kind, err)
	}
	return kind, fields, nil
}

// clickPipeTLSSetting reports a source's disableTls or skipCertVerification
// value: the API value, false when a kind that carries the setting omits it,
// and null for a kind without the setting.
func clickPipeTLSSetting(kind string, v *bool) *llx.RawData {
	if !clickPipeTLSSourceKinds[kind] {
		return llx.NilData
	}
	if v == nil {
		return llx.BoolFalse
	}
	return llx.BoolData(*v)
}

// splitBrokers splits a comma-separated Kafka broker string into its entries.
func splitBrokers(s string) []string {
	out := []string{}
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// mqlClickhousecloudClickPipeInternal carries the PEM text the certificate
// accessors parse on demand.
type mqlClickhousecloudClickPipeInternal struct {
	cacheCaPEM               string
	cacheSchemaRegistryCaPEM string
}

func (r *mqlClickhousecloudService) clickPipes() ([]any, error) {
	conn := clickhousecloudConn(r.MqlRuntime)
	serviceID := r.Id.Data
	var pipes []apiClickPipe
	err := conn.GetPages(conn.Context(), "/services/"+serviceID+"/clickpipes", func(result json.RawMessage) error {
		var page []apiClickPipe
		if err := json.Unmarshal(result, &page); err != nil {
			return fmt.Errorf("clickhousecloud: cannot decode ClickPipes of service %s: %w", serviceID, err)
		}
		pipes = append(pipes, page...)
		return nil
	})
	if err != nil {
		return nil, refusal(err)
	}

	orgID := conn.OrgID()
	list := []any{}
	for _, p := range pipes {
		kind, src, err := clickPipeSource(p.Source)
		if err != nil {
			return nil, err
		}
		port := llx.NilData
		if src.Port != nil {
			port = llx.IntData(*src.Port)
		}
		registryURL, registryPEM := "", ""
		if src.SchemaRegistry != nil {
			registryURL = src.SchemaRegistry.URL
			registryPEM = src.SchemaRegistry.CACertificate
		}

		res, err := CreateResource(r.MqlRuntime, "clickhousecloud.clickPipe", map[string]*llx.RawData{
			"__id":                 llx.StringData(orgID + "/service/" + serviceID + "/clickpipe/" + p.ID),
			"id":                   llx.StringData(p.ID),
			"name":                 llx.StringData(p.Name),
			"state":                llx.StringData(p.State),
			"sourceType":           llx.StringData(kind),
			"sourcePlatform":       llx.StringData(src.Type),
			"authentication":       llx.StringData(src.Authentication),
			"iamRole":              llx.StringData(src.IAMRole),
			"brokers":              llx.ArrayData(toAnySlice(splitBrokers(src.Brokers)), types.String),
			"host":                 llx.StringData(src.Host),
			"port":                 port,
			"disableTls":           clickPipeTLSSetting(kind, src.DisableTLS),
			"skipCertVerification": clickPipeTLSSetting(kind, src.SkipCertVerification),
			"tlsHost":              llx.StringData(src.TLSHost),
			"schemaRegistryUrl":    llx.StringData(registryURL),
			"createdAt":            timeData(p.CreatedAt),
			"updatedAt":            timeData(p.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		pipe := res.(*mqlClickhousecloudClickPipe)
		pipe.cacheCaPEM = src.CACertificate
		pipe.cacheSchemaRegistryCaPEM = registryPEM
		list = append(list, pipe)
	}
	return list, nil
}

func (r *mqlClickhousecloudClickPipe) caCertificates() ([]any, error) {
	return pemCertificates(r.MqlRuntime, r.cacheCaPEM)
}

func (r *mqlClickhousecloudClickPipe) schemaRegistryCaCertificates() ([]any, error) {
	return pemCertificates(r.MqlRuntime, r.cacheSchemaRegistryCaPEM)
}
