// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/auth0/go-auth0/v3/management"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// logStreams lists the connections that export tenant events to external
// destinations. The log-streams endpoint is not paginated.
func (a *mqlAuth0) logStreams() ([]any, error) {
	streams, err := a.conn().Client().LogStreams.List(context.Background())
	if err != nil {
		return nil, classifyAuth0Error(err, "read:log_streams")
	}

	all := make([]any, 0, len(streams))
	for _, ls := range streams {
		if ls == nil {
			continue
		}
		raw, err := decodeLogStream(ls)
		if err != nil {
			return nil, err
		}
		r, err := newMqlAuth0LogStream(a.MqlRuntime, raw)
		if err != nil {
			return nil, err
		}
		all = append(all, r)
	}
	return all, nil
}

// rawLogStream is a log stream as the API returned it. The sink's shape
// depends on the stream type, so it stays an untyped object.
type rawLogStream struct {
	ID      *string          `json:"id"`
	Name    *string          `json:"name"`
	Type    *string          `json:"type"`
	Status  *string          `json:"status"`
	Sink    map[string]any   `json:"sink"`
	Filters []map[string]any `json:"filters"`
}

// decodeLogStream recovers the API's JSON for a log stream. The SDK decodes
// every stream type into whichever variant of its union accepts the object
// first, which for most types is the HTTP variant, so the typed sink of a
// Datadog or Splunk stream drops its keys. Each variant keeps the raw JSON it
// was decoded from, and its String method returns it.
func decodeLogStream(ls *management.LogStreamResponseSchema) (*rawLogStream, error) {
	var v fmt.Stringer
	switch {
	case ls.LogStreamHTTPResponseSchema != nil:
		v = ls.LogStreamHTTPResponseSchema
	case ls.LogStreamEventBridgeResponseSchema != nil:
		v = ls.LogStreamEventBridgeResponseSchema
	case ls.LogStreamEventGridResponseSchema != nil:
		v = ls.LogStreamEventGridResponseSchema
	case ls.LogStreamDatadogResponseSchema != nil:
		v = ls.LogStreamDatadogResponseSchema
	case ls.LogStreamSplunkResponseSchema != nil:
		v = ls.LogStreamSplunkResponseSchema
	case ls.LogStreamSumoResponseSchema != nil:
		v = ls.LogStreamSumoResponseSchema
	case ls.LogStreamSegmentResponseSchema != nil:
		v = ls.LogStreamSegmentResponseSchema
	case ls.LogStreamMixpanelResponseSchema != nil:
		v = ls.LogStreamMixpanelResponseSchema
	default:
		return nil, errors.New("auth0 log stream response carries no known stream type")
	}
	var res rawLogStream
	if err := json.Unmarshal([]byte(v.String()), &res); err != nil {
		return nil, fmt.Errorf("decode auth0 log stream: %w", err)
	}
	return &res, nil
}

// newMqlAuth0LogStream maps a single log stream to its MQL resource.
func newMqlAuth0LogStream(runtime *plugin.Runtime, ls *rawLogStream) (plugin.Resource, error) {
	sink := map[string]any{}
	if ls.Sink != nil {
		sink = ls.Sink
	}
	filters := make([]any, 0, len(ls.Filters))
	for _, f := range ls.Filters {
		filters = append(filters, f)
	}

	r, err := CreateResource(runtime, "auth0.logStream", map[string]*llx.RawData{
		"id":      llx.StringDataPtr(ls.ID),
		"name":    llx.StringDataPtr(ls.Name),
		"type":    llx.StringDataPtr(ls.Type),
		"status":  llx.StringDataPtr(ls.Status),
		"sink":    llx.DictData(sink),
		"filters": llx.ArrayData(filters, types.Dict),
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (r *mqlAuth0LogStream) id() (string, error) {
	return "auth0.logStream/" + r.Id.Data, nil
}
